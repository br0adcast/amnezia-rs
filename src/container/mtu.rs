//! Handshake-collision-aware tunnel MTU derivation, precedence selection,
//! and diagnostic logging.

use crate::config::parse_mtu;
use crate::container::{ContainerError, LogSink};

/// Inputs to [`derive_mtu`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtuInput {
    pub underlay: u32,
    pub outer: u32,
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    pub content_padding_max: u32,
    pub tunnel_v6: bool,
}

/// Outcome of the automatic MTU derivation formula.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedVerdict {
    Fits,
    TooBig,
    Ipv4Only,
    Floor,
}

/// Where the chosen MTU came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtuSource {
    Environment,
    Profile,
    Derived(DerivedVerdict),
}

/// Final MTU choice, provenance, and maximum fitting payload MTU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtuDecision {
    pub mtu: u32,
    pub source: MtuSource,
    pub fit: i64,
}

/// Extra zero content padding (16..48 B) added when a transport wire size
/// collides with `S1+148`, `S2+92`, or `S3+64`.
pub fn handshake_collision_extra(sz: i64, h1: i64, h2: i64, h3: i64) -> i64 {
    let mut extra = 0;
    while sz + extra == h1 || sz + extra == h2 || sz + extra == h3 {
        extra += 16;
    }
    extra
}

/// Derives the tunnel MTU and maximum fitting inner MTU from underlay, outer
/// headers, and AmneziaWG obfuscation parameters.
pub fn derive_mtu(input: MtuInput) -> MtuDecision {
    let max_udp = input.underlay as i64 - input.outer as i64;
    let mut fit_wire = max_udp;
    let h1 = input.s1 as i64 + 148;
    let h2 = input.s2 as i64 + 92;
    let h3 = input.s3 as i64 + 64;

    loop {
        let mut changed = false;
        for h in [h1, h2, h3] {
            if h <= fit_wire && h + handshake_collision_extra(h, h1, h2, h3) > max_udp {
                fit_wire = h - 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let fit = fit_wire - 16 - 16 - input.s4 as i64 - input.content_padding_max as i64;
    if fit >= 1280 {
        MtuDecision {
            mtu: 1280,
            source: MtuSource::Derived(DerivedVerdict::Fits),
            fit,
        }
    } else if input.tunnel_v6 {
        MtuDecision {
            mtu: 1280,
            source: MtuSource::Derived(DerivedVerdict::TooBig),
            fit,
        }
    } else if fit >= 576 {
        MtuDecision {
            mtu: fit as u32,
            source: MtuSource::Derived(DerivedVerdict::Ipv4Only),
            fit,
        }
    } else {
        MtuDecision {
            mtu: 576,
            source: MtuSource::Derived(DerivedVerdict::Floor),
            fit,
        }
    }
}

/// Selects the tunnel MTU using container precedence: `WG_MTU` environment
/// variable -> profile's leading `mtu=` line -> [`derive_mtu`].
pub fn select_mtu(
    env_mtu: Option<&str>,
    profile_mtu: Option<u32>,
    input: MtuInput,
) -> Result<MtuDecision, ContainerError> {
    let derived = derive_mtu(input);
    if let Some(raw) = env_mtu.filter(|s| !s.is_empty()) {
        let mtu = parse_mtu(raw).map_err(|reason| {
            ContainerError::InvalidMtu(format!("WG_MTU={raw} is not an MTU: {reason}"))
        })?;
        return Ok(MtuDecision {
            mtu,
            source: MtuSource::Environment,
            fit: derived.fit,
        });
    }
    if let Some(mtu) = profile_mtu {
        return Ok(MtuDecision {
            mtu,
            source: MtuSource::Profile,
            fit: derived.fit,
        });
    }
    Ok(derived)
}

/// Logs the selected MTU and any fragmentation or IPv6 warnings.
pub fn log_mtu(decision: &MtuDecision, input: MtuInput, iface: &str, log: &mut dyn LogSink) {
    let detail = format!(
        "underlay {}, outer headers {}, s4 {}, max content padding {}",
        input.underlay, input.outer, input.s4, input.content_padding_max
    );
    match decision.source {
        MtuSource::Environment | MtuSource::Profile => {
            let src_name = match decision.source {
                MtuSource::Environment => "environment",
                MtuSource::Profile => "profile",
                MtuSource::Derived(_) => unreachable!(),
            };
            log.log(&format!("mtu: {} from the {src_name}", decision.mtu));
            if (decision.mtu as i64) > decision.fit {
                let how = if matches!(decision.source, MtuSource::Profile) {
                    "drop the profile's mtu= line, or set WG_MTU"
                } else {
                    "lower WG_MTU"
                };
                let safe = if decision.fit >= 1280 {
                    format!("1280, the Amnezia apps' default, fits: {how}.")
                } else if decision.fit > 0 {
                    format!("Here at most {} fits: {how}.", decision.fit)
                } else {
                    format!(
                        "No positive MTU fits this underlay without fragmentation; lower content_padding_addition or s4, or {how}."
                    )
                };
                let wire = decision.mtu as i64 + input.underlay as i64 - decision.fit;
                log.log(&format!(
                    "WARN: mtu: {} from the {src_name}, but full datagrams then reach {wire} bytes, above",
                    decision.mtu
                ));
                log.log(&format!(
                    "      the underlay's {}, and are fragmented on the way ({detail}).",
                    input.underlay
                ));
                log.log(&format!("      {safe}"));
            }
            if input.tunnel_v6 && decision.mtu < 1280 {
                log.log(&format!(
                    "WARN: mtu: {} is below the 1280 IPv6 needs, so the kernel keeps IPv6",
                    decision.mtu
                ));
                log.log(&format!(
                    "      off {iface} and the tunnel's IPv6 address cannot be used."
                ));
            }
        }
        MtuSource::Derived(DerivedVerdict::Fits) => {
            log.log(&format!(
                "mtu: {}, the Amnezia apps' default; the underlay seen here would take {} ({detail})",
                decision.mtu, decision.fit
            ));
        }
        MtuSource::Derived(DerivedVerdict::Ipv4Only) => {
            log.log(&format!(
                "mtu: {}, below the 1280 IPv6 needs; the tunnel carries no IPv6 ({detail})",
                decision.mtu
            ));
        }
        MtuSource::Derived(DerivedVerdict::TooBig) => {
            log.log(&format!(
                "WARN: mtu: {} for the tunnel's IPv6, but full datagrams then exceed the",
                decision.mtu
            ));
            log.log(&format!(
                "      underlay and are fragmented ({detail}). Lower content_padding_addition"
            ));
            log.log("      or s4 in the profile, or drop the tunnel's IPv6 address.");
        }
        MtuSource::Derived(DerivedVerdict::Floor) => {
            log.log(&format!(
                "WARN: mtu: {}, the IPv4 minimum, but full datagrams still exceed the",
                decision.mtu
            ));
            log.log(&format!(
                "      underlay and are fragmented ({detail}). Lower content_padding_addition"
            ));
            log.log("      or s4 in the profile.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::VecLog;

    fn input(underlay: u32, outer: u32, s4: u32, pad: u32, tunnel_v6: bool) -> MtuInput {
        MtuInput {
            underlay,
            outer,
            s1: 0,
            s2: 0,
            s3: 0,
            s4,
            content_padding_max: pad,
            tunnel_v6,
        }
    }

    #[test]
    fn derive_mtu_matches_all_entrypoint_mtu_cases() {
        // Plain IPv4
        assert_eq!(
            derive_mtu(input(1500, 28, 0, 0, false)),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1440,
            }
        );
        // Router profile (s4=12, pad=100)
        assert_eq!(
            derive_mtu(input(1500, 28, 12, 100, false)),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1328,
            }
        );
        // PPPoE 1492
        assert_eq!(
            derive_mtu(input(1492, 28, 12, 100, false)),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1320,
            }
        );
        // Moderate IPv4 vs IPv6 endpoint
        assert_eq!(
            derive_mtu(input(1500, 28, 32, 64, false)),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1344,
            }
        );
        assert_eq!(
            derive_mtu(input(1500, 48, 32, 64, false)),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1324,
            }
        );
        // Exactly 1280 with IPv6
        assert_eq!(
            derive_mtu(input(1388, 28, 16, 32, true)),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1280,
            }
        );
        // Heavy IPv4-only vs IPv6 in tunnel
        assert_eq!(
            derive_mtu(input(1500, 28, 128, 200, false)),
            MtuDecision {
                mtu: 1112,
                source: MtuSource::Derived(DerivedVerdict::Ipv4Only),
                fit: 1112,
            }
        );
        assert_eq!(
            derive_mtu(input(1500, 28, 128, 200, true)),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::TooBig),
                fit: 1112,
            }
        );
        // Tiny underlay -> 576 floor
        assert_eq!(
            derive_mtu(input(900, 48, 128, 200, false)),
            MtuDecision {
                mtu: 576,
                source: MtuSource::Derived(DerivedVerdict::Floor),
                fit: 492,
            }
        );
    }

    #[test]
    fn derive_mtu_handshake_collisions() {
        // S1+148 == 1472 == 1500 - 28 -> fit_wire drops to 1471 -> fit 1439
        assert_eq!(
            derive_mtu(MtuInput {
                s1: 1324,
                ..input(1500, 28, 0, 0, false)
            }),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1439,
            }
        );
        // Stacked S1+S2 collision: h2 = 1380+92 = 1472, h1 = 1308+148 = 1456 (1456+16=1472 -> +16=1488 > 1472) -> fit_wire 1455 -> fit 1423
        assert_eq!(
            derive_mtu(MtuInput {
                s1: 1308,
                s2: 1380,
                ..input(1500, 28, 0, 0, false)
            }),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1423,
            }
        );
        // S3+64 == 1472 -> fit 1439
        assert_eq!(
            derive_mtu(MtuInput {
                s3: 1408,
                ..input(1500, 28, 0, 0, false)
            }),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1439,
            }
        );
        // Normal small S1/S2/S3
        assert_eq!(
            derive_mtu(MtuInput {
                s1: 15,
                s2: 25,
                s3: 18,
                ..input(1500, 28, 0, 0, false)
            }),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1440,
            }
        );
    }

    #[test]
    fn select_mtu_precedence_boundaries_and_validation() {
        let router = input(1500, 28, 12, 100, false);

        assert_eq!(
            select_mtu(Some("1400"), Some(1300), router).unwrap(),
            MtuDecision {
                mtu: 1400,
                source: MtuSource::Environment,
                fit: 1328,
            }
        );
        assert_eq!(
            select_mtu(None, Some(1300), router).unwrap(),
            MtuDecision {
                mtu: 1300,
                source: MtuSource::Profile,
                fit: 1328,
            }
        );
        assert_eq!(
            select_mtu(Some(""), Some(1376), router).unwrap(),
            MtuDecision {
                mtu: 1376,
                source: MtuSource::Profile,
                fit: 1328,
            }
        );
        assert_eq!(
            select_mtu(None, None, router).unwrap(),
            MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::Fits),
                fit: 1328,
            }
        );

        // Boundaries and leading zeros
        assert_eq!(select_mtu(Some("68"), None, router).unwrap().mtu, 68);
        assert_eq!(select_mtu(Some("65535"), None, router).unwrap().mtu, 65535);
        assert_eq!(select_mtu(Some("01280"), None, router).unwrap().mtu, 1280);

        for bad in [
            "abc",
            "0",
            "00",
            "67",
            "65536",
            "99999999999999999999",
            "-1",
            "+1400",
            "1e3",
            " 1400",
            "1400 ",
            "14.0",
        ] {
            let err = select_mtu(Some(bad), None, router).unwrap_err();
            assert!(matches!(err, ContainerError::InvalidMtu(_)), "{bad:?}");
            assert!(err
                .to_string()
                .contains(&format!("WG_MTU={bad} is not an MTU")));
        }
    }

    #[test]
    fn log_mtu_matches_entrypoint_messages() {
        let router = input(1500, 28, 12, 100, false);
        let detail = "underlay 1500, outer headers 28, s4 12, max content padding 100";

        let mut log = VecLog::new();
        log_mtu(&derive_mtu(router), router, "awg0", &mut log);
        assert_eq!(
            log.lines,
            vec![format!(
                "mtu: 1280, the Amnezia apps' default; the underlay seen here would take 1328 ({detail})"
            )]
        );

        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1300,
                source: MtuSource::Environment,
                fit: 1328,
            },
            router,
            "awg0",
            &mut log,
        );
        assert_eq!(log.lines, vec!["mtu: 1300 from the environment"]);

        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1328,
                source: MtuSource::Profile,
                fit: 1328,
            },
            router,
            "awg0",
            &mut log,
        );
        assert_eq!(log.lines, vec!["mtu: 1328 from the profile"]);
        assert!(!log.contains("WARN"));

        // Desktop profile 1376 > 1328
        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1376,
                source: MtuSource::Profile,
                fit: 1328,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(log.contains(
            "WARN: mtu: 1376 from the profile, but full datagrams then reach 1548 bytes, above"
        ));
        assert!(log.contains("the underlay's 1500, and are fragmented on the way"));
        assert!(log.contains(
            "1280, the Amnezia apps' default, fits: drop the profile's mtu= line, or set WG_MTU."
        ));

        // WG_MTU 1420 > 1328
        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1420,
                source: MtuSource::Environment,
                fit: 1328,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(log.contains(
            "WARN: mtu: 1420 from the environment, but full datagrams then reach 1592 bytes, above"
        ));
        assert!(log.contains("1280, the Amnezia apps' default, fits: lower WG_MTU."));

        // Heavy fit 1112 (< 1280)
        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1200,
                source: MtuSource::Profile,
                fit: 1112,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(
            log.contains("Here at most 1112 fits: drop the profile's mtu= line, or set WG_MTU.")
        );

        // Negative fit (-20) and zero fit (0)
        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1280,
                source: MtuSource::Profile,
                fit: -20,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(!log.contains("at most -20"));
        assert!(log.contains("No positive MTU fits this underlay without fragmentation"));
        assert!(log.contains("reach 2800 bytes"));

        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1280,
                source: MtuSource::Environment,
                fit: 0,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(!log.contains("at most 0"));
        assert!(log.contains("No positive MTU fits this underlay without fragmentation"));

        // IPv6 below 1280 warned, IPv4-only below 1280 not warned, IPv6 at 1280 not warned
        let router_v6 = input(1500, 28, 12, 100, true);
        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1240,
                source: MtuSource::Profile,
                fit: 1328,
            },
            router_v6,
            "awg0",
            &mut log,
        );
        assert!(
            log.contains("WARN: mtu: 1240 is below the 1280 IPv6 needs, so the kernel keeps IPv6")
        );
        assert!(log.contains("off awg0 and the tunnel's IPv6 address cannot be used."));

        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1240,
                source: MtuSource::Profile,
                fit: 1328,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(!log.contains("WARN"));

        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1280,
                source: MtuSource::Environment,
                fit: 1328,
            },
            router_v6,
            "awg0",
            &mut log,
        );
        assert!(!log.contains("WARN"));

        // Derived verdicts: ipv4-only, too-big, floor
        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1112,
                source: MtuSource::Derived(DerivedVerdict::Ipv4Only),
                fit: 1112,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(log.contains("mtu: 1112, below the 1280 IPv6 needs; the tunnel carries no IPv6"));

        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 1280,
                source: MtuSource::Derived(DerivedVerdict::TooBig),
                fit: 1112,
            },
            router_v6,
            "awg0",
            &mut log,
        );
        assert!(log
            .contains("WARN: mtu: 1280 for the tunnel's IPv6, but full datagrams then exceed the"));

        let mut log = VecLog::new();
        log_mtu(
            &MtuDecision {
                mtu: 576,
                source: MtuSource::Derived(DerivedVerdict::Floor),
                fit: 492,
            },
            router,
            "awg0",
            &mut log,
        );
        assert!(
            log.contains("WARN: mtu: 576, the IPv4 minimum, but full datagrams still exceed the")
        );
    }
}
