//! Following the TUN's MTU (`RoutineTUNEventReader`, `device/tun.go:16-54`).
//!
//! The run loop watches a route socket for link notifications about the TUN
//! and keeps [`Tun::mtu`](crate::tun::Tun::mtu) current: the MTU transport
//! padding is computed against (`send.go:605`), as Go keeps `device.tun.mtu`.
//! The data threads read it from the TUN handle they share, one atomic load
//! per container, so a change reaches them without a lock, a message or a
//! system call.
//!
//! Interface up notifications are logged as Go logs them, once per
//! `IFF_RUNNING` message (`device/tun.go:38-41`), but nothing else follows
//! from one: the device is up from the start and does not act on link state
//! either way. Down notifications, which Go also only logs, never arrive in
//! practice (`parity-and-upstream-bugs.md` Part 1 row 7) and are not looked
//! for.

use crate::tun::{LinkNews, LinkWatch};

use super::device::Device;
use super::run::{epoll_add, epoll_del_ignore};
use super::send::MAX_CONTENT_SIZE;

impl Device {
    /// Starts watching the TUN's link notifications, if there is a TUN, then,
    /// whether or not the watch started, takes its MTU in once more: a change
    /// made since the TUN was opened is not missed, and the cap applies from
    /// the start (Go takes the start-up MTU as it is, `device.go:334-339`). Go
    /// opens its route socket along with the TUN and fails if it cannot; here
    /// a watch that does not start is logged and done without, and the MTU
    /// then stays what this reads.
    pub(super) fn start_link_watch(&mut self) {
        let Some(tun) = self.tun.as_ref() else {
            return;
        };
        let poll_fd = self.poll_fd;
        let watch = LinkWatch::open(tun).and_then(|watch| {
            epoll_add(poll_fd, watch.fd())?;
            Ok(watch)
        });
        match watch {
            Ok(watch) => self.link_watch = Some(watch),
            Err(err) => self.logger.errorf(format_args!(
                "Failed to watch the TUN device for MTU changes: {err}"
            )),
        }
        self.reload_tun_mtu();
    }

    /// Stops the watch, if one runs.
    pub(super) fn stop_link_watch(&mut self) {
        if let Some(watch) = self.link_watch.take() {
            epoll_del_ignore(self.poll_fd, watch.fd());
        }
    }

    /// Takes in what the watch has: a new MTU, or word that notifications were
    /// lost, after which the MTU is read from the kernel; and how many
    /// notifications carried `IFF_RUNNING`. A socket that fails in any other
    /// way is given up, as a level-triggered `epoll` would keep waking on it.
    /// Go gives up its listener then too, and the error closes the device on
    /// its next TUN read (`tun_linux.go:143-148`); the MTU's changes are not
    /// worth the tunnel.
    pub(super) fn service_link_watch(&mut self) {
        let Some(watch) = self.link_watch.as_mut() else {
            return;
        };
        match watch.read() {
            Ok((news, up)) => self.take_link_news(news, up),
            Err(err) => {
                self.logger.errorf(format_args!(
                    "Failed to receive netlink message, no longer following the TUN MTU: {err}"
                ));
                self.stop_link_watch();
            }
        }
    }

    /// H1: logs Go's `Interface up requested` once per notification that
    /// carried `IFF_RUNNING` (`device/tun.go:38-41`), then takes in `news` as
    /// [`service_link_watch`](Self::service_link_watch) always did. Go then
    /// calls `Up()`, a no-op once the device is already up (as it always is
    /// here); nothing else follows from an up notification, and Go's
    /// `Interface down requested` never fires in practice (see the module
    /// doc), so there is nothing to log for it.
    fn take_link_news(&mut self, news: LinkNews, up_notifications: u32) {
        for _ in 0..up_notifications {
            self.logger.verbosef(format_args!("Interface up requested"));
        }
        match news {
            LinkNews::Nothing => {}
            LinkNews::Mtu(mtu) => self.update_tun_mtu(mtu),
            LinkNews::Lost => self.reload_tun_mtu(),
        }
    }

    /// Reads the TUN's MTU from the kernel and takes it in, as Go does on
    /// every notification (`device.tun.device.MTU()`). When the kernel cannot
    /// say, the MTU the data path has is taken in again, which can only cap
    /// it.
    fn reload_tun_mtu(&self) {
        let Some(tun) = self.tun.as_ref() else {
            return;
        };
        let mtu = match tun.kernel_mtu() {
            Ok(mtu) => mtu,
            Err(err) => {
                self.logger
                    .errorf(format_args!("Failed to load updated MTU of device: {err}"));
                tun.mtu()
            }
        };
        self.update_tun_mtu(mtu);
    }

    /// Makes `mtu` the MTU the data path pads to, capped at the largest
    /// transport content and logged when it changes (`EventMTUUpdate`,
    /// `device/tun.go:20-39`). The value is unsigned, so Go's check for a
    /// negative MTU has nothing to catch.
    pub(super) fn update_tun_mtu(&self, mtu: u32) {
        let Some(tun) = self.tun.as_ref() else {
            return;
        };
        let (mtu, too_large) = if mtu as usize > MAX_CONTENT_SIZE {
            let capped = MAX_CONTENT_SIZE as u32;
            (capped, format!(" (too large, capped at {capped})"))
        } else {
            (mtu, String::new())
        };
        if tun.swap_mtu(mtu) != mtu {
            self.logger
                .verbosef(format_args!("MTU updated: {mtu}{too_large}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use crate::conn::{Endpoint, IpFamily, UdpBind};
    use crate::crypto::PublicKey;
    use crate::device::allowedips::IpPrefix;
    use crate::device::device::{log_capture, Device, LogLevel, Logger};
    use crate::device::noise::{DerivedKeypair, MESSAGE_TRANSPORT_SIZE};
    use crate::device::peer::Keypair;
    use crate::device::pool::Pool;
    use crate::device::queue::Event;
    use crate::device::send::{send_staged, Pipeline, TxIo, MAX_CONTENT_SIZE};
    use crate::tun::{LinkNews, LinkWatch, Tun};

    fn wait_until(mut check: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if check() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }

    /// An IPv4 packet of `len` bytes from 10.0.0.1 to 10.0.0.2.
    fn packet(len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet
    }

    /// The length of the next datagram `receiver` gets.
    fn next_datagram(receiver: &UdpBind) -> usize {
        let mut buf = vec![0u8; 65_536];
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match receiver.recv(IpFamily::V4, &mut buf) {
                Ok((len, _)) => return len,
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(err) => panic!("no datagram: {err}"),
            }
        }
    }

    #[test]
    fn an_mtu_update_is_capped_and_logged_like_go() {
        let device = Device::new(Some(Tun::detached(1280)), None, Logger::verbose());
        let held = Arc::clone(device.tun.as_ref().unwrap());
        let lines = log_capture::capture(|| {
            device.update_tun_mtu(1420);
            device.update_tun_mtu(1420);
            device.update_tun_mtu(70_000);
        });
        let capped =
            format!("MTU updated: {MAX_CONTENT_SIZE} (too large, capped at {MAX_CONTENT_SIZE})");
        let expected = [
            (LogLevel::Verbose, "MTU updated: 1420".to_string()),
            (LogLevel::Verbose, capped),
        ];
        assert_eq!(lines, expected, "an unchanged MTU is not logged again");
        assert_eq!(device.mtu(), Some(MAX_CONTENT_SIZE as u32));
        assert_eq!(
            held.mtu(),
            MAX_CONTENT_SIZE as u32,
            "a data thread's handle sees it"
        );
    }

    /// The MTU is taken in once more when the loop starts, and capped, even
    /// when the watch cannot start; when the kernel cannot say either, the
    /// MTU the TUN was opened with is capped all the same.
    #[test]
    fn the_start_up_mtu_is_capped_even_without_a_watch() {
        let mut device = Device::new(Some(Tun::detached(70_000)), None, Logger::verbose());
        let held = Arc::clone(device.tun.as_ref().unwrap());
        let lines = log_capture::capture(|| device.start_link_watch());
        assert!(
            device.link_watch.is_none(),
            "a handle with no device behind it has no link"
        );
        let levels: Vec<LogLevel> = lines.iter().map(|(level, _)| *level).collect();
        assert_eq!(
            levels,
            [LogLevel::Error, LogLevel::Error, LogLevel::Verbose],
            "{lines:?}"
        );
        assert!(lines[0]
            .1
            .starts_with("Failed to watch the TUN device for MTU changes: "));
        assert!(lines[1]
            .1
            .starts_with("Failed to load updated MTU of device: "));
        let capped =
            format!("MTU updated: {MAX_CONTENT_SIZE} (too large, capped at {MAX_CONTENT_SIZE})");
        assert_eq!(lines[2].1, capped);
        assert_eq!(held.mtu() as usize, MAX_CONTENT_SIZE);
    }

    /// A route socket that fails for good is given up, with an error line,
    /// rather than left in the loop's `epoll` to wake it again and again.
    #[test]
    fn a_failing_watch_is_given_up() {
        let mut device = Device::new(Some(Tun::detached(1280)), None, Logger::verbose());
        device.link_watch = Some(LinkWatch::broken());
        let lines = log_capture::capture(|| device.service_link_watch());
        assert!(device.link_watch.is_none(), "the watch was dropped");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, LogLevel::Error);
        let expected = "Failed to receive netlink message, no longer following the TUN MTU: ";
        assert!(lines[0].1.starts_with(expected), "{lines:?}");
    }

    /// Go logs `Interface up requested` at verbose on every link notification
    /// for its TUN that carries `IFF_RUNNING` (`device/tun.go:38-41`), then
    /// calls `Up()`, a no-op once the device is already up. Ours takes no
    /// other action: the device is up from the start and does not follow
    /// link state either way, so two such notifications in one read log the
    /// line twice, and none logs nothing (H1; `parity-and-upstream-bugs.md`
    /// Part 1 row 7).
    #[test]
    fn an_up_notification_is_logged_once_per_message_at_verbose() {
        let mut device = Device::new(Some(Tun::detached(1280)), None, Logger::verbose());
        let lines = log_capture::capture(|| device.take_link_news(LinkNews::Nothing, 2));
        let expected = [
            (LogLevel::Verbose, "Interface up requested".to_string()),
            (LogLevel::Verbose, "Interface up requested".to_string()),
        ];
        assert_eq!(lines, expected);

        let lines = log_capture::capture(|| device.take_link_news(LinkNews::Nothing, 0));
        assert!(
            lines.is_empty(),
            "no IFF_RUNNING notification, nothing logged"
        );
    }

    /// Sends `packet` once through the device's own inline path and once
    /// through `pipeline` with `io`, as a data thread would, and returns the
    /// lengths of the two datagrams that arrive.
    fn send_both_ways(
        device: &mut Device,
        pipeline: &mut Pipeline,
        io: TxIo<'_>,
        receiver: &UdpBind,
        peer_key: &PublicKey,
        packet: &[u8],
    ) -> (usize, usize) {
        device.handle_tun_packet(packet);
        let inline = next_datagram(receiver);
        let snapshot = device.snapshot();
        snapshot
            .peer(peer_key)
            .unwrap()
            .stage_packets(vec![packet.to_vec()]);
        send_staged(device, pipeline, &snapshot, io, peer_key);
        pipeline.send_all(device, io);
        (inline, next_datagram(receiver))
    }

    /// From a new MTU to the wire: the next transport packet is padded
    /// against it, on the device's own thread and through a data thread's
    /// pipeline alike, the latter holding the TUN handle it took before the
    /// change. A 1415-byte packet is padded to 1424 against the startup MTU of
    /// 1280 (only its last 135 bytes count, `send.go:513-526`) and to 1420, the
    /// MTU itself, against 1420.
    #[test]
    fn a_new_mtu_reaches_the_padding() {
        let (bind, _) = UdpBind::open(0).unwrap();
        let (receiver, port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(Some(Tun::detached(1280)), Some(bind), Logger::new());
        let peer_key = PublicKey::from_bytes([9u8; 32]);
        device.new_peer(peer_key).unwrap();
        device.add_allowed_ip(
            &peer_key,
            IpPrefix::from_addr("10.0.0.2".parse().unwrap(), 32),
        );
        let endpoint = Endpoint::parse(&format!("127.0.0.1:{port}")).unwrap();
        device
            .lookup_peer(&peer_key)
            .unwrap()
            .set_endpoint(endpoint);
        device.up().unwrap();
        let keypair = Keypair::from_derived(
            &DerivedKeypair {
                send_key: [0x33u8; 32],
                recv_key: [0x44u8; 32],
                is_initiator: true,
            },
            Instant::now(),
            0x1111,
            0xBEEF,
        );
        device
            .lookup_peer(&peer_key)
            .unwrap()
            .keypairs_mut()
            .rotate(keypair, true);

        let tun = Arc::clone(device.tun.as_ref().unwrap());
        let bind = Arc::clone(device.bind.as_ref().unwrap());
        let mut pipeline = Pipeline::new(Arc::new(Pool::new(1).unwrap()));
        let io = TxIo {
            tun: Some(&tun),
            bind: Some(&bind),
            logger: Logger::new(),
        };
        let packet = packet(1415);
        let wire = |content: usize| device.params().s4 as usize + MESSAGE_TRANSPORT_SIZE + content;
        let (before, after) = (wire(1424), wire(1420));

        let sent = send_both_ways(
            &mut device,
            &mut pipeline,
            io,
            &receiver,
            &peer_key,
            &packet,
        );
        assert_eq!(sent, (before, before), "padded against the startup MTU");
        device.update_tun_mtu(1420);
        let sent = send_both_ways(
            &mut device,
            &mut pipeline,
            io,
            &receiver,
            &peer_key,
            &packet,
        );
        assert_eq!(sent, (after, after), "padded against the new MTU");
    }

    /// A real TUN whose MTU changes around a running device: a change made
    /// before the loop starts is read once the watch is up, and later ones
    /// arrive through the route socket, reaching the handle a data thread
    /// holds. Needs `CAP_NET_ADMIN`: `unshare -Urn <test binary> --ignored
    /// --exact device::link::tests::a_running_device_follows_the_tun_mtu`.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under: unshare -Urn --map-root-user)"]
    fn a_running_device_follows_the_tun_mtu() {
        let tun = Tun::create("awgmtu0", 1280).expect("create tun");
        crate::tun::set_mtu("awgmtu0", 1300).unwrap();
        let mut device = Device::new(Some(tun), None, Logger::new());
        let held = Arc::clone(device.tun.as_ref().unwrap());
        assert_eq!(
            held.mtu(),
            1280,
            "nothing follows the MTU before the loop runs"
        );
        let control = device.event_sender();
        let running = std::thread::spawn(move || {
            let result = device.run();
            (device, result)
        });

        assert!(
            wait_until(|| held.mtu() == 1300),
            "the change before the watch was missed"
        );
        crate::tun::set_mtu("awgmtu0", 1420).unwrap();
        assert!(
            wait_until(|| held.mtu() == 1420),
            "the loop did not follow the MTU"
        );
        crate::tun::set_mtu("awgmtu0", 1400).unwrap();
        assert!(
            wait_until(|| held.mtu() == 1400),
            "the loop did not follow the MTU again"
        );

        // The close waits in the queue; the next change wakes the loop, which
        // then finds it.
        control.send(Event::Close).unwrap();
        crate::tun::set_mtu("awgmtu0", 1380).unwrap();
        let (device, result) = running.join().unwrap();
        result.unwrap();
        assert!(device.is_closed());
        assert!(device.link_watch.is_none(), "the watch ends with the loop");
    }
}
