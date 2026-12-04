# Roadmap

Tracked gaps and candidate future enhancements for `amnezia-rs`.

## Planned / Open items

- **ARMv5 image (`armv5te-unknown-linux-musleabi`):** 32-bit `armel` / ARMv5 container hardware (such as EN7562CT-based routers) requires ARMv5 images. Alpine Linux does not publish an ARMv5 rootfs, so supporting it requires an alternative minimal base and a compatible `iptables` binary.
- **Amnezia subscription keys (Amnezia Premium / Amnezia Free):** Subscription links carry account tokens rather than tunnel configuration parameters (`amnezia-rs convert` currently rejects them with an explicit diagnostic). Supporting them requires a client for Amnezia's provisioning API.
- **RouterOS container healthcheck (`healthcheck-cmd`):** Add an optional RouterOS 7.2x healthcheck command that monitors UAPI handshake freshness (for example, failing if no handshake succeeds across three rekey intervals) so RouterOS can automatically restart a stuck tunnel container.
- **Smaller container image:** Reduce the size of the RouterOS `.tar` image archive (currently ~5 MiB uncompressed on `amd64`, dominated by Alpine base layers and `iptables`/`iptables-legacy` packages) for routers with tight flash or USB storage budgets.
