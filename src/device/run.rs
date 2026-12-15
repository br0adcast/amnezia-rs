//! `epoll` run loop for the single-threaded device core (T1.12).
//!
//! The loop owns one `epoll` fd plus:
//!
//! * the TUN fd and the two UDP fds (registered/deregistered on up/down),
//!   a route socket that follows the TUN's MTU (`link.rs`) and one that
//!   follows route changes for the peers' sticky sources (`route.rs`),
//! * an **eventfd** signaled by external event senders and data workers, and
//! * a **signalfd** delivering `SIGINT`/`SIGTERM`.
//!
//! There is deliberately **no `timerfd`** (architecture ruling): the wait
//! timeout is computed from [`Device::next_timer_deadline`], and due timers are
//! fired at the top of every iteration. In worker mode the data threads own
//! the TUN and UDP descriptors and the control loop keeps the remaining fds.

use std::io;
use std::os::fd::RawFd;
use std::time::Instant;

use crate::conn::{IpFamily, UdpBind};

use super::dataplane::Waker;
use super::device::Device;
use super::queue::{Event, QUEUE_BATCH_SIZE};
use super::sink::{RxBackoffState, Sink};

/// Maximum number of 64-slot event batches drained per loop wake.
const MAX_EVENT_BATCHES: usize = 64;
/// Maximum `epoll` events returned per wait.
const EPOLL_MAX_EVENTS: usize = 32;

impl Device {
    /// Runs the device until it is closed by an [`Event::Close`], a
    /// `SIGINT`/`SIGTERM` or the deletion of its UAPI socket file (each
    /// triggers a graceful [`Device::close`]).
    ///
    /// On return the bind/TUN fds are closed and the epoll/eventfd/signalfd
    /// resources are released. Call [`Device::up`] first; a device with no I/O
    /// configured will still service events and timers and exit on `Close`.
    /// An unexpected I/O failure returns the first error after cleanup.
    pub fn run(&mut self) -> io::Result<()> {
        let epoll_fd = epoll_create1()?;
        let wake_fd = match eventfd_create() {
            Ok(fd) => fd,
            Err(err) => {
                close_raw(epoll_fd);
                return Err(err);
            }
        };
        let (signal_fd, old_mask) = match signalfd_create() {
            Ok(pair) => pair,
            Err(err) => {
                close_raw(wake_fd);
                close_raw(epoll_fd);
                return Err(err);
            }
        };

        self.poll_fd = epoll_fd;
        self.wake_fd = wake_fd;
        struct RunCleanup<'a> {
            device: &'a mut Device,
            epoll_fd: RawFd,
            wake_fd: RawFd,
            signal_fd: RawFd,
            old_mask: libc::sigset_t,
        }
        impl Drop for RunCleanup<'_> {
            fn drop(&mut self) {
                self.device.deregister_device_fds();
                self.device.stop_link_watch();
                self.device.stop_route_watch();
                self.device.poll_fd = -1;
                self.device.event_tx.set_waker(Waker::none());
                self.device.wake_fd = -1;
                // A close or I/O failure may have won the race with a
                // shutdown signal. Consume pending signals before restoring
                // the mask so they cannot override the run result.
                drain_signalfd(self.signal_fd);
                close_raw(self.signal_fd);
                close_raw(self.wake_fd);
                close_raw(self.epoll_fd);
                // Restore the signal mask that `signalfd_create` replaced, so
                // this thread's signal handling is left as the caller expects.
                restore_signal_mask(&self.old_mask);
            }
        }
        let guard = RunCleanup {
            device: self,
            epoll_fd,
            wake_fd,
            signal_fd,
            old_mask,
        };
        guard.device.event_tx.set_waker(Waker::duplicate(wake_fd)?);
        epoll_add(epoll_fd, wake_fd)?;
        epoll_add(epoll_fd, signal_fd)?;
        guard.device.start_link_watch();
        guard.device.start_route_watch();
        match guard.device.register_device_fds() {
            Ok(()) => guard.device.run_loop(epoll_fd, wake_fd, signal_fd),
            Err(error) => guard.device.report_fatal(error),
        }
        drop(guard);
        self.data.take_fatal().map_or(Ok(()), Err)
    }

    /// Registers the currently open TUN/UDP fds with the loop's epoll fd, if a
    /// loop is running. Called from [`Device::up`] and [`Device::run`]. With
    /// data threads the TUN and the sockets are theirs: the threads are started
    /// instead, and this loop keeps only the control descriptors.
    pub(crate) fn register_device_fds(&mut self) -> io::Result<()> {
        self.rx_retry.clear_all();
        if self.poll_fd < 0 {
            return Ok(());
        }
        if self.workers > 1 {
            // Falls back to the inline path (`workers` = 1) if it cannot start.
            self.start_data_threads();
        }
        if self.workers <= 1 {
            if let Some(tun) = self.tun.as_ref() {
                epoll_add_once(self.poll_fd, tun.fd())?;
            }
            if let Some(bind) = self.bind.as_ref() {
                self.rx_retry.register_rx(
                    self.poll_fd,
                    bind,
                    [IpFamily::V4, IpFamily::V6],
                    Instant::now(),
                )?;
            }
        }
        // UAPI listener/clients (T1.13) are bound for the device lifetime; they
        // are re-registered here because `up` may follow `bind_uapi`.
        if let Some(listener) = self.uapi_listener.as_ref() {
            epoll_add_ignore(self.poll_fd, listener.fd());
            if self.uapi_accept_retry_at.is_some() {
                epoll_mod_ignore(self.poll_fd, listener.fd(), 0);
            }
            if let Some(watch_fd) = listener.watch_fd() {
                epoll_add_ignore(self.poll_fd, watch_fd);
            }
        }
        for conn in self.uapi_clients.values() {
            epoll_add_ignore(self.poll_fd, conn.fd());
        }
        Ok(())
    }

    /// A failed live rebind has already replaced the old sockets. Exit as
    /// soon as the current UAPI client has been serviced.
    pub(crate) fn fail_rebind(&self, error: io::Error) {
        self.data.record_fatal(error);
        self.wake();
    }

    /// Deregisters the device fds (called from [`Device::down`]/close and at the
    /// end of [`Device::run`]). A closed fd is auto-removed by the kernel, so
    /// stale-fd errors are ignored.
    pub(super) fn deregister_device_fds(&mut self) {
        self.rx_retry.clear_all();
        if self.poll_fd < 0 {
            return;
        }
        self.stop_data_threads();
        if let Some(tun) = self.tun.as_ref() {
            epoll_del_ignore(self.poll_fd, tun.fd());
        }
        if let Some(bind) = self.bind.as_ref() {
            if bind.has_v4() {
                epoll_del_ignore(self.poll_fd, bind.fd4());
            }
            if bind.has_v6() {
                epoll_del_ignore(self.poll_fd, bind.fd6());
            }
        }
    }

    /// Removes one UDP family's fd from epoll. Used by the receive path when a
    /// non-transient socket error would otherwise hot-spin a level-triggered
    /// `epoll_wait` (the equivalent of Go's receive goroutine exiting).
    pub(super) fn deregister_bind_family(&self, family: IpFamily) {
        if self.poll_fd < 0 {
            return;
        }
        if let Some(bind) = self.bind.as_ref() {
            let fd = match family {
                IpFamily::V4 => bind.fd4(),
                IpFamily::V6 => bind.fd6(),
            };
            epoll_del_ignore(self.poll_fd, fd);
        }
    }

    /// Re-arms any UDP address family whose transient RX backoff has expired.
    pub(super) fn resume_rx_if_due(&mut self, now: Instant) {
        let due = self.rx_retry.take_due(now);
        if due.is_empty()
            || self.poll_fd < 0
            || self.threads.is_some()
            || !self.is_up()
            || self.is_closed()
        {
            return;
        }
        if let Some(bind) = self.bind.as_ref() {
            if let Err(error) = self.rx_retry.register_rx(self.poll_fd, bind, due, now) {
                self.report_fatal(error);
            }
        }
    }

    /// Earliest transient RX retry deadline for inline `epoll_wait`.
    pub(super) fn next_rx_retry_deadline(&self) -> Option<Instant> {
        if self.threads.is_some() || !self.is_up() || self.is_closed() {
            return None;
        }
        self.rx_retry.next_deadline()
    }

    /// Wakes the run loop explicitly. Event senders already do this on enqueue.
    pub fn wake(&self) {
        self.event_tx.wake();
    }

    fn run_loop(&mut self, epoll_fd: RawFd, wake_fd: RawFd, signal_fd: RawFd) {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EPOLL_MAX_EVENTS];

        loop {
            if self.is_closed() {
                break;
            }
            let more_events = self.process_events();
            if self.is_closed() {
                break;
            }
            self.service_pending_uapi();
            if self.is_closed() {
                break;
            }

            let now = Instant::now();
            self.fire_due_timers(now);
            self.gc_ratelimiter_if_due(now);
            self.reap_idle_uapi_clients(now);
            self.resume_uapi_accept_if_due(now);
            self.resume_rx_if_due(now);
            if !self.route_sweep_pending.is_empty() {
                self.advance_route_sweep(super::route::ROUTE_SWEEP_BATCH);
            }
            if self.is_closed() {
                break;
            }
            // Whatever the events and timers changed reaches the data threads
            // before this thread goes to sleep.
            self.publish_snapshot();

            let next_deadline = [
                self.next_timer_deadline(),
                self.next_ratelimiter_gc_deadline(),
                self.next_uapi_deadline(),
                self.next_rx_retry_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();
            let more_work = more_events
                || !self.uapi_pending.is_empty()
                || !self.route_sweep_pending.is_empty();
            let timeout = compute_wait_timeout_ms(Instant::now(), next_deadline, more_work);

            #[cfg(test)]
            if let Some(first_wait) = self.first_wait.take() {
                let _ = first_wait.send((timeout, Waker::duplicate(wake_fd).unwrap()));
            }
            // SAFETY: epoll_fd is open; events is a valid output array.
            let ready = unsafe {
                libc::epoll_wait(
                    epoll_fd,
                    events.as_mut_ptr(),
                    events.len() as libc::c_int,
                    timeout,
                )
            };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.report_fatal(err);
                break;
            }

            for slot in &events[..ready as usize] {
                let fd = slot.u64 as RawFd;
                if fd == signal_fd {
                    self.logger
                        .verbosef(format_args!("Received signal, closing device"));
                    self.close();
                    break;
                } else if fd == wake_fd {
                    drain_eventfd(wake_fd);
                    // A worker can report a fatal error even with the event
                    // queue full, or while a rebind is stopping it.
                    if self.data.has_fatal() {
                        self.close();
                        break;
                    }
                } else if Some(fd) == self.uapi_listener.as_ref().map(|listener| listener.fd()) {
                    self.accept_uapi_clients();
                    if self.is_closed() {
                        break;
                    }
                } else if Some(fd)
                    == self
                        .uapi_listener
                        .as_ref()
                        .and_then(|listener| listener.watch_fd())
                {
                    if self.uapi_socket_removed() {
                        self.logger
                            .verbosef(format_args!("UAPI socket removed, closing device"));
                        self.close();
                        break;
                    }
                } else if self.uapi_clients.contains_key(&fd) {
                    self.service_uapi_client(fd);
                    if self.is_closed() {
                        break;
                    }
                } else if Some(fd) == self.tun.as_ref().map(|tun| tun.fd()) {
                    self.read_from_tun();
                    if self.is_closed() {
                        break;
                    }
                } else if Some(fd) == self.bind.as_ref().map(|bind| bind.fd4()) {
                    self.recv_from_bind(IpFamily::V4);
                    if self.is_closed() {
                        break;
                    }
                } else if Some(fd) == self.bind.as_ref().map(|bind| bind.fd6()) {
                    self.recv_from_bind(IpFamily::V6);
                    if self.is_closed() {
                        break;
                    }
                } else if Some(fd) == self.link_watch.as_ref().map(|watch| watch.fd()) {
                    self.service_link_watch();
                } else if Some(fd) == self.route_watch.as_ref().map(|watch| watch.fd()) {
                    self.service_route_watch();
                }
            }
        }
    }

    /// Drains up to [`MAX_EVENT_BATCHES`] × [`QUEUE_BATCH_SIZE`] queued events
    /// and dispatches them. Returns `true` if the cap was reached and more
    /// queued events may still remain.
    pub(super) fn process_events(&mut self) -> bool {
        let more = self.process_channel_events();
        self.process_peer_actions() || more
    }

    fn process_channel_events(&mut self) -> bool {
        for batch in 0..MAX_EVENT_BATCHES {
            let drained = self.drain_events();
            if drained == 0 {
                return false;
            }
            while let Some(event) = self.pop_event() {
                self.handle_event(event);
                if self.is_closed() {
                    return false;
                }
            }
            if drained < QUEUE_BATCH_SIZE {
                return false;
            }
            if batch + 1 == MAX_EVENT_BATCHES {
                return true;
            }
        }
        false
    }

    /// Dispatches one queued [`Event`].
    ///
    /// `TimerArm`/`TimerFire` are vestigial after T1.11/T1.12 (timers are armed
    /// and fired directly on the loop thread) but are honored for
    /// compatibility. `IpcSet`/`IpcGet` are wired in T1.13.
    fn handle_event(&mut self, event: Event) {
        match event {
            Event::Handshake { peer, packet } => {
                if let Some(endpoint) = self.peers.get(&peer).and_then(|p| p.endpoint()) {
                    if let Some(bind) = self.bind.as_ref() {
                        if let Err(err) = bind.send(&packet, &endpoint) {
                            self.logger.verbosef(format_args!(
                                "Failed to send queued handshake packet: {err}"
                            ));
                        }
                    }
                }
            }
            Event::Send { peer, buffers } => {
                if let Some(endpoint) = self.peers.get(&peer).and_then(|p| p.endpoint()) {
                    if let Err(err) = self.send_peer_buffers(&peer, &buffers, &endpoint) {
                        self.logger.verbosef(format_args!(
                            "{} - Failed to send queued packets: {err}",
                            super::peer::PeerName(&peer)
                        ));
                    }
                }
            }
            Event::Recv {
                endpoint,
                family: _,
                packet,
            } => {
                self.handle_udp_packet(&packet, endpoint, Instant::now());
            }
            Event::UdpSend { endpoint, packets } => {
                if let Some(bind) = self.bind.as_ref() {
                    for packet in &packets {
                        if let Err(err) = bind.send(packet, &endpoint) {
                            self.logger
                                .verbosef(format_args!("Failed to send queued datagram: {err}"));
                        }
                    }
                }
            }
            Event::Write { packet } => {
                if let Some(tun) = self.tun.as_ref() {
                    if let Err(err) = tun.write(&packet) {
                        self.logger.verbosef(format_args!(
                            "Failed to write queued packet to TUN device: {err}"
                        ));
                    }
                }
            }
            Event::TimerArm {
                peer,
                kind,
                timeout,
            } => {
                self.timers.arm(peer, kind, Instant::now() + timeout);
            }
            Event::TimerFire { peer, kind } => {
                self.expire_timer(peer, kind, Instant::now());
            }
            Event::IpcSet { .. } | Event::IpcGet { .. } => {
                // T1.13 applies UAPI requests.
            }
            Event::Data(event) => self.apply_data_event(event),
            Event::Close => self.close(),
        }
    }
}

/// Computes `epoll_wait` timeout in milliseconds from `next_deadline`, rounding
/// sub-millisecond waits up so the loop never busy-spins before a deadline.
fn compute_wait_timeout_ms(
    now: Instant,
    next_deadline: Option<Instant>,
    more_events: bool,
) -> libc::c_int {
    if more_events {
        return 0;
    }
    match next_deadline {
        Some(deadline) => {
            let micros = deadline.saturating_duration_since(now).as_micros();
            micros.div_ceil(1000).min(i32::MAX as u128) as libc::c_int
        }
        None => -1,
    }
}

/// `epoll_create1(EPOLL_CLOEXEC)`.
pub(super) fn epoll_create1() -> io::Result<RawFd> {
    // SAFETY: plain syscall.
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

/// `epoll_ctl(ADD)` with level-triggered `EPOLLIN`.
pub(super) fn epoll_add(epoll_fd: RawFd, fd: RawFd) -> io::Result<()> {
    let mut event = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: fd as u64,
    };
    // SAFETY: epoll_fd and fd are open; event is a valid descriptor.
    let rc = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, fd, &mut event) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Register a descriptor that might already be in this interest set.
fn epoll_add_once(poll_fd: RawFd, fd: RawFd) -> io::Result<()> {
    match epoll_add(poll_fd, fd) {
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        result => result,
    }
}

fn epoll_add_rx(poll_fd: RawFd, bind: &UdpBind, family: IpFamily) -> io::Result<()> {
    let fd = match family {
        IpFamily::V4 => bind.fd4(),
        IpFamily::V6 => bind.fd6(),
    };
    if fd < 0 {
        return Ok(());
    }
    #[cfg(test)]
    bind.check_rx_registration(family)?;
    epoll_add_once(poll_fd, fd)
}

impl RxBackoffState {
    /// Initial registration and re-arming use the same per-family policy in
    /// both loops. A successful ADD leaves the delay elevated until recv
    /// succeeds. A failed ADD must either restore a deadline or end the run.
    pub(super) fn register_rx(
        &mut self,
        poll_fd: RawFd,
        bind: &UdpBind,
        families: impl IntoIterator<Item = IpFamily>,
        now: Instant,
    ) -> io::Result<()> {
        for family in families {
            if let Err(error) = epoll_add_rx(poll_fd, bind, family) {
                match error.raw_os_error() {
                    Some(libc::ENOMEM | libc::ENOBUFS | libc::EAGAIN | libc::EINTR) => {
                        self.pause(family, now);
                    }
                    _ => return Err(error),
                }
            }
        }
        Ok(())
    }
}

/// Best-effort registration of a UAPI listener, watch or client.
pub(crate) fn epoll_add_ignore(epoll_fd: RawFd, fd: RawFd) {
    if fd < 0 {
        return;
    }
    let _ = epoll_add(epoll_fd, fd);
}

/// `epoll_ctl(MOD)` for a caller-supplied event mask, ignoring errors (the fd
/// may have just been closed).
pub(crate) fn epoll_mod_ignore(epoll_fd: RawFd, fd: RawFd, events: u32) {
    if fd < 0 || epoll_fd < 0 {
        return;
    }
    let mut event = libc::epoll_event {
        events,
        u64: fd as u64,
    };
    // SAFETY: epoll_fd is open; fd is a registered (or about-to-close) fd.
    let _ = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_MOD, fd, &mut event) };
}

/// `epoll_ctl(DEL)`, ignoring a missing fd (already closed by the kernel).
pub(crate) fn epoll_del_ignore(epoll_fd: RawFd, fd: RawFd) {
    if epoll_fd < 0 || fd < 0 {
        return;
    }
    // SAFETY: epoll_fd is open; fd may already be closed, which is fine.
    let _ = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut()) };
}

/// `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)`.
pub(super) fn eventfd_create() -> io::Result<RawFd> {
    // SAFETY: plain syscall.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

/// Consume the eventfd counter so the next `epoll_wait` blocks normally.
pub(super) fn drain_eventfd(fd: RawFd) {
    let mut value: u64 = 0;
    // SAFETY: fd is an eventfd; value is a valid 8-byte output.
    unsafe {
        libc::read(
            fd,
            &mut value as *mut u64 as *mut libc::c_void,
            std::mem::size_of::<u64>(),
        );
    }
}

/// Drain every pending signal record from a `signalfd`.
///
/// Reading the signalfd clears the corresponding signals from the thread's
/// pending set. Without this, unblocking the signal in
/// [`restore_signal_mask`] would deliver it with the default action.
fn drain_signalfd(fd: RawFd) {
    // SAFETY: `signalfd_siginfo` is a plain C struct where all-zero bits are valid.
    let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: fd is a signalfd; `info` is a correctly-sized output buffer.
        let n = unsafe {
            libc::read(
                fd,
                &mut info as *mut libc::signalfd_siginfo as *mut libc::c_void,
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };
        if n > 0 || (n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted) {
            continue;
        }
        break;
    }
}

/// Block `SIGINT`/`SIGTERM` (per-thread) and return a non-blocking `signalfd`
/// plus the previous signal mask, so the caller can restore it on exit.
fn signalfd_create() -> io::Result<(RawFd, libc::sigset_t)> {
    // SAFETY: sigset operations on a zeroed set.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        let mut old_mask: libc::sigset_t = std::mem::zeroed();
        if libc::sigprocmask(libc::SIG_BLOCK, &set, &mut old_mask) < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            let err = io::Error::last_os_error();
            // Undo the mask change before reporting the failure.
            libc::sigprocmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
            return Err(err);
        }
        Ok((fd, old_mask))
    }
}

/// Restore a signal mask previously returned by [`signalfd_create`].
fn restore_signal_mask(mask: &libc::sigset_t) {
    // SAFETY: mask is a valid sigset_t captured from sigprocmask.
    unsafe {
        libc::sigprocmask(libc::SIG_SETMASK, mask, std::ptr::null_mut());
    }
}

/// Close a raw fd, ignoring errors.
pub(super) fn close_raw(fd: RawFd) {
    if fd >= 0 {
        // SAFETY: fd is owned by the run loop and closed exactly here.
        unsafe {
            libc::close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::conn::{Endpoint, IpFamily, UdpBind};
    use crate::crypto::{PrivateKey, PublicKey};
    use crate::device::allowedips::IpPrefix;
    use crate::device::device::{Device, Logger};
    use crate::test_util::{ip, wait_until};

    fn loopback_device(private_key: PrivateKey) -> Device {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.set_private_key(private_key);
        device
    }

    fn bind_port(device: &Device) -> u16 {
        device.bind.as_ref().unwrap().port()
    }

    fn config_peer_prefix(
        device: &mut Device,
        peer_private: &PrivateKey,
        endpoint: Endpoint,
        allowed_prefix: IpPrefix,
    ) -> PublicKey {
        let peer_public = peer_private.public_key();
        device.new_peer(peer_public).unwrap();
        device.add_allowed_ip(&peer_public, allowed_prefix);
        device
            .lookup_peer(&peer_public)
            .unwrap()
            .set_endpoint(endpoint);
        peer_public
    }

    fn config_peer(
        device: &mut Device,
        peer_private: &PrivateKey,
        endpoint: Endpoint,
        allowed_ip: &str,
    ) -> PublicKey {
        config_peer_prefix(
            device,
            peer_private,
            endpoint,
            IpPrefix::from_addr(allowed_ip.parse().unwrap(), 32),
        )
    }

    fn data_packet(src: [u8; 4], dst: [u8; 4], length: usize) -> Vec<u8> {
        let mut packet = vec![0u8; length];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet
    }

    fn data_packet_v6(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn run_exits_on_close_event() {
        let (bind, _port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.up().unwrap();
        device.event_sender().send(Event::Close).unwrap();

        device.run().unwrap();
        assert!(device.is_closed());
    }

    #[test]
    fn pre_run_sender_wakes_idle_device_on_send_and_try_send() {
        for blocking in [true, false] {
            let mut device = Device::new(None, None, Logger::new());
            let control = device.event_sender().clone();
            let (waiting, ready) = std::sync::mpsc::channel();
            device.first_wait = Some(waiting);
            let running = std::thread::spawn(move || {
                device.run().unwrap();
                device
            });
            // The queue was drained and epoll has no deadline. The enqueue
            // must wake the device even if it races the start of the wait.
            assert_eq!(ready.recv_timeout(Duration::from_secs(2)).unwrap().0, -1);
            if blocking {
                control.send(Event::Close).unwrap();
            } else {
                control.try_send(Event::Close).unwrap();
            }
            assert!(wait_until(|| running.is_finished(), Duration::from_secs(2)));
            assert!(running.join().unwrap().is_closed());
        }
    }

    #[test]
    fn pending_termination_signal_stops_cleanly() {
        // Queue the signal on this test thread only, with delivery blocked.
        let (fd, old_mask) = signalfd_create().unwrap();
        close_raw(fd);
        // SAFETY: SIGTERM is blocked on the calling thread.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        let mut device = Device::new(None, None, Logger::new());
        let result = device.run();
        restore_signal_mask(&old_mask);
        result.unwrap();
        assert!(device.is_closed());
    }

    #[test]
    fn fatal_udp_error_survives_cleanup_in_both_modes() {
        for workers in [1, 2] {
            let (bind, port) = UdpBind::open(0).unwrap();
            bind.inject_recv_error_for_calls(libc::ENOTSOCK, 1);
            let mut device = Device::new(None, Some(bind), Logger::new());
            device.set_workers(workers);
            device.up().unwrap();
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .send_to(&[0], ("127.0.0.1", port))
                .unwrap();
            let error = device.run().unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::ENOTSOCK));
            assert!(device.is_closed());
            assert!(device.threads.is_none());
        }
    }

    #[test]
    fn udp_rearm_retries_only_the_paused_family_and_surfaces_permanent_errors() {
        use std::sync::atomic::Ordering;

        for workers in [1, 2] {
            for errno in [libc::ENOMEM, libc::EBADF] {
                let (bind, port) = UdpBind::open(0).unwrap();
                bind.inject_recv_error_for_calls(libc::ENOBUFS, 1);
                bind.fail_v4_rearm.store(errno, Ordering::Relaxed);
                let mut device = Device::new(None, Some(bind), Logger::new());
                device.set_workers(workers);
                device.up().unwrap();
                let bind = device.bind.clone().unwrap();
                let events = device.event_sender();
                let start = Instant::now();
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .send_to(&[0], ("127.0.0.1", port))
                    .unwrap();
                let running = std::thread::spawn(move || {
                    let result = device.run();
                    assert!(device.is_closed());
                    assert!(device.threads.is_none());
                    result
                });
                if errno == libc::ENOMEM {
                    assert!(
                        wait_until(|| bind.recv_batch_call_count() > 1, Duration::from_secs(2)),
                        "no receive after transient registration failure, workers={workers}"
                    );
                    // 10 ms after the receive error, then 20 ms after the
                    // failed re-arm. The original datagram is still queued.
                    assert!(start.elapsed() >= Duration::from_millis(30));
                    assert_eq!(bind.rx_registrations[0].load(Ordering::Relaxed), 3);
                    events.send(Event::Close).unwrap();
                }
                assert!(wait_until(|| running.is_finished(), Duration::from_secs(2)));
                let result = running.join().unwrap();
                if errno == libc::ENOMEM {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
                    assert_eq!(bind.rx_registrations[0].load(Ordering::Relaxed), 2);
                }
                assert_eq!(
                    bind.rx_registrations[1].load(Ordering::Relaxed),
                    usize::from(bind.has_v6())
                );
            }
        }
    }

    #[test]
    fn wake_is_safe_without_run_loop() {
        let device = Device::new(None, None, Logger::new());
        device.wake();
    }

    #[test]
    fn in_process_handshake_and_transport() {
        let a_private = PrivateKey::from_bytes([1u8; 32]);
        let b_private = PrivateKey::from_bytes([2u8; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();

        let mut a = loopback_device(a_private);
        let mut b = loopback_device(b_private);
        let a_port = bind_port(&a);
        let b_port = bind_port(&b);

        config_peer(
            &mut a,
            &b_private,
            Endpoint::parse(&format!("127.0.0.1:{b_port}")).unwrap(),
            "10.0.0.2",
        );
        config_peer(
            &mut b,
            &a_private,
            Endpoint::parse(&format!("127.0.0.1:{a_port}")).unwrap(),
            "10.0.0.1",
        );

        a.up().unwrap();
        b.up().unwrap();

        a.send_handshake_initiation(&b_public, false);
        assert!(a
            .lookup_peer(&b_public)
            .unwrap()
            .last_sent_handshake()
            .is_some());

        // B consumes the initiation and derives an incoming keypair.
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public)
                        .unwrap()
                        .keypairs()
                        .incoming()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "B did not derive the incoming keypair"
        );

        // A consumes the response and derives the current (initiator) keypair.
        assert!(
            wait_until(
                || {
                    a.recv_from_bind(IpFamily::V4);
                    a.lookup_peer(&b_public)
                        .unwrap()
                        .keypairs()
                        .current()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "A did not derive the current keypair"
        );

        // B receives A's post-handshake keepalive and promotes the keypair.
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public)
                        .unwrap()
                        .keypairs()
                        .current()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "B did not promote the incoming keypair"
        );

        // A sends a real IPv4 packet; B decrypts and accepts it (allowed-IP src).
        let before = b.lookup_peer(&a_public).unwrap().rx_bytes();
        a.handle_tun_packet(&data_packet([10, 0, 0, 1], [10, 0, 0, 2], 24));
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public).unwrap().rx_bytes() > before
                },
                Duration::from_secs(2)
            ),
            "B did not receive the transport packet"
        );
        assert_eq!(b.tun_writes.len(), 1);
        assert_eq!(&b.tun_writes[0][12..16], &[10, 0, 0, 1]);

        // A packet whose inner source is not in B's allowed-IPs must not reach
        // the TUN, even though it decrypts and passes the replay filter
        // (proves the inbound allowed-IP reject branch, not just rx growth).
        let writes_before = b.tun_writes.len();
        let rx_before = b.lookup_peer(&a_public).unwrap().rx_bytes();
        a.handle_tun_packet(&data_packet([10, 9, 9, 9], [10, 0, 0, 2], 24));
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public).unwrap().rx_bytes() > rx_before
                },
                Duration::from_secs(2)
            ),
            "B did not process the disallowed-source packet"
        );
        assert_eq!(
            b.tun_writes.len(),
            writes_before,
            "disallowed source must not be written to the TUN"
        );

        // udpWindow grows to the on-wire size on both sides (`send.go:584`,
        // `receive.go:518`): the sender measures the pre-padding plaintext
        // (+MinMessageSize = 32), while the receiver measures the decrypted
        // content *including* RFC padding (+MessageTransportHeaderSize = 16).
        a.handle_tun_packet(&data_packet([10, 0, 0, 1], [10, 0, 0, 2], 1000));
        assert_eq!(a.lookup_peer(&b_public).unwrap().udp_window(), 1032);
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public).unwrap().udp_window() >= 1024
                },
                Duration::from_secs(2)
            ),
            "B did not grow its udpWindow on receive"
        );
        assert_eq!(b.lookup_peer(&a_public).unwrap().udp_window(), 1024);
        assert_eq!(b.tun_writes.len(), writes_before + 1);
    }

    #[test]
    fn in_process_ipv6_handshake_and_transport() {
        use std::net::Ipv6Addr;

        let a_private = PrivateKey::from_bytes([11u8; 32]);
        let b_private = PrivateKey::from_bytes([22u8; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();

        let mut a = loopback_device(a_private);
        let mut b = loopback_device(b_private);
        let a_port = bind_port(&a);
        let b_port = bind_port(&b);

        let src_a: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst_b: Ipv6Addr = "fd00::2".parse().unwrap();
        let spoofed_src: Ipv6Addr = "fd00::99".parse().unwrap();

        config_peer_prefix(
            &mut a,
            &b_private,
            Endpoint::parse(&format!("127.0.0.1:{b_port}")).unwrap(),
            IpPrefix::from_addr(dst_b.into(), 128),
        );
        config_peer_prefix(
            &mut b,
            &a_private,
            Endpoint::parse(&format!("127.0.0.1:{a_port}")).unwrap(),
            IpPrefix::from_addr(src_a.into(), 128),
        );

        a.up().unwrap();
        b.up().unwrap();

        a.send_handshake_initiation(&b_public, false);
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public)
                        .unwrap()
                        .keypairs()
                        .incoming()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "B did not derive the incoming keypair"
        );
        assert!(
            wait_until(
                || {
                    a.recv_from_bind(IpFamily::V4);
                    a.lookup_peer(&b_public)
                        .unwrap()
                        .keypairs()
                        .current()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "A did not derive the current keypair"
        );
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public)
                        .unwrap()
                        .keypairs()
                        .current()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "B did not promote the incoming keypair"
        );

        // Allowed inner IPv6 packet round-trip from A (`fd00::1`) to B (`fd00::2`).
        let payload = b"ipv6-tunnel-round-trip-payload";
        let pkt = data_packet_v6(src_a, dst_b, payload);
        let before = b.lookup_peer(&a_public).unwrap().rx_bytes();
        a.handle_tun_packet(&pkt);
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public).unwrap().rx_bytes() > before
                },
                Duration::from_secs(2)
            ),
            "B did not receive the IPv6 transport packet"
        );
        assert_eq!(b.tun_writes.len(), 1);
        assert_eq!(b.tun_writes[0], pkt);
        assert_eq!(&b.tun_writes[0][40..], payload);

        // Disallowed inner IPv6 source (`fd00::99` outside `fd00::1/128`) must
        // decrypt at B (rx_bytes grows) and be dropped before writing to TUN.
        let writes_before = b.tun_writes.len();
        let rx_before = b.lookup_peer(&a_public).unwrap().rx_bytes();
        let bad_pkt = data_packet_v6(spoofed_src, dst_b, b"disallowed-ipv6-source");
        a.handle_tun_packet(&bad_pkt);
        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public).unwrap().rx_bytes() > rx_before
                },
                Duration::from_secs(2)
            ),
            "B did not process the disallowed-source IPv6 packet"
        );
        assert_eq!(
            b.tun_writes.len(),
            writes_before,
            "disallowed IPv6 source must not be written to the TUN"
        );
    }

    /// Replies leave from the address a peer wrote to. B knows A as
    /// 127.0.0.2, and its datagrams come from 127.0.0.1, the address the
    /// kernel picks for them. A takes 127.0.0.2 in as its source for B, so
    /// its response comes from there; without that it would come from
    /// 127.0.0.1, and B would see A roam to an address it never wrote to.
    #[test]
    fn replies_leave_from_the_address_the_peer_wrote_to() {
        let a_private = PrivateKey::from_bytes([1u8; 32]);
        let b_private = PrivateKey::from_bytes([2u8; 32]);
        let a_public = a_private.public_key();
        let b_public = b_private.public_key();
        let mut a = loopback_device(a_private);
        let mut b = loopback_device(b_private);
        let a_port = bind_port(&a);
        let b_port = bind_port(&b);
        let b_seen_at: std::net::SocketAddr = format!("127.0.0.1:{b_port}").parse().unwrap();
        let a_written_to: std::net::SocketAddr = format!("127.0.0.2:{a_port}").parse().unwrap();
        config_peer(
            &mut a,
            &b_private,
            Endpoint::parse(&b_seen_at.to_string()).unwrap(),
            "10.0.0.2",
        );
        config_peer(
            &mut b,
            &a_private,
            Endpoint::parse(&a_written_to.to_string()).unwrap(),
            "10.0.0.1",
        );
        a.up().unwrap();
        b.up().unwrap();

        b.send_handshake_initiation(&a_public, false);
        assert!(
            wait_until(
                || {
                    a.recv_from_bind(IpFamily::V4);
                    a.lookup_peer(&b_public)
                        .unwrap()
                        .keypairs()
                        .incoming()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "A did not take the initiation"
        );
        let learned = a.lookup_peer(&b_public).unwrap().endpoint().unwrap();
        assert_eq!(learned.to_socket_addr(), b_seen_at);
        assert_eq!(
            learned.src().map(|src| src.addr()),
            Some(a_written_to.ip()),
            "A keeps the address B wrote to"
        );

        assert!(
            wait_until(
                || {
                    b.recv_from_bind(IpFamily::V4);
                    b.lookup_peer(&a_public)
                        .unwrap()
                        .keypairs()
                        .current()
                        .is_some()
                },
                Duration::from_secs(2)
            ),
            "B did not take the response"
        );
        assert_eq!(
            b.lookup_peer(&a_public)
                .unwrap()
                .endpoint()
                .unwrap()
                .to_socket_addr(),
            a_written_to,
            "the response came from the address B wrote to"
        );
    }

    /// Two addresses on one interface, and a peer that writes to the one
    /// that is not primary: the reply leaves from that one, for IPv4 and
    /// IPv6, with an fwmark on the sockets as well. The peer, B, writes from
    /// the primary address (its own source pinned), so the kernel alone would
    /// answer from the primary one too.
    /// Needs `CAP_NET_ADMIN` in a network namespace of its own: `sudo -n
    /// unshare -n <test binary> --ignored --exact
    /// device::run::tests::replies_leave_from_the_address_written_to_among_several`.
    #[test]
    #[ignore = "requires CAP_NET_ADMIN (run under: unshare -Urn --map-root-user)"]
    fn replies_leave_from_the_address_written_to_among_several() {
        ip("link set lo up");
        ip("link add awgsrc0 type dummy");
        ip("addr add 10.77.0.1/24 dev awgsrc0");
        ip("addr add 10.77.0.2/24 dev awgsrc0");
        ip("-6 addr add fd77::1/64 dev awgsrc0 nodad");
        ip("-6 addr add fd77::2/64 dev awgsrc0 nodad");
        ip("link set awgsrc0 up");

        for (primary, secondary, family) in [
            ("10.77.0.1", "10.77.0.2", IpFamily::V4),
            ("fd77::1", "fd77::2", IpFamily::V6),
        ] {
            let primary: std::net::IpAddr = primary.parse().unwrap();
            let secondary: std::net::IpAddr = secondary.parse().unwrap();
            let a_private = PrivateKey::from_bytes([1u8; 32]);
            let b_private = PrivateKey::from_bytes([2u8; 32]);
            let (a_public, b_public) = (a_private.public_key(), b_private.public_key());
            let mut a = loopback_device(a_private);
            let mut b = loopback_device(b_private);
            let b_at = std::net::SocketAddr::new(primary, bind_port(&b));
            let a_written_to = std::net::SocketAddr::new(secondary, bind_port(&a));
            config_peer(
                &mut a,
                &b_private,
                Endpoint::parse(&b_at.to_string()).unwrap(),
                "10.0.0.2",
            );
            let mut to_a = Endpoint::parse(&a_written_to.to_string()).unwrap();
            to_a.set_src(crate::conn::Source::new(primary, 0));
            config_peer(&mut b, &a_private, to_a, "10.0.0.1");
            a.up().unwrap();
            b.up().unwrap();
            a.ipc_set_fwmark(0x2a).unwrap();
            let a_fd = match family {
                IpFamily::V4 => a.bind.as_ref().unwrap().fd4(),
                IpFamily::V6 => a.bind.as_ref().unwrap().fd6(),
            };
            assert_eq!(crate::conn::get_mark(a_fd).unwrap(), 0x2a);

            b.send_handshake_initiation(&a_public, false);
            let initiated = || {
                a.recv_from_bind(family);
                a.lookup_peer(&b_public)
                    .unwrap()
                    .keypairs()
                    .incoming()
                    .is_some()
            };
            assert!(
                wait_until(initiated, Duration::from_secs(2)),
                "{family:?}: no initiation"
            );
            let learned = a.lookup_peer(&b_public).unwrap().endpoint().unwrap();
            assert_eq!(
                learned.to_socket_addr(),
                b_at,
                "{family:?}: B wrote from its primary address"
            );
            assert_eq!(
                learned.src().map(|src| src.addr()),
                Some(secondary),
                "{family:?}"
            );

            let responded = || {
                b.recv_from_bind(family);
                b.lookup_peer(&a_public)
                    .unwrap()
                    .keypairs()
                    .current()
                    .is_some()
            };
            assert!(
                wait_until(responded, Duration::from_secs(2)),
                "{family:?}: no response"
            );
            assert_eq!(
                b.lookup_peer(&a_public)
                    .unwrap()
                    .endpoint()
                    .unwrap()
                    .to_socket_addr(),
                a_written_to,
                "{family:?}: the response came from the address B wrote to"
            );
        }
    }

    #[test]
    fn run_loop_drains_more_than_max_event_batches_without_missing_wakeup() {
        let mut device = Device::new(None, None, Logger::new());
        let events = device.event_sender();
        // Move one batch into `queue.pending`, then fill all EVENT_CHANNEL_CAPACITY
        // (4096) slots so more than MAX_EVENT_BATCHES * QUEUE_BATCH_SIZE events
        // are waiting when `run()` begins without calling `wake()`.
        for _ in 0..QUEUE_BATCH_SIZE {
            events.send(Event::IpcSet { data: Vec::new() }).unwrap();
        }
        assert_eq!(device.drain_events(), QUEUE_BATCH_SIZE);
        for _ in 0..(MAX_EVENT_BATCHES * QUEUE_BATCH_SIZE - 1) {
            events.send(Event::IpcSet { data: Vec::new() }).unwrap();
        }
        events.send(Event::Close).unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let res = device.run();
            let _ = done_tx.send(res);
            device
        });
        let res = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("run_loop missed remaining queued events past MAX_EVENT_BATCHES");
        res.unwrap();
        let device = handle.join().unwrap();
        assert!(device.is_closed());
    }

    #[test]
    fn inline_run_recovers_from_transient_enobufs_without_spinning() {
        use crate::conn::UdpBind;
        use crate::crypto::PrivateKey;
        use crate::device::cookie::CookieGenerator;
        use crate::device::noise::{Handshake, MESSAGE_INITIATION_TYPE};
        use std::net::UdpSocket;

        let server_priv = PrivateKey::from_bytes([0x61u8; 32]);
        let server_pub = server_priv.public_key();
        let client_priv = PrivateKey::from_bytes([0x62u8; 32]);
        let client_pub = client_priv.public_key();

        let (bind, port) = UdpBind::open(0).unwrap();
        let mut device = Device::new(None, Some(bind), Logger::new());
        device.set_private_key(server_priv);
        device.new_peer(client_pub).unwrap();
        device.up().unwrap();

        let bind_ref = device.bind.clone().unwrap();
        bind_ref.inject_recv_error_for_calls(libc::ENOBUFS, 2);
        let events = device.event_sender();

        let handle = std::thread::spawn(move || {
            device.run().unwrap();
            device
        });

        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(("127.0.0.1", port)).unwrap();
        sender
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let ss = client_priv.shared_secret(&server_pub).unwrap();
        let mut hs = Handshake::new(
            crate::crypto::PresharedKey::from_bytes([0u8; 32]),
            server_pub,
            ss,
        );
        let msg = hs
            .create_initiation(&client_priv, MESSAGE_INITIATION_TYPE, 0x1234)
            .unwrap();
        let mut packet = msg.to_bytes().to_vec();
        CookieGenerator::new(&server_pub)
            .add_macs(&mut packet, Instant::now())
            .unwrap();

        let start = Instant::now();
        sender.send(&packet).unwrap();

        // Expect response after 2 transient ENOBUFS backoffs (10ms + 20ms = 30ms).
        let mut resp = [0u8; 256];
        let n = sender
            .recv(&mut resp)
            .expect("expected handshake response after ENOBUFS recovery");
        assert!(n > 0);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(25),
            "expected >= 25ms exponential backoff, got {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "recovery took too long: {elapsed:?}"
        );
        let calls = bind_ref.recv_batch_call_count();
        assert!(
            calls <= 4,
            "inline loop spun during ENOBUFS backoff: recv_batch called {calls} times"
        );

        events.send(Event::Close).unwrap();
        assert!(wait_until(|| handle.is_finished(), Duration::from_secs(2)));
        let device = handle.join().unwrap();
        assert!(device.is_closed());
    }

    #[test]
    fn compute_wait_timeout_ms_rounds_up_and_honors_more_events() {
        let now = Instant::now();
        assert_eq!(compute_wait_timeout_ms(now, None, false), -1);
        assert_eq!(compute_wait_timeout_ms(now, None, true), 0);
        assert_eq!(compute_wait_timeout_ms(now, Some(now), false), 0);
        assert_eq!(
            compute_wait_timeout_ms(now, Some(now + Duration::from_micros(500)), false),
            1
        );
        assert_eq!(
            compute_wait_timeout_ms(now, Some(now + Duration::from_millis(25)), true),
            0
        );
    }
}
