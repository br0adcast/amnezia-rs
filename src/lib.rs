//! `amnezia-rs` library root.
//!
//! The data path allocates a handful of short-lived buffers per packet, and
//! musl's `mallocng` returns those pages to the kernel as soon as a group
//! empties: a profile of the release build spent ~41 % of its cycles in
//! `mmap`/`munmap` under load. `dlmalloc` keeps freed chunks in its own pool,
//! which removes that churn. Measured on the packet-path benchmark
//! (`examples/bench_path`, 1420-byte packets, real TUN): 526 -> 1199 Mbit/s.
//!
//! The proper fix is to stop allocating per packet; until then the allocator
//! swap buys the same throughput for three lines. Keep both when the data path
//! is reworked: `dlmalloc` also serves the remaining allocations better.
#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

pub mod awg;
pub mod config;
pub mod conn;
pub mod container;
pub mod convert;
pub mod crypto;
pub mod device;
pub mod ipc;
mod netlink;
#[cfg(test)]
mod test_util;
pub mod tun;
pub mod util;
