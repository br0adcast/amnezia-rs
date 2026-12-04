//! Device-layer modules.
//!
//! Ported from the Go reference under `third_party/amneziawg-go/device/`.

pub mod allowedips;
pub mod cookie;
pub mod dataplane;
// `device.rs` deliberately mirrors the Go package layout; the inner module
// shares the outer module's name.
#[allow(clippy::module_inception)]
pub mod device;
pub mod gso;
pub mod index_table;
pub mod link;
pub mod noise;
pub mod peer;
pub mod pool;
pub mod queue;
pub mod ratelimiter;
pub mod receive;
pub mod replay;
pub mod route;
pub mod run;
pub mod send;
pub mod sink;
pub mod snapshot;
pub mod timers;
