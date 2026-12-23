//! xui-fleet: a network of 3x-ui servers — a master in Russia, foreign nodes, cascades and one subscription.
pub mod app;
pub mod appbackup;
pub mod backup;
pub mod config;
pub mod engine;
pub mod geo;
pub mod history;
pub mod http;
pub mod legacy;
pub mod migrate;
pub mod net;
pub mod panel;
pub mod pool;
pub mod profiles;
pub mod provision;
pub mod pyjson;
pub mod reconcile;
pub mod site;
pub mod ssh;
pub mod state;
pub mod stats;
pub mod sync;
pub mod util;
pub mod xrayconf;
pub mod yaml;

/// Of the whole program (the workspace).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
