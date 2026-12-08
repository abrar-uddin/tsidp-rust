pub mod capability;
pub mod clients;
pub mod config;
pub mod identity;
pub mod keys;
pub mod metrics;
pub mod server;
pub mod store;
pub mod tailscale;
pub mod tokens;
pub mod util;

pub fn version() -> &'static str {
    option_env!("TSIDP_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}
