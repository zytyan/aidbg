pub mod rpc;
pub mod script_source;
pub const C_PROTOCOL: u32 = 1;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_REVISION: Option<&str> = option_env!("AIDBG_BUILD_REVISION");

pub const BUILD_VERSION: &str = env!("AIDBG_BUILD_VERSION");

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    std::io::Error::other(message.into()).into()
}

pub mod reply;
