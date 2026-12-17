//! Declarative configuration schema and pure resolution.
//!
//! Every supervisor key is listed once in SCHEMA. Resolution never performs
//! I/O: it merges process env over the fixed env file over schema defaults,
//! validates everything, and collects all errors without echoing values.

mod endpoint;
mod file;
mod model;
mod resolve;
mod schema;
mod validate;
mod vault_env;

pub use endpoint::{Endpoint, parse_endpoint};
pub use file::parse_env_file;
pub use model::{
    BackupSettings, ConfigError, FileError, NodeStateMode, S3Settings, SecretString, Settings,
    TailscaleSettings,
};
pub use resolve::resolve;
pub use schema::{KeyDef, Kind, SCHEMA};
