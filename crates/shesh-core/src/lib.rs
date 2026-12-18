#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();

#[allow(dead_code)]
mod api;
pub mod autolock;
pub mod client;
pub mod core;
pub mod dto;
pub mod error;
pub mod host;
pub mod http;
pub mod install;
pub mod legacy_ids;
pub mod policy;
pub mod portable;
pub mod qr;
pub mod sync;
pub mod totp;
pub mod transport;
pub mod vault;

pub use crate::client::ClientKind;
pub use crate::core::{Core, Reauth};
pub use crate::error::CoreError;
pub use crate::host::{DeviceInfo, HostConfig};
pub use crate::http::{Http, HttpError, HttpHeader, HttpRequest, HttpResponse};
