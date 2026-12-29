//! Async HTTP client for the Arkret push register/unregister endpoints.
//!
//! Available only when the `http` feature is enabled.
//!
//! This module is split into:
//! - [`secret`]: `SecretString` zeroize-on-drop credential wrapper
//! - [`transport`]: `ArkretHttpResponse` + low-level JSON request plumbing
//! - [`core`]: the `ArkretPushClient` builder + high-level register/unregister API

mod core;
mod secret;
mod transport;

#[cfg(all(test, target_arch = "wasm32"))]
mod browser_tests;
#[cfg(target_arch = "wasm32")]
mod fetch;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

pub use core::ArkretPushClient;

pub use transport::ArkretHttpResponse;
