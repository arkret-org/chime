//! Arkret push device registration request types and HTTP helper.
//!
//! This module is split into:
//! - [`wire`]: register/unregister request builders and local configuration DTOs
//! - [`errors`]: `PushErrorKind` + `PushRegistrationError` + HTTP classification
//! - [`urls`]: URL helpers, validation, redaction
//! - [`registration`]: request body builders
//! - [`client`]: async `ArkretPushClient` (feature = "http")

#[cfg(feature = "http")]
mod client;
mod errors;
mod registration;
mod urls;
mod wire;

// -- Path constants ---------------------------------------------------------

/// Arkret HTTP path for `ak.edge.push.device_registration.command.register.v1`.
#[cfg(feature = "http")]
pub(crate) const REGISTER_DEVICE_PATH: &str = "/_arkret/edge/push/device-registrations/register";

/// Arkret HTTP path for `ak.edge.push.device_registration.command.unregister.v1`.
#[cfg(feature = "http")]
pub(crate) const UNREGISTER_DEVICE_PATH: &str =
    "/_arkret/edge/push/device-registrations/unregister";

// -- Header constants -------------------------------------------------------

/// Header used to correlate Arkret requests across clients and services.
#[cfg(feature = "http")]
pub(crate) const ARKRET_REQUEST_ID_HEADER: &str = "X-Arkret-Request-Id";

#[cfg(feature = "http")]
const SDK_USER_AGENT: &str = concat!("chime/", env!("CARGO_PKG_VERSION"));
#[cfg(feature = "http")]
const RETRY_AFTER_HEADER: &str = "Retry-After";

// -- Re-exports -------------------------------------------------------------

#[cfg(feature = "http")]
pub use client::{ArkretHttpResponse, ArkretPushClient};
pub use errors::{PushErrorKind, PushRegistrationError};
pub use registration::{build_register_device_request, build_unregister_device_request};
pub use urls::{redact_push_key, validate_push_gateway_url, validate_webpush_endpoint_allowlist};
pub use wire::{
    ChimePushRegisterDeviceRequest, ChimePushUnregisterDeviceRequest, PlatformPushCredential,
    PushDeviceConfig, PushPlatform,
};
