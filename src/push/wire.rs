//! Wire DTOs for `ak.edge.push.device_registration.command.register.v1` /
//! `ak.edge.push.device_registration.command.unregister.v1`.
//!
//! ## Stability
//!
//! chime is in its v1 development phase: the wire shape may change
//! aggressively, with no compatibility guarantee for persisted data.
//! Use `..Default::default()` when building these types in external
//! crates so field additions stay source-compatible.

use std::fmt;

use arkret_wire::AccountId;
use serde::{Deserialize, Serialize};

use super::errors::PushRegistrationError;
use super::urls::{redact_push_key, redact_url};

/// Supported Arkret push platform values.
///
/// Stability: v1 development phase — variants may be renamed or removed
/// without a compatibility window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushPlatform {
    Android,
    Ios,
    Web,
    Desktop,
}

impl PushPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Ios => "ios",
            Self::Web => "web",
            Self::Desktop => "desktop",
        }
    }
}

impl TryFrom<&str> for PushPlatform {
    type Error = PushRegistrationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value.to_ascii_lowercase().as_str() {
            "android" => Ok(Self::Android),
            "ios" => Ok(Self::Ios),
            "web" => Ok(Self::Web),
            "desktop" => Ok(Self::Desktop),
            other => Err(PushRegistrationError::InvalidPlatform(other.to_owned())),
        }
    }
}

/// Provider route metadata remains host-local. Only the opaque token and
/// protocol platform are projected into a registration request.
#[derive(Clone, Copy)]
pub struct PlatformPushCredential<'a> {
    pub platform: Option<PushPlatform>,
    pub token: &'a str,
}

/// Device configuration supplied by the host app.
///
/// Stability: v1 development phase — fields may be renamed or removed
/// without a compatibility window.
#[derive(Clone)]
pub struct PushDeviceConfig<'a> {
    /// Complete Station-local account owning this registration; local metadata only.
    pub account_id: Option<AccountId>,
    /// Arkret device id, usually a `ak:device:*` typed id.
    pub device_id: &'a str,
    /// Borrowed for one registration only, never stored in gateway preferences.
    pub credential: PlatformPushCredential<'a>,
    /// Application package name, bundle id, web app id, or desktop app id.
    pub app_id: Option<&'a str>,
    /// Domestic Android app id used when `PushGatewayType::Bugle` is selected.
    pub domestic_app_id: Option<&'a str>,
    /// User-readable device name.
    pub display_name: Option<&'a str>,
    /// Explicit permission for provider-visible notification metadata.
    pub visible_notification_opt_in: bool,
    /// Required registration intent ID. Persist and reuse it in the request body.
    pub request_id: Option<&'a str>,
}

impl fmt::Debug for PushDeviceConfig<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushDeviceConfig")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("push_key", &redact_push_key(self.credential.token))
            .field("platform", &self.credential.platform)
            .field("app_id", &self.app_id)
            .field("domestic_app_id", &self.domestic_app_id)
            .field("display_name", &self.display_name)
            .field(
                "visible_notification_opt_in",
                &self.visible_notification_opt_in,
            )
            .field("request_id", &self.request_id)
            .finish()
    }
}

/// Internal builder/config for a `register-device` call.
///
/// **This is NOT a wire body.** The canonical `register-device` request
/// body is [`arkret_push::PushRegisterDeviceRequestBody`] and is the only thing
/// ever serialized onto the wire. The registration intent ID travels in the body.
/// `Serialize`/`Deserialize` derives exist only so hosts can persist a
/// pending request body; the resulting JSON is private SDK state, **never**
/// a notify/register wire body. Always route through
/// [`Self::to_sdk_request`] before POSTing. `account_id` is local ownership
/// metadata only and is never sent in a body or header to the Station.
///
/// Stability: v1 development phase; the shape may change aggressively.
/// Build via `ChimePushRegisterDeviceRequest { ..Default::default() }`
/// from external crates so field additions stay source-compatible.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(deny_unknown_fields)]
pub struct ChimePushRegisterDeviceRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<arkret_wire::Event>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    pub device_id: String,
    pub push_gateway: String,
    pub push_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub visible_notification_opt_in: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl fmt::Debug for ChimePushRegisterDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChimePushRegisterDeviceRequest")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("push_gateway", &redact_url(&self.push_gateway))
            .field("push_key", &redact_push_key(&self.push_key))
            .field("platform", &self.platform)
            .field("app_id", &self.app_id)
            .field("display_name", &self.display_name)
            .field(
                "visible_notification_opt_in",
                &self.visible_notification_opt_in,
            )
            .field("request_id", &self.request_id)
            .finish()
    }
}

impl ChimePushRegisterDeviceRequest {
    pub fn intent(&self) -> Result<arkret_push::PushRegisterDeviceIntent, PushRegistrationError> {
        Ok(arkret_push::PushRegisterDeviceIntent {
            request_id: arkret_wire::RequestId::new(
                self.request_id
                    .clone()
                    .ok_or(PushRegistrationError::MissingField("request_id"))?,
            )
            .map_err(|error| PushRegistrationError::InvalidField {
                field: "request_id",
                reason: error.to_string(),
            })?,
            device_id: arkret_wire::DeviceId::new(self.device_id.clone()).map_err(|error| {
                PushRegistrationError::InvalidField {
                    field: "device_id",
                    reason: error.to_string(),
                }
            })?,
            push_gateway_url: self.push_gateway.clone(),
            push_key: arkret_push::PushKey::new(self.push_key.clone()).map_err(|error| {
                PushRegistrationError::InvalidField {
                    field: "push_key",
                    reason: error.to_string(),
                }
            })?,
            platform: self.platform.clone(),
            app_id: self.app_id.clone(),
            display_name: self.display_name.clone(),
            visible_notification_opt_in: Some(self.visible_notification_opt_in),
        })
    }
    pub fn registration_intent_digest(&self) -> Result<arkret_wire::Hash, PushRegistrationError> {
        self.intent()?
            .registration_intent_digest()
            .map_err(|error| PushRegistrationError::InvalidField {
                field: "registration_intent_digest",
                reason: error.to_string(),
            })
    }
    pub fn to_sdk_request(
        &self,
    ) -> Result<arkret_push::PushRegisterDeviceRequestBody, PushRegistrationError> {
        let intent = self.intent()?;
        let event = self
            .event
            .clone()
            .ok_or(PushRegistrationError::MissingField("event"))?;
        let error = |reason: String| PushRegistrationError::InvalidField {
            field: "event",
            reason,
        };
        if self.account_id.is_none()
            || event.actor_id.as_account_id() != self.account_id.as_ref()
            || event.payload.get("device_id").and_then(|v| v.as_str())
                != Some(self.device_id.as_str())
        {
            return Err(error("event differs from push account or device".into()));
        }
        let body = intent.with_event(event);
        body.expected_response_revision()
            .map_err(|e| error(e.to_string()))?;
        Ok(body)
    }
}

/// Internal builder/config for an `unregister-device` call.
///
/// **This is NOT a wire body.** The canonical `unregister-device` request
/// body is [`arkret_push::PushUnregisterDeviceRequestBody`] and is the only
/// thing serialized onto the wire — chime derives it from this builder via
/// [`Self::to_sdk_request`], which transmits the installation ID and signed revocation.
///
/// Construct with [`crate::build_unregister_device_request`].
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(deny_unknown_fields)]
pub struct ChimePushUnregisterDeviceRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<arkret_wire::Event>,
    pub account_id: AccountId,
    pub device_id: String,
    pub registration_id: arkret_push::PushRegistrationId,
}

impl fmt::Debug for ChimePushUnregisterDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChimePushUnregisterDeviceRequest")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

impl ChimePushUnregisterDeviceRequest {
    pub fn intent(&self) -> arkret_push::PushUnregisterDeviceIntent {
        arkret_push::PushUnregisterDeviceIntent {
            registration_id: self.registration_id.clone(),
        }
    }
    pub fn registration_intent_digest(&self) -> Result<arkret_wire::Hash, PushRegistrationError> {
        self.intent().registration_intent_digest().map_err(|error| {
            PushRegistrationError::InvalidField {
                field: "registration_intent_digest",
                reason: error.to_string(),
            }
        })
    }
    pub fn to_sdk_request(
        &self,
    ) -> Result<arkret_push::PushUnregisterDeviceRequestBody, PushRegistrationError> {
        let intent = self.intent();
        let event = self
            .event
            .clone()
            .ok_or(PushRegistrationError::MissingField("event"))?;
        let error = |reason: String| PushRegistrationError::InvalidField {
            field: "event",
            reason,
        };
        if event.actor_id.as_account_id() != Some(&self.account_id)
            || event.payload.get("device_id").and_then(|v| v.as_str())
                != Some(self.device_id.as_str())
        {
            return Err(error("event differs from push account or device".into()));
        }
        let body = intent.with_event(event);
        body.validate().map_err(|e| error(e.to_string()))?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use arkret_push::{PushRegisterDeviceResponseBody, PushUnregisterDeviceResponseBody};

    use super::*;
    use crate::push::errors::PushErrorKind;

    #[test]
    fn rejects_unknown_platform() {
        let err = PushPlatform::try_from("wearable").unwrap_err();
        assert_eq!(err.kind(), PushErrorKind::InvalidPlatform);
    }

    #[test]
    fn platforms_round_trip_with_their_registered_names() {
        for (platform, name) in [
            (PushPlatform::Android, "android"),
            (PushPlatform::Ios, "ios"),
            (PushPlatform::Web, "web"),
            (PushPlatform::Desktop, "desktop"),
        ] {
            assert_eq!(PushPlatform::try_from(name).unwrap(), platform);
            assert_eq!(platform.as_str(), name);
            let value = serde_json::json!(name);
            assert_eq!(serde_json::to_value(platform).unwrap(), value);
            assert_eq!(
                serde_json::from_value::<PushPlatform>(value).unwrap(),
                platform
            );
        }
    }

    #[test]
    fn response_models_cover_frozen_wire_metadata() {
        let register: PushRegisterDeviceResponseBody = serde_json::from_value(serde_json::json!({
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "registration_id": "registration-test-00000001",
            "accepted_event_id":arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[7;32]), "revision":"1",
            "expires_at": "2026-05-02T00:00:00.000Z"
        }))
        .unwrap();

        assert_eq!(
            register.push_target_id.as_str(),
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8"
        );
        assert_eq!(
            register.registration_id.as_str(),
            "registration-test-00000001"
        );
        assert_eq!(
            register
                .expires_at
                .map(arkret_canonical::format_timestamp_canonical),
            Some("2026-05-02T00:00:00.000Z".to_owned())
        );

        serde_json::from_value::<PushRegisterDeviceResponseBody>(serde_json::json!({
            "ok": true,
            "registration_id": "registration-test-00000001",
            "request_id": "ak:request:01904100-0000-7000-8000-000000000030"
        }))
        .expect_err("register outcome must reject non-spec response fields");

        let _empty_response_marker = PushUnregisterDeviceResponseBody;
    }
}
