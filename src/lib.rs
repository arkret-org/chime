#![recursion_limit = "256"]

//! # chime
//!
//! Arkret push notification gateway types, preferences, and device
//! registration helpers.
//!
//! This crate provides the shared data types and logic used by Arkret
//! clients to register push-capable devices with their own Arkret Station.
//! Gateway URLs are registration data; clients never call them directly.
//!
//! ## Gateway support
//!
//! | Gateway | Description |
//! |---------|-------------|
//! | **Standard** | Arkret Push Gateway using platform adapters such as FCM, APNs, Web Push, or desktop notification bridges. |
//! | **Bugle** | Arkret Push Gateway with domestic Chinese Android OEM provider support through JPush, Huawei, Xiaomi, OPPO, vivo, HONOR, and HarmonyOS routes. |
//! | **Custom** | User-provided gateway URL. |
//!
//! ## Features
//!
//! - `http` - enables `ArkretPushClient`, a native and browser helper for `POST
//!   /_arkret/edge/push/device-registrations/register` and `POST
//!   /_arkret/edge/push/device-registrations/unregister`.

use serde::{Deserialize, Serialize};

/// Compile the README's rust code blocks as doc-tests so the public
/// quick-start examples cannot drift away from the actual API.
///
/// `rust,no_run` blocks are compile-checked but not executed (they would
/// require a live service). Plain `rust` blocks are compiled and run.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctest {}

mod gateway_binding;
mod push;
mod rules;
mod wakeup;
pub use wakeup::{WakeupCoordinator, WakeupPlan, validate_blind_wakeup_payload};
mod state;

pub use arkret_push::{
    DndDocument, DndPeriod, DndSchedule, DndSettings, PushCondition, PushRule, PushRuleAction,
    PushRulesConfiguration,
};
pub use gateway_binding::GatewayBinding;
#[cfg(feature = "http")]
pub use push::{ArkretHttpResponse, ArkretPushClient};
pub use push::{
    ChimePushRegisterDeviceRequest, ChimePushUnregisterDeviceRequest, PlatformPushCredential,
    PushDeviceConfig, PushErrorKind, PushPlatform, PushRegistrationError,
    build_register_device_request, build_unregister_device_request, redact_push_key,
    validate_push_gateway_url, validate_webpush_endpoint_allowlist,
};
pub use rules::{
    DND_TZDB_VERSION, DisclosedMemberCount, DndSettingsRejection, NotificationDecision,
    NotificationEvalContext, NotificationEvaluator, NotificationSound, PushRulesRejection,
    apply_dnd_update, evaluate_notification, parse_dnd_settings, parse_push_rules,
    parse_push_rules_for_buckets,
};
pub use state::{PushRegistrationState, build_registration_state, hash_push_key};

// -- PushGatewayType ---------------------------------------------------------

/// Which downstream push gateway to ask the Arkret service to use.
///
/// Stability: v1 development phase — variants may be renamed or removed
/// without a compatibility window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushGatewayType {
    /// Standard Arkret push gateway using FCM, APNs, Web Push, or desktop
    /// notification adapters.
    #[default]
    Standard,
    /// Bugle push gateway with domestic Chinese Android OEM support.
    ///
    /// Routes through JPush `third_party_channel` to Huawei / Xiaomi / OPPO /
    /// vivo / HONOR / HarmonyOS providers.
    Bugle,
    /// User-provided gateway URL.
    Custom,
}

impl PushGatewayType {
    /// Resolve the app id for a platform and gateway.
    ///
    /// For Android + Bugle, this returns `domestic_app_id` when provided;
    /// otherwise it returns `base_app_id`. Other platforms always use
    /// `base_app_id`.
    pub fn resolve_app_id<'a>(
        &self,
        platform: Option<PushPlatform>,
        base_app_id: Option<&'a str>,
        domestic_app_id: Option<&'a str>,
    ) -> Option<&'a str> {
        match (self, platform) {
            (Self::Bugle, Some(PushPlatform::Android)) => domestic_app_id.or(base_app_id),
            _ => base_app_id,
        }
    }
}

// -- PushPreferences ---------------------------------------------------------

/// Persisted Arkret push notification preferences.
///
/// Serializable to JSON. The file path and persistence strategy are left to
/// the consumer application.
///
/// Stability: v1 development phase — fields may be renamed or removed
/// without a compatibility window; old persisted JSON is not guaranteed
/// to deserialize.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PushPreferences {
    /// Whether push notifications are enabled.
    pub enabled: bool,
    /// Allow non-HTTPS push gateways for loopback development URLs only.
    ///
    /// Production gateway URLs must use HTTPS.
    pub allow_insecure_loopback_push_gateway: bool,
    /// Optional allowlist for WebPush endpoint origins.
    ///
    /// When non-empty and the platform is `web`, registration rejects WebPush
    /// endpoints whose origin is not present in this list. Entries may be full
    /// origins such as `https://fcm.googleapis.com` or host patterns such as
    /// `.push.apple.com` / `*.push.services.mozilla.com`.
    #[serde(default)]
    pub webpush_endpoint_allowlist: Vec<String>,
    /// Gateway bindings to register against.
    ///
    /// Each binding carries its own gateway type, URL, and optional
    /// per-binding `app_id` override. Every binding is
    /// exercised independently.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<GatewayBinding>,
}

// -- Tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn to_json(prefs: &PushPreferences) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(prefs)
    }

    fn from_json(json: &str) -> Result<PushPreferences, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn default_preferences() {
        let prefs = PushPreferences::default();
        assert!(!prefs.enabled);
        assert!(prefs.gateways.is_empty());
        assert!(!prefs.allow_insecure_loopback_push_gateway);
    }

    #[test]
    fn resolve_app_id_standard() {
        let gw = PushGatewayType::Standard;
        assert_eq!(
            gw.resolve_app_id(
                Some(PushPlatform::Android),
                Some("app.example.android"),
                Some("app.example.android.cn")
            ),
            Some("app.example.android")
        );
    }

    #[test]
    fn resolve_app_id_bugle_android() {
        let gw = PushGatewayType::Bugle;
        assert_eq!(
            gw.resolve_app_id(
                Some(PushPlatform::Android),
                Some("app.example.android"),
                Some("app.example.android.cn")
            ),
            Some("app.example.android.cn")
        );
    }

    #[test]
    fn resolve_app_id_bugle_ios_uses_base() {
        let gw = PushGatewayType::Bugle;
        assert_eq!(
            gw.resolve_app_id(
                Some(PushPlatform::Ios),
                Some("app.example.ios"),
                Some("app.example.android.cn")
            ),
            Some("app.example.ios")
        );
    }

    #[test]
    fn json_roundtrip() {
        let prefs = PushPreferences {
            enabled: true,
            allow_insecure_loopback_push_gateway: false,
            webpush_endpoint_allowlist: vec!["https://fcm.googleapis.com".to_owned()],
            gateways: vec![GatewayBinding::new(
                PushGatewayType::Bugle,
                "https://example.com/_arkret/edge/push/notify",
            )],
        };
        let json = to_json(&prefs).unwrap();
        let loaded = from_json(&json).unwrap();
        assert_eq!(loaded.enabled, prefs.enabled);
        assert_eq!(loaded.gateways, prefs.gateways);
        assert_eq!(
            loaded.webpush_endpoint_allowlist,
            prefs.webpush_endpoint_allowlist
        );
    }

    #[test]
    fn from_json_partial_uses_field_defaults() {
        let loaded = from_json(r#"{"enabled":true}"#).unwrap();
        assert!(loaded.enabled);
        assert!(loaded.gateways.is_empty());
    }

    #[test]
    fn gateways_round_trip_through_json() {
        let prefs = PushPreferences {
            enabled: true,
            gateways: vec![
                GatewayBinding::new(
                    PushGatewayType::Standard,
                    "https://push-a.example.com/_arkret/edge/push/notify",
                ),
                GatewayBinding::new(
                    PushGatewayType::Bugle,
                    "https://push.palpo.im/_arkret/edge/push/notify",
                ),
            ],
            ..Default::default()
        };
        let json = to_json(&prefs).unwrap();
        let loaded = from_json(&json).unwrap();
        assert_eq!(loaded.gateways.len(), 2);
        assert_eq!(loaded.gateways, prefs.gateways);
    }
}
