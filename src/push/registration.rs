//! Request body builders for register/unregister.

use super::errors::PushRegistrationError;
use super::urls::{
    require_non_empty, validate_push_gateway_url, validate_webpush_endpoint_allowlist,
};
use super::wire::{
    ChimePushRegisterDeviceRequest, ChimePushUnregisterDeviceRequest, PushDeviceConfig,
    PushPlatform,
};
use crate::{GatewayBinding, PushPreferences};

/// Build the Arkret register-device request body from app configuration,
/// the target gateway binding, and stored push preferences.
///
/// The `binding`'s `push_key` and `app_id` overrides take priority over
/// the matching fields in `config`. `prefs` carries policy fields only
/// (loopback opt-in, webpush allowlist, …).
///
/// ```rust
/// use chime::{
///     GatewayBinding, PushDeviceConfig, PushGatewayType, PushPreferences,
///     build_register_device_request,
/// };
///
/// let config = PushDeviceConfig {
///     account_id: Some(arkret_wire::AccountId::new(
///         arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
///         arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
///     )),
///     device_id: "ak:device:01904100-0000-7000-8000-000000000004",
///     credential: chime::PlatformPushCredential {
///         token: "fcm:token",
///         platform: Some(chime::PushPlatform::Android),
///     },
///     app_id: Some("app.example.android"),
///     domestic_app_id: None,
///     display_name: Some("Alice Phone"),
///     visible_notification_opt_in: false,
///     request_id: Some("ak:request:01904100-0000-7000-8000-000000000001"),
/// };
/// let binding = GatewayBinding::new(
///     PushGatewayType::Standard,
///     "https://push.example.com/_arkret/edge/push/notify",
/// );
/// let prefs = PushPreferences {
///     enabled: true,
///     ..Default::default()
/// };
///
/// let request = build_register_device_request(&config, &binding, &prefs).unwrap();
/// assert_eq!(
///     request.device_id,
///     "ak:device:01904100-0000-7000-8000-000000000004"
/// );
/// ```
pub fn build_register_device_request(
    config: &PushDeviceConfig<'_>,
    binding: &GatewayBinding,
    prefs: &PushPreferences,
) -> Result<ChimePushRegisterDeviceRequest, PushRegistrationError> {
    require_non_empty("device_id", config.device_id)?;
    let push_key = config.credential.token;
    require_non_empty("push_key", push_key)?;
    validate_push_gateway_url(
        &binding.push_gateway,
        prefs.allow_insecure_loopback_push_gateway,
    )?;

    let platform = config.credential.platform;
    let app_id = binding.resolve_app_id(platform, config.app_id, config.domestic_app_id);
    if platform == Some(PushPlatform::Web)
        || push_key.trim_start().starts_with("unifiedpush:")
        || push_key.trim_start().starts_with("webpush:")
        || push_key.trim_start().starts_with('{')
        || push_key.contains("://")
    {
        validate_webpush_endpoint_allowlist(push_key, &prefs.webpush_endpoint_allowlist)?;
    }

    Ok(ChimePushRegisterDeviceRequest {
        account_id: config.account_id.clone(),
        device_id: config.device_id.to_owned(),
        push_gateway: binding.push_gateway.clone(),
        push_key: push_key.to_owned(),
        platform: platform.map(|value| value.as_str().to_owned()),
        app_id: app_id.map(str::to_owned),
        display_name: config.display_name.map(str::to_owned),
        visible_notification_opt_in: config.visible_notification_opt_in,
        request_id: config.request_id.map(str::to_owned),
        ..Default::default()
    })
}

/// Prepare a revocation for the original installation on this account and device.
/// Attach the signed route event after computing the intent digest.
pub fn build_unregister_device_request(
    account_id: &arkret_wire::AccountId,
    device_id: &str,
    registration_id: &str,
) -> Result<ChimePushUnregisterDeviceRequest, PushRegistrationError> {
    require_non_empty("device_id", device_id)?;
    let registration_id =
        arkret_push::PushRegistrationId::new(registration_id).map_err(|reason| {
            PushRegistrationError::InvalidField {
                field: "registration_id",
                reason: reason.to_owned(),
            }
        })?;
    Ok(ChimePushUnregisterDeviceRequest {
        account_id: account_id.clone(),
        device_id: device_id.to_owned(),
        registration_id,
        event: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PushGatewayType;
    use crate::push::errors::PushErrorKind;

    fn config<'a>(platform: Option<&'a str>) -> PushDeviceConfig<'a> {
        PushDeviceConfig {
            account_id: Some(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            )),
            device_id: "ak:device:01904100-0000-7000-8000-000000000004",
            credential: crate::PlatformPushCredential {
                token: "fcm:very-secret-token",
                platform: platform.map(|p| crate::PushPlatform::try_from(p).unwrap()),
            },
            app_id: Some("app.example.android"),
            domestic_app_id: Some("app.example.android.cn"),
            display_name: Some("Alice Phone"),
            visible_notification_opt_in: false,
            request_id: Some("ak:request:01904100-0000-7000-8000-000000000050"),
        }
    }

    fn binding(gateway_type: PushGatewayType, push_gateway: &str) -> GatewayBinding {
        GatewayBinding::new(gateway_type, push_gateway)
    }

    fn enabled_prefs() -> PushPreferences {
        PushPreferences {
            enabled: true,
            ..Default::default()
        }
    }

    const BUGLE_PUSH_GATEWAY_URL: &str = "https://push.palpo.im/_arkret/edge/push/notify";

    #[test]
    fn register_request_matches_arkret_schema() {
        let binding = binding(PushGatewayType::Bugle, BUGLE_PUSH_GATEWAY_URL);
        let request =
            build_register_device_request(&config(Some("android")), &binding, &enabled_prefs())
                .unwrap();
        assert_eq!(
            request
                .account_id
                .as_ref()
                .map(|account| account.principal_id.as_str()),
            Some("ak:did_core:web:alice.example")
        );
        assert_eq!(
            request.device_id,
            "ak:device:01904100-0000-7000-8000-000000000004"
        );
        assert_eq!(request.push_gateway, BUGLE_PUSH_GATEWAY_URL);
        assert_eq!(request.push_key, "fcm:very-secret-token");
        assert_eq!(request.platform.as_deref(), Some("android"));
        assert_eq!(request.app_id.as_deref(), Some("app.example.android.cn"));
        assert_eq!(request.display_name.as_deref(), Some("Alice Phone"));
        assert_eq!(
            request.request_id.as_deref(),
            Some("ak:request:01904100-0000-7000-8000-000000000050")
        );
    }

    #[test]
    fn unregister_request_supports_registration_id() {
        let config = config(Some("ios"));
        let account = config.account_id.as_ref().unwrap();
        let request = build_unregister_device_request(
            account,
            config.device_id,
            "registration-test-00000001",
        )
        .unwrap();
        assert_eq!(&request.account_id, account);
        assert_eq!(request.device_id, config.device_id);
        assert_eq!(
            request.intent().registration_id.as_str(),
            "registration-test-00000001"
        );
    }

    #[test]
    fn requires_register_push_gateway() {
        let binding = binding(PushGatewayType::Standard, " ");
        let err =
            build_register_device_request(&config(Some("android")), &binding, &enabled_prefs())
                .unwrap_err();
        assert_eq!(err.kind(), PushErrorKind::MissingField);
    }

    #[test]
    fn requires_register_push_key() {
        let mut config = config(Some("android"));
        config.credential.token = "";
        let binding = binding(
            PushGatewayType::Standard,
            "https://push.example.com/_arkret/edge/push/notify",
        );
        let err = build_register_device_request(&config, &binding, &enabled_prefs()).unwrap_err();
        assert_eq!(err.kind(), PushErrorKind::MissingField);
    }

    #[test]
    fn requires_device_id() {
        let mut config = config(Some("android"));
        config.device_id = " ";
        let binding = binding(
            PushGatewayType::Standard,
            "https://push.example.com/_arkret/edge/push/notify",
        );
        let err = build_register_device_request(&config, &binding, &enabled_prefs()).unwrap_err();
        assert_eq!(err.kind(), PushErrorKind::MissingField);
    }

    #[test]
    fn validates_webpush_endpoint_allowlist() {
        let mut web_config = config(Some("web"));
        web_config.credential.token =
            "webpush:https://updates.push.services.mozilla.com/wpush/v2/token-secret";
        let binding = binding(
            PushGatewayType::Standard,
            "https://push.example.com/_arkret/edge/push/notify",
        );
        let prefs = PushPreferences {
            enabled: true,
            webpush_endpoint_allowlist: vec![
                "https://updates.push.services.mozilla.com".to_owned(),
            ],
            ..Default::default()
        };

        build_register_device_request(&web_config, &binding, &prefs).unwrap();

        let mut blocked = prefs;
        blocked.webpush_endpoint_allowlist = vec!["https://fcm.googleapis.com".to_owned()];
        let err = build_register_device_request(&web_config, &binding, &blocked).unwrap_err();
        assert_eq!(err.kind(), PushErrorKind::WebPushEndpointNotAllowed);

        let debug = format!("{err:?}");
        assert!(!debug.contains("token-secret"));
        assert!(!debug.contains("wpush/v2"));
    }

    #[test]
    fn redacts_push_tokens_from_debug_output() {
        let plain_binding = binding(
            PushGatewayType::Standard,
            "https://push.example.com/_arkret/edge/push/notify",
        );
        let request = build_register_device_request(
            &config(Some("android")),
            &plain_binding,
            &enabled_prefs(),
        )
        .unwrap();
        let debug = format!("{request:?}");
        assert!(debug.contains("fcm:<redacted"));
        assert!(!debug.contains("very-secret-token"));

        let config_debug = format!("{:?}", config(Some("android")));
        assert!(config_debug.contains("fcm:<redacted"));
        assert!(!config_debug.contains("very-secret-token"));
    }
    #[test]
    fn visible_notification_opt_in_is_explicit_registration_state() {
        let mut device = config(Some("android"));
        let binding = GatewayBinding::new(
            PushGatewayType::Standard,
            "https://push.example.com/_arkret/edge/push/notify",
        );
        let prefs = PushPreferences::default();
        let blind = build_register_device_request(&device, &binding, &prefs).unwrap();
        assert!(blind.to_sdk_request().is_err());
        assert_eq!(
            blind.intent().unwrap().visible_notification_opt_in,
            Some(false)
        );
        device.visible_notification_opt_in = true;
        let visible = build_register_device_request(&device, &binding, &prefs).unwrap();
        assert_eq!(
            visible.intent().unwrap().visible_notification_opt_in,
            Some(true)
        );
        let persisted = serde_json::to_string(&visible).unwrap();
        let restored: ChimePushRegisterDeviceRequest = serde_json::from_str(&persisted).unwrap();
        assert_eq!(
            restored.intent().unwrap().visible_notification_opt_in,
            Some(true)
        );
    }
}
