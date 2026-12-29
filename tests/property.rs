//! Property tests pinning chime's wire-shape and privacy contracts.
//!
//! Each test exercises an arbitrary value space and asserts an
//! invariant that should hold for *every* input — picked up by
//! `cargo test` like any other integration test, no extra runner.

use chime::{
    GatewayBinding, PushDeviceConfig, PushGatewayType, PushPlatform, PushPreferences,
    build_register_device_request, build_unregister_device_request,
};
use proptest::prelude::*;

/// Tokens from the intersection of the supported ASCII alphabets.
fn ascii_token(min: usize, max: usize) -> impl Strategy<Value = String> {
    proptest::string::string_regex(&format!("[A-Za-z0-9_\\-.]{{{min},{max}}}"))
        .expect("regex compiles")
}

fn arb_platform() -> impl Strategy<Value = Option<PushPlatform>> {
    prop_oneof![
        Just(None),
        Just(Some(PushPlatform::Android)),
        Just(Some(PushPlatform::Ios)),
        Just(Some(PushPlatform::Web)),
        Just(Some(PushPlatform::Desktop)),
    ]
}

fn arb_gateway_type() -> impl Strategy<Value = PushGatewayType> {
    prop_oneof![
        Just(PushGatewayType::Standard),
        Just(PushGatewayType::Bugle),
        Just(PushGatewayType::Custom),
    ]
}

proptest! {
    /// `build_register_device_request` is total over the legal input
    /// space: any combination of well-formed device id, push token,
    /// platform, and HTTPS gateway URL produces a valid request whose platform, token and gateway round-trip.
    #[test]
    fn legal_register_request_round_trips(
        device_suffix in proptest::string::string_regex("[0-9a-f]{12}").expect("regex compiles"),
        push_key in ascii_token(8, 96),
        app_id in ascii_token(4, 32),
        platform in arb_platform(),
        gateway in arb_gateway_type(),
    ) {
        let push_key = if platform == Some(PushPlatform::Web) {
            format!("https://push.example.com/device/{push_key}")
        } else { push_key };
        let device_id = format!("ak:device:01904100-0000-7000-8000-{device_suffix}");
        let prefs = PushPreferences {
            enabled: true,
            ..Default::default()
        };
        let binding = GatewayBinding::new(
            gateway,
            "https://push.example.com/_arkret/edge/push/notify",
        );
        let config = PushDeviceConfig {
            account_id: Some(arkret_wire::AccountId::new(arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(), arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap())),
            device_id: &device_id,
            credential: chime::PlatformPushCredential { token: &push_key, platform },
            app_id: Some(&app_id),
            domestic_app_id: None,
            visible_notification_opt_in: false,
            request_id: None,
        };

        let request = build_register_device_request(&config, &binding, &prefs).expect("legal registration input");
        prop_assert_eq!(request.device_id.as_str(), device_id);
        prop_assert_eq!(request.push_key(), push_key);
        prop_assert_eq!(request.platform.as_deref(), platform.map(PushPlatform::as_str));
        prop_assert_eq!(request.push_gateway, binding.push_gateway);

    }

    #[test]
    fn revocation_preserves_exact_installation_handle(
        push_registration_handle in ascii_token(22, 128),
    ) {
        let account = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let request = build_unregister_device_request(
            &account,
            "ak:device:01904100-0000-7000-8000-000000000008",
            &push_registration_handle,
        )
        .unwrap();
        prop_assert_eq!(
            request.intent().push_registration_handle.as_str().to_owned(),
            push_registration_handle
        );
    }
}
