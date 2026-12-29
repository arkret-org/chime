use std::time::Duration;

use arkret_push::PushUnregisterDeviceResponseBody;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

use super::super::{PushRegistrationError, UNREGISTER_DEVICE_PATH};
use super::ArkretPushClient;

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen_test]
async fn browser_tests_fetch_policy_stream_and_deadline() {
    let origin = option_env!("CHIME_TEST_ORIGIN").expect("run python .ci/browser-tests.py");
    let client = ArkretPushClient::new(origin)
        .with_timeout(Duration::from_secs(3))
        .with_dpop_session("test", |url, _| {
            assert_eq!(url.path(), UNREGISTER_DEVICE_PATH);
            Box::pin(async { Ok("proof".to_owned()) })
        });
    let send = |body: &'static u16| {
        client.post_json::<_, PushUnregisterDeviceResponseBody>(UNREGISTER_DEVICE_PATH, body)
    };
    assert!(send(&204).await.is_ok());
    for code in [&307, &308] {
        assert!(matches!(
            send(code).await,
            Err(PushRegistrationError::Transport)
        ));
    }
    let err = send(&429).await.unwrap_err();
    assert_eq!(err.retry_after_duration(), Some(Duration::from_secs(4)));
    assert_eq!(err.request_id(), Some("browser"));
    assert!(matches!(
        send(&200).await,
        Err(PushRegistrationError::ResponseTooLarge { .. })
    ));
    // Ask the peer whether the oversized stream was actually closed and
    // neither redirect target received a POST.
    assert!(send(&205).await.is_ok());
    let stalled = ArkretPushClient::new(origin)
        .with_timeout(Duration::from_millis(25))
        .with_dpop_session("test", |_, _| Box::pin(std::future::pending()));
    assert!(matches!(
        stalled
            .post_json::<_, PushUnregisterDeviceResponseBody>(UNREGISTER_DEVICE_PATH, &204)
            .await,
        Err(PushRegistrationError::Timeout)
    ));
}
