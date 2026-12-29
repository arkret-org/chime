use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use super::super::errors::{PushErrorKind, PushRegistrationError};
use super::super::registration::{build_register_device_request, build_unregister_device_request};
use super::super::wire::{
    ChimePushRegisterDeviceRequest, ChimePushUnregisterDeviceRequest, PushDeviceConfig,
};
use super::super::{ARKRET_REQUEST_ID_HEADER, RETRY_AFTER_HEADER};
use super::core::ArkretPushClient;
use crate::PushPreferences;

static REGISTERED: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    serde_json::json!({
"push_target_id":"ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8","push_registration_handle":"registration-test-00000001","expires_at":"2026-04-29T00:00:00.000Z","revision":"1","accepted_event_id":register_request().event.unwrap().event_id}).to_string()
});

struct MockHttpOutcome {
    status: &'static str,
    headers: Vec<(&'static str, &'static str)>,
    body: &'static str,
}

fn spawn_mock_server(responses: Vec<MockHttpOutcome>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_for_thread = Arc::clone(&requests);

    thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0_u8; 8192];
            let bytes_read = stream.read(&mut buffer).unwrap();
            requests_for_thread
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buffer[..bytes_read]).to_string());

            let content_type = if response
                .body
                .starts_with(r#"{"type":"https://arkret.org/problems/"#)
            {
                "application/problem+json"
            } else {
                "application/json"
            };
            let mut raw = format!(
                "HTTP/1.1 {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                response.status,
                response.body.len()
            );
            for (name, value) in response.headers {
                raw.push_str(name);
                raw.push_str(": ");
                raw.push_str(value);
                raw.push_str("\r\n");
            }
            raw.push_str("\r\n");
            raw.push_str(response.body);
            stream.write_all(raw.as_bytes()).unwrap();
        }
    });

    (format!("http://{addr}"), requests)
}

fn request_header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .split("\r\n")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

fn config<'a>() -> PushDeviceConfig<'a> {
    PushDeviceConfig {
        account_id: Some(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )),
        device_id: "ak:device:01904100-0000-7000-8000-000000000005",
        credential: crate::PlatformPushCredential {
            token: "fcm:very-secret-token",
            platform: Some(crate::PushPlatform::Android),
        },
        app_id: Some("app.example.android"),
        domestic_app_id: None,
        visible_notification_opt_in: false,
        request_id: Some("ak:request:01904100-0000-7000-8000-000000000020"),
    }
}

fn prefs() -> PushPreferences {
    PushPreferences {
        enabled: true,
        ..Default::default()
    }
}

fn binding() -> crate::GatewayBinding {
    crate::GatewayBinding::new(
        crate::PushGatewayType::Standard,
        "https://push.example.com/_arkret/edge/push/notify",
    )
}

fn route_event(digest: arkret_wire::Hash, revoked: bool) -> arkret_wire::Event {
    use arkret_wire::{ActorId, DidUrl, EventId, ProducerEventProof, RealmId, ScopeRef};
    let device = config().device_id;
    let account = config().account_id.unwrap();
    let mut payload = serde_json::json!({"account_id":account,"device_id":device,"push_route":"gateway:test","expected_server_revision":u64::from(revoked).to_string(),"registration_intent_digest":digest});
    if revoked {
        payload["revoked"] = true.into();
    } else {
        payload["push_gateway_id"] = "ak:did_core:web:push.example.com".into();
        payload["encryption_key"] = "public-key".into();
        payload["capabilities"] = serde_json::json!(["blind_wakeup"]);
    }
    let realm_id = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [4; 32],
    ));
    let created_at = "2026-04-26T00:00:00.000Z".parse().unwrap();
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.device.push_route",
        ScopeRef::Realm { realm_id },
        ActorId::account(account),
        payload,
        created_at,
    )
    .unwrap();
    event.producer_proof = Some(ProducerEventProof {
        verification_method: DidUrl::new(format!("did:web:alice.example#{device}")).unwrap(),
        created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &digest,
        )),
    });
    event
}
fn register_request() -> ChimePushRegisterDeviceRequest {
    let mut request = build_register_device_request(&config(), &binding(), &prefs()).unwrap();
    request.event = Some(route_event(
        request.registration_intent_digest().unwrap(),
        false,
    ));
    request
}

fn unregister_request() -> ChimePushUnregisterDeviceRequest {
    let mut request = build_unregister_device_request(
        config().account_id.as_ref().unwrap(),
        config().device_id,
        "registration-test-00000001",
    )
    .unwrap();
    request.event = Some(route_event(
        request.registration_intent_digest().unwrap(),
        true,
    ));
    request
}

#[test]
fn push_request_binds_secrets_opt_in_and_installation_to_original_event() {
    let original = register_request().to_sdk_request().unwrap();
    let wire = serde_json::to_value(&original).unwrap();
    for key in ["device_id", "display_name"] {
        let mut legacy = wire.clone();
        legacy[key] = if key == "device_id" {
            serde_json::json!(config().device_id)
        } else {
            serde_json::json!("phone")
        };
        assert!(
            serde_json::from_value::<arkret_push::PushRegisterDeviceRequestBody>(legacy).is_err()
        );
    }
    let mut token = register_request();
    token.push_key = zeroize::Zeroizing::new("different-token".into());
    assert!(token.to_sdk_request().is_err());
    let mut visible = register_request();
    visible.visible_notification_opt_in = Some(true);
    assert!(visible.to_sdk_request().is_err());
    visible.visible_notification_opt_in = None;
    assert!(visible.to_sdk_request().is_err());
    visible.event = Some(route_event(
        visible.registration_intent_digest().unwrap(),
        false,
    ));
    let wire = serde_json::to_value(visible.to_sdk_request().unwrap()).unwrap();
    assert!(wire.get("visible_notification_opt_in").is_none());
    let mut revoke = unregister_request();
    revoke.push_registration_handle =
        arkret_push::PushRegistrationId::new("registration-test-00000002").unwrap();
    assert!(revoke.to_sdk_request().is_err());
}

/// Build a happy-path client with a dummy session grant pre-attached.
///
/// Mirrors production usage where every register/unregister call is
/// expected to carry a coland session grant. Tests that specifically
/// exercise the "missing grant" path use raw `ArkretPushClient::new`.
fn client(base_url: impl Into<String>) -> ArkretPushClient {
    ArkretPushClient::new(base_url).with_dpop_session("test-session-grant", |_, _| {
        Box::pin(async { Ok("proof.jwt".to_owned()) })
    })
}

#[tokio::test]
async fn retry_reuses_the_registration_body_with_fresh_proof() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let outcomes = (0..2)
        .map(|_| MockHttpOutcome {
            status: "200 OK",
            headers: vec![],
            body: &REGISTERED,
        })
        .collect();
    let (base_url, requests) = spawn_mock_server(outcomes);
    let count = AtomicUsize::new(0);
    let client = ArkretPushClient::new(base_url).with_dpop_session("grant", move |url, grant| {
        assert_eq!(
            url.path(),
            "/_arkret/edge/push/device-registrations/register"
        );
        assert_eq!(grant, "grant");
        Box::pin(std::future::ready(Ok(format!(
            "proof-{}",
            count.fetch_add(1, Ordering::SeqCst)
        ))))
    });
    let request = register_request();
    for _ in 0..2 {
        client.register_device_with_request(&request).await.unwrap();
    }
    let requests = requests.lock().unwrap();
    assert!(requests[0].contains("dpop: proof-0"));
    assert!(requests[1].contains("dpop: proof-1"));
    assert_eq!(
        requests[0].split_once("\r\n\r\n").unwrap().1,
        requests[1].split_once("\r\n\r\n").unwrap().1
    );
}

#[tokio::test]
async fn register_success_exposes_response_context_and_headers() {
    let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
        status: "200 OK",
        headers: vec![(
            ARKRET_REQUEST_ID_HEADER,
            "ak:request:01904100-0000-7000-8000-000000000021",
        )],
        body: &REGISTERED,
    }]);

    let request = register_request();
    let response = client(base_url)
        .register_device_with_request(&request)
        .await
        .unwrap();

    assert_eq!(
        response.body.push_registration_handle.as_str(),
        "registration-test-00000001"
    );
    assert_eq!(
        response.request_id.as_deref(),
        Some("ak:request:01904100-0000-7000-8000-000000000021")
    );

    let raw = requests.lock().unwrap().join("\n");
    assert!(raw.contains("POST /_arkret/edge/push/device-registrations/register HTTP/1.1"));
    assert!(raw.contains("authorization: DPoP test-session-grant"));
    assert!(raw.contains("dpop: proof.jwt"));
    assert!(!raw.contains("idempotency-key:"));
    assert!(!raw.contains("x-arkret-request-id:"));
    assert!(raw.contains(r#""request_id":"ak:request:01904100-0000-7000-8000-000000000020""#));
    assert!(raw.contains("user-agent: chime/"));

    // CHIME-01: the POSTed body is the canonical
    // `PushRegisterDeviceRequestBody` (`additionalProperties:false`), so it
    // MUST NOT carry any of the transport-only fields the local builder
    // tracks. Split off the headers so we only inspect the JSON body.
    let body = raw.rsplit("\r\n\r\n").next().expect("request has a body");
    assert!(
        body.contains("\"push_gateway_url\":\"https://push.example.com/_arkret/edge/push/notify\"")
    );
    for forbidden in [
        "\"device_id\"",
        "\"display_name\"",
        "\"idempotency_key\"",
        "\"operation\"",
        "\"account_id\"",
        "\"principal_id\"",
        "\"station_id\"",
        "\"proof\"",
    ] {
        assert!(
            serde_json::from_str::<serde_json::Value>(body)
                .unwrap()
                .get(forbidden.trim_matches('"'))
                .is_none(),
            "register wire body must not contain {forbidden}: {body}"
        );
    }
}

#[tokio::test]
async fn unregister_success() {
    let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
        status: "204 No Content",
        headers: vec![],
        body: "",
    }]);

    client(base_url)
        .unregister_device_with_request(&unregister_request())
        .await
        .unwrap();

    let request = requests.lock().unwrap().join("\n");
    assert!(request.contains("POST /_arkret/edge/push/device-registrations/unregister HTTP/1.1"));
    assert_eq!(request_header(&request, "Idempotency-Key"), None);
    let body = request.rsplit("\r\n\r\n").next().unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::to_value(unregister_request().to_sdk_request().unwrap()).unwrap()
    );
}

#[tokio::test]
async fn unregister_not_found_is_not_a_station_success() {
    let (base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
        status: "404 Not Found",
        headers: vec![(
            ARKRET_REQUEST_ID_HEADER,
            "ak:request:01904100-0000-7000-8000-000000000023",
        )],
        body: r#"{"type":"https://arkret.org/problems/not_found","recovery_class":"fail_terminal_no_retry","title":"Not found","status":404,"detail":"missing"}"#,
    }]);

    let error = client(base_url)
        .unregister_device_with_request(&unregister_request())
        .await
        .unwrap_err();

    assert_eq!(error.kind(), PushErrorKind::NotFound);
    assert_eq!(
        error.request_id(),
        Some("ak:request:01904100-0000-7000-8000-000000000023")
    );
}

#[tokio::test]
async fn classifies_json_error_responses() {
    let cases = [
        (
            "422 Unprocessable Content",
            "schema_violation",
            PushErrorKind::SchemaViolation,
        ),
        (
            "401 Unauthorized",
            "unauthenticated",
            PushErrorKind::Unauthenticated,
        ),
        (
            "403 Forbidden",
            "capability_denied",
            PushErrorKind::CapabilityDenied,
        ),
        (
            "409 Conflict",
            "duplicate_conflict",
            PushErrorKind::DuplicateConflict,
        ),
    ];

    for (status, code, expected) in cases {
        let status_number = &status[..3];
        let recovery = match code {
            "unauthenticated" => "reauthenticate_or_recover",
            _ => "fail_terminal_no_retry",
        };
        let body = format!(
            r#"{{"type":"https://arkret.org/problems/{code}","recovery_class":"{recovery}","title":"Test problem","status":{status_number},"detail":"x","instance":"ak:request:01904100-0000-7000-8000-000000000024"}}"#
        );
        let (base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
            status,
            headers: vec![],
            body: Box::leak(body.into_boxed_str()),
        }]);

        let err = client(base_url)
            .register_device_with_request(&register_request())
            .await
            .unwrap_err();

        assert_eq!(err.kind(), expected);
        assert_eq!(
            err.request_id(),
            Some("ak:request:01904100-0000-7000-8000-000000000024")
        );
    }
}

#[tokio::test]
async fn exposes_non_json_error_body_without_debug_leak() {
    let (base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
        status: "500 Internal Server Error",
        headers: vec![],
        body: "not json",
    }]);

    let err = client(base_url)
        .register_device_with_request(&register_request())
        .await
        .unwrap_err();

    assert_eq!(err.kind(), PushErrorKind::HttpStatus);
    assert!(format!("{err:?}").contains("body_len"));
    assert!(!format!("{err:?}").contains("not json"));
}

#[tokio::test]
async fn invalid_success_schema_is_invalid_response() {
    let (base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
        status: "200 OK",
        headers: vec![],
        body: r#"{"ok":"yes","push_registration_handle":42}"#,
    }]);

    let err = client(base_url)
        .register_device_with_request(&register_request())
        .await
        .unwrap_err();

    assert_eq!(err.kind(), PushErrorKind::ResponseInvalid);
}

#[tokio::test]
async fn register_no_content_is_not_a_station_typed_success() {
    let (station_base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
        status: "204 No Content",
        headers: vec![],
        body: "",
    }]);

    let error = client(station_base_url)
        .register_device_with_request(&register_request())
        .await
        .unwrap_err();

    assert_eq!(error.kind(), PushErrorKind::ResponseInvalid);
}

#[tokio::test]
async fn rejects_oversized_response_before_json_decode() {
    let body = "x".repeat(super::transport::MAX_RESPONSE_BODY_BYTES + 1);
    let (base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
        status: "200 OK",
        headers: vec![],
        body: Box::leak(body.into_boxed_str()),
    }]);

    let error = client(base_url)
        .register_device_with_request(&register_request())
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        PushRegistrationError::ResponseTooLarge { .. }
    ));
}

#[tokio::test]
async fn chunked_registration_accepts_limit_and_cancels_on_first_excess_byte() {
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    use super::transport::MAX_RESPONSE_BODY_BYTES as LIMIT;

    for overflow in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(socket.read_line(&mut headers).await.unwrap(), 0);
            }
            let length = request_header(&headers, "content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap();
            socket.read_exact(&mut vec![0; length]).await.unwrap();
            let mut socket = socket.into_inner();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            let mut block = vec![b' '; LIMIT / 64];
            let size = format!("{:x}\r\n", block.len());
            block[..REGISTERED.len()].copy_from_slice(REGISTERED.as_bytes());
            for _ in 0..LIMIT / block.len() {
                socket.write_all(size.as_bytes()).await.unwrap();
                socket.write_all(&block).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
                block[..REGISTERED.len()].fill(b' ');
            }
            if overflow {
                // Withhold the terminating chunk: the client must close first.
                socket.write_all(b"1\r\nx\r\n").await.unwrap();
                match socket.read(&mut [0]).await {
                    Ok(0) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                    result => panic!("expected cancellation, got {result:?}"),
                }
            } else {
                socket.write_all(b"0\r\n\r\n").await.unwrap();
            }
        };
        let client = client(origin);
        let request = register_request();
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let ((), result) = tokio::join!(server, client.register_device_with_request(&request));
            result
        })
        .await
        .expect("registration must finish without waiting for another chunk");
        if overflow {
            assert!(
                matches!(result, Err(PushRegistrationError::ResponseTooLarge {
                limit: LIMIT, actual, ..
            }) if actual == LIMIT + 1)
            );
        } else {
            assert_eq!(
                result.unwrap().body.push_registration_handle.as_str(),
                "registration-test-00000001"
            );
        }
    }
}

#[tokio::test]
async fn error_debug_redacts_problem_detail_and_extensions() {
    let (base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
        status: "403 Forbidden",
        headers: vec![],
        body: r#"{"type":"https://arkret.org/problems/capability_denied","recovery_class":"fail_terminal_no_retry","title":"Capability denied","status":403,"detail":"token fcm:very-secret-token proof super-secret-proof","instance":"ak:request:01904100-0000-7000-8000-000000000025","proof":"super-secret-proof","push_key":"fcm:very-secret-token"}"#,
    }]);

    let err = client(base_url)
        .register_device_with_request(&register_request())
        .await
        .unwrap_err();

    let debug = format!("{err:?}");
    assert_eq!(err.kind(), PushErrorKind::CapabilityDenied);
    assert!(matches!(
        &err,
        PushRegistrationError::HttpStatus {
            error: Some(envelope),
            ..
        } if !envelope.extensions.is_empty()
    ));
    assert!(!debug.contains("very-secret-token"));
    assert!(!debug.contains("super-secret-proof"));
    assert!(debug.contains("extensions_present"));
}

#[tokio::test]
async fn default_register_uses_dpop() {
    let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
        status: "200 OK",
        headers: vec![],
        body: &REGISTERED,
    }]);

    ArkretPushClient::new(base_url)
        .with_dpop_session("coauth-grant-secret", |_, _| {
            Box::pin(async { Ok("proof.jwt".to_owned()) })
        })
        .register_device_with_request(&register_request())
        .await
        .unwrap();

    let raw = requests.lock().unwrap().join("\n");
    assert!(raw.contains("authorization: DPoP coauth-grant-secret"));
}

#[tokio::test]
async fn default_unregister_rejects_without_session_grant() {
    let err = ArkretPushClient::new("https://principal.example")
        .unregister_device_with_request(&unregister_request())
        .await
        .unwrap_err();

    assert_eq!(err.kind(), PushErrorKind::MissingField);
}

#[tokio::test]
async fn register_without_session_is_rejected() {
    assert!(
        ArkretPushClient::new("https://station.example")
            .register_device_with_request(&register_request())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn does_not_retry_duplicate_conflict() {
    let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
        status: "409 Conflict",
        headers: vec![],
        body: r#"{"type":"https://arkret.org/problems/duplicate_conflict","recovery_class":"fail_terminal_no_retry","title":"Duplicate conflict","status":409,"detail":"different body"}"#,
    }]);

    let err = client(base_url)
        .register_device_with_request(&register_request())
        .await
        .unwrap_err();

    assert_eq!(err.kind(), PushErrorKind::DuplicateConflict);
    assert_eq!(requests.lock().unwrap().len(), 1);
}

/// formatting a [`ArkretPushClient`] through `{:?}` MUST
/// NOT leak the bearer token. We assert the redaction marker is
/// present and the secret is absent in both the option-empty and
/// option-present arms so a future refactor that drops the
/// `SecretString` wrapper trips this test.
#[test]
fn session_grant_is_redacted_in_debug_output() {
    let secret = "super-secret-session-bearer-do-not-log";

    let no_token = ArkretPushClient::new("https://principal.example");
    let no_token_debug = format!("{no_token:?}");
    assert!(no_token_debug.contains("session_grant: None"));
    assert!(!no_token_debug.contains(secret));

    let with_token = ArkretPushClient::new("https://principal.example")
        .with_dpop_session(secret, |_, _| {
            Box::pin(async { Ok("proof.jwt".to_owned()) })
        });
    let debug = format!("{with_token:?}");
    assert!(
        !debug.contains(secret),
        "bearer token leaked through Debug: {debug}"
    );
    assert!(
        debug.contains("<redacted>"),
        "Debug output is missing the redaction marker: {debug}"
    );
}

#[tokio::test]
async fn register_reports_transient_errors_without_retrying() {
    for (status, code, expected) in [
        (
            "429 Too Many Requests",
            "rate_limited",
            PushErrorKind::RateLimited,
        ),
        (
            "503 Service Unavailable",
            "temporarily_unavailable",
            PushErrorKind::TemporarilyUnavailable,
        ),
    ] {
        let body = match code {
            "rate_limited" => {
                r#"{"type":"https://arkret.org/problems/rate_limited","recovery_class":"retry_exact_backoff","title":"Rate limited","status":429,"detail":"slow"}"#
            }
            _ => {
                r#"{"type":"https://arkret.org/problems/temporarily_unavailable","recovery_class":"retry_exact_backoff","title":"Temporarily unavailable","status":503,"detail":"down"}"#
            }
        };
        let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
            status,
            headers: vec![(RETRY_AFTER_HEADER, "2")],
            body,
        }]);
        let error = client(base_url)
            .register_device_with_request(&register_request())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), expected);
        assert_eq!(
            error.retry_after_duration(),
            Some(std::time::Duration::from_secs(2))
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn transient_hint_preserves_body_floor_zero_and_terminal_errors() {
    use arkret_wire::problem_details::RetryHint::{FloorMs, MalformedOrOverflow};
    for (values, expected) in [
        (vec![], FloorMs(4500)),
        (vec!["0"], FloorMs(0)),
        (vec!["1", "2"], MalformedOrOverflow),
        (vec!["+2"], MalformedOrOverflow),
    ] {
        let (base_url, _) = spawn_mock_server(vec![MockHttpOutcome {
            status: "503 Service Unavailable",
            headers: values
                .into_iter()
                .map(|v| (RETRY_AFTER_HEADER, v))
                .collect(),
            body: r#"{"type":"https://arkret.org/problems/temporarily_unavailable","recovery_class":"retry_exact_backoff","title":"Unavailable","status":503,"detail":"down","retry_after_ms":4500}"#,
        }]);
        let error = client(base_url)
            .register_device_with_request(&register_request())
            .await
            .unwrap_err();
        assert_eq!(error.retry_hint(), expected);
    }
}

#[tokio::test]
async fn register_uses_only_body_intent() {
    let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
        status: "200 OK",
        headers: vec![],
        body: &REGISTERED,
    }]);
    let request = register_request();
    client(base_url)
        .register_device_with_request(&request)
        .await
        .unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(request_header(&requests[0], "Idempotency-Key"), None);
}

#[tokio::test]
async fn unregister_requires_204_with_no_entity_and_retains_response_context() {
    for (status, body, success) in [
        ("200 OK", "null", false),
        ("202 Accepted", "null", false),
        ("200 OK", "", false),
        ("204 No Content", "", true),
        ("204 No Content", "null", false),
    ] {
        let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
            status,
            headers: vec![
                (
                    ARKRET_REQUEST_ID_HEADER,
                    "ak:request:01904100-0000-7000-8000-000000000061",
                ),
                (RETRY_AFTER_HEADER, "2"),
            ],
            body,
        }]);
        let result = client(base_url)
            .unregister_device_with_request(&unregister_request())
            .await;
        if success {
            let response = result.unwrap();
            assert_eq!(
                response.request_id.as_deref(),
                Some("ak:request:01904100-0000-7000-8000-000000000061")
            );
            assert_eq!(response.retry_after.as_deref(), Some("2"));
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), PushErrorKind::ResponseInvalid);
            assert_eq!(
                error.request_id(),
                Some("ak:request:01904100-0000-7000-8000-000000000061")
            );
            assert_eq!(error.retry_after(), Some("2"));
        }
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn unregister_reports_transient_errors_without_retrying() {
    for (status, body, expected) in [
        (
            "429 Too Many Requests",
            r#"{"type":"https://arkret.org/problems/rate_limited","recovery_class":"retry_exact_backoff","title":"Rate limited","status":429,"detail":"slow"}"#,
            PushErrorKind::RateLimited,
        ),
        (
            "503 Service Unavailable",
            r#"{"type":"https://arkret.org/problems/temporarily_unavailable","recovery_class":"retry_exact_backoff","title":"Temporarily unavailable","status":503,"detail":"down"}"#,
            PushErrorKind::TemporarilyUnavailable,
        ),
    ] {
        let (base_url, requests) = spawn_mock_server(vec![MockHttpOutcome {
            status,
            headers: vec![
                (
                    ARKRET_REQUEST_ID_HEADER,
                    "ak:request:01904100-0000-7000-8000-000000000062",
                ),
                (RETRY_AFTER_HEADER, "2"),
            ],
            body,
        }]);
        let error = client(base_url)
            .unregister_device_with_request(&unregister_request())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            PushRegistrationError::HttpStatus { error: Some(_), .. }
        ));
        assert_eq!(error.kind(), expected);
        assert_eq!(
            error.request_id(),
            Some("ak:request:01904100-0000-7000-8000-000000000062")
        );
        assert_eq!(error.retry_after(), Some("2"));
        assert_eq!(requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn rejects_gateway_as_station_before_signing_and_bounds_stalled_signer() {
    use std::time::Duration;
    for base in [
        "https://gateway.example/_arkret/edge/push/notify",
        "https://station.example/proxy",
        "https://station.example/?a=b",
        "https://user@station.example",
        "http://station.example",
    ] {
        let client = ArkretPushClient::new(base)
            .with_dpop_session("test", |_, _| panic!("signed invalid target"));
        assert!(matches!(
            client
                .register_device_with_request(&register_request())
                .await,
            Err(PushRegistrationError::InvalidField {
                field: "station_base_url",
                ..
            })
        ));
    }
    let stalled = ArkretPushClient::new("https://station.example")
        .with_timeout(Duration::from_millis(25))
        .with_dpop_session("test", |_, _| Box::pin(std::future::pending()));
    let err = stalled
        .register_device_with_request(&register_request())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), PushErrorKind::NetworkTimeout);
}

#[tokio::test]
async fn hanging_stream_cannot_extend_the_signing_deadline() {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = socket.read(&mut [0; 8192]).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 503 Unavailable\r\nRetry-After: 7\r\nContent-Length: 2\r\n\r\nx")
            .await
            .unwrap();
        let _ = socket.read(&mut [0; 1]).await;
    };
    let client = client(base).with_timeout(Duration::from_millis(500));
    let body = register_request();
    let (_, result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, client.register_device_with_request(&body))
    })
    .await
    .unwrap();
    let err = result.unwrap_err();
    assert_eq!(err.kind(), PushErrorKind::TemporarilyUnavailable);
    assert_eq!(err.retry_after_duration(), Some(Duration::from_secs(7)));
}

#[tokio::test]
async fn unreadable_error_pages_preserve_status_and_backoff() {
    for (status, expected) in [
        (429, PushErrorKind::RateLimited),
        (503, PushErrorKind::TemporarilyUnavailable),
        (200, PushErrorKind::ResponseInvalid),
    ] {
        for (headers, body) in [
            ("Content-Length: 1", b"\xff".as_slice()),
            ("Content-Length: 1048577", b""),
            ("Content-Encoding: gzip", b"{}"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 8192]).unwrap();
                write!(stream,"HTTP/1.1 {status} Test\r\n{headers}\r\nX-Arkret-Request-Id: trace\r\nRetry-After: 30\r\nConnection: close\r\n\r\n").unwrap();
                let _ = stream.write_all(body);
            });
            let err = client(base)
                .register_device_with_request(&register_request())
                .await
                .unwrap_err();
            assert_eq!(err.kind(), expected);
            assert_eq!(err.request_id(), Some("trace"));
            assert_eq!(
                err.retry_after_duration(),
                Some(std::time::Duration::from_secs(30))
            );
        }
    }
}

#[tokio::test]
async fn signed_revision_mismatch_preserves_ambiguous_retry_headers() {
    let mut body: serde_json::Value = serde_json::from_str(&REGISTERED).unwrap();
    body["revision"] = "2".into();
    for body in [body.to_string(), "{}".into()] {
        let (base, _) = spawn_mock_server(vec![MockHttpOutcome {
            status: "200 OK",
            headers: vec![
                (ARKRET_REQUEST_ID_HEADER, "trace"),
                (RETRY_AFTER_HEADER, "10"),
                (RETRY_AFTER_HEADER, "2"),
            ],
            body: Box::leak(body.into_boxed_str()),
        }]);
        let err = client(base)
            .register_device_with_request(&register_request())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), PushErrorKind::ResponseInvalid);
        assert_eq!(err.request_id(), Some("trace"));
        assert_eq!(
            err.retry_hint(),
            arkret_wire::problem_details::RetryHint::MalformedOrOverflow
        );
        assert_eq!(err.retry_after(), None);
    }
}

#[tokio::test]
async fn redirects_are_never_followed() {
    for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        let location = format!("http://{}/unexpected", trap.local_addr().unwrap());
        let (base, _) = spawn_mock_server(vec![MockHttpOutcome {
            status,
            headers: vec![("Location", Box::leak(location.into_boxed_str()))],
            body: "",
        }]);
        let err = client(base)
            .with_timeout(std::time::Duration::from_secs(2))
            .register_device_with_request(&register_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            PushRegistrationError::HttpStatus {
                status: 307 | 308,
                ..
            }
        ));
        assert_eq!(
            trap.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
