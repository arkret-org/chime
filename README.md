# chime

[![coverage](https://img.shields.io/badge/coverage-local%20tarpaulin-informational)](docs/production-checklist.md#local-verification)

> **Stability:** v1 development phase. The public API and persisted formats
> may change aggressively without backward compatibility. Canonical outcome
> and error wire types are consumed directly from `arkret-push`
> and `arkret-wire`.

Arkret push notification gateway types, preferences, and device registration helpers.

**chime** provides shared data types and request-building logic for Arkret clients that register push-capable devices with their own Station. A Gateway URL is registration data; the client never calls the Gateway directly.

## Realm vs Space

`chime` aligns push routes with the current Realm / Space vocabulary:

- **Realm:** security boundary — membership, capability, E2EE, and federation are governed at this level. Push permission and per-realm mute apply here.
- **Space:** navigation container — board, list, section, or calendar bucket. Lives inside a Realm and inherits its security context.

## Registration retries and local notification rules

Persist only the request ID, signed event and registration intent digest.
Reacquire the provider token and verify the digest before reusing a request ID.
Reuse one `ArkretPushClient` per Station session across gateway bindings. Unregister with the original `push_registration_handle`. Success returns HTTP
204 with no response body. Neither operation sends an idempotency header.

After decrypting a message, set `mentions_actor` from the verified content and
evaluate the local rules. During quiet hours only an exact match between the
winning rule ID and a configured exception permits display. A high priority
alone does not bypass the schedule.

## Ephemeral kinds

Ephemeral kinds (`ak.presence`, `ak.typing`, `ak.receipt.read`,
`ak.call.signal`) are confirmed not consumed by chime. See
[`CHANGELOG.md`](CHANGELOG.md) `[Unreleased]`; the normative source
remains `../arkret/spec/v1/`.

## Chinese docs

简体中文接入文档见 [`docs/zh/README.md`](docs/zh/README.md)，包括
[`docs/zh/integration-guide.md`](docs/zh/integration-guide.md)、
[`docs/zh/error-codes.md`](docs/zh/error-codes.md) 和
[`docs/zh/production-checklist.md`](docs/zh/production-checklist.md)。

## Gateway Support

| Gateway | Description |
| --- | --- |
| **Standard** | Arkret Push Gateway using platform adapters such as FCM, APNs, Web Push, or desktop notification bridges. |
| **Bugle** | Arkret Push Gateway with domestic Chinese Android OEM provider support through JPush, Huawei, Xiaomi, OPPO, vivo, HONOR, and HarmonyOS routes. |
| **Custom** | User-provided gateway URL for self-hosted or third-party gateways. |

Bugle host integrations still own provider SDK setup and token
acquisition. For app-id resolution, `GatewayBinding::resolve_app_id`
and `PushGatewayType::Bugle` prefer `domestic_app_id` for Android.

## Features

| Feature | Description |
| --- | --- |
| _(default)_ | Core types, JSON serialization helpers, and Arkret register/unregister request builders. No network dependencies. |
| `http` | Adds `ArkretPushClient`, a native reqwest and browser Fetch helper for calling the signed-in account's Station at `POST /_arkret/edge/push/device-registrations/register` and `POST /_arkret/edge/push/device-registrations/unregister`. |

> **Server-side `ak.edge.push.command.notify.v1` wire types are not part of
> this crate.** chime is a client SDK: it builds register/unregister
> requests and evaluates client-side push rules. Gateway implementations
> that need to validate outbound blind-wakeup payloads use the SDK's
> `arkret_push::blind_payload_sanitizer` directly.

## Wakeup routing

Blind wakeups carry opaque route tokens. The client fetches the durable Event
and uses its signed `scope_ref` to apply the host application's mute policy.
Muting suppresses local presentation while allowing delivery accounting.

## Quick Start

`chime` is not published to a registry; consumers depend on a sibling checkout
by path. Add to your `Cargo.toml`:

```toml
[dependencies]
chime = { path = "../chime" }
# or with the Arkret HTTP registration client:
# chime = { path = "../chime", features = ["http"] }
```

### Core types

```rust
use chime::{GatewayBinding, PushGatewayType, PushPreferences};

let prefs = PushPreferences {
    enabled: true,
    gateways: vec![
        GatewayBinding::new(
            PushGatewayType::Bugle,
            "https://push.palpo.im/_arkret/edge/push/notify",
        )
        .with_app_id("app.example.android.cn"),
    ],
    ..Default::default()
};

let binding = &prefs.gateways[0];
let app_id = binding.resolve_app_id(
    Some(chime::PushPlatform::Android),
    Some("app.example.android"),
    Some("app.example.android.cn"),
);
assert_eq!(app_id, Some("app.example.android.cn"));

// `PushPreferences` is plain `serde`; persist it with whatever encoder
// the host already uses.
let json = serde_json::to_string_pretty(&prefs).unwrap();
let loaded: PushPreferences = serde_json::from_str(&json).unwrap();
assert_eq!(loaded.gateways[0].gateway_type, PushGatewayType::Bugle);
```

### Build a Arkret registration body

```rust
use chime::{
    GatewayBinding, PushDeviceConfig, PushGatewayType, PushPreferences,
    build_register_device_request,
};

let config = PushDeviceConfig {
    account_id: Some(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    )),
    device_id: "ak:device:01904100-0000-7000-8000-000000000004",
    credential: chime::PlatformPushCredential { token: "fcm-or-apns-device-token", platform: Some(chime::PushPlatform::Android) },
    app_id: Some("app.example.android"),
    domestic_app_id: Some("app.example.android.cn"),
    request_id: Some("ak:request:01904100-0000-7000-8000-000000000001"),
    visible_notification_opt_in: false,
};

let binding = GatewayBinding::new(
    PushGatewayType::Standard,
    "https://push.example.com/_arkret/edge/push/notify",
);
let prefs = PushPreferences {
    enabled: true,
    ..Default::default()
};

let request = build_register_device_request(&config, &binding, &prefs).unwrap();
assert_eq!(
    request.device_id.as_str(),
    "ak:device:01904100-0000-7000-8000-000000000004"
);
```

### Register through HTTP

```rust,no_run
# #[cfg(feature = "http")]
# async fn doc_run() -> Result<(), chime::PushRegistrationError> {
# use chime::{GatewayBinding, PushDeviceConfig, PushGatewayType, PushPreferences};
# let config = PushDeviceConfig {
#     account_id: None,
#     device_id: "ak:device:01904100-0000-7000-8000-000000000004",
#     credential: chime::PlatformPushCredential { token: "fcm-or-apns-device-token", platform: None },
#     app_id: None,
#     domestic_app_id: None,
#     request_id: Some("ak:request:01904100-0000-7000-8000-000000000001"),
#     visible_notification_opt_in: false,
# };
# let binding = GatewayBinding::new(
#     PushGatewayType::Standard,
#     "https://push.example.com/_arkret/edge/push/notify",
# );
# let prefs = PushPreferences {
#     enabled: true,
#     ..Default::default()
# };
use chime::{ArkretPushClient, build_register_device_request};

// This is the signed-in account's Station, never `binding.push_gateway`.
let client = ArkretPushClient::new("https://station.example")
    .with_timeout(std::time::Duration::from_secs(10))
    .with_dpop_session("account-grant", |url, grant| Box::pin(async move {
        // Sign a fresh POST proof with the holder key for this exact URL and grant.
        # let _ = (url, grant);
        # Err(chime::PushRegistrationError::MissingField("dpop"))
    }));

let request = build_register_device_request(&config, &binding, &prefs)?;
let response = client
    .register_device_with_request(&request)
    .await?;
let _push_target_id = response.body.push_target_id;
# Ok(())
# }
```

Production notes:

- Authentication material is sent only to the account's Station through headers. It is never forwarded to `binding.push_gateway`; do not put secrets in that URL either.
- Each binding's `push_gateway` must be HTTPS unless `allow_insecure_loopback_push_gateway` is enabled for localhost development.
- WebPush registrations can set `webpush_endpoint_allowlist` to restrict accepted endpoint origins or host patterns before a browser endpoint is sent to the service.
- `push_key` is redacted in debug output and logs; callers should still store it as a secret.
- `ArkretPushClient` sends one request per call. Check `retry_hint()` before scheduling retries. A malformed hint stops automatic retries. Use `retry_after_duration()` to obtain a validated delay.

### Local registration state

`PushRegistrationState` stores non-secret local state: account ID, device id, platform/app id, gateway, token hash/preview, registration id, expiry, and last success timestamp. Build it from a successful register response with `build_registration_state()`.

Persistence is host-owned: store the state through an OS keychain, encrypted app storage, or another locally protected store. The state tracks a local `revision` and does not contain raw platform tokens.

## Configuration & Operations

`chime` is a library, not a service — it has no daemon, no config file
of its own, and no environment variables it reads. Operational concerns
live entirely in the host application that wires `ArkretPushClient`
into the signed-in account's Arkret Station.

### Build profile

| Knob | Value | Note |
| ---- | ----- | ---- |
| MSRV | `1.100` | Enforced by CI; bump only with a minor release. |
| TLS backend | `rustls-tls` (via reqwest) | No system OpenSSL dependency. |
| Tokio runtime | optional via `http` feature | Multi-thread or current-thread, host's choice. |
| Logging | `tracing` events on the `chime` target | No allocator on the hot path; subscribe at info-level for register/unregister breadcrumbs. |

### Production checklist

- **HTTPS only.** `validate_push_gateway_url` rejects non-HTTPS gateway
  URLs unless the host opts in by setting
  `PushPreferences::allow_insecure_loopback_push_gateway = true` for a
  loopback dev URL.
- **WebPush origins.** Set
  `PushPreferences::webpush_endpoint_allowlist` to the list of FCM /
  Apple / Mozilla origins or host patterns you accept; `*.push.services.mozilla.com`
  and `https://fcm.googleapis.com` are typical entries.
- **Auth in headers, not URLs.** Session tokens, bearer tokens, API
  keys, and HTTP message signatures must travel in headers. Putting
  them in a binding's `push_gateway` query string is rejected.
- **Device authentication.** Supply the account grant and a fresh POST proof
  signer via `with_dpop_session`. Both operations require DPoP.
- **Idempotency.** Persist the registration request ID before sending. Retry
  the original body with the same ID. To unregister, supply the installation
  ID from the corresponding registration response.
- **Retries.** The client does not retry (one attempt per call); hosts that need retries wrap calls in their own
  retry loop built on `arkret_retry::RetryPolicy`, honoring `Retry-After`
  via `PushRegistrationError::retry_hint()`. Treat malformed hints as terminal.
  A transient category alone does not authorize replay.
- **Token storage.** Persist `PushRegistrationState` in an OS
  keychain, encrypted app storage, or another locally protected store.
  Never log raw `push_key`; the crate redacts it in `Debug` impls and
  tracing fields, and you should mirror that in your own code.
- **Privacy gate.** Gateway-side payload validation is not chime's
  surface. Validate every outbound wakeup through the SDK's
  `arkret_push::blind_payload_sanitizer` before it leaves the
  gateway; treating every notification as a blind wakeup is the safest
  default.

### Observability

Each completed registration or revocation emits one `chime::push` event.
Aggregate by operation, outcome and failure kind. Measure duration with
`elapsed_ms`. Request identifiers, URLs, token data and provider messages
are excluded.

```text
INFO chime::push operation="register" outcome="success" elapsed_ms=84
WARN chime::push operation="unregister" outcome="failure" kind=NetworkTimeout elapsed_ms=5000
```

Run `cargo bench --locked --bench notification` for 18 combinations of rule
count, body length and keyword count. Each row reports the median of nine
batches after validation and warmup. The last keyword of the final rule
matches. Parsing and request construction are outside the timed region.

Subscribe with any `tracing-subscriber` layer; Sentry / OpenTelemetry
exporters work without further glue.

### Troubleshooting

| Symptom | Likely cause |
| ------- | ------------ |
| `MissingField("session_grant")` returned before any HTTP request | Attach the grant and proof signer with `with_dpop_session`. |
| `InvalidPushGatewayUrl { reason: "plain HTTP is only allowed for loopback development URLs" }` | HTTP push gateway URL in production. Allow loopback only if you're testing locally. |
| `WebPushEndpointNotAllowed` | The browser-issued endpoint origin is not in `webpush_endpoint_allowlist`. Add the origin or host pattern. |
| `Gone` (HTTP 410) | The push token was retired. Drop the local registration and let the device generate a new token before re-registering. |
| `Unauthenticated` after token refresh | Check the grant and holder key binding before retrying. |

## Protocol Mapping

The crate maps to the Arkret v1 push HTTP binding:

| Operation ID | HTTP Binding | Request builder |
| --- | --- | --- |
| `ak.edge.push.device_registration.command.register.v1` | `POST /_arkret/edge/push/device-registrations/register` | `build_register_device_request()` |
| `ak.edge.push.device_registration.command.unregister.v1` | `POST /_arkret/edge/push/device-registrations/unregister` | `build_unregister_device_request()` |
| `ak.edge.push.command.notify.v1` | `POST /_arkret/edge/push/notify` | Gateway/server-side operation, not a client registration call. |

Register/unregister builders keep the complete `AccountId {principal_id, station_id}` as local ownership metadata. It is never added to Station request bodies or headers. The registration body includes `request_id`. The response includes `push_target_id`, `push_registration_handle` and optionally `expires_at`. The unregister body carries the original `push_registration_handle` and signed revocation event.

Push notifications are derived wakeups, not canonical truth. For E2EE Realms, push gateways should receive only minimized metadata such as `push_target_id`, `wakeup_kind`, counts, priority/TTL/collapse hints, and optional body-free `push_hint`.

The SDK-owned notify wire model enforces that boundary on the gateway side. Entity facets and view-renderer output are routing or context hints only when the application has explicitly authorized that use; do not serialize facet-derived title, body, display name, or space name into provider payloads. The closed SDK model rejects unknown aliases and provider wrappers during deserialization.

## Architecture

```text
Arkret Client
        |
        v
   +---------+     PushPreferences { gateways: Vec<GatewayBinding> }
   |  chime  | --> GatewayBinding { gateway_type, push_gateway, app_id }
   +----+----+     build_register_device_request(config, binding, prefs)
        |          ArkretPushClient (optional)
        v
Account Station
        |
        v
Arkret Push Gateway
        |
        +-- FCM / APNs / Web Push / Desktop
        +-- Bugle domestic providers:
            +-- JPush
            +-- Huawei / HarmonyOS
            +-- Xiaomi
            +-- OPPO / OnePlus
            +-- vivo
            +-- HONOR
```

## License

Licensed under Apache 2.0. See [LICENSE](LICENSE).
