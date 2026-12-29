# Security Policy

## Supported Versions

`chime` is in its v1 development phase: the crate is pre-release, and wire or
storage formats may change aggressively without a compatibility window.
Security fixes land on the current development line only.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security-sensitive bug reports.

Use one of the following private channels:

1. **GitHub Security Advisories** — preferred. Open a draft advisory at
   <https://github.com/arkret-org/chime/security/advisories/new>. We
   acknowledge new advisories within 5 working days.
2. **Direct contact** — if you cannot use GitHub Security Advisories,
   email the maintainers via the address listed under
   <https://github.com/arkret>.

When you report, please include:

- a description of the issue and its impact in the Arkret push surface
  (`register-device`, `unregister-device`, or local
  `PushRegistrationState` state);
- a minimal reproduction (test fixture, JSON payload, request strand);
- whether the issue is exploitable through the public crate API, requires
  a malicious server response, or requires local code change;
- any disclosure deadline you intend to honor.

## Privacy boundary issues

`chime` enforces a privacy boundary specific to push:

- `push_key` (FCM/APNs/WebPush tokens) MUST NOT appear in logs, debug
  output, or error messages.
- Only the account Station receives the device session grant and DPoP proof.
  The gateway URL is registration data. The host must never send account
  credentials to the gateway. Only an origin or its /_arkret root is accepted.
  The host must authenticate the Station origin. Path validation cannot identify its owner.
  Native requests bypass environment proxies. Neither transport follows redirects.
  For cross-origin Fetch, expose X-Arkret-Request-Id, Retry-After and Content-Encoding
  to the browser. The Station must never compress these responses.
- A visible notification requires explicit installation consent and an
  authorized delivery policy. A failed blind wakeup cannot grant that consent.

### Blind-wakeup metadata

The signed Station-to-gateway notify request has a different contract from
the provider payload. A blind provider payload may carry a pairwise
`push_target_id`, a wakeup kind, an approved hint and bounded counts.
The gateway strips route tokens, reason codes, audit envelopes, identities,
event metadata and content. The client obtains the security scope from
the durable Event's signed `scope_ref`.

If you believe you have found a way to bypass any of those rules, treat
it as a security report and use the private channels above.

## What is in scope

- The local `chime` package artifact (`http` feature included).
- Default `ArkretPushClient` HTTPS / TLS / retry / idempotency
  behaviour.
- The `PushRegistrationState` client-side validators.

## What is out of scope

- Vulnerabilities in upstream Arkret services (Sync Service, Principal
  Server, coland, floria, …) — please report those to the respective
  service maintainers.
- Vulnerabilities in third-party crates listed in `Cargo.toml`. Report
  those upstream; we will pull a fixed dependency once it is available.
- Misuse by callers that disable the privacy validators.

## Inbound push frame handling

The host checks provider provenance and removes the provider envelope.
Pass the decoded blind payload to `WakeupCoordinator::receive`. Its SDK
sanitizer checks the payload shape. No delivery can authorize a state
change or prove that an Event happened. Coalesce repeated wakes, synchronize
with the account Station and verify the resulting Events before displaying
sensitive content. Reject stale account or installation bindings.
