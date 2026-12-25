# inkson ↔ chime integration

This document maps the surface inkson needs from chime so the two crates
can be wired without re-deriving the contract every release. It is
deliberately implementation-focused: the goal is "what does inkson pass
into chime, and what does it get back".

## Push-token shape mapping

Pass the platform credential in the format required by the selected provider.
Use the configured application ID for gateway routing. For Web Push, pass the
HTTPS endpoint directly, with a `webpush:` or `unifiedpush:` prefix, or as
the `endpoint` of a browser subscription object. The same origin policy applies
to all three forms. The platform field
is one of `android`, `ios`, `desktop`, or `web`.

## Station boundary

inkson sends register/unregister only to the signed-in account's Station.
`GatewayBinding::push_gateway` is copied into the registration body so the
Station can perform the trusted handoff; it is never an HTTP destination for
the client, and no bearer or session grant is sent to it.

## chime APIs inkson calls

These are the only public chime entry points the inkson integration
needs. Anything else is implementation-detail and may move between
releases.

- `chime::build_register_device_request(&device_config, &binding, &prefs)`
  — assembles the canonical `RegisterDeviceRequest` from the
  inkson-side device descriptor, the gateway binding (account/route
  binding cached locally), and the user's notification preferences.
  Returns a request struct sent to the account Station through the chime HTTP
  client (or an equivalent Station-only transport).
- `chime::build_unregister_device_request(account_id, device_id, push_registration_handle)`
  takes the original installation ID. Sign the intent digest and attach the route
  event before submitting the request.
