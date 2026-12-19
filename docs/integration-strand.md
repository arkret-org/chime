# Push registration and delivery

1. Inkson obtains the provider credential and prepares a registration with
   [Chime](inkson-integration.md). It persists the request ID and signed route
   event before sending the operation to its account Station.
2. Coland authenticates the session and DPoP proof, commits the route revision,
   then hands the installation to the selected gateway. A retry uses the same
   intent and a new DPoP proof.
3. Floria resolves the registered route when it receives a signed notify request.
   The provider receives a minimized wakeup. The client synchronizes with
   the Station before displaying authenticated content.
4. To revoke, Inkson supplies the original installation ID and signs the route
   change. The Station completes the revocation and returns HTTP 204. Keep
   pending state on failure so the same installation can be retried.
