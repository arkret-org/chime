use std::fmt;
use std::time::Duration;

use arkret_models_integration::{PushRegisterDeviceResponseBody, PushUnregisterDeviceResponseBody};

use super::super::errors::PushRegistrationError;
use super::super::urls::redact_url;
use super::super::wire::{ChimePushRegisterDeviceRequest, ChimePushUnregisterDeviceRequest};
use super::super::{REGISTER_DEVICE_PATH, SDK_USER_AGENT, UNREGISTER_DEVICE_PATH};
use super::secret::SecretString;
use super::transport::{ArkretHttpResponse, default_http_client};

type ProofSigner =
    std::sync::Arc<dyn Fn(&url::Url, &str) -> Result<String, PushRegistrationError> + Send + Sync>;

#[derive(Clone)]
pub struct ArkretPushClient {
    pub(super) http: reqwest::Client,
    pub(super) station_base_url: String,
    pub(super) session_grant: Option<SecretString>,
    pub(super) proof_signer: Option<ProofSigner>,
    pub(super) timeout: Option<Duration>,
    pub(super) user_agent: String,
    pub(super) headers: Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>,
}

impl fmt::Debug for ArkretPushClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A.5 #2 — `SecretString::Debug` already prints `<redacted>`,
        // so handing the `Option<SecretString>` straight to
        // `debug_struct` cannot leak the token. The explicit cast to
        // `Option<&SecretString>` makes that contract grep-able.
        let grant: Option<&SecretString> = self.session_grant.as_ref();
        f.debug_struct("ArkretPushClient")
            .field("station_base_url", &redact_url(&self.station_base_url))
            .field("session_grant", &grant)
            .field("timeout", &self.timeout)
            .field("user_agent", &self.user_agent)
            .field("header_count", &self.headers.len())
            .finish()
    }
}

impl ArkretPushClient {
    /// Create a client for the signed-in account's own Station.
    ///
    /// A Push Gateway URL belongs only in the register/unregister request
    /// fields. Passing a Gateway URL here would forward user authentication
    /// material across the Station boundary and is outside the client API.
    pub fn new(station_base_url: impl Into<String>) -> Self {
        Self {
            http: default_http_client(),
            station_base_url: station_base_url.into(),
            session_grant: None,
            timeout: None,
            user_agent: SDK_USER_AGENT.to_owned(),
            headers: Vec::new(),
            proof_signer: None,
        }
    }

    /// The signer must issue a new proof for this POST URL and the supplied grant.
    pub fn with_dpop_session(
        mut self,
        grant: impl Into<String>,
        signer: impl Fn(&url::Url, &str) -> Result<String, PushRegistrationError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.session_grant = Some(SecretString::new(grant));
        self.proof_signer = Some(std::sync::Arc::new(signer));
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Transport metadata cannot override grant, proof or operation identity.
    pub fn with_header(
        mut self,
        name: impl AsRef<str>,
        value: impl AsRef<str>,
    ) -> Result<Self, PushRegistrationError> {
        let name_raw = name.as_ref();
        let header_name =
            reqwest::header::HeaderName::from_bytes(name_raw.as_bytes()).map_err(|_| {
                PushRegistrationError::InvalidHeader {
                    name: name_raw.to_owned(),
                }
            })?;
        if header_name == super::super::ARKRET_REQUEST_ID_HEADER
            || matches!(
                header_name.as_str(),
                "idempotency-key" | "authorization" | "dpop" | "x-arkret-session-grant"
            )
        {
            return Err(PushRegistrationError::InvalidHeader {
                name: name_raw.to_owned(),
            });
        }
        let header_value =
            reqwest::header::HeaderValue::from_str(value.as_ref()).map_err(|_| {
                PushRegistrationError::InvalidHeader {
                    name: name_raw.to_owned(),
                }
            })?;
        self.headers.push((header_name, header_value));
        Ok(self)
    }

    /// Post a pre-built [`ChimePushRegisterDeviceRequest`] through the
    /// configured client with a fresh DPoP proof. Use this when callers
    /// already constructed the wire body — typically because they
    /// built it in one place and post in
    /// another (inkson's register strand does this) — via
    /// `build_register_device_request`. Transport metadata comes from this
    /// object only; these operations are never retried automatically.
    pub async fn register_device_with_request(
        &self,
        body: &ChimePushRegisterDeviceRequest,
    ) -> Result<ArkretHttpResponse<PushRegisterDeviceResponseBody>, PushRegistrationError> {
        if self
            .session_grant
            .as_ref()
            .is_none_or(|grant| grant.expose().trim().is_empty())
        {
            return Err(PushRegistrationError::MissingField("session_grant"));
        }
        let sdk_body = body.to_sdk_request()?;
        let response: ArkretHttpResponse<
            arkret_models_integration::PushRegisterDeviceResponseBody,
        > = self.post_json(REGISTER_DEVICE_PATH, &sdk_body).await?;

        if response.body.accepted_event_id != sdk_body.event.event_id
            || Some(response.body.revision) != sdk_body.expected_response_revision().ok()
        {
            return Err(PushRegistrationError::InvalidField {
                field: "accepted_event_id",
                reason: "registration result does not identify the signed route and revision"
                    .into(),
            });
        }
        tracing::info!(
            platform = body.platform.as_deref().unwrap_or("unspecified"),
            operation_id =
                arkret_wire::ServiceOperationId::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_REGISTER_V1,
            request_id = response.request_id.as_deref(),
            "Arkret push device registered (prebuilt body)"
        );

        Ok(response)
    }

    /// Symmetric counterpart of
    /// [`register_device_with_request`](Self::register_device_with_request)
    /// for unregister strands.
    pub async fn unregister_device_with_request(
        &self,
        body: &ChimePushUnregisterDeviceRequest,
    ) -> Result<ArkretHttpResponse<PushUnregisterDeviceResponseBody>, PushRegistrationError> {
        if self
            .session_grant
            .as_ref()
            .is_none_or(|grant| grant.expose().trim().is_empty())
        {
            return Err(PushRegistrationError::MissingField("session_grant"));
        }
        let sdk_body = body.to_sdk_request()?;
        let response = self.post_json(UNREGISTER_DEVICE_PATH, &sdk_body).await?;

        Ok(response)
    }
}
