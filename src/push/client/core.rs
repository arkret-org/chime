use std::fmt;
use std::time::Duration;

use arkret_push::{PushRegisterDeviceResponseBody, PushUnregisterDeviceResponseBody};

use super::super::errors::PushRegistrationError;
use super::super::urls::redact_url;
use super::super::wire::{ChimePushRegisterDeviceRequest, ChimePushUnregisterDeviceRequest};
use super::super::{REGISTER_DEVICE_PATH, SDK_USER_AGENT, UNREGISTER_DEVICE_PATH};
use super::secret::SecretString;
use super::transport::ArkretHttpResponse;

type ProofResult = Result<String, PushRegistrationError>;
#[cfg(target_arch = "wasm32")]
type ProofFuture<'a> = std::pin::Pin<Box<dyn Future<Output = ProofResult> + 'a>>;
#[cfg(not(target_arch = "wasm32"))]
type ProofFuture<'a> = std::pin::Pin<Box<dyn Future<Output = ProofResult> + Send + 'a>>;

#[cfg(target_arch = "wasm32")]
type ProofSigner = std::rc::Rc<dyn for<'a> Fn(&'a url::Url, &'a str) -> ProofFuture<'a>>;
#[cfg(not(target_arch = "wasm32"))]
type ProofSigner =
    std::sync::Arc<dyn for<'a> Fn(&'a url::Url, &'a str) -> ProofFuture<'a> + Send + Sync>;

#[derive(Clone)]
pub struct ArkretPushClient {
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) http: Option<reqwest::Client>,
    pub(super) station_base_url: String,
    pub(super) session_grant: Option<SecretString>,
    pub(super) proof_signer: Option<ProofSigner>,
    pub(super) timeout: Duration,
    pub(super) user_agent: String,
}

impl fmt::Debug for ArkretPushClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `SecretString::Debug` already prints `<redacted>`,
        // so handing the `Option<SecretString>` straight to
        // `debug_struct` cannot leak the token. The explicit cast to
        // `Option<&SecretString>` makes that contract grep-able.
        let grant: Option<&SecretString> = self.session_grant.as_ref();
        f.debug_struct("ArkretPushClient")
            .field("station_base_url", &redact_url(&self.station_base_url))
            .field("session_grant", &grant)
            .field("timeout", &self.timeout)
            .field("user_agent", &self.user_agent)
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
            #[cfg(not(target_arch = "wasm32"))]
            http: super::transport::native_http_builder().build().ok(),
            station_base_url: station_base_url.into(),
            session_grant: None,
            timeout: Duration::from_secs(15),
            user_agent: SDK_USER_AGENT.to_owned(),
            proof_signer: None,
        }
    }

    /// The signer must issue a new proof for this POST URL and the supplied grant.
    pub fn with_dpop_session(
        mut self,
        grant: impl Into<String>,
        #[cfg(target_arch = "wasm32")] signer: impl for<'a> Fn(&'a url::Url, &'a str) -> ProofFuture<'a>
        + 'static,
        #[cfg(not(target_arch = "wasm32"))] signer: impl for<'a> Fn(
            &'a url::Url,
            &'a str,
        ) -> ProofFuture<'a>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.session_grant = Some(SecretString::new(grant));
        #[cfg(target_arch = "wasm32")]
        let signer = std::rc::Rc::new(signer);
        #[cfg(not(target_arch = "wasm32"))]
        let signer = std::sync::Arc::new(signer);
        self.proof_signer = Some(signer);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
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
        let start = web_time::Instant::now();
        let result = async {
            if self
                .session_grant
                .as_ref()
                .is_none_or(|grant| grant.expose().trim().is_empty())
            {
                return Err(PushRegistrationError::MissingField("session_grant"));
            }
            let sdk_body = body.to_sdk_request()?;
            let response: ArkretHttpResponse<arkret_push::PushRegisterDeviceResponseBody> =
                self.post_json(REGISTER_DEVICE_PATH, &sdk_body).await?;

            if response.body.accepted_event_id != sdk_body.event.event_id
                || Some(response.body.revision) != sdk_body.expected_response_revision().ok()
            {
                return Err(PushRegistrationError::InvalidResponse {
                    status: 200,
                    expected_status: 200,
                    request_id: response.request_id,
                    retry_after: response.retry_after,
                    retry_hint: response.retry_hint,
                });
            }
            Ok(response)
        }
        .await;
        record_outcome("register", start, &result);
        result
    }

    /// Symmetric counterpart of
    /// [`register_device_with_request`](Self::register_device_with_request)
    /// for unregister strands.
    pub async fn unregister_device_with_request(
        &self,
        body: &ChimePushUnregisterDeviceRequest,
    ) -> Result<ArkretHttpResponse<PushUnregisterDeviceResponseBody>, PushRegistrationError> {
        let start = web_time::Instant::now();
        let result = async {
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
        .await;
        record_outcome("unregister", start, &result);
        result
    }
}

/// Only bounded labels and elapsed time. Never record provider values, response
/// text, station URLs, request IDs or the request/response bodies.
fn record_outcome<T>(
    operation: &'static str,
    start: web_time::Instant,
    result: &Result<T, PushRegistrationError>,
) {
    let elapsed_ms = start.elapsed().as_millis() as u64;
    match result {
        Ok(_) => tracing::info!(target: "chime::push", operation, elapsed_ms, outcome = "success"),
        Err(error) => {
            tracing::warn!(target: "chime::push", operation, elapsed_ms, outcome = "failure", kind = ?error.kind())
        }
    }
}
