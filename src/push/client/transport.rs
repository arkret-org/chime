use arkret_push::{PushRegisterDeviceResponseBody, PushUnregisterDeviceResponseBody};
use arkret_wire::Problem;
use futures_util::StreamExt;
use serde::Serialize;

use super::super::errors::{PushRegistrationError, classify_http_error};
use super::super::urls::try_station_api_url;
use super::super::{ARKRET_REQUEST_ID_HEADER, RETRY_AFTER_HEADER};
use super::core::ArkretPushClient;

pub(super) const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

async fn read_response_body(response: reqwest::Response) -> Result<String, PushRegistrationError> {
    let length = response.content_length();
    if let Some(actual) = length
        && actual > MAX_RESPONSE_BODY_BYTES as u64
    {
        return Err(PushRegistrationError::ResponseTooLarge {
            limit: MAX_RESPONSE_BODY_BYTES,
            actual: usize::try_from(actual).unwrap_or(usize::MAX),
        });
    }
    let mut body = Vec::new();
    // Dropping the stream on overflow stops the native response or cancels
    // the Fetch reader. Never drain an over-limit response, even on errors.
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk?;
        let actual = body.len().saturating_add(chunk.len());
        if actual > MAX_RESPONSE_BODY_BYTES {
            return Err(PushRegistrationError::ResponseTooLarge {
                limit: MAX_RESPONSE_BODY_BYTES,
                actual,
            });
        }
        if actual > body.capacity() {
            let capacity = actual.next_power_of_two().min(MAX_RESPONSE_BODY_BYTES);
            body.reserve_exact(capacity - body.len());
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| PushRegistrationError::InvalidField {
        field: "response",
        reason: "expected UTF-8 JSON".into(),
    })
}

/// HTTP response body plus Arkret response metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArkretHttpResponse<T> {
    pub body: T,
    pub request_id: Option<String>,
    pub retry_after: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
fn native_http_builder() -> reqwest::ClientBuilder {
    // A proof is bound to this Station URL. Reject redirects instead of
    // forwarding the grant or proof to another destination.
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
}

#[cfg(not(target_arch = "wasm32"))]
impl ArkretPushClient {
    /// Trust only this PEM bundle for a Station with a private CA.
    pub fn with_station_ca_pem(mut self, pem: &[u8]) -> Result<Self, PushRegistrationError> {
        self.http = native_http_builder()
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(pem)?)
            .build()?;
        Ok(self)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn default_http_client() -> reqwest::Client {
    native_http_builder()
        .build()
        .expect("initialize non-redirecting push transport")
}

#[cfg(target_arch = "wasm32")]
pub(super) fn default_http_client() -> reqwest::Client {
    reqwest::Client::new()
}

// Each operation selects its SDK response type together with its HTTP contract.
pub(super) trait PushResponse: Sized {
    const STATUS: reqwest::StatusCode;
    fn decode(body: &str) -> Option<Self>;
}

impl PushResponse for PushRegisterDeviceResponseBody {
    const STATUS: reqwest::StatusCode = reqwest::StatusCode::OK;

    fn decode(body: &str) -> Option<Self> {
        serde_json::from_str(body).ok()
    }
}

impl PushResponse for PushUnregisterDeviceResponseBody {
    const STATUS: reqwest::StatusCode = reqwest::StatusCode::NO_CONTENT;

    fn decode(body: &str) -> Option<Self> {
        body.is_empty().then_some(Self)
    }
}

impl ArkretPushClient {
    pub(super) async fn post_json<T, R>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<ArkretHttpResponse<R>, PushRegistrationError>
    where
        T: Serialize + ?Sized,
        R: PushResponse,
    {
        let url = try_station_api_url(&self.station_base_url, path)?;
        let body_bytes = arkret_canonical::canonical_json_bytes(body).map_err(|error| {
            PushRegistrationError::InvalidField {
                field: "body",
                reason: format!("request body is not canonical-JSON encodable: {error}"),
            }
        })?;
        let token = self
            .session_grant
            .as_ref()
            .ok_or(PushRegistrationError::MissingField("session_grant"))?
            .expose();
        if token.trim().is_empty() {
            return Err(PushRegistrationError::MissingField("session_grant"));
        }
        let signer = self
            .proof_signer
            .as_ref()
            .ok_or(PushRegistrationError::MissingField("dpop"))?;
        let target =
            url::Url::parse(&url).map_err(|error| PushRegistrationError::InvalidField {
                field: "station_url",
                reason: error.to_string(),
            })?;
        let proof = signer(&target, token).await?;
        if proof.trim().is_empty() {
            return Err(PushRegistrationError::MissingField("dpop"));
        }
        let sensitive = |name: &str, value: &str| {
            let mut header = reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                PushRegistrationError::InvalidHeader {
                    name: name.to_owned(),
                }
            })?;
            header.set_sensitive(true);
            Ok::<_, PushRegistrationError>(header)
        };
        let mut request = self
            .http
            .post(target)
            .header(
                reqwest::header::AUTHORIZATION,
                sensitive("Authorization", &format!("DPoP {token}"))?,
            )
            .header("DPoP", sensitive("DPoP", &proof)?)
            .header(reqwest::header::USER_AGENT, self.user_agent.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes);

        if let Some(timeout) = self.timeout {
            request = request.timeout(timeout);
        }

        let response = request.send().await?;
        let status = response.status();
        let headers = response.headers().clone();
        let retry_after = header_value(&headers, RETRY_AFTER_HEADER);
        let request_id = header_value(&headers, ARKRET_REQUEST_ID_HEADER);
        let body = read_response_body(response).await?;

        if !status.is_success() {
            let error = serde_json::from_str::<Problem>(&body)
                .ok()
                .filter(|p| p.status == status.as_u16() && p.error_code().is_some())
                .map(Box::new);
            let retry_hint = arkret_wire::problem_details::RetryHint::from_http(
                status.as_u16(),
                headers
                    .get_all(RETRY_AFTER_HEADER)
                    .iter()
                    .map(|h| h.as_bytes()),
                error.as_deref(),
                arkret_canonical::Timestamp::now(),
            );
            let kind = classify_http_error(status.as_u16(), error.as_deref());
            return Err(PushRegistrationError::HttpStatus {
                status: status.as_u16(),
                kind,
                retry_hint,
                error,
                body,
                retry_after,
                request_id,
            });
        }

        let invalid_response = || PushRegistrationError::InvalidResponse {
            status: status.as_u16(),
            expected_status: R::STATUS.as_u16(),
            request_id: request_id.clone(),
            retry_after: retry_after.clone(),
        };
        let declares_body = headers
            .get(reqwest::header::CONTENT_LENGTH)
            .is_some_and(|length| {
                length
                    .to_str()
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    != Some(0)
            })
            || headers.contains_key(reqwest::header::TRANSFER_ENCODING);
        if status != R::STATUS || (status == reqwest::StatusCode::NO_CONTENT && declares_body) {
            return Err(invalid_response());
        }
        let decoded = R::decode(&body).ok_or_else(invalid_response)?;
        Ok(ArkretHttpResponse {
            body: decoded,
            request_id,
            retry_after,
        })
    }
}

pub(super) fn header_value(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}
