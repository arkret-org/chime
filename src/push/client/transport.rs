use std::pin::pin;

use arkret_push::{PushRegisterDeviceResponseBody, PushUnregisterDeviceResponseBody};
use arkret_wire::Problem;
use arkret_wire::problem_details::RetryHint;
use futures_util::future::{Either, select};
use serde::Serialize;

use super::super::errors::{PushRegistrationError as Error, classify_http_error};
use super::super::urls::try_station_api_url;
#[cfg(not(target_arch = "wasm32"))]
use super::super::{ARKRET_REQUEST_ID_HEADER, RETRY_AFTER_HEADER};
use super::core::ArkretPushClient;

pub(super) const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArkretHttpResponse<T> {
    pub body: T,
    pub request_id: Option<String>,
    pub retry_after: Option<String>,
    pub retry_hint: RetryHint,
}

pub(super) struct Metadata {
    pub status: u16,
    pub request_id: Option<String>,
    pub retry: Vec<Vec<u8>>,
    pub encoded: bool,
    pub length: Option<u64>,
    pub declares_body: bool,
}

pub(super) enum BodyError {
    TooLarge(usize),
    Invalid,
}

pub(super) fn reserve_chunk(body: &mut Vec<u8>, size: usize) -> Result<(), BodyError> {
    let actual = body.len().saturating_add(size);
    if actual > MAX_RESPONSE_BODY_BYTES {
        return Err(BodyError::TooLarge(actual));
    }
    if actual > body.capacity() {
        let capacity = actual.next_power_of_two().min(MAX_RESPONSE_BODY_BYTES);
        body.reserve_exact(capacity - body.len());
    }
    Ok(())
}

impl Metadata {
    fn decode<R: PushResponse>(
        self,
        bytes: Result<Vec<u8>, BodyError>,
    ) -> Result<ArkretHttpResponse<R>, Error> {
        let Self {
            status,
            request_id,
            retry,
            ..
        } = self;
        let retry_after = match retry.as_slice() {
            [value] => std::str::from_utf8(value).ok().map(str::to_owned),
            _ => None,
        };
        let text = bytes
            .as_ref()
            .ok()
            .and_then(|b| std::str::from_utf8(b).ok());
        let success = (200..300).contains(&status);
        let error = text
            .filter(|_| !success)
            .and_then(|s| serde_json::from_str::<Problem>(s).ok())
            .filter(|p| p.status == status && p.error_code().is_some())
            .map(Box::new);
        let retry_hint = RetryHint::from_http(
            status,
            retry.iter().map(Vec::as_slice),
            error.as_deref(),
            arkret_canonical::Timestamp::now(),
        );
        if !success {
            return Err(Error::HttpStatus {
                status,
                kind: classify_http_error(status, error.as_deref()),
                error,
                body: bytes
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default(),
                retry_after,
                retry_hint,
                request_id,
            });
        }
        if let Err(BodyError::TooLarge(actual)) = bytes {
            return Err(Error::ResponseTooLarge {
                actual,
                limit: MAX_RESPONSE_BODY_BYTES,
                status,
                request_id,
                retry_after,
                retry_hint,
            });
        }
        match text
            .filter(|_| status == R::STATUS && !(status == 204 && self.declares_body))
            .and_then(R::decode)
        {
            Some(body) => Ok(ArkretHttpResponse {
                body,
                request_id,
                retry_after,
                retry_hint,
            }),
            None => Err(Error::InvalidResponse {
                status,
                expected_status: R::STATUS,
                request_id,
                retry_after,
                retry_hint,
            }),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn native_http_builder() -> reqwest::ClientBuilder {
    // A proof is bound to this Station URL. Reject redirects instead of
    // forwarding the grant or proof to another destination.
    reqwest::Client::builder()
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
}

#[cfg(not(target_arch = "wasm32"))]
impl ArkretPushClient {
    /// Trust only this PEM bundle for a Station with a private CA.
    pub fn with_station_ca_pem(mut self, pem: &[u8]) -> Result<Self, Error> {
        self.http = Some(
            native_http_builder()
                .tls_certs_only(reqwest::Certificate::from_pem_bundle(pem)?)
                .build()?,
        );
        Ok(self)
    }
}

// Each operation selects its SDK response type together with its HTTP contract.
pub(super) trait PushResponse: Sized {
    const STATUS: u16;
    fn decode(body: &str) -> Option<Self>;
}

impl PushResponse for PushRegisterDeviceResponseBody {
    const STATUS: u16 = 200;

    fn decode(body: &str) -> Option<Self> {
        serde_json::from_str(body).ok()
    }
}

impl PushResponse for PushUnregisterDeviceResponseBody {
    const STATUS: u16 = 204;

    fn decode(body: &str) -> Option<Self> {
        body.is_empty().then_some(Self)
    }
}

impl ArkretPushClient {
    pub(super) async fn post_json<T, R>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<ArkretHttpResponse<R>, Error>
    where
        T: Serialize + ?Sized,
        R: PushResponse,
    {
        let target = try_station_api_url(&self.station_base_url, path)?;
        let token = self
            .session_grant
            .as_ref()
            .map(|g| g.expose())
            .filter(|t| !t.trim().is_empty())
            .ok_or(Error::MissingField("session_grant"))?;
        let signer = self
            .proof_signer
            .as_ref()
            .ok_or(Error::MissingField("dpop"))?;
        #[cfg(not(target_arch = "wasm32"))]
        let deadline = tokio::time::sleep(self.timeout);
        #[cfg(target_arch = "wasm32")]
        let deadline = gloo_timers::future::TimeoutFuture::new(
            self.timeout.as_millis().min(i32::MAX as u128) as u32,
        );
        let deadline = pin!(deadline);
        let send = async {
            let proof = zeroize::Zeroizing::new(signer(&target, token).await?);
            if proof.trim().is_empty() {
                return Err(Error::MissingField("dpop"));
            }
            let bytes =
                arkret_canonical::canonical_json_bytes(body).map_err(|_| Error::InvalidField {
                    field: "body",
                    reason: "request is not canonical JSON".into(),
                })?;
            self.send(target, token, &proof, bytes).await
        };
        // Reuse the same timer across signing, response headers and body.
        let ((meta, response), deadline) = match select(deadline, pin!(send)).await {
            Either::Left(_) => return Err(Error::Timeout),
            Either::Right((result, deadline)) => (result?, deadline),
        };
        let bytes = if meta.encoded {
            Err(BodyError::Invalid)
        } else if let Some(n) = meta.length.filter(|n| *n > MAX_RESPONSE_BODY_BYTES as u64) {
            Err(BodyError::TooLarge(
                usize::try_from(n).unwrap_or(usize::MAX),
            ))
        } else {
            match select(deadline, pin!(read_response_body(response))).await {
                Either::Left(_) if (200..300).contains(&meta.status) => return Err(Error::Timeout),
                Either::Left(_) => Err(BodyError::Invalid),
                Either::Right((result, _)) => result,
            }
        };
        meta.decode(bytes)
    }
}

#[cfg(target_arch = "wasm32")]
use super::fetch::read_response_body;

#[cfg(not(target_arch = "wasm32"))]
async fn read_response_body(response: reqwest::Response) -> Result<Vec<u8>, BodyError> {
    use futures_util::StreamExt;
    let mut body = Vec::new();
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| BodyError::Invalid)?;
        reserve_chunk(&mut body, chunk.len())?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(not(target_arch = "wasm32"))]
impl ArkretPushClient {
    async fn send(
        &self,
        target: url::Url,
        token: &str,
        proof: &str,
        bytes: Vec<u8>,
    ) -> Result<(Metadata, reqwest::Response), Error> {
        use reqwest::header::*;
        let sensitive = |name: &str, value: &str| {
            let mut header = HeaderValue::from_str(value).map_err(|_| Error::InvalidHeader {
                name: name.to_owned(),
            })?;
            header.set_sensitive(true);
            Ok::<_, Error>(header)
        };
        let response = self
            .http
            .as_ref()
            .ok_or(Error::Transport)?
            .post(target)
            .header(
                AUTHORIZATION,
                sensitive("Authorization", &format!("DPoP {token}"))?,
            )
            .header("DPoP", sensitive("DPoP", proof)?)
            .header(USER_AGENT, &self.user_agent)
            .header(CONTENT_TYPE, "application/json")
            .body(bytes)
            .send()
            .await?;
        let headers = response.headers();
        let length = response.content_length();
        let meta = Metadata {
            status: response.status().as_u16(),
            request_id: headers
                .get(ARKRET_REQUEST_ID_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            retry: headers
                .get_all(RETRY_AFTER_HEADER)
                .iter()
                .map(|v| v.as_bytes().to_vec())
                .collect(),
            encoded: headers.contains_key(CONTENT_ENCODING),
            length,
            declares_body: headers
                .get(CONTENT_LENGTH)
                .is_some_and(|v| v.as_bytes() != b"0")
                || headers.contains_key(TRANSFER_ENCODING),
        };
        Ok((meta, response))
    }
}
