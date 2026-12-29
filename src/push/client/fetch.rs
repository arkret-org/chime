//! Browser and worker transport. Keep cancellation armed through the last chunk.
use wasm_bindgen_futures::JsFuture;
use web_sys::js_sys::{self, Reflect, Uint8Array};
use web_sys::wasm_bindgen::{JsCast, JsValue};
use web_sys::{
    AbortController, Headers, ReadableStreamDefaultReader, Request, RequestCredentials,
    RequestInit, RequestRedirect, Response, Window, WorkerGlobalScope,
};

use super::super::{ARKRET_REQUEST_ID_HEADER, PushRegistrationError as Error, RETRY_AFTER_HEADER};
use super::ArkretPushClient;
use super::transport::{BodyError, Metadata, reserve_chunk};

struct Abort(AbortController);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct FetchResponse {
    response: Response,
    _abort: Abort,
}

fn unavailable(_: JsValue) -> Error {
    Error::Transport
}

impl ArkretPushClient {
    pub(super) async fn send(
        &self,
        target: url::Url,
        token: &str,
        proof: &str,
        bytes: Vec<u8>,
    ) -> Result<(Metadata, FetchResponse), Error> {
        let abort = Abort(AbortController::new().map_err(unavailable)?);
        let headers = Headers::new().map_err(unavailable)?;
        for (name, value) in [
            ("Authorization", format!("DPoP {token}").as_str()),
            ("DPoP", proof),
            ("Content-Type", "application/json"),
        ] {
            headers
                .set(name, value)
                .map_err(|_| Error::InvalidHeader { name: name.into() })?;
        }
        let init = RequestInit::new();
        init.set_method("POST");
        init.set_credentials(RequestCredentials::Omit);
        init.set_redirect(RequestRedirect::Error);
        init.set_signal(Some(&abort.0.signal()));
        init.set_headers_headers(&headers);
        let bytes = zeroize::Zeroizing::new(bytes);
        init.set_body_opt_u8_array(Some(&Uint8Array::from(bytes.as_slice())));
        let request =
            Request::new_with_str_and_init(target.as_str(), &init).map_err(unavailable)?;
        let global = js_sys::global();
        let promise = if let Some(window) = global.dyn_ref::<Window>() {
            window.fetch_with_request(&request)
        } else if let Some(worker) = global.dyn_ref::<WorkerGlobalScope>() {
            worker.fetch_with_request(&request)
        } else {
            return Err(Error::Transport);
        };
        let response = JsFuture::from(promise)
            .await
            .map_err(unavailable)?
            .dyn_into::<Response>()
            .map_err(unavailable)?;
        let headers = response.headers();
        let length = headers.get("Content-Length").map_err(unavailable)?;
        let meta = Metadata {
            status: response.status(),
            request_id: headers.get(ARKRET_REQUEST_ID_HEADER).map_err(unavailable)?,
            retry: headers
                .get(RETRY_AFTER_HEADER)
                .map_err(unavailable)?
                .into_iter()
                .map(String::into_bytes)
                .collect(),
            encoded: headers.has("Content-Encoding").map_err(unavailable)?,
            declares_body: length.as_deref().is_some_and(|s| s != "0")
                || headers.has("Transfer-Encoding").map_err(unavailable)?,
            length: length.and_then(|s| s.parse().ok()),
        };
        Ok((
            meta,
            FetchResponse {
                response,
                _abort: abort,
            },
        ))
    }
}

pub(super) async fn read_response_body(fetch: FetchResponse) -> Result<Vec<u8>, BodyError> {
    let mut body = Vec::new();
    let Some(stream) = fetch.response.body() else {
        return Ok(body);
    };
    let reader = stream
        .get_reader()
        .dyn_into::<ReadableStreamDefaultReader>()
        .map_err(|_| BodyError::Invalid)?;
    loop {
        let chunk = JsFuture::from(reader.read())
            .await
            .map_err(|_| BodyError::Invalid)?;
        let get = |name: &str| Reflect::get(&chunk, &name.into()).map_err(|_| BodyError::Invalid);
        if get("done")?.as_bool().ok_or(BodyError::Invalid)? {
            return Ok(body);
        }
        let value = get("value")?
            .dyn_into::<Uint8Array>()
            .map_err(|_| BodyError::Invalid)?;
        let size = value.length() as usize;
        if let Err(error) = reserve_chunk(&mut body, size) {
            drop(reader.cancel());
            return Err(error);
        }
        let start = body.len();
        body.resize(start + size, 0);
        value.copy_to(&mut body[start..]);
    }
}
