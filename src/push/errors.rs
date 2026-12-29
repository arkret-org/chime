//! Push registration error types and HTTP status classification.

use std::fmt;
use std::time::Duration;

#[cfg(test)]
use arkret_canonical::Timestamp;
use arkret_wire::Problem;
use thiserror::Error;

use super::urls::{redact_url, redact_webpush_endpoint};

/// High-level category for push registration failures.
///
/// Stability: v1 development phase — variants may be renamed or removed
/// without a compatibility window. Matching against the enum should
/// include a wildcard arm (the enum is `#[non_exhaustive]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PushErrorKind {
    MissingField,
    InvalidPlatform,
    InvalidPushGatewayUrl,
    InvalidWebPushEndpoint,
    WebPushEndpointNotAllowed,
    ForbiddenPushGatewayQueryParam,
    InvalidHeader,
    Unauthenticated,
    CapabilityDenied,
    RateLimited,
    TemporarilyUnavailable,
    DuplicateConflict,
    NotFound,
    /// HTTP 410 Gone — the push token (or registration) has been retired and
    /// callers should drop it locally rather than retry.
    Gone,
    SchemaViolation,
    NetworkTimeout,
    Network,
    ResponseInvalid,
    HttpStatus,
}

impl PushErrorKind {
    /// Retry only while the original registration intent remains current.
    pub const fn is_transient(self) -> bool {
        matches!(
            self,
            Self::Network | Self::NetworkTimeout | Self::RateLimited | Self::TemporarilyUnavailable
        )
    }

    /// Map a Arkret `bridge/describe.failure_reason_codes` string to a stable kind.
    ///
    /// Returns `None` when the code is not part of the contract, so callers can
    /// decide between treating it as `HttpStatus` or surfacing the raw code.
    pub fn from_failure_reason_code(code: &str) -> Option<Self> {
        // Canonical wire codes sourced from the SDK constants so chime's
        // classification stays byte-aligned with what coland/floria emit.
        const CODE_MAP: &[(&str, PushErrorKind)] = &[
            (
                arkret_wire::ErrorCode::UNAUTHENTICATED,
                PushErrorKind::Unauthenticated,
            ),
            (
                arkret_wire::ErrorCode::AUTH_EXPIRED,
                PushErrorKind::Unauthenticated,
            ),
            (
                arkret_wire::ReasonCode::SOFT_LOGGED_OUT,
                PushErrorKind::Unauthenticated,
            ),
            (
                arkret_wire::ErrorCode::CAPABILITY_DENIED,
                PushErrorKind::CapabilityDenied,
            ),
            (
                arkret_wire::ErrorCode::RATE_LIMITED,
                PushErrorKind::RateLimited,
            ),
            (
                arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
                PushErrorKind::TemporarilyUnavailable,
            ),
            (
                arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
                PushErrorKind::DuplicateConflict,
            ),
            (arkret_wire::ErrorCode::NOT_FOUND, PushErrorKind::NotFound),
            (
                arkret_wire::ErrorCode::SCHEMA_VIOLATION,
                PushErrorKind::SchemaViolation,
            ),
            (
                arkret_wire::ReasonCode::JSON_INVALID,
                PushErrorKind::SchemaViolation,
            ),
            (
                arkret_wire::ReasonCode::QUERY_INVALID,
                PushErrorKind::SchemaViolation,
            ),
            (
                arkret_wire::ReasonCode::PARAM_MISSING,
                PushErrorKind::SchemaViolation,
            ),
            (
                arkret_wire::ReasonCode::PARAM_INVALID,
                PushErrorKind::SchemaViolation,
            ),
        ];
        if let Some(&(_, kind)) = CODE_MAP.iter().find(|(c, _)| *c == code) {
            return Some(kind);
        }
        None
    }
}

#[derive(Error)]
pub enum PushRegistrationError {
    #[error("missing required Arkret push field: {0}")]
    MissingField(&'static str),
    #[error("unsupported push platform: {0}")]
    InvalidPlatform(String),
    #[error("invalid push gateway URL: {reason}")]
    InvalidPushGatewayUrl { url: String, reason: String },
    #[error("invalid WebPush endpoint: {reason}")]
    InvalidWebPushEndpoint { endpoint: String, reason: String },
    #[error("WebPush endpoint origin is not allowed: {origin}")]
    WebPushEndpointNotAllowed { endpoint: String, origin: String },
    #[error("push gateway URL contains forbidden query parameter: {param}")]
    ForbiddenPushGatewayQueryParam { param: String },
    #[error("invalid HTTP header `{name}`")]
    InvalidHeader { name: String },
    #[error("invalid Arkret push field `{field}`: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("Arkret service response body is too large: {actual} bytes exceeds {limit} byte limit")]
    ResponseTooLarge {
        limit: usize,
        actual: usize,
        status: u16,
        request_id: Option<String>,
        retry_after: Option<String>,
        retry_hint: arkret_wire::problem_details::RetryHint,
    },
    #[error("Station request deadline exceeded")]
    Timeout,
    #[error("Station transport unavailable")]
    Transport,
    #[error("Arkret service returned HTTP {status}")]
    HttpStatus {
        status: u16,
        kind: PushErrorKind,
        error: Option<Box<Problem>>,
        body: String,
        retry_after: Option<String>,
        retry_hint: arkret_wire::problem_details::RetryHint,
        request_id: Option<String>,
    },
    #[error(
        "invalid response status, framing or body for HTTP {expected_status} operation (received {status})"
    )]
    InvalidResponse {
        status: u16,
        expected_status: u16,
        retry_hint: arkret_wire::problem_details::RetryHint,
        request_id: Option<String>,
        retry_after: Option<String>,
    },
    #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
    #[error(transparent)]
    Http(#[from] reqwest::Error),
}

impl fmt::Debug for PushRegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField(field) => f.debug_tuple("MissingField").field(field).finish(),
            Self::InvalidPlatform(platform) => {
                f.debug_tuple("InvalidPlatform").field(platform).finish()
            }
            Self::InvalidPushGatewayUrl { url, reason } => f
                .debug_struct("InvalidPushGatewayUrl")
                .field("url", &redact_url(url))
                .field("reason", reason)
                .finish(),
            Self::InvalidWebPushEndpoint { endpoint, reason } => f
                .debug_struct("InvalidWebPushEndpoint")
                .field("endpoint", &redact_webpush_endpoint(endpoint))
                .field("reason", reason)
                .finish(),
            Self::WebPushEndpointNotAllowed { endpoint, origin } => f
                .debug_struct("WebPushEndpointNotAllowed")
                .field("endpoint", &redact_webpush_endpoint(endpoint))
                .field("origin", origin)
                .finish(),
            Self::ForbiddenPushGatewayQueryParam { param } => f
                .debug_struct("ForbiddenPushGatewayQueryParam")
                .field("param", param)
                .finish(),
            Self::InvalidHeader { name } => {
                f.debug_struct("InvalidHeader").field("name", name).finish()
            }
            Self::InvalidField { field, reason } => f
                .debug_struct("InvalidField")
                .field("field", field)
                .field("reason", reason)
                .finish(),
            Self::Timeout => f.write_str("Timeout"),
            Self::Transport => f.write_str("Transport"),
            Self::ResponseTooLarge { limit, actual, .. } => f
                .debug_struct("ResponseTooLarge")
                .field("limit", limit)
                .field("actual", actual)
                .finish(),
            Self::HttpStatus {
                status,
                kind,
                error,
                body,
                retry_after,
                request_id,
                ..
            } => {
                let redacted_error = error.as_deref().map(RedactedProblem);
                f.debug_struct("HttpStatus")
                    .field("status", status)
                    .field("kind", kind)
                    .field("error", &redacted_error)
                    .field("body_len", &body.len())
                    .field("retry_after", retry_after)
                    .field("request_id", request_id)
                    .finish()
            }
            Self::InvalidResponse {
                status,
                expected_status,
                retry_hint: _,
                request_id,
                retry_after,
            } => f
                .debug_struct("InvalidResponse")
                .field("status", status)
                .field("expected_status", expected_status)
                .field("request_id", request_id)
                .field("retry_after", retry_after)
                .finish(),
            #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
            Self::Http(error) => f.debug_tuple("Http").field(error).finish(),
        }
    }
}

struct RedactedProblem<'a>(&'a Problem);

impl fmt::Debug for RedactedProblem<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Problem")
            .field("code", &self.0.code())
            .field("status", &self.0.status)
            .field("detail_present", &(!self.0.detail.is_empty()))
            .field("retry_after_ms", &self.0.retry_after_ms())
            .field("extensions_present", &(!self.0.extensions.is_empty()))
            .field("instance", &self.0.instance)
            .finish()
    }
}

impl PushRegistrationError {
    pub fn kind(&self) -> PushErrorKind {
        match self {
            Self::MissingField(_) => PushErrorKind::MissingField,
            Self::InvalidPlatform(_) => PushErrorKind::InvalidPlatform,
            Self::InvalidPushGatewayUrl { .. } => PushErrorKind::InvalidPushGatewayUrl,
            Self::InvalidWebPushEndpoint { .. } => PushErrorKind::InvalidWebPushEndpoint,
            Self::WebPushEndpointNotAllowed { .. } => PushErrorKind::WebPushEndpointNotAllowed,
            Self::ForbiddenPushGatewayQueryParam { .. } => {
                PushErrorKind::ForbiddenPushGatewayQueryParam
            }
            Self::InvalidHeader { .. } => PushErrorKind::InvalidHeader,
            Self::InvalidField { .. } => PushErrorKind::SchemaViolation,
            Self::ResponseTooLarge { .. } | Self::InvalidResponse { .. } => {
                PushErrorKind::ResponseInvalid
            }
            Self::HttpStatus { kind, .. } => *kind,
            Self::Timeout => PushErrorKind::NetworkTimeout,
            Self::Transport => PushErrorKind::Network,
            #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
            Self::Http(error) if error.is_timeout() => PushErrorKind::NetworkTimeout,
            #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
            Self::Http(_) => PushErrorKind::Network,
        }
    }

    pub fn retry_after(&self) -> Option<&str> {
        match self {
            Self::HttpStatus { retry_after, .. }
            | Self::ResponseTooLarge { retry_after, .. }
            | Self::InvalidResponse { retry_after, .. } => retry_after.as_deref(),
            _ => None,
        }
    }

    pub fn retry_hint(&self) -> arkret_wire::problem_details::RetryHint {
        use arkret_wire::problem_details::RetryHint;
        match self {
            Self::HttpStatus { retry_hint, .. }
            | Self::InvalidResponse { retry_hint, .. }
            | Self::ResponseTooLarge { retry_hint, .. } => *retry_hint,
            _ => RetryHint::Absent,
        }
    }

    pub fn retry_after_duration(&self) -> Option<Duration> {
        self.retry_hint().delay_ms().map(Duration::from_millis)
    }

    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::InvalidResponse { request_id, .. }
            | Self::ResponseTooLarge { request_id, .. } => request_id.as_deref(),
            Self::HttpStatus {
                request_id, error, ..
            } => request_id.as_deref().or_else(|| {
                error
                    .as_deref()
                    .and_then(|problem| problem.instance.as_deref())
            }),
            _ => None,
        }
    }
}

#[cfg(any(test, feature = "http"))]
pub(super) fn classify_http_error(status: u16, error: Option<&Problem>) -> PushErrorKind {
    if let Some(code) = error.map(|envelope| envelope.code())
        && let Some(kind) = PushErrorKind::from_failure_reason_code(code)
    {
        return kind;
    }

    match status {
        401 => PushErrorKind::Unauthenticated,
        403 => PushErrorKind::CapabilityDenied,
        404 => PushErrorKind::NotFound,
        409 => PushErrorKind::DuplicateConflict,
        410 => PushErrorKind::Gone,
        400 | 422 => PushErrorKind::SchemaViolation,
        429 => PushErrorKind::RateLimited,
        503 => PushErrorKind::TemporarilyUnavailable,
        _ => PushErrorKind::HttpStatus,
    }
}

#[cfg(test)]
fn parse_retry_after_with_clock(value: &str, now: impl FnOnce() -> Timestamp) -> Option<Duration> {
    let instant = if value.trim().bytes().all(|b| b.is_ascii_digit()) {
        Timestamp::from_second(0).ok()?
    } else {
        now()
    };
    arkret_wire::problem_details::RetryHint::parse_delay(value.as_bytes(), instant)
        .map(Duration::from_millis)
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn retry_after_date_uses_supplied_time_and_saturates_at_zero() {
        const DATE: &str = "Thu, 01 Jan 1970 00:00:02 GMT";
        let parse_at = |nanos| {
            parse_retry_after_with_clock(DATE, || Timestamp::from_nanosecond(nanos).unwrap())
        };
        assert_eq!(parse_at(-500_000_000), Some(Duration::from_millis(2500)));
        assert_eq!(parse_at(500_000_000), Some(Duration::from_millis(1500)));
        assert_eq!(parse_at(2_000_000_000), Some(Duration::ZERO));
        assert_eq!(parse_at(2_000_000_001), Some(Duration::ZERO));
        assert_eq!(
            parse_retry_after_with_clock(" 2 ", || panic!("delta needs no clock")),
            Some(Duration::from_secs(2))
        );
    }

    #[test]
    fn classifies_error_codes() {
        let envelope = Problem::from_code(
            arkret_wire::ErrorCode::CAPABILITY_DENIED.to_owned(),
            "denied",
        )
        .with_instance("ak:request:01904100-0000-7000-8000-000000000010");

        assert_eq!(
            classify_http_error(403, Some(&envelope)),
            PushErrorKind::CapabilityDenied
        );
    }

    #[test]
    fn maps_410_gone_status() {
        assert_eq!(classify_http_error(410, None), PushErrorKind::Gone);
    }

    #[test]
    fn from_failure_reason_code_covers_contract() {
        assert_eq!(
            PushErrorKind::from_failure_reason_code(arkret_wire::ErrorCode::RATE_LIMITED),
            Some(PushErrorKind::RateLimited)
        );
        assert_eq!(
            PushErrorKind::from_failure_reason_code("registration_gone"),
            None
        );
        assert_eq!(
            PushErrorKind::from_failure_reason_code("unknown_code"),
            None
        );
    }

    #[test]
    fn historical_replay_is_not_a_push_problem_code() {
        // A historical no-fanout acknowledgment uses a duplicate device status.
        // It must not shadow a real HTTP error with an invented problem code.
        assert_eq!(
            PushErrorKind::from_failure_reason_code("historical_only"),
            None
        );
        let envelope = Problem::from_code("historical_only".to_owned(), "diagnostic")
            .with_instance("ak:request:01904100-0000-7000-8000-000000000012");
        assert_eq!(
            classify_http_error(403, Some(&envelope)),
            PushErrorKind::CapabilityDenied
        );
        assert!(!classify_http_error(200, Some(&envelope)).is_transient());
    }
}
