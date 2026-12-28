//! Who may reach the admin API and the UI (#343).
//!
//! Two checks run in front of every route except the callback endpoints,
//! which carry their own signature:
//!
//! 1. **Cross-origin requests that change something are refused.** A browser
//!    labels each request with `Sec-Fetch-Site`, and older ones with
//!    `Origin`. A page on another site can still *send* a `POST` to an admin
//!    server the operator can reach, so the server has to refuse it. Clients
//!    that aren't browsers send neither header and pass.
//! 2. **An optional shared token.** With [`AdminAccess::with_token`], every
//!    request must carry it, as `Authorization: Bearer <token>` or as the
//!    password of HTTP Basic credentials. A browser asks for Basic
//!    credentials by itself, so the UI needs no sign-in page.
//!
//! Each request that changes something is also logged under the
//! `awa_ui::audit` target.

use std::fmt;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use serde_json::json;

use crate::state::AppState;

/// Access rules for the admin API and the UI.
///
/// The default has no token, which suits a loopback bind or a server behind
/// an authenticating proxy. Cross-origin protection is always on.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct AdminAccess {
    token: Option<blake3::Hash>,
    unauthenticated_public_bind: bool,
}

impl fmt::Debug for AdminAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminAccess")
            .field("token", &self.token.map(|_| "<set>"))
            .field(
                "unauthenticated_public_bind",
                &self.unauthenticated_public_bind,
            )
            .finish()
    }
}

/// The token given to [`AdminAccess::with_token`] was empty.
#[derive(Debug, thiserror::Error)]
#[error("the admin token must not be empty")]
pub struct EmptyAdminToken;

impl AdminAccess {
    /// Require `token` on every request except callbacks.
    ///
    /// Only a hash of the token is kept.
    pub fn with_token(mut self, token: &str) -> Result<Self, EmptyAdminToken> {
        if token.is_empty() {
            return Err(EmptyAdminToken);
        }
        self.token = Some(blake3::hash(token.as_bytes()));
        Ok(self)
    }

    /// Record that the server is read-only because it listens on a public
    /// address with no token. `/api/capabilities` reports it, so the UI can
    /// say why admin actions are off. This doesn't make the server
    /// read-only: pass [`crate::state::ReadOnlyMode::ReadOnly`] as well.
    pub fn read_only_for_unauthenticated_public_bind(mut self) -> Self {
        self.unauthenticated_public_bind = true;
        self
    }

    /// Whether a token is required.
    pub fn requires_token(&self) -> bool {
        self.token.is_some()
    }

    pub(crate) fn read_only_reason(&self) -> Option<&'static str> {
        self.unauthenticated_public_bind
            .then_some("unauthenticated_public_bind")
    }

    /// Checks the request's credentials. `Ok` carries the Basic user name,
    /// if the client gave one, for the audit log.
    fn authenticate(&self, headers: &HeaderMap) -> Result<Option<String>, ()> {
        let Some(expected) = self.token else {
            return Ok(None);
        };
        let value = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(())?;
        let (scheme, rest) = value.split_once(' ').ok_or(())?;
        let rest = rest.trim_start();
        let (user, token) = if scheme.eq_ignore_ascii_case("bearer") {
            (None, rest.to_owned())
        } else if scheme.eq_ignore_ascii_case("basic") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(rest)
                .map_err(|_| ())?;
            let decoded = String::from_utf8(decoded).map_err(|_| ())?;
            let (user, password) = decoded.split_once(':').ok_or(())?;
            let user = (!user.is_empty()).then(|| user.to_owned());
            (user, password.to_owned())
        } else {
            return Err(());
        };
        // `blake3::Hash` compares in constant time, and hashing first hides
        // the token's length.
        if blake3::hash(token.as_bytes()) == expected {
            Ok(user)
        } else {
            Err(())
        }
    }
}

fn is_callback(path: &str) -> bool {
    path.starts_with("/api/callbacks/")
}

fn changes_state(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Whether a browser sent this request from another origin.
///
/// `Sec-Fetch-Site` decides when it is present. Otherwise `Origin` is
/// compared with `Host`. A request with neither didn't come from a browser
/// that could be tricked into sending it.
fn is_cross_origin(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        // `none` is a request the user started, such as a typed address.
        return !matches!(site.as_bytes(), b"same-origin" | b"none");
    }
    let Some(origin) = headers.get(header::ORIGIN) else {
        return false;
    };
    let Some(origin) = origin.to_str().ok() else {
        return true;
    };
    // `Origin: null` comes from sandboxed and redirected requests.
    let Some((_, origin_host)) = origin.split_once("://") else {
        return true;
    };
    // A reverse proxy may rewrite `Host` and keep the browser's value in
    // `X-Forwarded-Host`. A page can't set either on a cross-origin request.
    let matches = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|host| origin_host.eq_ignore_ascii_case(host))
    };
    !(matches("host") || matches("x-forwarded-host"))
}

fn refuse(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(json!({ "error": message }))).into_response()
}

pub(crate) async fn guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if is_callback(path) {
        return next.run(request).await;
    }
    let method = request.method().clone();
    let mutation = changes_state(&method) && path.starts_with("/api/");

    if mutation && is_cross_origin(request.headers()) {
        tracing::warn!(
            target: "awa_ui::audit",
            %method,
            path,
            "refused a cross-origin admin request"
        );
        return refuse(
            StatusCode::FORBIDDEN,
            "cross-origin requests can't change anything",
        );
    }

    let user = match state.access.authenticate(request.headers()) {
        Ok(user) => user,
        Err(()) => {
            let mut response = refuse(StatusCode::UNAUTHORIZED, "an admin token is required");
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(r#"Basic realm="awa", charset="UTF-8""#),
            );
            return response;
        }
    };

    if !mutation {
        return next.run(request).await;
    }
    let path = path.to_owned();
    let response = next.run(request).await;
    tracing::info!(
        target: "awa_ui::audit",
        %method,
        path,
        status = response.status().as_u16(),
        user = user.as_deref(),
        "admin request"
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    header::HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .collect()
    }

    #[test]
    fn fetch_metadata_decides_when_present() {
        for (site, cross) in [
            ("same-origin", false),
            ("none", false),
            ("same-site", true),
            ("cross-site", true),
        ] {
            // A matching Origin doesn't rescue a cross-site request.
            let h = headers(&[
                ("sec-fetch-site", site),
                ("origin", "http://awa.test"),
                ("host", "awa.test"),
            ]);
            assert_eq!(is_cross_origin(&h), cross, "{site}");
        }
    }

    #[test]
    fn origin_is_compared_with_host_without_fetch_metadata() {
        let same = headers(&[
            ("origin", "http://Awa.test:3000"),
            ("host", "awa.test:3000"),
        ]);
        assert!(!is_cross_origin(&same));
        let other = headers(&[("origin", "https://evil.test"), ("host", "awa.test:3000")]);
        assert!(is_cross_origin(&other));
        let port = headers(&[
            ("origin", "http://awa.test:8080"),
            ("host", "awa.test:3000"),
        ]);
        assert!(is_cross_origin(&port));
        let null = headers(&[("origin", "null"), ("host", "awa.test")]);
        assert!(is_cross_origin(&null));
        let proxied = headers(&[
            ("origin", "https://awa.example.com"),
            ("host", "127.0.0.1:3000"),
            ("x-forwarded-host", "awa.example.com"),
        ]);
        assert!(!is_cross_origin(&proxied));
    }

    #[test]
    fn a_request_with_neither_header_is_not_from_a_browser() {
        assert!(!is_cross_origin(&headers(&[("host", "awa.test")])));
    }

    #[test]
    fn token_is_accepted_as_bearer_or_basic_password() {
        let access = AdminAccess::default().with_token("s3cret").unwrap();
        let ok = |value: &'static str| access.authenticate(&headers(&[("authorization", value)]));
        assert_eq!(ok("Bearer s3cret"), Ok(None));
        assert_eq!(ok("bearer s3cret"), Ok(None));
        // base64("ops:s3cret") and base64(":s3cret")
        assert_eq!(ok("Basic b3BzOnMzY3JldA=="), Ok(Some("ops".to_owned())));
        assert_eq!(ok("Basic OnMzY3JldA=="), Ok(None));
        assert_eq!(ok("Bearer wrong"), Err(()));
        assert_eq!(ok("Bearer s3cret2"), Err(()));
        assert_eq!(ok("Basic not-base64"), Err(()));
        assert_eq!(ok("Digest s3cret"), Err(()));
        assert_eq!(ok("s3cret"), Err(()));
        assert_eq!(access.authenticate(&HeaderMap::new()), Err(()));
    }

    #[test]
    fn no_token_means_no_check() {
        assert_eq!(
            AdminAccess::default().authenticate(&HeaderMap::new()),
            Ok(None)
        );
        assert!(AdminAccess::default().with_token("").is_err());
    }

    #[test]
    fn debug_does_not_print_the_token() {
        let access = AdminAccess::default().with_token("s3cret").unwrap();
        let printed = format!("{access:?}");
        assert!(printed.contains("<set>"), "{printed}");
        assert!(!printed.contains("s3cret"), "{printed}");
    }
}
