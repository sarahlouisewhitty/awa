//! Admin access rules (#343). None of these requests reach a database: a
//! read-only server answers a permitted mutation with 503 before it queries.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::time::Duration;

use awa_ui::state::{InstanceIdentity, ReadOnlyMode};
use awa_ui::AdminAccess;
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

async fn ui(access: AdminAccess) -> Router {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@localhost/unused")
        .unwrap();
    awa_ui::router_with_access(
        pool,
        Duration::from_secs(5),
        None,
        ReadOnlyMode::ReadOnly,
        InstanceIdentity::default(),
        access,
    )
    .await
    .unwrap()
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from("{}")).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

const PAUSE: &str = "/api/queues/email/pause";
/// What a permitted mutation gets from a read-only server.
const PERMITTED: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

#[tokio::test]
async fn a_page_on_another_site_cannot_change_anything() {
    let app = ui(AdminAccess::default()).await;
    for headers in [
        vec![("sec-fetch-site", "cross-site")],
        vec![("sec-fetch-site", "same-site")],
        vec![("origin", "https://evil.test"), ("host", "127.0.0.1:3000")],
        vec![("origin", "null"), ("host", "127.0.0.1:3000")],
    ] {
        for (method, path) in [
            (Method::POST, PAUSE),
            (Method::DELETE, "/api/dlq/1"),
            (Method::PATCH, "/api/batch-ops/1"),
        ] {
            let (status, _, body) = send(&app, method.clone(), path, &headers).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path} {headers:?}");
            assert!(body.contains("cross-origin"), "{body}");
        }
    }
}

#[tokio::test]
async fn the_ui_and_other_clients_can_still_send_mutations() {
    let app = ui(AdminAccess::default()).await;
    for headers in [
        vec![],
        vec![("sec-fetch-site", "same-origin")],
        vec![
            ("origin", "http://127.0.0.1:3000"),
            ("host", "127.0.0.1:3000"),
        ],
    ] {
        let (status, _, _) = send(&app, Method::POST, PAUSE, &headers).await;
        assert_eq!(status, PERMITTED, "{headers:?}");
    }
}

#[tokio::test]
async fn the_ui_mounted_under_a_prefix_is_guarded_too() {
    let app = Router::new().nest("/awa", ui(AdminAccess::default()).await);
    let path = "/awa/api/queues/email/pause";
    let (status, _, _) = send(
        &app,
        Method::POST,
        path,
        &[("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send(&app, Method::POST, path, &[]).await;
    assert_eq!(status, PERMITTED);
}

#[tokio::test]
async fn no_response_invites_another_origin_to_read_it() {
    let app = ui(AdminAccess::default()).await;
    let headers = [("origin", "https://evil.test")];
    for (method, path) in [
        (Method::GET, "/api/capabilities"),
        (Method::OPTIONS, "/api/jobs"),
        (Method::GET, "/"),
    ] {
        let (_, response, _) = send(&app, method, path, &headers).await;
        assert!(
            !response.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_token_is_required_everywhere_but_callbacks() {
    let app = ui(AdminAccess::default().with_token("s3cret").unwrap()).await;

    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/jobs"),
        (Method::GET, "/api/capabilities"),
        (Method::POST, PAUSE),
    ] {
        for headers in [vec![], vec![("authorization", "Bearer wrong")]] {
            let (status, response, _) = send(&app, method.clone(), path, &headers).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            // A browser asks for credentials when it sees this.
            assert!(response[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .starts_with("Basic "));
        }
    }

    // base64("ops:s3cret")
    for credentials in ["Bearer s3cret", "Basic b3BzOnMzY3JldA=="] {
        let headers = [("authorization", credentials)];
        let (status, _, body) = send(&app, Method::GET, "/api/capabilities", &headers).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, _) = send(&app, Method::GET, "/", &headers).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = send(&app, Method::POST, PAUSE, &headers).await;
        assert_eq!(status, PERMITTED);
    }

    // The token doesn't excuse a cross-origin request: a browser attaches
    // saved Basic credentials to those as well.
    let headers = [
        ("authorization", "Basic b3BzOnMzY3JldA=="),
        ("sec-fetch-site", "cross-site"),
    ];
    let (status, _, _) = send(&app, Method::POST, PAUSE, &headers).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Callbacks carry a signature instead; the admin token isn't asked for.
    let (status, _, _) = send(
        &app,
        Method::POST,
        "/api/callbacks/00000000-0000-0000-0000-000000000000/complete",
        &[("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_ne!(status, StatusCode::UNAUTHORIZED);
    assert_ne!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn capabilities_say_why_a_public_server_is_read_only() {
    let app = ui(AdminAccess::default()).await;
    let (_, _, body) = send(&app, Method::GET, "/api/capabilities", &[]).await;
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["read_only"], true);
    assert!(value["read_only_reason"].is_null(), "{body}");

    let app = ui(AdminAccess::default().read_only_for_unauthenticated_public_bind()).await;
    let (_, _, body) = send(&app, Method::GET, "/api/capabilities", &[]).await;
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["read_only_reason"], "unauthenticated_public_bind");
}
