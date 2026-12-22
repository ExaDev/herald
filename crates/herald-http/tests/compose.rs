//! Herald's routes next to a product's own routes that authenticate some other way: only Herald's are behind the boundary.

mod common;

use axum::{Router, body::Body, http::Request, routing::get};
use herald::{Dispatcher, exposure::Exposure};
use herald_boundary::{Boundary, Limits, OriginPolicy, guard_routes};
use std::{sync::Arc, time::Duration};
use tower::ServiceExt;

async fn app() -> Router {
    let policy = Arc::new(common::Policy);
    let d = Dispatcher::new(policy.clone(), policy.clone(), policy.clone(), policy);
    let service = common::service(Arc::new(d), Exposure::none(), None).await;
    let origin_policy = OriginPolicy::new(
        ["app.test".to_string()],
        ["https://app.example.test".to_string()],
    )
    .unwrap();
    let boundary = Boundary::new(
        Arc::new(common::Tokens),
        origin_policy,
        Limits::new(Duration::from_mins(1), 64, 64).unwrap(),
    )
    .unwrap();
    let herald = guard_routes(herald_http::routes(service, &boundary).unwrap(), boundary);
    // The product's own routes: a probe and a file, with no Herald credential.
    Router::new()
        .route("/v1/health", get(|| async { "ok" }))
        .route("/v1/files/x", get(|| async { "file" }))
        .merge(herald)
}

async fn get_status(app: &Router, path: &str, token: Option<&str>) -> u16 {
    let mut request = Request::builder().uri(path).header("host", "app.test");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn the_products_routes_answer_without_a_herald_credential_and_heralds_do_not() {
    let app = app().await;
    assert_eq!(get_status(&app, "/v1/health", None).await, 200);
    assert_eq!(get_status(&app, "/v1/files/x", None).await, 200);
    assert_eq!(get_status(&app, "/v1/capabilities", None).await, 401);
    assert_eq!(
        get_status(&app, "/v1/capabilities", Some("alice-token")).await,
        200
    );
}

#[tokio::test]
async fn a_path_nobody_serves_is_answered_by_heralds_guarded_fallback() {
    let app = app().await;
    // Unauthenticated, a caller cannot tell a route from no route; authenticated, it is told there is none.
    assert_eq!(get_status(&app, "/v1/nothing", None).await, 401);
    assert_eq!(
        get_status(&app, "/v1/nothing", Some("alice-token")).await,
        404
    );
}
