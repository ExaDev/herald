//! What every HTTP test world shares: a product that admits `alice` and nobody else, bearer tokens for two callers, and a server for a service.

#![allow(dead_code)]

use axum::http::{HeaderMap, header};
use herald::{
    Authorizer, CapabilityId, Clock, Confirmer, Contract, DispatchError, Observer, Outcome,
    PortFuture, Request,
    exposure::Exposure,
    runtime::{MemoryOperationStore, RunningLimit, Runtime, StoreBounds},
    service::{Principal, Service},
};
use herald_boundary::{Authentication, Authenticator, Boundary, Limits, OriginPolicy};
use std::{sync::Arc, time::Duration};

/// The product's ports: only `alice` is authorised, nothing needs confirming, and time stands still.
pub struct Policy;
impl Authorizer for Policy {
    fn authorize<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async move { r.identity == "alice" })
    }
}
impl Confirmer for Policy {
    fn confirm<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { false })
    }
}
impl Clock for Policy {
    fn now(&self) -> u64 {
        0
    }
}
impl Observer for Policy {
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}

/// `alice-token` and `bob-token` name those callers.
pub struct Tokens;
impl Authenticator for Tokens {
    fn authenticate<'a>(&'a self, headers: &'a HeaderMap) -> PortFuture<'a, Authentication> {
        Box::pin(async move {
            let principal: Option<Principal> =
                (|| match headers.get(header::AUTHORIZATION)?.to_str().ok()? {
                    "Bearer alice-token" => Principal::new("alice").ok(),
                    "Bearer bob-token" => Principal::new("bob").ok(),
                    _ => None,
                })();
            principal.into()
        })
    }
}

pub fn id(name: &str) -> CapabilityId {
    CapabilityId {
        name: name.into(),
        version: 1,
    }
}

/// A service over `dispatcher`, exposing what `exposure` names, with a bounded store and runtime.
pub async fn service(
    dispatcher: Arc<herald::Dispatcher>,
    exposure: Exposure,
    max_upload: Option<u64>,
) -> Arc<Service> {
    let (runtime, _) = Runtime::open_limited(
        dispatcher,
        Arc::new(MemoryOperationStore::bounded(
            StoreBounds::new(1_000, 1).unwrap(),
            Arc::new(Policy),
        )),
        RunningLimit::new(64, 64, Duration::from_mins(10)).unwrap(),
    )
    .await
    .unwrap();
    let service = Service::new(Arc::new(runtime), exposure);
    Arc::new(match max_upload {
        Some(bytes) => service.with_max_upload(bytes),
        None => service,
    })
}

/// Serves `service` behind the boundary on a free port and returns the API's base URL.
pub async fn serve(service: &Arc<Service>) -> (String, tokio::task::JoinHandle<()>) {
    serve_with(service, None).await
}

/// As [`serve`], and serves streams too when given the tickets they are authorised by.
pub async fn serve_with(
    service: &Arc<Service>,
    tickets: Option<herald_http::Tickets>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin_policy = OriginPolicy::new(
        [format!("127.0.0.1:{port}")],
        ["https://app.example.test".to_string()],
    )
    .unwrap();
    let authenticator: Arc<dyn Authenticator> = match &tickets {
        Some(tickets) => herald_http::ticketed(Arc::new(Tokens), tickets.clone()),
        None => Arc::new(Tokens),
    };
    let boundary = Boundary::new(
        authenticator,
        origin_policy,
        Limits::new(Duration::from_mins(1), 64, 64).unwrap(),
    )
    .unwrap();
    let routes = match tickets {
        Some(tickets) => {
            herald_http::routes_with_streams(service.clone(), &boundary, tickets).unwrap()
        }
        None => herald_http::routes(service.clone(), &boundary).unwrap(),
    };
    let app = herald_boundary::Guarded::new(routes, boundary);
    let server = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    (format!("http://127.0.0.1:{port}/v1"), server)
}
