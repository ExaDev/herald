//! The harness against a small fixture product: a conforming one passes, and a product whose surfaces would differ is reported.

use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Handler, Kind, Observer, Outcome, PortFuture, Request, Support,
    exposure::{Exposure, Surface},
    runtime::{MemoryOperationStore, RunningLimit, Runtime, StoreBounds},
    service::Service,
    wire::ErrorCode,
};
use herald_conformance::{Case, Expect, Via, check};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Policy;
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

/// Answers with a fixed outcome, so every surface has the same truth to agree on.
struct Fixed(fn(&Request) -> Outcome);
impl Handler for Fixed {
    fn invoke<'a>(&'a self, r: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        Box::pin(async move { (self.0)(r) })
    }
}

fn id(name: &str) -> CapabilityId {
    CapabilityId {
        name: name.into(),
        version: 1,
    }
}

fn contract(name: &str, kind: Kind) -> Contract {
    Contract {
        id: id(name),
        kind,
        input_schema: json!({"type":"object","properties":{"x":{"type":"integer"}},"additionalProperties":false}),
        output_schema: json!({"type":"object"}),
        error_schema: json!({"type":"object"}),
        event_schema: json!(true),
        required_capabilities: vec![],
        confirmation_required: false,
        support: Support::Supported,
        metadata: herald::Metadata::default(),
        resource: None,
        secrets: herald::Secrets::default(),
        content: None,
    }
}

async fn product() -> Arc<Service> {
    let policy = Arc::new(Policy);
    let mut d = Dispatcher::new(
        policy.clone(),
        policy.clone(),
        policy.clone(),
        policy.clone(),
    );
    for (name, kind, handler) in [
        (
            "read",
            Kind::Query,
            Fixed(|r| Outcome::Success(json!({"input": r.input}))),
        ),
        (
            "write",
            Kind::Operation,
            Fixed(|r| Outcome::Success(json!({"input": r.input}))),
        ),
        (
            "fails",
            Kind::Operation,
            Fixed(|_| Outcome::Error(json!({"why": "no"}))),
        ),
        (
            "doubts",
            Kind::Operation,
            Fixed(|_| Outcome::Unknown(json!({"why": "unsure"}))),
        ),
    ] {
        d.register(contract(name, kind), Arc::new(handler)).unwrap();
    }
    let d = Arc::new(d);
    let store = Arc::new(MemoryOperationStore::bounded(
        StoreBounds::new(1_000, 1).unwrap(),
        policy,
    ));
    let (runtime, _) = Runtime::open_limited(
        d,
        store,
        RunningLimit::new(64, 64, Duration::from_secs(600)).unwrap(),
    )
    .await
    .unwrap();
    let exposure = ["read", "write", "fails", "doubts"]
        .into_iter()
        .fold(Exposure::none(), |e, n| {
            e.allow(Surface::Api, id(n)).allow(Surface::Mcp, id(n))
        });
    Arc::new(Service::new(Arc::new(runtime), exposure))
}

fn case(
    name: &'static str,
    caller: &'static str,
    capability: &str,
    input: Value,
    key: Option<&'static str>,
    expect: Expect,
) -> Case {
    Case {
        name,
        caller,
        capability: id(capability),
        input,
        key,
        expect,
    }
}

fn cases() -> Vec<Case> {
    vec![
        case(
            "a query succeeds",
            "alice",
            "read",
            json!({"x": 1}),
            None,
            Expect::Success(json!({"input": {"x": 1}})),
        ),
        case(
            "an operation succeeds",
            "alice",
            "write",
            json!({"x": 1}),
            Some("a"),
            Expect::Success(json!({"input": {"x": 1}})),
        ),
        case(
            "a replay answers the same",
            "alice",
            "write",
            json!({"x": 1}),
            Some("a"),
            Expect::Success(json!({"input": {"x": 1}})),
        ),
        case(
            "a reused key with another input conflicts",
            "alice",
            "write",
            json!({"x": 2}),
            Some("a"),
            Expect::Refused(ErrorCode::KeyConflict),
        ),
        case(
            "a handler error is an error outcome",
            "alice",
            "fails",
            json!({}),
            Some("b"),
            Expect::Error(json!({"why": "no"})),
        ),
        case(
            "an unknown outcome stays unknown",
            "alice",
            "doubts",
            json!({}),
            Some("c"),
            Expect::Unknown(json!({"why": "unsure"})),
        ),
        case(
            "bad input is refused",
            "alice",
            "read",
            json!({"x": "bad"}),
            None,
            Expect::Refused(ErrorCode::InvalidInput),
        ),
        case(
            "an unauthorised caller sees nothing",
            "mallory",
            "read",
            json!({"x": 1}),
            None,
            Expect::Refused(ErrorCode::NotFound),
        ),
        case(
            "an unknown capability is not found",
            "alice",
            "nothing",
            json!({}),
            None,
            Expect::Refused(ErrorCode::NotFound),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conforming_product_passes_on_every_surface() {
    let mismatches = check(product, &cases()).await;
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_expectation_is_reported_with_what_each_surface_said() {
    let mut wrong = cases();
    wrong[0].expect = Expect::Success(json!({"input": {"x": 2}}));
    let mismatches = check(product, &wrong).await;
    assert_eq!(mismatches.len(), 1);
    assert_eq!(mismatches[0].case, "a query succeeds");
    let surfaces: Vec<Via> = mismatches[0].observed.keys().copied().collect();
    assert_eq!(surfaces, [Via::InProcess, Via::Http, Via::Mcp]);
}
