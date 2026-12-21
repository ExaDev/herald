//! The in-process dispatcher in a browser-like runtime: no Tokio runtime and no timers, so nothing that spawns a task or waits on a clock may be in the path of `dispatch` or `subscribe`.
//!
//! Run with `wasm-pack test --node crates/herald-wasm-test`. Native builds compile this file to nothing.
#![cfg(target_arch = "wasm32")]

use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Handler, Kind, Metadata, Observer, Outcome, PortFuture, Request, SubscriptionHandler, Support,
    cancellation,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::mpsc;
use wasm_bindgen_test::wasm_bindgen_test;

struct Ports;

impl Authorizer for Ports {
    fn authorize<'a>(&'a self, request: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async move { request.identity == "alice" })
    }
}

impl Confirmer for Ports {
    fn confirm<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { false })
    }
}

impl Clock for Ports {
    fn now(&self) -> u64 {
        0
    }
}

impl Observer for Ports {
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}

struct Echo;

impl Handler for Echo {
    fn invoke<'a>(&'a self, request: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        Box::pin(async move { Outcome::Success(request.input.clone()) })
    }
}

struct Counter;

impl SubscriptionHandler for Counter {
    fn subscribe<'a>(
        &'a self,
        _: &'a Request,
        _: Cancellation,
    ) -> PortFuture<'a, Result<mpsc::Receiver<Result<Value, Value>>, Value>> {
        Box::pin(async {
            let (sender, receiver) = mpsc::channel(4);
            for n in 1..=3 {
                sender.send(Ok(json!(n))).await.expect("room for the event");
            }
            Ok(receiver)
        })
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
        input_schema: json!({"type": "object"}),
        output_schema: json!({"type": "object"}),
        error_schema: json!({"type": "object"}),
        event_schema: json!({"type": "integer"}),
        required_capabilities: vec![],
        confirmation_required: false,
        support: Support::Supported,
        metadata: Metadata::default(),
        resource: None,
        secrets: herald::Secrets::default(),
        content: None,
    }
}

fn request(name: &str, identity: &str, input: Value) -> Request {
    Request {
        capability: id(name),
        identity: identity.into(),
        input,
        confirmed: false,
        confirmation: None,
        context: None,
        resource: herald::Resource::Unscoped,
    }
}

fn dispatcher() -> Dispatcher {
    let ports = Arc::new(Ports);
    let mut dispatcher = Dispatcher::new(ports.clone(), ports.clone(), ports.clone(), ports);
    dispatcher
        .register(contract("echo", Kind::Query), Arc::new(Echo))
        .expect("a valid contract");
    dispatcher
        .register_subscription(contract("count", Kind::Subscription), Arc::new(Counter))
        .expect("a valid contract");
    dispatcher
}

#[wasm_bindgen_test]
async fn dispatch_runs_a_handler_and_checks_the_policy_and_the_schema() {
    let dispatcher = dispatcher();
    let (_cancel, signal) = cancellation();
    let outcome = dispatcher
        .dispatch(request("echo", "alice", json!({"x": 1})), signal.clone())
        .await
        .expect("an authorised, valid request runs");
    assert_eq!(outcome, Outcome::Success(json!({"x": 1})));
    assert_eq!(
        dispatcher
            .dispatch(request("echo", "mallory", json!({})), signal.clone())
            .await,
        Err(DispatchError::Denied)
    );
    assert!(matches!(
        dispatcher
            .dispatch(request("echo", "alice", json!("not an object")), signal)
            .await,
        Err(DispatchError::InvalidInput(_))
    ));
}

#[wasm_bindgen_test]
async fn a_subscription_delivers_validated_events_in_order() {
    let dispatcher = dispatcher();
    let (_cancel, signal) = cancellation();
    let mut events = dispatcher
        .subscribe(request("count", "alice", json!({})), signal)
        .await
        .expect("an authorised subscription opens");
    for expected in 1..=3 {
        assert_eq!(
            events
                .recv()
                .await
                .expect("an event")
                .expect("a valid event"),
            json!(expected)
        );
    }
    assert!(events.recv().await.is_none(), "the source ended");
}
