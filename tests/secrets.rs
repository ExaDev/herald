//! A durable runtime never stores a field a contract marks secret, yet the handler sees it and the caller of the running attempt receives the real output.

use herald::runtime::{
    MemoryOperationStore, OperationState, OperationStore, RunningLimit, Runtime, StoreBounds,
};
use herald::service::Principal;
use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Handler, Kind, Observer, Outcome, PortFuture, Request, Resource, Secrets, Support,
    cancellation, redact,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct Product {
    handled: AtomicUsize,
    saw: Mutex<Vec<Value>>,
}
impl Authorizer for Product {
    fn authorize<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { true })
    }
}
impl Confirmer for Product {
    fn confirm<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { true })
    }
}
impl Clock for Product {
    fn now(&self) -> u64 {
        0
    }
}
impl Observer for Product {
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}
impl Handler for Product {
    fn invoke<'a>(&'a self, r: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        self.handled.fetch_add(1, Ordering::SeqCst);
        self.saw.lock().unwrap().push(r.input.clone());
        Box::pin(async { Outcome::Success(json!({"id": "t1", "token": "bearer-secret"})) })
    }
}

fn id() -> CapabilityId {
    CapabilityId {
        name: "issue".into(),
        version: 1,
    }
}

async fn open() -> (Runtime, Arc<Product>, Arc<MemoryOperationStore>) {
    let product = Arc::new(Product {
        handled: AtomicUsize::new(0),
        saw: Mutex::default(),
    });
    let mut d = Dispatcher::new(
        product.clone(),
        product.clone(),
        product.clone(),
        product.clone(),
    );
    d.register(
        Contract {
            id: id(),
            kind: Kind::Operation,
            input_schema: json!({"type": "object"}),
            output_schema: json!({"type": "object"}),
            error_schema: json!({"type": "object"}),
            event_schema: json!(true),
            required_capabilities: vec![],
            confirmation_required: false,
            support: Support::Supported,
            metadata: herald::Metadata::default(),
            resource: None,
            secrets: Secrets {
                input: vec!["/credentials/password".into()],
                output: vec!["/token".into()],
            },
            content: None,
        },
        product.clone(),
    )
    .unwrap();
    let store = Arc::new(MemoryOperationStore::bounded(
        StoreBounds::new(100, 1).unwrap(),
        product.clone(),
    ));
    let (runtime, _) = Runtime::open_limited(
        Arc::new(d),
        store.clone(),
        RunningLimit::new(8, 8, Duration::from_secs(60)).unwrap(),
    )
    .await
    .unwrap();
    (runtime, product, store)
}

fn request(password: &str) -> Request {
    Request {
        capability: id(),
        identity: "alice".into(),
        input: json!({"name": "ci", "credentials": {"user": "u", "password": password}}),
        confirmed: false,
        confirmation: None,
        context: None,
        resource: Resource::Unscoped,
    }
}

#[tokio::test]
async fn a_secret_is_seen_by_the_handler_and_the_live_caller_but_never_stored_or_replayed() {
    let (runtime, product, store) = open().await;
    let alice = Principal::new("alice").unwrap();

    let first = runtime
        .submit(request("hunter2"), "k".into(), cancellation().1)
        .await;
    assert_eq!(
        first.result,
        Ok(Outcome::Success(
            json!({"id": "t1", "token": "bearer-secret"})
        )),
        "the attempt that ran the handler receives the real output"
    );
    assert_eq!(
        product.saw.lock().unwrap()[0]["credentials"]["password"],
        "hunter2",
        "the handler sees the real input"
    );

    let record = store.get(&first.id).await.unwrap().unwrap();
    assert_eq!(
        record.input,
        json!({"name": "ci", "credentials": {"user": "u", "password": null}})
    );
    let OperationState::Completed(Outcome::Success(recorded)) = record.state() else {
        panic!("the operation completed");
    };
    assert_eq!(recorded, &json!({"id": "t1", "token": null}));
    assert!(
        !serde_json::to_string(&record).unwrap().contains("hunter2")
            && !serde_json::to_string(&record)
                .unwrap()
                .contains("bearer-secret"),
        "no secret appears anywhere in the stored record"
    );

    // A retry, even with another secret, replays the recorded (redacted) outcome without running the handler.
    let again = runtime
        .submit(request("another"), "k".into(), cancellation().1)
        .await;
    assert_eq!(
        again.result,
        Ok(Outcome::Success(json!({"id": "t1", "token": null})))
    );
    assert_eq!(product.handled.load(Ordering::SeqCst), 1);

    // A read of the operation shows the redacted outcome too.
    let view = runtime.get(&alice, &first.id).await.unwrap().unwrap();
    assert!(
        !serde_json::to_string(&view)
            .unwrap()
            .contains("bearer-secret")
    );
}

#[tokio::test]
async fn a_different_non_secret_input_under_the_same_key_is_still_a_conflict() {
    let (runtime, _, _) = open().await;
    runtime
        .submit(request("hunter2"), "k".into(), cancellation().1)
        .await;
    let mut changed = request("hunter2");
    changed.input["name"] = json!("other");
    let clash = runtime.submit(changed, "k".into(), cancellation().1).await;
    assert_eq!(clash.result, Err(DispatchError::KeyConflict));
}

#[test]
fn redaction_replaces_only_the_named_fields_and_ignores_pointers_that_name_nothing() {
    let value = json!({"a": {"b": 1, "c": 2}, "d": [1, 2]});
    assert_eq!(
        redact(&value, &["/a/b".into(), "/missing".into(), "/d/1".into()]),
        json!({"a": {"b": null, "c": 2}, "d": [1, null]})
    );
}

#[test]
fn a_secret_field_that_is_not_a_json_pointer_is_refused_at_registration() {
    let product = Arc::new(Product {
        handled: AtomicUsize::new(0),
        saw: Mutex::default(),
    });
    let mut d = Dispatcher::new(
        product.clone(),
        product.clone(),
        product.clone(),
        product.clone(),
    );
    let refused = d.register(
        Contract {
            id: id(),
            kind: Kind::Operation,
            input_schema: json!({"type": "object"}),
            output_schema: json!({"type": "object"}),
            error_schema: json!({"type": "object"}),
            event_schema: json!(true),
            required_capabilities: vec![],
            confirmation_required: false,
            support: Support::Supported,
            metadata: herald::Metadata::default(),
            resource: None,
            secrets: Secrets {
                input: vec!["password".into()],
                output: vec![],
            },
            content: None,
        },
        product,
    );
    assert!(matches!(refused, Err(DispatchError::InvalidSchema(_))));
}
