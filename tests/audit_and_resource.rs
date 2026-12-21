//! The audit port runs before an effect and its failure stops the request, and the dispatcher resolves the resource a contract declares for every product port.

use herald::exposure::{Exposure, Surface};
use herald::runtime::{MemoryOperationStore, RunningLimit, Runtime, StoreBounds};
use herald::service::{Principal, Service};
use herald::wire::ErrorCode;
use herald::{
    AuditError, Auditor, Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract,
    Decision, DispatchError, Dispatcher, Handler, Kind, Observer, Outcome, PortFuture, Request,
    Resource, Support, cancellation,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Everything the product's ports saw, in order.
#[derive(Default)]
struct Log(Mutex<Vec<String>>);
impl Log {
    fn push(&self, entry: impl Into<String>) {
        self.0.lock().unwrap().push(entry.into());
    }
    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

struct Product {
    log: Arc<Log>,
    audit_fails: AtomicBool,
    handled: AtomicUsize,
}

fn show(resource: &Resource) -> String {
    match resource {
        Resource::Unscoped => "unscoped".into(),
        Resource::Named(v) => format!("named {v}"),
        Resource::Unresolved => "unresolved".into(),
        Resource::Any => "any".into(),
    }
}

impl Authorizer for Product {
    fn authorize<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        self.log.push(format!("authorize {}", show(&r.resource)));
        // The caller may use the capability on the folder "mine", and be asked about any.
        let allowed = matches!(&r.resource, Resource::Any | Resource::Unscoped)
            || r.resource == Resource::Named(json!("mine"));
        Box::pin(async move { allowed })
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
impl Auditor for Product {
    fn record<'a>(
        &'a self,
        r: &'a Request,
        _: &'a Contract,
        decision: Decision,
    ) -> PortFuture<'a, Result<(), AuditError>> {
        Box::pin(async move {
            if self.audit_fails.load(Ordering::SeqCst) {
                return Err(AuditError("the audit store is unreadable".into()));
            }
            self.log
                .push(format!("audit {decision:?} {}", show(&r.resource)));
            Ok(())
        })
    }
}
impl Handler for Product {
    fn invoke<'a>(&'a self, _: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        self.handled.fetch_add(1, Ordering::SeqCst);
        self.log.push("handle");
        Box::pin(async { Outcome::Success(json!({})) })
    }
}

fn id(name: &str) -> CapabilityId {
    CapabilityId {
        name: name.into(),
        version: 1,
    }
}

fn contract(name: &str, kind: Kind, resource: Option<&str>) -> Contract {
    Contract {
        id: id(name),
        kind,
        input_schema: json!({"type": "object"}),
        output_schema: json!({"type": "object"}),
        error_schema: json!({"type": "object"}),
        event_schema: json!(true),
        required_capabilities: vec![],
        confirmation_required: false,
        support: Support::Supported,
        metadata: herald::Metadata::default(),
        resource: resource.map(str::to_owned),
        secrets: herald::Secrets::default(),
        content: None,
    }
}

fn product() -> Arc<Product> {
    Arc::new(Product {
        log: Arc::new(Log::default()),
        audit_fails: AtomicBool::new(false),
        handled: AtomicUsize::new(0),
    })
}

fn dispatcher(p: &Arc<Product>) -> Dispatcher {
    let mut d = Dispatcher::new(p.clone(), p.clone(), p.clone(), p.clone()).with_auditor(p.clone());
    d.register(contract("scoped", Kind::Query, Some("/folder")), p.clone())
        .unwrap();
    d.register(contract("plain", Kind::Query, None), p.clone())
        .unwrap();
    d.register(contract("write", Kind::Operation, None), p.clone())
        .unwrap();
    d
}

fn request(capability: &str, input: Value) -> Request {
    Request {
        capability: id(capability),
        identity: "alice".into(),
        input,
        confirmed: false,
        confirmation: None,
        context: None,
        resource: Resource::Unscoped,
    }
}

#[tokio::test]
async fn an_admission_is_on_record_before_the_handler_runs_and_a_refusal_is_on_record_too() {
    let p = product();
    let d = dispatcher(&p);
    d.dispatch(
        request("scoped", json!({"folder": "mine"})),
        cancellation().1,
    )
    .await
    .unwrap();
    let refused = d
        .dispatch(
            request("scoped", json!({"folder": "theirs"})),
            cancellation().1,
        )
        .await;
    assert_eq!(refused, Err(DispatchError::Denied));
    assert_eq!(
        p.log.all(),
        [
            "authorize named \"mine\"",
            "audit Allowed named \"mine\"",
            "handle",
            "authorize named \"theirs\"",
            "audit Denied named \"theirs\"",
        ]
    );
}

#[tokio::test]
async fn a_request_the_audit_cannot_record_runs_nothing_and_can_be_retried_with_the_same_key() {
    let p = product();
    let d = Arc::new(dispatcher(&p));
    let store = Arc::new(MemoryOperationStore::bounded(
        StoreBounds::new(100, 1).unwrap(),
        p.clone(),
    ));
    let (runtime, _) = Runtime::open_limited(
        d,
        store,
        RunningLimit::new(8, 8, Duration::from_secs(60)).unwrap(),
    )
    .await
    .unwrap();
    let service = Service::new(
        Arc::new(runtime),
        Exposure::none().allow(Surface::Api, id("write")),
    );
    let alice = Principal::new("alice").unwrap();
    async fn call(
        service: &Service,
        alice: &Principal,
    ) -> Result<herald::service::CallResult, herald::wire::WireError> {
        service
            .call(
                alice,
                Surface::Api,
                &id("write"),
                json!({}),
                Some("k".into()),
                cancellation().1,
            )
            .await
    }

    p.audit_fails.store(true, Ordering::SeqCst);
    let failed = call(&service, &alice).await.unwrap_err();
    assert_eq!(failed.code, ErrorCode::Store);
    assert_eq!(p.handled.load(Ordering::SeqCst), 0, "nothing ran");

    p.audit_fails.store(false, Ordering::SeqCst);
    let retried = call(&service, &alice).await.unwrap();
    assert_eq!(retried.outcome, Outcome::Success(json!({})));
    assert_eq!(
        p.handled.load(Ordering::SeqCst),
        1,
        "the key was not left reserved by the failed attempt"
    );
}

#[tokio::test]
async fn the_authoriser_is_given_the_declared_resource_and_nothing_a_caller_sets() {
    let p = product();
    let d = dispatcher(&p);

    // A caller that claims a resource on a request for a capability that declares none is not believed.
    let mut claiming = request("plain", json!({"folder": "mine"}));
    claiming.resource = Resource::Named(json!("mine"));
    d.dispatch(claiming, cancellation().1).await.unwrap();
    // Nor is one that claims it can ask about any resource.
    let mut anything = request("scoped", json!({"folder": "theirs"}));
    anything.resource = Resource::Any;
    let result = d.dispatch(anything, cancellation().1).await;
    assert_eq!(result, Err(DispatchError::Denied));

    // A declared field the input lacks resolves to nothing, and the authoriser refuses it.
    let missing = d
        .dispatch(request("scoped", json!({})), cancellation().1)
        .await;
    assert_eq!(missing, Err(DispatchError::Denied));

    let seen = p.log.all();
    assert!(seen.contains(&"authorize unscoped".to_owned()));
    assert!(seen.contains(&"authorize named \"theirs\"".to_owned()));
    assert!(seen.contains(&"authorize unresolved".to_owned()));
    assert!(!seen.iter().any(|e| e.contains("any")));
}

#[tokio::test]
async fn a_listing_asks_about_any_resource_and_is_not_audited() {
    let p = product();
    let d = Arc::new(dispatcher(&p));
    let store = Arc::new(MemoryOperationStore::bounded(
        StoreBounds::new(100, 1).unwrap(),
        p.clone(),
    ));
    let (runtime, _) = Runtime::open_limited(
        d,
        store,
        RunningLimit::new(8, 8, Duration::from_secs(60)).unwrap(),
    )
    .await
    .unwrap();
    let service = Service::new(
        Arc::new(runtime),
        Exposure::none().allow(Surface::Api, id("scoped")),
    );
    let listed = service
        .list(&Principal::new("alice").unwrap(), Surface::Api)
        .await;
    assert_eq!(listed.len(), 1);
    assert_eq!(p.log.all(), ["authorize any"]);
}

#[test]
fn a_resource_field_that_is_not_a_json_pointer_is_refused_at_registration() {
    let p = product();
    let mut d = Dispatcher::new(p.clone(), p.clone(), p.clone(), p.clone());
    let refused = d.register(contract("bad", Kind::Query, Some("folder")), p);
    assert!(matches!(refused, Err(DispatchError::InvalidSchema(_))));
}
