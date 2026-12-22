//! Content passes the same admission as every other capability, in the same order, before its handler sees a byte.

use herald::{
    AuditError, Auditor, Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract,
    Decision, DispatchError, Dispatcher, Kind, Observer, Outcome, PortFuture, Request, Resource,
    Support, cancellation,
    content::{
        ContentError, ContentFailure, ContentHandler, ContentMeta, ContentSpec, ContentVerb,
        Download, Precondition, Upload,
    },
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Default)]
struct Product {
    log: Mutex<Vec<String>>,
    allow: AtomicBool,
    audit_fails: AtomicBool,
    handled: AtomicUsize,
}
impl Product {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allow: AtomicBool::new(true),
            ..Self::default()
        })
    }
    fn log(&self, entry: &str) {
        self.log.lock().unwrap().push(entry.to_owned());
    }
}
impl Authorizer for Product {
    fn authorize<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        self.log("authorise");
        let allowed = self.allow.load(Ordering::SeqCst);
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
    fn finished(&self, _: &Request, _: u64, result: &Result<Outcome, DispatchError>) {
        self.log(&format!("finished {}", result.is_ok()));
    }
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}
impl Auditor for Product {
    fn record<'a>(
        &'a self,
        _: &'a Request,
        _: &'a Contract,
        decision: Decision,
    ) -> PortFuture<'a, Result<(), AuditError>> {
        self.log(&format!("audit {decision:?}"));
        let fails = self.audit_fails.load(Ordering::SeqCst);
        Box::pin(async move {
            if fails {
                Err(AuditError("disk full".into()))
            } else {
                Ok(())
            }
        })
    }
}
impl ContentHandler for Product {
    fn read<'a>(
        &'a self,
        _: &'a Request,
        _: Precondition,
        _: Cancellation,
    ) -> PortFuture<'a, Result<Download, ContentFailure>> {
        self.log("handler read");
        self.handled.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            let (sender, body) = tokio::sync::mpsc::channel(1);
            sender.send(Ok(b"bytes".to_vec())).await.unwrap();
            Ok(Download::Body {
                meta: ContentMeta {
                    etag: None,
                    media_type: "text/plain".into(),
                    length: Some(5),
                    location: None,
                },
                body,
            })
        })
    }

    fn write<'a>(
        &'a self,
        _: &'a Request,
        _: Precondition,
        _: Upload,
        _: Cancellation,
    ) -> PortFuture<'a, Result<ContentMeta, ContentFailure>> {
        self.log("handler write");
        self.handled.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(ContentMeta {
                etag: None,
                media_type: "text/plain".into(),
                length: None,
                location: None,
            })
        })
    }
}

fn id(name: &str) -> CapabilityId {
    CapabilityId {
        name: name.into(),
        version: 1,
    }
}

fn contract(name: &str, verb: ContentVerb, media_types: &[&str]) -> Contract {
    Contract {
        id: id(name),
        kind: Kind::Content,
        input_schema: json!({"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}),
        output_schema: json!(true),
        error_schema: json!(true),
        event_schema: json!(true),
        required_capabilities: vec![],
        confirmation_required: false,
        support: Support::Supported,
        metadata: herald::Metadata::default(),
        resource: None,
        secrets: herald::Secrets::default(),
        content: Some(ContentSpec {
            verb,
            media_types: media_types.iter().map(|m| (*m).to_owned()).collect(),
        }),
    }
}

fn dispatcher(product: &Arc<Product>) -> Dispatcher {
    let mut d = Dispatcher::new(
        product.clone(),
        product.clone(),
        product.clone(),
        product.clone(),
    )
    .with_auditor(product.clone());
    d.register_content(contract("read", ContentVerb::Read, &[]), product.clone())
        .unwrap();
    d.register_content(
        contract("write", ContentVerb::Write, &["text/plain"]),
        product.clone(),
    )
    .unwrap();
    d
}

fn request(name: &str, input: Value) -> Request {
    Request {
        capability: id(name),
        identity: "alice".into(),
        input,
        confirmed: false,
        confirmation: None,
        context: None,
        resource: Resource::Unscoped,
    }
}

fn upload(media_type: &str) -> Upload {
    Upload {
        media_type: media_type.into(),
        length: None,
        body: tokio::sync::mpsc::channel(1).1,
    }
}

#[tokio::test]
async fn a_read_is_authorised_then_audited_then_handled() {
    let product = Product::new();
    let d = dispatcher(&product);
    let download = d
        .read_content(
            request("read", json!({"path": "a"})),
            Precondition::default(),
            cancellation().1,
        )
        .await
        .unwrap();
    assert!(matches!(download, Download::Body { .. }));
    assert_eq!(
        *product.log.lock().unwrap(),
        [
            "authorise",
            "audit Allowed",
            "finished true",
            "handler read"
        ]
    );
}

#[tokio::test]
async fn a_denial_is_audited_and_the_handler_never_runs() {
    let product = Product::new();
    product.allow.store(false, Ordering::SeqCst);
    let d = dispatcher(&product);
    let error = d
        .read_content(
            request("read", json!({"path": "a"})),
            Precondition::default(),
            cancellation().1,
        )
        .await
        .unwrap_err();
    assert_eq!(error, ContentError::Refused(DispatchError::Denied));
    assert_eq!(product.handled.load(Ordering::SeqCst), 0);
    assert!(
        product
            .log
            .lock()
            .unwrap()
            .contains(&"audit Denied".to_owned())
    );
}

#[tokio::test]
async fn a_failed_audit_stops_the_request_before_any_byte_is_served() {
    let product = Product::new();
    product.audit_fails.store(true, Ordering::SeqCst);
    let d = dispatcher(&product);
    let error = d
        .write_content(
            request("write", json!({"path": "a"})),
            Precondition::default(),
            upload("text/plain"),
            cancellation().1,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ContentError::Refused(DispatchError::Audit(_))
    ));
    assert_eq!(product.handled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_input_the_media_type_and_the_verb_are_checked_before_the_handler() {
    let product = Product::new();
    let d = dispatcher(&product);
    let invalid = d
        .read_content(
            request("read", json!({})),
            Precondition::default(),
            cancellation().1,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        invalid,
        ContentError::Refused(DispatchError::InvalidInput(_))
    ));
    let wrong_type = d
        .write_content(
            request("write", json!({"path": "a"})),
            Precondition::default(),
            upload("image/png"),
            cancellation().1,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        wrong_type,
        ContentError::Refused(DispatchError::InvalidInput(_))
    ));
    // A write is not a read, and the capability that reads cannot be written to.
    let wrong_verb = d
        .write_content(
            request("read", json!({"path": "a"})),
            Precondition::default(),
            upload("text/plain"),
            cancellation().1,
        )
        .await
        .unwrap_err();
    assert_eq!(
        wrong_verb,
        ContentError::Refused(DispatchError::WrongCapabilityKind)
    );
    assert_eq!(product.handled.load(Ordering::SeqCst), 0);
}

#[test]
fn only_a_content_contract_with_a_verb_registers_as_content() {
    let product = Product::new();
    let mut d = Dispatcher::new(
        product.clone(),
        product.clone(),
        product.clone(),
        product.clone(),
    );
    let mut no_spec = contract("a", ContentVerb::Read, &[]);
    no_spec.content = None;
    assert_eq!(
        d.register_content(no_spec, product.clone()),
        Err(DispatchError::WrongCapabilityKind)
    );
    let mut wrong_kind = contract("b", ContentVerb::Read, &[]);
    wrong_kind.kind = Kind::Query;
    assert_eq!(
        d.register_content(wrong_kind, product.clone()),
        Err(DispatchError::WrongCapabilityKind)
    );
    // The plain registration refuses content, whose handler it does not have.
    struct Nothing;
    impl herald::Handler for Nothing {
        fn invoke<'a>(&'a self, _: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
            Box::pin(async { Outcome::Success(json!({})) })
        }
    }
    assert_eq!(
        d.register(contract("c", ContentVerb::Read, &[]), Arc::new(Nothing)),
        Err(DispatchError::WrongCapabilityKind)
    );
}
