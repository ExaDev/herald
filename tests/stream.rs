//! A stream is admitted like any capability, then is a live two-way conversation with backpressure and no record.

use herald::{
    AuditError, Auditor, Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract,
    Decision, DispatchError, Dispatcher, Kind, Observer, Outcome, PortFuture, Request, Resource,
    Support, cancellation,
    stream::{Duplex, STREAM_CREDIT, StreamHandler, StreamMessage},
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::Notify;

#[derive(Default)]
struct Product {
    log: Mutex<Vec<String>>,
    allow: AtomicBool,
    audit_fails: AtomicBool,
    /// Handlers that saw their stream end, by cancellation or by the caller dropping its end.
    ended: AtomicUsize,
    /// The handler waits on this before it reads anything, so a test can fill the channel.
    start_reading: Notify,
    reads_late: AtomicBool,
}
impl Product {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allow: AtomicBool::new(true),
            ..Self::default()
        })
    }
    fn note(&self, entry: &str) {
        self.log.lock().unwrap().push(entry.to_owned());
    }
}
impl Authorizer for Product {
    fn authorize<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        self.note("authorise");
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
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}
impl Auditor for Product {
    fn record<'a>(
        &'a self,
        _: &'a Request,
        _: &'a Contract,
        decision: Decision,
    ) -> PortFuture<'a, Result<(), AuditError>> {
        self.note(&format!("audit {decision:?}"));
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

/// Answers every text message with its upper-case form, and counts how it ended.
impl StreamHandler for Product {
    fn open<'a>(
        &'a self,
        _: &'a Request,
        mut duplex: Duplex,
        mut cancellation: Cancellation,
    ) -> PortFuture<'a, Result<(), Value>> {
        self.note("handler open");
        Box::pin(async move {
            if self.reads_late.load(Ordering::SeqCst) {
                self.start_reading.notified().await;
            }
            loop {
                tokio::select! {
                    message = duplex.inbound.recv() => match message {
                        Some(StreamMessage::Text(text)) => {
                            if duplex.outbound.send(StreamMessage::Text(text.to_uppercase())).await.is_err() {
                                break;
                            }
                        }
                        Some(StreamMessage::Binary(bytes)) => {
                            if duplex.outbound.send(StreamMessage::Binary(bytes)).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    () = cancellation.cancelled() => break,
                }
            }
            self.ended.fetch_add(1, Ordering::SeqCst);
            Ok(())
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
        input_schema: json!({"type": "object", "required": ["session"], "properties": {"session": {"type": "string"}}}),
        output_schema: json!(true),
        error_schema: json!(true),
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

fn dispatcher(product: &Arc<Product>) -> Dispatcher {
    let mut d = Dispatcher::new(
        product.clone(),
        product.clone(),
        product.clone(),
        product.clone(),
    )
    .with_auditor(product.clone());
    d.register_stream(contract("terminal", Kind::Stream), product.clone())
        .unwrap();
    d
}

fn request(input: Value) -> Request {
    Request {
        capability: id("terminal"),
        identity: "alice".into(),
        input,
        confirmed: false,
        confirmation: None,
        context: None,
        resource: Resource::Unscoped,
    }
}

async fn eventually(condition: impl Fn() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("it happened");
}

#[tokio::test]
async fn a_stream_is_admitted_then_audited_then_handled_and_carries_messages_both_ways() {
    let product = Product::new();
    let d = dispatcher(&product);
    let mut connection = d
        .open_stream(request(json!({"session": "s"})), cancellation().1)
        .await
        .unwrap();
    connection
        .to_handler
        .send(StreamMessage::Text("ls -l".into()))
        .await
        .unwrap();
    connection
        .to_handler
        .send(StreamMessage::Binary(vec![1, 2, 3]))
        .await
        .unwrap();
    assert_eq!(
        connection.from_handler.recv().await,
        Some(StreamMessage::Text("LS -L".into()))
    );
    assert_eq!(
        connection.from_handler.recv().await,
        Some(StreamMessage::Binary(vec![1, 2, 3]))
    );
    let log = product.log.lock().unwrap().clone();
    assert_eq!(&log[..3], ["authorise", "audit Allowed", "handler open"]);
}

#[tokio::test]
async fn dropping_the_connection_or_cancelling_ends_the_handler() {
    let product = Product::new();
    let d = dispatcher(&product);
    let connection = d
        .open_stream(request(json!({"session": "s"})), cancellation().1)
        .await
        .unwrap();
    drop(connection);
    eventually(|| product.ended.load(Ordering::SeqCst) == 1).await;

    let (stop, cancel) = cancellation();
    let _connection = d
        .open_stream(request(json!({"session": "s"})), cancel)
        .await
        .unwrap();
    stop.send(true).unwrap();
    eventually(|| product.ended.load(Ordering::SeqCst) == 2).await;
}

#[tokio::test]
async fn a_sender_waits_when_the_reader_is_not_reading_and_goes_on_when_it_is() {
    let product = Product::new();
    product.reads_late.store(true, Ordering::SeqCst);
    let d = dispatcher(&product);
    let connection = d
        .open_stream(request(json!({"session": "s"})), cancellation().1)
        .await
        .unwrap();
    // The handler is not reading yet, so exactly the credit's worth of messages is accepted and the next must wait.
    for n in 0..STREAM_CREDIT {
        connection
            .to_handler
            .try_send(StreamMessage::Text(n.to_string()))
            .unwrap();
    }
    assert!(
        connection
            .to_handler
            .try_send(StreamMessage::Text("one too many".into()))
            .is_err()
    );
    // Once the handler reads, a waiting send goes through.
    let waiting = tokio::spawn({
        let to_handler = connection.to_handler.clone();
        async move { to_handler.send(StreamMessage::Text("late".into())).await }
    });
    product.start_reading.notify_one();
    assert!(waiting.await.unwrap().is_ok());
}

#[tokio::test]
async fn a_denial_is_audited_a_failed_audit_stops_the_stream_and_the_input_is_checked_first() {
    let product = Product::new();
    let d = dispatcher(&product);

    product.allow.store(false, Ordering::SeqCst);
    let denied = d
        .open_stream(request(json!({"session": "s"})), cancellation().1)
        .await
        .unwrap_err();
    assert_eq!(denied, DispatchError::Denied);
    assert!(
        product
            .log
            .lock()
            .unwrap()
            .contains(&"audit Denied".to_owned())
    );
    product.allow.store(true, Ordering::SeqCst);

    product.audit_fails.store(true, Ordering::SeqCst);
    let audit = d
        .open_stream(request(json!({"session": "s"})), cancellation().1)
        .await
        .unwrap_err();
    assert!(matches!(audit, DispatchError::Audit(_)));
    product.audit_fails.store(false, Ordering::SeqCst);

    let invalid = d
        .open_stream(request(json!({})), cancellation().1)
        .await
        .unwrap_err();
    assert!(matches!(invalid, DispatchError::InvalidInput(_)));
    assert!(
        !product
            .log
            .lock()
            .unwrap()
            .contains(&"handler open".to_owned())
    );
}

#[test]
fn only_a_stream_contract_registers_as_a_stream_and_a_stream_is_not_a_plain_capability() {
    let product = Product::new();
    let mut d = Dispatcher::new(
        product.clone(),
        product.clone(),
        product.clone(),
        product.clone(),
    );
    assert_eq!(
        d.register_stream(contract("q", Kind::Query), product.clone()),
        Err(DispatchError::WrongCapabilityKind)
    );
    struct Nothing;
    impl herald::Handler for Nothing {
        fn invoke<'a>(&'a self, _: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
            Box::pin(async { Outcome::Success(json!({})) })
        }
    }
    assert_eq!(
        d.register(contract("s", Kind::Stream), Arc::new(Nothing)),
        Err(DispatchError::WrongCapabilityKind)
    );
}
