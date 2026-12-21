//! A session over a product's own channel: the same capabilities, authorised as the principal the channel named.

use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Handler, Kind, Observer, Outcome, PortFuture, Request, SubscriptionHandler, Support,
    exposure::{Exposure, Surface},
    frames::{ClientFrame, ServerFrame, Session},
    runtime::{MemoryOperationStore, RunningLimit, Runtime, StoreBounds},
    service::{Principal, Service},
    wire::ErrorCode,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;

struct Ports;
impl Authorizer for Ports {
    fn authorize<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async move { r.identity == "peer-a" })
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

struct Read;
impl Handler for Read {
    fn invoke<'a>(&'a self, r: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        Box::pin(async move { Outcome::Success(json!({"caller": r.identity})) })
    }
}

struct UntilCancelled;
impl Handler for UntilCancelled {
    fn invoke<'a>(
        &'a self,
        _: &'a Request,
        mut cancellation: Cancellation,
    ) -> PortFuture<'a, Outcome> {
        Box::pin(async move {
            cancellation.progress(json!({"started": true}));
            cancellation.cancelled().await;
            Outcome::Error(json!({"stopped": true}))
        })
    }
}

/// `ticks` sends three events and ends. `forever` sends until it is cancelled, and counts the cancellations it saw.
struct Source(Arc<AtomicUsize>);
impl SubscriptionHandler for Source {
    fn subscribe<'a>(
        &'a self,
        request: &'a Request,
        mut cancellation: Cancellation,
    ) -> PortFuture<'a, Result<mpsc::Receiver<Result<Value, Value>>, Value>> {
        let forever = request.capability.name == "forever";
        let cancelled = self.0.clone();
        Box::pin(async move {
            let (sender, receiver) = mpsc::channel(1);
            tokio::spawn(async move {
                let mut n = 0u64;
                loop {
                    if !forever && n == 3 {
                        return;
                    }
                    tokio::select! {
                        sent = sender.send(Ok(json!({"n": n}))) => {
                            if sent.is_err() { cancelled.fetch_add(1, Ordering::SeqCst); return; }
                        }
                        () = cancellation.cancelled() => {
                            cancelled.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                    }
                    n += 1;
                }
            });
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
        event_schema: json!({"type": "object"}),
        required_capabilities: vec![],
        confirmation_required: false,
        support: Support::Supported,
        metadata: herald::Metadata::default(),
        resource: None,
        secrets: herald::Secrets::default(),
        content: None,
    }
}

struct World {
    service: Arc<Service>,
    cancelled: Arc<AtomicUsize>,
}

async fn world() -> World {
    let ports = Arc::new(Ports);
    let cancelled = Arc::new(AtomicUsize::new(0));
    let mut d = Dispatcher::new(ports.clone(), ports.clone(), ports.clone(), ports.clone());
    d.register(contract("read", Kind::Query), Arc::new(Read))
        .unwrap();
    d.register(contract("wait", Kind::Operation), Arc::new(UntilCancelled))
        .unwrap();
    for name in ["ticks", "forever"] {
        d.register_subscription(
            contract(name, Kind::Subscription),
            Arc::new(Source(cancelled.clone())),
        )
        .unwrap();
    }
    let (runtime, _) = Runtime::open_limited(
        Arc::new(d),
        Arc::new(MemoryOperationStore::bounded(
            StoreBounds::new(1_000, 1).unwrap(),
            ports,
        )),
        RunningLimit::new(64, 64, Duration::from_secs(600)).unwrap(),
    )
    .await
    .unwrap();
    let exposure = ["read", "wait", "ticks", "forever"]
        .into_iter()
        .fold(Exposure::none(), |e, n| e.allow(Surface::Peer, id(n)));
    World {
        service: Arc::new(Service::new(Arc::new(runtime), exposure)),
        cancelled,
    }
}

fn session(w: &World, identity: &str) -> (Session, mpsc::Receiver<ServerFrame>) {
    let (out, frames) = mpsc::channel(2);
    (
        Session::new(
            w.service.clone(),
            Surface::Peer,
            Principal::new(identity).unwrap(),
            out,
        ),
        frames,
    )
}

async fn next(frames: &mut mpsc::Receiver<ServerFrame>) -> ServerFrame {
    tokio::time::timeout(Duration::from_secs(30), frames.recv())
        .await
        .expect("a frame arrived")
        .expect("the session is open")
}

#[tokio::test]
async fn a_peer_lists_and_calls_what_it_may_use_as_the_principal_the_channel_named() {
    let w = world().await;
    let (session, mut frames) = session(&w, "peer-a");
    session.handle(ClientFrame::List { id: 1 });
    let ServerFrame::Listed {
        id: 1,
        capabilities,
    } = next(&mut frames).await
    else {
        panic!("a list");
    };
    assert_eq!(capabilities.len(), 4);

    session.handle(ClientFrame::Call {
        id: 2,
        capability: id("read"),
        payload: json!({"input": {}}),
    });
    let ServerFrame::Result { id: 2, body } = next(&mut frames).await else {
        panic!("a result");
    };
    // Nothing in the frame could name the caller: it is the principal the channel authenticated.
    assert_eq!(body["outcome"]["Success"]["caller"], "peer-a");
}

#[tokio::test]
async fn a_peer_the_product_denies_sees_nothing_and_cannot_tell_a_capability_exists() {
    let w = world().await;
    let (session, mut frames) = session(&w, "peer-b");
    session.handle(ClientFrame::List { id: 1 });
    let ServerFrame::Listed { capabilities, .. } = next(&mut frames).await else {
        panic!("a list");
    };
    assert!(capabilities.is_empty());
    for (n, name) in [(2, "read"), (3, "nothing")] {
        session.handle(ClientFrame::Call {
            id: n,
            capability: id(name),
            payload: json!({"input": {}}),
        });
    }
    let (mut first, mut second) = (next(&mut frames).await, next(&mut frames).await);
    // Answers are not ordered, so match them by id.
    if matches!(first, ServerFrame::Error { id: 3, .. }) {
        std::mem::swap(&mut first, &mut second);
    }
    let (ServerFrame::Error { error: denied, .. }, ServerFrame::Error { error: unknown, .. }) =
        (first, second)
    else {
        panic!("two errors");
    };
    assert_eq!(denied.code, ErrorCode::NotFound);
    assert_eq!(denied, unknown);
}

#[tokio::test]
async fn a_subscription_streams_its_events_in_order_and_ends() {
    let w = world().await;
    let (session, mut frames) = session(&w, "peer-a");
    session.handle(ClientFrame::Subscribe {
        id: 7,
        capability: id("ticks"),
        input: json!({}),
    });
    for n in 0..3 {
        assert_eq!(
            next(&mut frames).await,
            ServerFrame::Event {
                id: 7,
                event: json!({"n": n})
            }
        );
    }
    assert_eq!(next(&mut frames).await, ServerFrame::End { id: 7 });
}

async fn wait_for_cancellations(w: &World, count: usize) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while w.cancelled.load(Ordering::SeqCst) < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the producer saw the cancellation");
}

#[tokio::test]
async fn unsubscribing_and_closing_the_session_both_stop_the_producer() {
    let w = world().await;
    let (session, mut frames) = session(&w, "peer-a");
    session.handle(ClientFrame::Subscribe {
        id: 1,
        capability: id("forever"),
        input: json!({}),
    });
    assert!(matches!(
        next(&mut frames).await,
        ServerFrame::Event { id: 1, .. }
    ));
    session.handle(ClientFrame::Unsubscribe { id: 1 });
    wait_for_cancellations(&w, 1).await;

    session.handle(ClientFrame::Subscribe {
        id: 2,
        capability: id("forever"),
        input: json!({}),
    });
    // Events of the first stream that were already queued come first.
    while !matches!(next(&mut frames).await, ServerFrame::Event { id: 2, .. }) {}
    // The channel going away drops the session, and with it everything still in flight.
    drop(session);
    wait_for_cancellations(&w, 2).await;
}

#[tokio::test]
async fn an_operation_is_started_followed_and_stopped_by_id() {
    let w = world().await;
    let (session, mut frames) = session(&w, "peer-a");
    session.handle(ClientFrame::Start {
        id: 1,
        capability: id("wait"),
        payload: json!({"input": {}, "idempotency_key": "k"}),
    });
    let ServerFrame::Result { id: 1, body } = next(&mut frames).await else {
        panic!("a start");
    };
    assert_eq!(body["state"], "running");
    let operation = body["operation"].as_str().unwrap().to_owned();

    // The handler's progress note is an event a client reads by cursor.
    let events = loop {
        session.handle(ClientFrame::Events {
            id: 2,
            operation: operation.clone(),
            cursor: 0,
        });
        let ServerFrame::Events { events, .. } = next(&mut frames).await else {
            panic!("events");
        };
        if events.len() >= 2 {
            break events;
        }
        tokio::task::yield_now().await;
    };
    assert_eq!(events[0].seq, 0);

    session.handle(ClientFrame::Cancel {
        id: 3,
        operation: operation.clone(),
    });
    assert_eq!(
        next(&mut frames).await,
        ServerFrame::Cancelled {
            id: 3,
            state: "cancelling".into()
        }
    );
    loop {
        session.handle(ClientFrame::Operation {
            id: 4,
            operation: operation.clone(),
        });
        let ServerFrame::Operation {
            operation: view, ..
        } = next(&mut frames).await
        else {
            panic!("an operation");
        };
        if matches!(view.state(), herald::runtime::OperationState::Completed(_)) {
            break;
        }
        tokio::task::yield_now().await;
    }
    // A detached operation outlives its session.
}

#[tokio::test]
async fn a_request_id_still_in_flight_is_refused_and_the_first_is_untouched() {
    let w = world().await;
    let (session, mut frames) = session(&w, "peer-a");
    let subscribe = || ClientFrame::Subscribe {
        id: 5,
        capability: id("forever"),
        input: json!({}),
    };
    session.handle(subscribe());
    assert!(matches!(
        next(&mut frames).await,
        ServerFrame::Event { id: 5, .. }
    ));
    session.handle(subscribe());
    // The refusal arrives among the first stream's events.
    let refusal = loop {
        if let ServerFrame::Error { error, .. } = next(&mut frames).await {
            break error;
        }
    };
    assert_eq!(refusal.code, ErrorCode::BadRequest);
}

#[test]
fn every_frame_survives_a_json_round_trip() {
    let client = [
        ClientFrame::List { id: 1 },
        ClientFrame::Call {
            id: 2,
            capability: id("a"),
            payload: json!({"input": 1}),
        },
        ClientFrame::Start {
            id: 3,
            capability: id("a"),
            payload: json!({"input": 1}),
        },
        ClientFrame::Subscribe {
            id: 4,
            capability: id("a"),
            input: json!({}),
        },
        ClientFrame::Unsubscribe { id: 4 },
        ClientFrame::Operation {
            id: 5,
            operation: "op".into(),
        },
        ClientFrame::Events {
            id: 6,
            operation: "op".into(),
            cursor: 3,
        },
        ClientFrame::Cancel {
            id: 7,
            operation: "op".into(),
        },
    ];
    for frame in client {
        let text = serde_json::to_string(&frame).unwrap();
        assert_eq!(
            serde_json::from_str::<ClientFrame>(&text).unwrap(),
            frame,
            "{text}"
        );
    }
    let server = [
        ServerFrame::Result {
            id: 1,
            body: json!({"a": 1}),
        },
        ServerFrame::Cancelled {
            id: 2,
            state: "not_running".into(),
        },
        ServerFrame::Event {
            id: 3,
            event: json!(1),
        },
        ServerFrame::End { id: 3 },
        ServerFrame::Error {
            id: 4,
            error: herald::wire::WireError::new(ErrorCode::NotFound, "no such capability"),
        },
    ];
    for frame in server {
        let text = serde_json::to_string(&frame).unwrap();
        assert_eq!(
            serde_json::from_str::<ServerFrame>(&text).unwrap(),
            frame,
            "{text}"
        );
    }
}
