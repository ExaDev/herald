//! Work that outlives a request, over the HTTP and MCP adapters: a subscription (server-sent events, progress notifications) and stopping a running operation by id.

use axum::http::{HeaderMap, header};
use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Kind, Observer, Outcome, PortFuture, Request, SubscriptionHandler, Support,
    exposure::{Exposure, Surface},
    runtime::{MemoryOperationStore, RunningLimit, Runtime, StoreBounds},
    service::{Principal, Service},
};
use herald_boundary::{Authentication, Authenticator, Boundary, Limits, OriginPolicy};
use herald_mcp::{HeraldMcp, rmcp};
use reqwest::Client;
use rmcp::{
    ClientHandler, ServiceExt,
    model::{CallToolRequestParams, ProgressNotificationParam},
    service::NotificationContext,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;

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

/// Waits until it is asked to stop, and answers with an error outcome that says so.
struct UntilCancelled {
    started: Arc<AtomicUsize>,
}
impl herald::Handler for UntilCancelled {
    fn invoke<'a>(
        &'a self,
        _: &'a Request,
        mut cancellation: Cancellation,
    ) -> PortFuture<'a, Outcome> {
        self.started.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            cancellation.cancelled().await;
            Outcome::Error(json!({"stopped": true}))
        })
    }
}

/// `ticks` sends `count` events and ends. `forever` sends events until it is cancelled, and counts the cancellations it saw.
struct Source {
    cancelled: Arc<AtomicUsize>,
}
impl SubscriptionHandler for Source {
    fn subscribe<'a>(
        &'a self,
        request: &'a Request,
        mut cancellation: Cancellation,
    ) -> PortFuture<'a, Result<mpsc::Receiver<Result<Value, Value>>, Value>> {
        let forever = request.capability.name == "forever";
        let count = request.input["count"].as_u64().unwrap_or(0);
        let cancelled = self.cancelled.clone();
        Box::pin(async move {
            let (sender, receiver) = mpsc::channel(1);
            tokio::spawn(async move {
                let mut n = 0u64;
                loop {
                    if !forever && n == count {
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

struct Tokens;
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

fn id(name: &str) -> CapabilityId {
    CapabilityId {
        name: name.into(),
        version: 1,
    }
}

struct World {
    service: Arc<Service>,
    cancelled: Arc<AtomicUsize>,
    started: Arc<AtomicUsize>,
    base: String,
    _server: tokio::task::JoinHandle<()>,
}

async fn world() -> World {
    let policy = Arc::new(Policy);
    let cancelled = Arc::new(AtomicUsize::new(0));
    let source = Arc::new(Source {
        cancelled: cancelled.clone(),
    });
    let mut d = Dispatcher::new(
        policy.clone(),
        policy.clone(),
        policy.clone(),
        policy.clone(),
    );
    for name in ["ticks", "forever"] {
        d.register_subscription(
            Contract {
                id: id(name),
                kind: Kind::Subscription,
                input_schema: json!({"type":"object","properties":{"count":{"type":"integer"}},"additionalProperties":false}),
                output_schema: json!(true),
                error_schema: json!({"type":"object"}),
                event_schema: json!({"type":"object","required":["n"],"properties":{"n":{"type":"integer"}}}),
                required_capabilities: vec![],
                confirmation_required: false,
                support: Support::Supported,
                metadata: herald::Metadata::default(),
                resource: None,
                secrets: herald::Secrets::default(),
            },
            source.clone(),
        )
        .unwrap();
    }
    let started = Arc::new(AtomicUsize::new(0));
    d.register(
        Contract {
            id: id("wait"),
            kind: Kind::Operation,
            input_schema: json!({"type":"object"}),
            output_schema: json!({"type":"object"}),
            error_schema: json!({"type":"object"}),
            event_schema: json!(true),
            required_capabilities: vec![],
            confirmation_required: false,
            support: Support::Supported,
            metadata: herald::Metadata::default(),
            resource: None,
            secrets: herald::Secrets::default(),
        },
        Arc::new(UntilCancelled {
            started: started.clone(),
        }),
    )
    .unwrap();
    let d = Arc::new(d);
    let (runtime, _) = Runtime::open_limited(
        d,
        Arc::new(MemoryOperationStore::bounded(
            StoreBounds::new(1_000, 1).unwrap(),
            Arc::new(Policy),
        )),
        RunningLimit::new(64, 64, Duration::from_secs(600)).unwrap(),
    )
    .await
    .unwrap();
    let exposure = ["ticks", "forever", "wait"]
        .into_iter()
        .fold(Exposure::none(), |e, n| {
            e.allow(Surface::Api, id(n)).allow(Surface::Mcp, id(n))
        });
    let service = Arc::new(Service::new(Arc::new(runtime), exposure));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin_policy = OriginPolicy::new(
        [format!("127.0.0.1:{port}")],
        ["https://app.example.test".to_string()],
    )
    .unwrap();
    let boundary = Boundary::new(
        Arc::new(Tokens),
        origin_policy,
        Limits::new(Duration::from_secs(60), 64, 64).unwrap(),
    )
    .unwrap();
    let app = herald_boundary::Guarded::new(
        herald_http::routes(service.clone(), &boundary).unwrap(),
        boundary,
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    World {
        service,
        cancelled,
        started,
        base: format!("http://127.0.0.1:{port}/v1"),
        _server: server,
    }
}

/// Reads server-sent events until `want` frames have arrived, as `(event, data)` pairs.
async fn frames(response: &mut reqwest::Response, want: usize) -> Vec<(String, Value)> {
    let mut text = String::new();
    let mut found = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        while found.len() < want {
            let Some(chunk) = response.chunk().await.unwrap() else {
                break;
            };
            text.push_str(std::str::from_utf8(&chunk).unwrap());
            while let Some(end) = text.find("\n\n") {
                let frame: String = text.drain(..end + 2).collect();
                let (mut event, mut data) = (String::new(), String::new());
                for line in frame.lines() {
                    if let Some(rest) = line.strip_prefix("event:") {
                        event = rest.trim().to_owned();
                    } else if let Some(rest) = line.strip_prefix("data:") {
                        data = rest.trim().to_owned();
                    }
                }
                if !event.is_empty() {
                    found.push((event, serde_json::from_str(&data).unwrap()));
                }
            }
        }
    })
    .await
    .expect("the frames arrived");
    found
}

async fn open(w: &World, token: &str, name: &str, body: Value) -> reqwest::Response {
    Client::new()
        .post(format!("{}/capabilities/{name}/1/subscribe", w.base))
        .header("authorization", format!("Bearer {token}"))
        .json(&body)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn http_streams_each_event_as_a_frame_and_ends_with_the_source() {
    let w = world().await;
    let mut response = open(&w, "alice-token", "ticks", json!({"count": 3})).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let got = frames(&mut response, 3).await;
    assert_eq!(
        got,
        (0..3)
            .map(|n| ("event".to_owned(), json!({"n": n})))
            .collect::<Vec<_>>()
    );
    // The source has ended, so the stream does.
    assert!(response.chunk().await.unwrap().is_none());
}

#[tokio::test]
async fn http_cancels_the_producer_when_the_client_goes_away() {
    let w = world().await;
    let mut response = open(&w, "alice-token", "forever", json!({})).await;
    frames(&mut response, 2).await;
    drop(response);
    tokio::time::timeout(Duration::from_secs(30), async {
        while w.cancelled.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the producer saw the cancellation");
}

#[tokio::test]
async fn http_denies_a_subscription_like_an_unknown_capability_and_keeps_kinds_apart() {
    let w = world().await;
    let denied = open(&w, "bob-token", "ticks", json!({"count": 1})).await;
    let unknown = open(&w, "bob-token", "nothing", json!({})).await;
    assert_eq!(denied.status(), unknown.status());
    assert_eq!(denied.text().await.unwrap(), unknown.text().await.unwrap());
    // A subscription is not callable, and what is not a subscription cannot be subscribed to.
    let call = Client::new()
        .post(format!("{}/capabilities/ticks/1/call", w.base))
        .header("authorization", "Bearer alice-token")
        .json(&json!({"input": {"count": 1}}))
        .send()
        .await
        .unwrap();
    assert_eq!(call.status(), 404);
    let bad = open(&w, "alice-token", "ticks", json!({"count": "many"})).await;
    assert_eq!(bad.status(), 422);
}

#[tokio::test]
async fn http_lists_a_subscription_with_its_event_schema_and_documents_its_route() {
    let w = world().await;
    let listed: Value = Client::new()
        .get(format!("{}/capabilities", w.base))
        .header("authorization", "Bearer alice-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ticks = listed["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"]["name"] == "ticks")
        .expect("the subscription is listed");
    assert_eq!(ticks["kind"], "Subscription");
    assert_eq!(ticks["event_schema"]["required"], json!(["n"]));
    let document: Value = Client::new()
        .get(format!("{}/openapi.json", w.base))
        .header("authorization", "Bearer alice-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let route = &document["paths"]["/v1/capabilities/ticks/1/subscribe"]["post"];
    assert!(route["responses"]["200"]["content"]["text/event-stream"].is_object());
    assert!(document["paths"]["/v1/capabilities/ticks/1/call"].is_null());
}

/// Collects the progress notifications a call receives.
#[derive(Clone, Default)]
struct Collector(Arc<Mutex<Vec<ProgressNotificationParam>>>);
impl ClientHandler for Collector {
    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _: NotificationContext<rmcp::service::RoleClient>,
    ) {
        self.0.lock().unwrap().push(params);
    }
}

async fn mcp_client(
    w: &World,
    identity: &str,
    collector: Collector,
) -> rmcp::service::RunningService<rmcp::service::RoleClient, Collector> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handler = HeraldMcp::stdio(w.service.clone(), Principal::new(identity).unwrap());
    tokio::spawn(async move {
        let _ = handler.serve(server_io).await.unwrap().waiting().await;
    });
    collector.serve(client_io).await.unwrap()
}

#[tokio::test]
async fn mcp_sends_each_event_as_a_progress_notification_and_returns_the_count() {
    let w = world().await;
    let collector = Collector::default();
    let client = mcp_client(&w, "alice", collector.clone()).await;
    let tools = client.list_all_tools().await.unwrap();
    let tool = tools
        .iter()
        .find(|t| t.name == "ticks.v1")
        .expect("the subscription is a tool");
    assert_eq!(
        tool.annotations.as_ref().unwrap().read_only_hint,
        Some(true)
    );

    let mut arguments = serde_json::Map::new();
    arguments.insert("count".into(), json!(3));
    let mut call = CallToolRequestParams::new("ticks.v1");
    call.arguments = Some(arguments);
    let result = client.call_tool(call).await.unwrap();
    assert_eq!(result.structured_content, Some(json!({"events": 3})));
    // Notifications are delivered before the result, in order.
    let received = collector.0.lock().unwrap().clone();
    let messages: Vec<Value> = received
        .iter()
        .map(|p| serde_json::from_str(p.message.as_ref().unwrap()).unwrap())
        .collect();
    assert_eq!(messages, [json!({"n":0}), json!({"n":1}), json!({"n":2})]);
    assert_eq!(
        received.iter().map(|p| p.progress).collect::<Vec<_>>(),
        [1.0, 2.0, 3.0]
    );
}

async fn start_wait(w: &World, token: &str) -> String {
    let started: Value = Client::new()
        .post(format!("{}/capabilities/wait/1/start", w.base))
        .header("authorization", format!("Bearer {token}"))
        .json(&json!({"input": {}, "idempotency_key": "k"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(started["state"], "running", "{started}");
    tokio::time::timeout(Duration::from_secs(30), async {
        while w.started.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the handler started");
    started["operation"].as_str().unwrap().to_owned()
}

async fn finished(w: &World, operation: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let view: Value = Client::new()
                .get(format!("{}/operations/{operation}", w.base))
                .header("authorization", "Bearer alice-token")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if view["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["state"].get("Completed").is_some())
            {
                return view;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the operation finished")
}

#[tokio::test]
async fn http_stops_a_running_operation_by_id_for_its_owner_alone() {
    let w = world().await;
    let operation = start_wait(&w, "alice-token").await;
    let cancel = |token: &'static str, operation: String| {
        let url = format!("{}/operations/{operation}/cancel", w.base);
        async move {
            Client::new()
                .post(url)
                .header("authorization", format!("Bearer {token}"))
                .send()
                .await
                .unwrap()
        }
    };
    // Another caller, and an operation that does not exist, are the same answer.
    let other = cancel("bob-token", operation.clone()).await;
    let missing = cancel("alice-token", "nothing".to_owned()).await;
    assert_eq!(other.status(), 404);
    assert_eq!(missing.status(), 404);
    assert_eq!(other.text().await.unwrap(), missing.text().await.unwrap());

    let stopping = cancel("alice-token", operation.clone()).await;
    assert_eq!(stopping.status(), 202);
    assert_eq!(
        stopping.json::<Value>().await.unwrap(),
        json!({"state": "cancelling"})
    );
    let view = finished(&w, &operation).await;
    assert!(view.to_string().contains("stopped"));
    let again = cancel("alice-token", operation).await;
    assert_eq!(again.status(), 200);
    assert_eq!(
        again.json::<Value>().await.unwrap(),
        json!({"state": "not_running"})
    );
}

#[tokio::test]
async fn mcp_stops_a_running_operation_by_id() {
    let w = world().await;
    let operation = start_wait(&w, "alice-token").await;
    let client = mcp_client(&w, "alice", Collector::default()).await;
    assert!(
        client
            .list_all_tools()
            .await
            .unwrap()
            .iter()
            .any(|t| t.name == "herald.cancel")
    );
    let mut arguments = serde_json::Map::new();
    arguments.insert("id".into(), json!(operation));
    let mut call = CallToolRequestParams::new("herald.cancel");
    call.arguments = Some(arguments);
    let result = client.call_tool(call).await.unwrap();
    assert_eq!(
        result.structured_content,
        Some(json!({"state": "cancelling"}))
    );
    finished(&w, &operation).await;
}
