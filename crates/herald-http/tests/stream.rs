//! A stream over WebSocket, opened with a single-use ticket instead of a header a browser cannot set.

mod common;

use common::{Policy, id, serve_with, service};
use futures_util::{SinkExt, StreamExt};
use herald::{
    Authorizer, Cancellation, Clock, Confirmer, Contract, DispatchError, Dispatcher, Kind,
    Observer, Outcome, PortFuture, Request, Support,
    exposure::{Exposure, Surface},
    stream::{Duplex, StreamHandler, StreamMessage},
};
use herald_http::Tickets;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};

/// `alice` is admitted only while `open` is true, so a test can revoke her between a ticket and its use.
struct Switch(AtomicBool);
impl Authorizer for Switch {
    fn authorize<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        let allowed = r.identity == "alice" && self.0.load(Ordering::SeqCst);
        Box::pin(async move { allowed })
    }
}
impl Confirmer for Switch {
    fn confirm<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { false })
    }
}
impl Clock for Switch {
    fn now(&self) -> u64 {
        0
    }
}
impl Observer for Switch {
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}

/// Echoes text in upper case and binary as it is, and counts the streams that ended.
struct Terminal {
    ended: Arc<AtomicUsize>,
}
impl StreamHandler for Terminal {
    fn open<'a>(
        &'a self,
        request: &'a Request,
        mut duplex: Duplex,
        _: Cancellation,
    ) -> PortFuture<'a, Result<(), Value>> {
        let session = request.input["session"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        Box::pin(async move {
            let _ = duplex
                .outbound
                .send(StreamMessage::Text(format!("ready {session}")))
                .await;
            while let Some(message) = duplex.inbound.recv().await {
                let echoed = match message {
                    StreamMessage::Text(text) => StreamMessage::Text(text.to_uppercase()),
                    binary @ StreamMessage::Binary(_) => binary,
                };
                if duplex.outbound.send(echoed).await.is_err() {
                    break;
                }
            }
            self.ended.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct World {
    base: String,
    switch: Arc<Switch>,
    ended: Arc<AtomicUsize>,
    _server: tokio::task::JoinHandle<()>,
}

async fn world(ttl: Duration) -> World {
    let switch = Arc::new(Switch(AtomicBool::new(true)));
    let ended = Arc::new(AtomicUsize::new(0));
    let mut d = Dispatcher::new(
        switch.clone(),
        switch.clone(),
        switch.clone(),
        switch.clone(),
    );
    d.register_stream(
        Contract {
            id: id("terminal"),
            kind: Kind::Stream,
            input_schema: json!({"type": "object", "required": ["session"],
                "properties": {"session": {"type": "string"}}, "additionalProperties": false}),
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
        },
        Arc::new(Terminal {
            ended: ended.clone(),
        }),
    )
    .unwrap();
    let exposure = Exposure::none().allow(Surface::Api, id("terminal"));
    let service = service(Arc::new(d), exposure, None).await;
    let (base, server) = serve_with(&service, Some(Tickets::new(ttl))).await;
    let _ = Policy;
    World {
        base,
        switch,
        ended,
        _server: server,
    }
}

async fn ticket(w: &World, token: &str, body: Value) -> reqwest::Response {
    Client::new()
        .post(format!("{}/capabilities/terminal/1/stream", w.base))
        .header("authorization", format!("Bearer {token}"))
        .json(&body)
        .send()
        .await
        .unwrap()
}

/// Opens the WebSocket the way a browser does: no credentials, the ticket as a subprotocol.
async fn open(
    w: &World,
    protocol: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::Error,
> {
    let url = w.base.replace("http://", "ws://") + "/streams";
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(protocol).unwrap(),
    );
    connect_async(request).await.map(|(socket, _)| socket)
}

async fn issued(w: &World) -> String {
    let response = ticket(w, "alice-token", json!({"session": "s1"})).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body: Value = response.json().await.unwrap();
    body["protocol"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_ticket_opens_a_stream_that_carries_text_and_binary_both_ways() {
    let w = world(Duration::from_secs(30)).await;
    let protocol = issued(&w).await;
    let mut socket = open(&w, &protocol).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::Text("ready s1".into())
    );
    socket.send(Message::Text("ls -l".into())).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::Text("LS -L".into())
    );
    socket
        .send(Message::Binary(vec![9, 8, 7].into()))
        .await
        .unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::Binary(vec![9, 8, 7].into())
    );
    // The client closing ends the handler.
    socket.close(None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while w.ended.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the handler saw the stream end");
}

#[tokio::test]
async fn a_ticket_works_once_and_only_for_whoever_it_was_issued_to() {
    let w = world(Duration::from_secs(30)).await;
    let protocol = issued(&w).await;
    assert!(open(&w, &protocol).await.is_ok());
    // Used up.
    assert!(open(&w, &protocol).await.is_err());
    // Not a ticket at all.
    assert!(open(&w, "herald.ticket.deadbeef").await.is_err());
    // A caller who may not open the stream gets no ticket and cannot tell the capability exists.
    let denied = ticket(&w, "bob-token", json!({"session": "s"})).await;
    let unknown = Client::new()
        .post(format!("{}/capabilities/nothing/1/stream", w.base))
        .header("authorization", "Bearer bob-token")
        .json(&json!({"session": "s"}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), unknown.status());
    assert_eq!(denied.text().await.unwrap(), unknown.text().await.unwrap());
    // A bad input is refused when the ticket is asked for, not when it is used.
    let invalid = ticket(&w, "alice-token", json!({"surprise": true})).await;
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_ticket_expires() {
    let w = world(Duration::from_millis(50)).await;
    let protocol = issued(&w).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(open(&w, &protocol).await.is_err());
}

#[tokio::test]
async fn the_product_decides_again_when_the_ticket_is_used() {
    let w = world(Duration::from_secs(30)).await;
    let protocol = issued(&w).await;
    // Between asking for the ticket and using it, the caller is no longer admitted.
    w.switch.0.store(false, Ordering::SeqCst);
    assert!(open(&w, &protocol).await.is_err());
}

#[tokio::test]
async fn the_document_describes_the_ticket_route_and_the_stream() {
    let w = world(Duration::from_secs(30)).await;
    let document: Value = Client::new()
        .get(format!("{}/openapi.json", w.base))
        .header("authorization", "Bearer alice-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        document["paths"]["/v1/capabilities/terminal/1/stream"]["post"]["responses"]["201"]
            .is_object()
    );
    assert!(document["paths"]["/v1/streams"]["get"].is_object());
}
