//! Streams over WebSocket, authorised by a single-use ticket.
//!
//! A browser cannot set an `Authorization` header on a WebSocket, so the stream is opened in two steps. An authenticated `POST /v1/capabilities/{name}/{version}/stream` runs the request's admission checks and answers with a ticket. The client then opens `GET /v1/streams` and offers the subprotocol `herald.ticket.<ticket>`, which a browser can set. The ticket is checked once, names the caller it was issued to, expires quickly and is not given to anyone else.
//!
//! Opening the stream runs the whole admission pipeline again and records it, as for any other capability, so a caller the product no longer admits is refused even with a ticket in hand. A ticket carries the product data (the [`herald::Context`]) of the authentication that issued it, so a product whose authentication can lapse, such as a revoked token, checks that in its authoriser.
//!
//! Messages are text or binary and go both ways through bounded channels, so a slow reader slows its writer: the socket is not read while the handler is not taking messages, and the handler's output is not read while the socket is not taking them.

use axum::{
    extract::ws::{Message, WebSocket},
    http::{HeaderMap, header},
};
use futures_util::{SinkExt, StreamExt};
use herald::{
    CapabilityId, PortFuture,
    service::Principal,
    stream::{Connection, StreamMessage},
};
use herald_boundary::{Authentication, Authenticator};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// The subprotocol a client offers, followed by its ticket.
pub const TICKET_PROTOCOL: &str = "herald.ticket.";

/// The most tickets that can be outstanding at once, so a caller cannot ask for tickets without bound.
pub const MAX_OUTSTANDING_TICKETS: usize = 4096;

struct Issued {
    principal: Principal,
    capability: CapabilityId,
    input: Value,
    expires: Instant,
}

/// What a redeemed ticket was issued for.
pub struct Redeemed {
    pub principal: Principal,
    pub capability: CapabilityId,
    pub input: Value,
}

/// The tickets issued and not yet used. Share one between [`ticketed`] and the routes.
#[derive(Clone)]
pub struct Tickets {
    issued: Arc<Mutex<HashMap<String, Issued>>>,
    ttl: Duration,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tickets")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl Tickets {
    /// Tickets that expire `ttl` after they are issued.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            issued: Arc::default(),
            ttl,
        }
    }

    /// How long a ticket lives.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn prune(issued: &mut HashMap<String, Issued>) {
        let now = Instant::now();
        issued.retain(|_, ticket| ticket.expires > now);
    }

    /// A new ticket for `principal` to open `capability` with `input`, or `None` when too many are outstanding or no random bytes could be had.
    pub(crate) fn issue(
        &self,
        principal: Principal,
        capability: CapabilityId,
        input: Value,
    ) -> Option<String> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).ok()?;
        let ticket: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut issued = self.issued.lock().expect("ticket lock is never poisoned");
        Self::prune(&mut issued);
        if issued.len() >= MAX_OUTSTANDING_TICKETS {
            return None;
        }
        issued.insert(
            ticket.clone(),
            Issued {
                principal,
                capability,
                input,
                expires: Instant::now() + self.ttl,
            },
        );
        Some(ticket)
    }

    /// The caller a live ticket was issued to, without using it up. Authentication needs this before the route that redeems it runs.
    pub(crate) fn peek(&self, ticket: &str) -> Option<Principal> {
        let issued = self.issued.lock().expect("ticket lock is never poisoned");
        issued
            .get(ticket)
            .filter(|ticket| ticket.expires > Instant::now())
            .map(|ticket| ticket.principal.clone())
    }

    /// Uses a live ticket up. A second attempt, or one after it expired, gets nothing.
    pub(crate) fn redeem(&self, ticket: &str) -> Option<Redeemed> {
        let mut issued = self.issued.lock().expect("ticket lock is never poisoned");
        let ticket = issued.remove(ticket)?;
        (ticket.expires > Instant::now()).then_some(Redeemed {
            principal: ticket.principal,
            capability: ticket.capability,
            input: ticket.input,
        })
    }
}

/// The ticket a request offers as a subprotocol, if it offers one.
pub(crate) fn ticket_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::SEC_WEBSOCKET_PROTOCOL)?
        .to_str()
        .ok()?
        .split(',')
        .map(str::trim)
        .find_map(|protocol| protocol.strip_prefix(TICKET_PROTOCOL))
        .map(str::to_owned)
}

struct Ticketed {
    inner: Arc<dyn Authenticator>,
    tickets: Tickets,
}

impl Authenticator for Ticketed {
    fn authenticate<'a>(&'a self, headers: &'a HeaderMap) -> PortFuture<'a, Authentication> {
        Box::pin(async move {
            // A request with credentials is authenticated as the product says. Only one without, which is how a browser opens a WebSocket, may offer a ticket.
            if !headers.contains_key(header::AUTHORIZATION)
                && let Some(ticket) = ticket_of(headers)
            {
                return match self.tickets.peek(&ticket) {
                    Some(principal) => Authentication::Authenticated(principal),
                    None => Authentication::Rejected,
                };
            }
            self.inner.authenticate(headers).await
        })
    }
}

/// An authenticator that is `inner`, and that also accepts a live ticket from a request that carries no credentials, as the caller the ticket was issued to. Give the boundary this one when streams are served.
#[must_use]
pub fn ticketed(inner: Arc<dyn Authenticator>, tickets: Tickets) -> Arc<dyn Authenticator> {
    Arc::new(Ticketed { inner, tickets })
}

fn message_of(message: &StreamMessage) -> Message {
    match message {
        StreamMessage::Text(text) => Message::Text(text.clone().into()),
        StreamMessage::Binary(bytes) => Message::Binary(bytes.clone().into()),
    }
}

/// Joins a WebSocket to a stream until either side ends. Each direction is its own task, so one that is waiting for its reader never holds up the other, and ending either ends both.
pub(crate) async fn bridge(
    socket: WebSocket,
    connection: Connection,
    stop: tokio::sync::watch::Sender<bool>,
) {
    let (mut socket_out, mut socket_in) = socket.split();
    let Connection {
        to_handler,
        mut from_handler,
    } = connection;
    let inbound = tokio::spawn(async move {
        while let Some(Ok(message)) = socket_in.next().await {
            let message = match message {
                Message::Text(text) => StreamMessage::Text(text.as_str().to_owned()),
                Message::Binary(bytes) => StreamMessage::Binary(bytes.to_vec()),
                Message::Close(_) => return,
                Message::Ping(_) | Message::Pong(_) => continue,
            };
            // A full channel holds this task, so the socket is not read until the handler is.
            if to_handler.send(message).await.is_err() {
                return;
            }
        }
    });
    let mut outbound = tokio::spawn(async move {
        while let Some(message) = from_handler.recv().await {
            if socket_out.send(message_of(&message)).await.is_err() {
                return;
            }
        }
        let _ = socket_out.send(Message::Close(None)).await;
    });
    let mut inbound = inbound;
    tokio::select! {
        _ = &mut inbound => outbound.abort(),
        _ = &mut outbound => inbound.abort(),
    }
    // The stream is over: tell the handler to stop what it is doing.
    let _ = stop.send(true);
}
