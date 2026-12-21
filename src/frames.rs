//! Capabilities over a product's own authenticated channel.
//!
//! A product that already has an authenticated, ordered, bidirectional channel to its peers (a TLS connection that names each device, say) can carry Herald over it instead of exposing a network adapter. [`ClientFrame`] and [`ServerFrame`] are the two serialisable message sets, and a [`Session`] serves one connection: it takes the frames the channel delivers and answers on the channel's sender.
//!
//! The caller is the [`Principal`] the channel authenticated, fixed when the session is opened. Nothing in a frame names or changes it, and the product's own ports decide, as for any other adapter, so a peer sees `not_found` for what it may not use. A frame carries a request id the client chooses, and every answer to it carries the same id, so any number of requests can be in flight on one channel.
//!
//! A call, a start, a read and a cancel each get one answer. A subscription answers with one [`ServerFrame::Event`] per event and then an [`ServerFrame::End`], or a [`ServerFrame::Error`] that ends it, and the client stops one with [`ClientFrame::Unsubscribe`]. Answers go out through a bounded sender, so a slow channel slows a subscription's producer instead of growing a queue, and closing the session cancels every call and subscription still in flight on it. An operation started with [`ClientFrame::Start`] is detached and keeps running when the channel goes away, as one started over HTTP does.

use crate::{
    Cancellation, CapabilityId,
    exposure::Surface,
    runtime::{OperationEvent, OperationId, OperationView},
    service::{Descriptor, Mode, Principal, Service, Shape},
    wire::{ErrorCode, WireError},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, watch};

/// What a client sends. `id` names the request in every answer to it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    /// The capabilities the caller may use.
    List { id: u64 },
    /// Run a capability to completion. `payload` is the body the HTTP adapter's `call` route takes: `{"input", "idempotency_key"?, "confirmation"?}`.
    Call {
        id: u64,
        capability: CapabilityId,
        payload: Value,
    },
    /// Return once an operation is running. `payload` is as for `Call`.
    Start {
        id: u64,
        capability: CapabilityId,
        payload: Value,
    },
    /// Open a subscription. `input` is the capability's input.
    Subscribe {
        id: u64,
        capability: CapabilityId,
        input: Value,
    },
    /// Stop the subscription opened by the request `id`.
    Unsubscribe { id: u64 },
    /// Read an operation the caller started.
    Operation { id: u64, operation: String },
    /// Read an operation's events from a cursor, the number already seen.
    Events {
        id: u64,
        operation: String,
        cursor: u64,
    },
    /// Ask the handler of a running operation to stop.
    Cancel { id: u64, operation: String },
}

/// What the server sends back, each answer carrying the `id` of the request it answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Listed {
        id: u64,
        capabilities: Vec<Descriptor>,
    },
    /// The body of a call or a start, as the HTTP adapter returns it.
    Result {
        id: u64,
        body: Value,
    },
    Operation {
        id: u64,
        operation: OperationView,
    },
    Events {
        id: u64,
        events: Vec<OperationEvent>,
    },
    /// What a cancel did: `cancelling` or `not_running`.
    Cancelled {
        id: u64,
        state: String,
    },
    /// One event of the subscription opened by the request `id`.
    Event {
        id: u64,
        event: Value,
    },
    /// The subscription ended because its source did.
    End {
        id: u64,
    },
    /// The request failed, and a subscription it opened is over.
    Error {
        id: u64,
        error: WireError,
    },
}

/// One connection's worth of requests.
pub struct Session {
    service: Arc<Service>,
    surface: Surface,
    principal: Principal,
    out: mpsc::Sender<ServerFrame>,
    /// The requests in flight, each with the signal that stops it.
    active: Arc<Mutex<HashMap<u64, watch::Sender<bool>>>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("surface", &self.surface)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A session for `principal`, whom the channel authenticated, reaching the capabilities exposed on `surface`. Answers go to `out`: give it a small bound, since it is what slows a subscription whose reader is slow.
    pub fn new(
        service: Arc<Service>,
        surface: Surface,
        principal: Principal,
        out: mpsc::Sender<ServerFrame>,
    ) -> Self {
        Self {
            service,
            surface,
            principal,
            out,
            active: Arc::default(),
        }
    }

    /// Serves one frame. The request runs on its own task, so frames are never held up behind a slow one, and this returns at once.
    pub fn handle(&self, frame: ClientFrame) {
        match frame {
            ClientFrame::Unsubscribe { id } => self.stop(id),
            ClientFrame::List { id } => {
                let (service, principal, surface) = self.parts();
                self.run(id, move |_| async move {
                    Ok(ServerFrame::Listed {
                        id,
                        capabilities: service.list(&principal, surface).await,
                    })
                });
            }
            ClientFrame::Call {
                id,
                capability,
                payload,
            } => self.execute(id, capability, payload, Mode::Call),
            ClientFrame::Start {
                id,
                capability,
                payload,
            } => self.execute(id, capability, payload, Mode::Start),
            ClientFrame::Subscribe {
                id,
                capability,
                input,
            } => self.subscribe(id, capability, input),
            ClientFrame::Operation { id, operation } => {
                let (service, principal, surface) = self.parts();
                self.run(id, move |_| async move {
                    let operation = service
                        .operation(&principal, surface, &OperationId(operation))
                        .await?;
                    Ok(ServerFrame::Operation { id, operation })
                });
            }
            ClientFrame::Events {
                id,
                operation,
                cursor,
            } => {
                let (service, principal, surface) = self.parts();
                self.run(id, move |_| async move {
                    let events = service
                        .events_after(&principal, surface, &OperationId(operation), cursor)
                        .await?;
                    Ok(ServerFrame::Events { id, events })
                });
            }
            ClientFrame::Cancel { id, operation } => {
                let (service, principal, surface) = self.parts();
                self.run(id, move |_| async move {
                    let state = match service
                        .cancel(&principal, surface, &OperationId(operation))
                        .await?
                    {
                        crate::runtime::Cancelled::Requested => "cancelling",
                        crate::runtime::Cancelled::NotRunning => "not_running",
                    };
                    Ok(ServerFrame::Cancelled {
                        id,
                        state: state.to_owned(),
                    })
                });
            }
        }
    }

    /// Cancels every call and subscription still in flight. The channel closing calls this, through the drop of the session.
    pub fn close(&self) {
        for (_, stop) in self
            .active
            .lock()
            .expect("active lock is never poisoned")
            .drain()
        {
            let _ = stop.send(true);
        }
    }

    fn parts(&self) -> (Arc<Service>, Principal, Surface) {
        (
            Arc::clone(&self.service),
            self.principal.clone(),
            self.surface,
        )
    }

    fn stop(&self, id: u64) {
        if let Some(stop) = self
            .active
            .lock()
            .expect("active lock is never poisoned")
            .remove(&id)
        {
            let _ = stop.send(true);
        }
    }

    /// Registers request `id` and returns what stops it, or answers that the id is already in use.
    fn begin(&self, id: u64) -> Option<Cancellation> {
        let mut active = self.active.lock().expect("active lock is never poisoned");
        if active.contains_key(&id) {
            drop(active);
            let out = self.out.clone();
            tokio::spawn(async move {
                let _ = out
                    .send(ServerFrame::Error {
                        id,
                        error: WireError::new(
                            ErrorCode::BadRequest,
                            "a request with this id is still in flight",
                        ),
                    })
                    .await;
            });
            return None;
        }
        let (stop, cancellation) = crate::cancellation();
        active.insert(id, stop);
        Some(cancellation)
    }

    /// Runs `work` for request `id` and sends its one answer, or its error.
    fn run<F, Fut>(&self, id: u64, work: F)
    where
        F: FnOnce(Cancellation) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<ServerFrame, WireError>> + Send,
    {
        let Some(cancellation) = self.begin(id) else {
            return;
        };
        let (out, active) = (self.out.clone(), Arc::clone(&self.active));
        tokio::spawn(async move {
            let frame = work(cancellation)
                .await
                .unwrap_or_else(|error| ServerFrame::Error { id, error });
            active
                .lock()
                .expect("active lock is never poisoned")
                .remove(&id);
            let _ = out.send(frame).await;
        });
    }

    fn execute(&self, id: u64, capability: CapabilityId, payload: Value, mode: Mode) {
        let (service, principal, surface) = self.parts();
        self.run(id, move |cancellation| async move {
            let prepared = service
                .prepare(&principal, surface, &capability, payload, |_| {
                    Shape::EnvelopeWait
                })
                .await?;
            let executed = service.execute(prepared, mode, cancellation).await?;
            Ok(ServerFrame::Result {
                id,
                body: executed.body(),
            })
        });
    }

    fn subscribe(&self, id: u64, capability: CapabilityId, input: Value) {
        let Some(cancellation) = self.begin(id) else {
            return;
        };
        let (service, principal, surface) = self.parts();
        let (out, active) = (self.out.clone(), Arc::clone(&self.active));
        tokio::spawn(async move {
            let opened = async {
                let prepared = service
                    .prepare(&principal, surface, &capability, input, |_| Shape::Direct)
                    .await?;
                service.subscribe(prepared, cancellation.clone()).await
            }
            .await;
            let mut subscription = match opened {
                Ok(subscription) => subscription,
                Err(error) => {
                    active
                        .lock()
                        .expect("active lock is never poisoned")
                        .remove(&id);
                    let _ = out.send(ServerFrame::Error { id, error }).await;
                    return;
                }
            };
            let mut stopped = cancellation;
            let last = loop {
                tokio::select! {
                    next = subscription.recv() => match next {
                        Some(Ok(event)) => {
                            if out.send(ServerFrame::Event { id, event }).await.is_err() {
                                break None;
                            }
                        }
                        Some(Err(error)) => break Some(ServerFrame::Error { id, error }),
                        None => break Some(ServerFrame::End { id }),
                    },
                    () = stopped.cancelled() => break None,
                }
            };
            active
                .lock()
                .expect("active lock is never poisoned")
                .remove(&id);
            if let Some(last) = last {
                let _ = out.send(last).await;
            }
        });
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}
