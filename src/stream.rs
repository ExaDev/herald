//! Streams: a live, two-way conversation between a caller and a handler, such as a terminal.
//!
//! A stream is not an operation and not a subscription. Nothing is recorded and nothing is replayed: a message sent while nobody reads it waits in a bounded channel, and a sender that finds the channel full waits for its reader. That wait is the credit-based backpressure the README asks of an adapter, and it holds in both directions, so a slow terminal slows the process that writes to it and a fast keyboard cannot flood a process that is not reading.
//!
//! Admission is the pipeline every capability passes (authorise, support, confirmation, input, audit), run when the stream is opened. A handler that wants a stream to end returns, or drops its end; a caller that wants it to end drops its [`Connection`] or cancels, and the handler sees its channel close and its cancellation fire.

use crate::{Cancellation, PortFuture, Request};
use serde_json::Value;
use tokio::sync::mpsc;

/// How many messages wait in each direction before the sender must wait for its reader.
pub const STREAM_CREDIT: usize = 8;

/// One message of a stream. Order within a direction is the order sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamMessage {
    Text(String),
    Binary(Vec<u8>),
}

/// The handler's ends of a stream: what the caller sent, and where to send what the handler produces.
#[derive(Debug)]
pub struct Duplex {
    pub inbound: mpsc::Receiver<StreamMessage>,
    pub outbound: mpsc::Sender<StreamMessage>,
}

/// The caller's ends of a stream. Dropping it closes the stream.
#[derive(Debug)]
pub struct Connection {
    /// Send to the handler.
    pub to_handler: mpsc::Sender<StreamMessage>,
    /// Receive from the handler. `None` means the handler is done.
    pub from_handler: mpsc::Receiver<StreamMessage>,
}

/// The product's handler for a stream capability. It runs on its own task from the moment the stream opens until it returns.
pub trait StreamHandler: Send + Sync {
    /// Serves one stream. `Err` is the product's failure, which ends the stream; the caller is told the stream ended and nothing more.
    fn open<'a>(
        &'a self,
        request: &'a Request,
        duplex: Duplex,
        cancellation: Cancellation,
    ) -> PortFuture<'a, Result<(), Value>>;
}

/// A connected pair of channel ends for a new stream.
#[must_use]
pub fn pair() -> (Duplex, Connection) {
    let (to_handler, inbound) = mpsc::channel(STREAM_CREDIT);
    let (outbound, from_handler) = mpsc::channel(STREAM_CREDIT);
    (
        Duplex { inbound, outbound },
        Connection {
            to_handler,
            from_handler,
        },
    )
}
