//! Content: the bytes behind a name, which are too large and too long-lived to be a capability's input or output.
//!
//! A content capability is one verb on one kind of thing: reading it, replacing it or removing it. Its contract's input schema describes the metadata that names the thing (a folder and a path, say), and the body travels beside that metadata as a stream, never inside it, so a body is never held in an operation record, validated as JSON or limited by the size of a request's input.
//!
//! The same pipeline as every other capability admits a request first: the product's authoriser, support, confirmation, input validation and the audit record all run before the handler sees a byte. A handler is told what the caller's preconditions are and decides whether they hold, since only it can compare an entity tag with the thing it names.

use crate::{Cancellation, PortFuture, Request};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// What a content capability does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContentVerb {
    /// Send the bytes to the caller.
    Read,
    /// Replace the bytes with what the caller sends.
    Write,
    /// Remove the thing.
    Remove,
}

/// The contract's statement about its content: which verb it is, and for a write the media types it accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContentSpec {
    pub verb: ContentVerb,
    /// The media types a write accepts, each as `type/subtype`. Empty accepts any.
    #[serde(default)]
    pub media_types: Vec<String>,
}

/// What is known about the bytes without reading them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentMeta {
    /// An opaque tag that changes whenever the bytes do, which a later request names in a precondition.
    pub etag: Option<String>,
    /// The media type as `type/subtype`.
    pub media_type: String,
    /// The length in bytes, when it is known before the bytes are sent.
    pub length: Option<u64>,
    /// Where the bytes are now, when that is not the name the request used. A write that the product kept as a copy beside the thing it was asked to replace names the copy here, so the caller does not mistake it for the original.
    pub location: Option<String>,
}

/// What the caller requires of the thing's current state. A handler that finds a precondition false answers with [`ContentFailure::PreconditionFailed`], or for a read whose `if_none_match` holds with [`Download::NotModified`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Precondition {
    /// Proceed only if the thing's tag is one of these. `*` means that it exists.
    pub if_match: Option<String>,
    /// Proceed only if the thing's tag is none of these. `*` means that it does not exist.
    pub if_none_match: Option<String>,
}

/// A stream of body chunks. The channel is bounded, so a reader that falls behind slows its writer instead of growing a queue, and an `Err` ends the body early with the product's error.
pub type Chunks = mpsc::Receiver<Result<Vec<u8>, Value>>;

/// What a read produces.
#[derive(Debug)]
pub enum Download {
    /// The bytes, and what is known about them.
    Body { meta: ContentMeta, body: Chunks },
    /// The caller's `if_none_match` matched, so there is nothing to send.
    NotModified(ContentMeta),
}

/// What a write is given.
#[derive(Debug)]
pub struct Upload {
    pub media_type: String,
    /// The length the caller declared, when it did.
    pub length: Option<u64>,
    pub body: Chunks,
}

/// Why a handler could not serve a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentFailure {
    /// There is nothing by that name.
    NotFound,
    /// A precondition did not hold.
    PreconditionFailed,
    /// The product's own failure, shown to the caller as given.
    Source(Value),
}

/// The product's handler for a content capability. Only the method for the contract's verb is ever called.
pub trait ContentHandler: Send + Sync {
    fn read<'a>(
        &'a self,
        _request: &'a Request,
        _precondition: Precondition,
        _cancellation: Cancellation,
    ) -> PortFuture<'a, Result<Download, ContentFailure>> {
        Box::pin(async { Err(ContentFailure::Source(json!({"reason": "not a read"}))) })
    }

    fn write<'a>(
        &'a self,
        _request: &'a Request,
        _precondition: Precondition,
        _upload: Upload,
        _cancellation: Cancellation,
    ) -> PortFuture<'a, Result<ContentMeta, ContentFailure>> {
        Box::pin(async { Err(ContentFailure::Source(json!({"reason": "not a write"}))) })
    }

    fn remove<'a>(
        &'a self,
        _request: &'a Request,
        _precondition: Precondition,
        _cancellation: Cancellation,
    ) -> PortFuture<'a, Result<(), ContentFailure>> {
        Box::pin(async { Err(ContentFailure::Source(json!({"reason": "not a remove"}))) })
    }
}

/// Why a content request did not produce what it asked for: the pipeline refused it, or the handler did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentError {
    Refused(crate::DispatchError),
    Failed(ContentFailure),
}

impl From<crate::DispatchError> for ContentError {
    fn from(error: crate::DispatchError) -> Self {
        Self::Refused(error)
    }
}

impl From<ContentFailure> for ContentError {
    fn from(failure: ContentFailure) -> Self {
        Self::Failed(failure)
    }
}
