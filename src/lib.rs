//! Product-neutral capability contracts, in-process dispatch, durable operations, and the protocol-free service that network adapters call.
//!
//! Products supply handlers and policy. Herald never retries a handler after an ambiguous outcome and does not turn cancellation into proof of rollback.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Arc};
use tokio::sync::{mpsc, watch};

#[cfg(feature = "runtime")]
pub mod contract_schema;
pub mod exposure;
#[cfg(feature = "runtime")]
pub mod runtime;
pub mod schema_refs;
#[cfg(feature = "runtime")]
pub mod service;
pub mod wire;

/// A future returned by an injected asynchronous port.
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Whether a product can establish support for a capability.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub enum Support {
    Supported,
    Unsupported,
    Unknown,
}

/// The semantic category of a capability.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub enum Kind {
    Operation,
    Query,
    Subscription,
}

/// A stable capability identifier and its schema version.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
pub struct CapabilityId {
    pub name: String,
    pub version: u32,
}

/// What a person or an agent choosing whether to call a capability is told about it. These are descriptions, never policy: authorisation, confirmation and support are decided by the product's ports and the fields of [`Contract`], and nothing here changes what a request is allowed to do.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Metadata {
    /// A short human-readable name.
    pub title: Option<String>,
    /// What the capability does and when to use it.
    pub description: Option<String>,
    /// The capability can destroy data or change it in a way that cannot be undone, so a client may ask before calling it.
    pub destructive: bool,
    /// Calling it again with the same input has no further effect, so a client may retry it after an uncertain outcome without a new key. This is the product's claim about its own handler.
    pub idempotent: bool,
}

/// Schemas and presentation-independent semantics supplied by the product.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Contract {
    pub id: CapabilityId,
    pub kind: Kind,
    pub input_schema: Value,
    pub output_schema: Value,
    pub error_schema: Value,
    pub event_schema: Value,
    pub required_capabilities: Vec<String>,
    pub confirmation_required: bool,
    pub support: Support,
    pub metadata: Metadata,
}

/// Product data an authenticator attaches to a request, such as a verified token chain. It is opaque to Herald and is never read from the wire: a deserialised [`Request`] has none, and nothing a caller sends can set it. A product's ports read it back with [`Context::get`].
#[derive(Clone)]
pub struct Context(Arc<dyn std::any::Any + Send + Sync>);

impl Context {
    /// Wraps product data. Construct one only from what the product itself verified.
    pub fn new<T: std::any::Any + Send + Sync>(value: T) -> Self {
        Self(Arc::new(value))
    }

    /// The data, if it is a `T`.
    pub fn get<T: std::any::Any>(&self) -> Option<&T> {
        self.0.downcast_ref::<T>()
    }
}

impl std::fmt::Debug for Context {
    // The data is the product's and may hold a credential, so it is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Context(..)")
    }
}

impl PartialEq for Context {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Context {}

/// A request carries an identity reference from a trusted transport boundary. The product authoriser must verify its provenance; caller-controlled identity and confirmation fields are not proof of authentication or consent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Request {
    pub capability: CapabilityId,
    pub identity: String,
    pub input: Value,
    /// Whether the transport claims the caller consented. The service never sets it from the wire (it is always false there), so a product's [`Confirmer`] is the only authority on consent. The confirmer runs before an idempotent replay is served, so replaying a completed operation that requires confirmation asks the confirmer again and must be answerable more than once.
    pub confirmed: bool,
    /// What the authenticator attached for the product's ports, or `None` for a request that came from a caller with nothing to attach. It is neither read from nor written to the wire.
    #[serde(skip)]
    #[schemars(skip)]
    pub context: Option<Context>,
}

/// A product error, including an explicitly unknown mutation outcome.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq)]
pub enum Outcome {
    Success(Value),
    Error(Value),
    Unknown(Value),
}

/// Failures in registration or dispatch, separate from product outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispatchError {
    DuplicateCapability,
    InvalidSchema(String),
    /// A capability name that adapters could not address safely.
    InvalidName(String),
    NotFound,
    Denied,
    Unsupported,
    SupportUnknown,
    ConfirmationRequired,
    InvalidInput(String),
    /// The handler ran, but its response violated the contract. The operation may have taken effect and must not be retried automatically.
    InvalidOutput(String),
    /// The handler ran, but its error violated the contract. The operation may have taken effect and must not be retried automatically.
    InvalidError(String),
    CancelledBeforeDispatch,
    WrongCapabilityKind,
    InvalidEvent(String),
    SubscriptionSource(Value),
    /// A handler's side effects are unknown: it was dropped in flight, panicked, was stopped at its run ceiling or was lost with the task supervising it.
    OutcomeLost,
    /// The request was dropped before the product handler started.
    InterruptedBeforeDispatch,
    /// The idempotency key was already used by this caller for a different payload.
    KeyConflict,
    /// The operation store failed before the handler started, so nothing ran.
    Store(String),
    /// The runtime is running as many operations as it is limited to, or the caller already stores as many records as its store allows, so nothing was stored or run.
    Unavailable,
    /// A query ran past the runtime's ceiling and was stopped. A query has no side effects, so nothing is unknown.
    TimedOut,
}

/// Cooperative cancellation. A handler decides how cancellation affects its work.
#[derive(Clone)]
pub struct Cancellation {
    receiver: watch::Receiver<bool>,
    /// Things the requester needs kept alive for as long as the handler runs.
    holds: Vec<Arc<dyn std::any::Any + Send + Sync>>,
}

/// Creates a cancellation handle and its associated signal.
pub fn cancellation() -> (watch::Sender<bool>, Cancellation) {
    let (sender, receiver) = watch::channel(false);
    (
        sender,
        Cancellation {
            receiver,
            holds: Vec::new(),
        },
    )
}

impl Cancellation {
    /// Keeps `hold` alive until the dispatch is done: the handler's future and the checks and record write that follow it. The dispatcher keeps a clone of this cancellation for that long, whether or not the handler holds on to the one it is given, so this is how a requester keeps a resource, such as an admission slot, for as long as the handler runs even after the requester has gone away. A handler that moves its own clone somewhere long-lived keeps the hold for as long as it keeps the clone. Holds add up: each call keeps another.
    pub fn with_hold<T: std::any::Any + Send + Sync>(mut self, hold: T) -> Self {
        self.holds.push(Arc::new(hold));
        self
    }

    /// Returns whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        *self.receiver.borrow()
    }

    /// Waits for a cancellation request. Sender closure without a request is not cancellation.
    pub async fn cancelled(&mut self) {
        while !self.is_cancelled() {
            if self.receiver.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Product-provided confirmation verification. A caller-supplied claim is not itself proof of consent.
pub trait Confirmer: Send + Sync {
    fn confirm<'a>(&'a self, request: &'a Request, contract: &'a Contract) -> PortFuture<'a, bool>;
}

/// Product-provided authorisation for registered contracts. Adapters must apply exposure policy before forwarding requests or revealing lookup errors; this port alone does not conceal whether an identifier is registered.
pub trait Authorizer: Send + Sync {
    fn authorize<'a>(
        &'a self,
        request: &'a Request,
        contract: &'a Contract,
    ) -> PortFuture<'a, bool>;
}

/// A product-owned handler. It must represent uncertain outcomes explicitly.
pub trait Handler: Send + Sync {
    fn invoke<'a>(
        &'a self,
        request: &'a Request,
        cancellation: Cancellation,
    ) -> PortFuture<'a, Outcome>;
}

/// A product-owned subscription source. The bounded receiver preserves producer backpressure.
pub trait SubscriptionHandler: Send + Sync {
    fn subscribe<'a>(
        &'a self,
        request: &'a Request,
        cancellation: Cancellation,
    ) -> PortFuture<'a, Result<mpsc::Receiver<Result<Value, Value>>, Value>>;
}

/// A subscription validates each event as it is received.
pub struct Subscription {
    receiver: mpsc::Receiver<Result<Value, Value>>,
    validator: Arc<jsonschema::Validator>,
    error_validator: Arc<jsonschema::Validator>,
}

impl Subscription {
    /// Receives the next event, returning an error when its schema is violated.
    pub async fn recv(&mut self) -> Option<Result<Value, DispatchError>> {
        let event = match self.receiver.recv().await? {
            Ok(event) => event,
            Err(error) => {
                return Some(match self.error_validator.validate(&error) {
                    Ok(()) => Err(DispatchError::SubscriptionSource(error)),
                    Err(invalid) => Err(DispatchError::InvalidError(invalid.to_string())),
                });
            }
        };
        Some(
            self.validator
                .validate(&event)
                .map(|()| event.clone())
                .map_err(|e| DispatchError::InvalidEvent(e.to_string())),
        )
    }
}

/// The decision of a [`Gate`] about a request that has passed every policy check.
#[derive(Clone, Debug, PartialEq)]
pub enum Admission {
    /// Run the handler.
    Proceed,
    /// Do not run the handler: return this previously recorded outcome.
    Replay(Outcome),
    /// Do not run the handler: refuse the request.
    Reject(DispatchError),
}

/// A seam between policy checks and the handler, used by a durable runtime to reserve work and record its result.
pub trait Gate: Send + Sync {
    /// Called once per request after authorisation, confirmation and input validation, before the handler.
    fn admit<'a>(&'a self, request: &'a Request) -> PortFuture<'a, Admission>;
    /// Called after the handler returned a schema-valid outcome. A failure here cannot undo the handler's effects.
    fn complete<'a>(&'a self, request: &'a Request, outcome: &'a Outcome) -> PortFuture<'a, ()>;
}

struct NoGate;
impl Gate for NoGate {
    fn admit<'a>(&'a self, _: &'a Request) -> PortFuture<'a, Admission> {
        Box::pin(async { Admission::Proceed })
    }
    fn complete<'a>(&'a self, _: &'a Request, _: &'a Outcome) -> PortFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Clock injected by the composition root.
pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}

/// Product-owned observer receives dispatch outcomes and timestamps. A capability call a service refuses for lack of authorisation is reported here as a denial before its input has been validated, whichever adapter it came in by, so an observer that keeps requests should bound what it keeps, and an authoriser should be cheap, since a caller who is refused can repeat the request.
pub trait Observer: Send + Sync {
    fn finished(&self, request: &Request, at: u64, result: &Result<Outcome, DispatchError>);
    /// Records whether a subscription was opened or denied.
    fn subscription_opened(&self, request: &Request, at: u64, result: &Result<(), DispatchError>);
}

/// The prefix adapters use for their own follow-up tools, so no capability may take it.
pub const RESERVED_PREFIX: &str = "herald.";

/// The longest tool name used. The official Rust SDK validates tool names up to 128 characters, citing the tool-name format proposal, and 64 is a deliberately conservative bound below that, so that clients that enforce a shorter limit still accept every tool. An MCP tool is `<name>.v<version>`, so a capability's name must leave room for that suffix.
const MAX_TOOL_NAME_BYTES: usize = 64;

/// The longest capability name: the tool-name bound less `.v` and the widest `u32` version.
pub const MAX_NAME_BYTES: usize = MAX_TOOL_NAME_BYTES - ".v4294967295".len();

/// A name is addressable on every surface: ASCII letters, digits, `_`, `-` and `.`, starting with a letter or digit (so it is never a path segment such as `..`), not reserved, and not ending in `.v<digits>`, which adapters read as a version suffix.
fn validate_name(name: &str) -> Result<(), DispatchError> {
    let bad = |reason: &str| Err(DispatchError::InvalidName(format!("{name:?}: {reason}")));
    if name.is_empty() {
        return bad("empty");
    }
    if name.len() > MAX_NAME_BYTES {
        return bad("too long to be an MCP tool name with a version suffix");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return bad("only ASCII letters, digits, '_', '-' and '.' are allowed");
    }
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return bad("a name starts with a letter or a digit");
    }
    // `herald` itself is excluded too: its tool name, `herald.v1`, is inside the reserved prefix.
    if name == RESERVED_PREFIX.trim_end_matches('.') || name.starts_with(RESERVED_PREFIX) {
        return bad("the 'herald' name and the 'herald.' prefix are reserved");
    }
    if let Some((_, suffix)) = name.rsplit_once(".v")
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return bad("a trailing '.v<digits>' reads as a version");
    }
    Ok(())
}

struct InFlight<'a> {
    observer: &'a dyn Observer,
    clock: &'a dyn Clock,
    request: &'a Request,
    completed: bool,
    started: bool,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.observer.finished(
                self.request,
                self.clock.now(),
                &Err(if self.started {
                    DispatchError::OutcomeLost
                } else {
                    DispatchError::InterruptedBeforeDispatch
                }),
            );
        }
    }
}

struct SubscriptionInFlight<'a> {
    observer: &'a dyn Observer,
    clock: &'a dyn Clock,
    request: &'a Request,
    completed: bool,
    started: bool,
}
impl Drop for SubscriptionInFlight<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.observer.subscription_opened(
                self.request,
                self.clock.now(),
                &Err(if self.started {
                    DispatchError::OutcomeLost
                } else {
                    DispatchError::InterruptedBeforeDispatch
                }),
            );
        }
    }
}

struct Entry {
    contract: Contract,
    handler: Option<Arc<dyn Handler>>,
    subscription: Option<Arc<dyn SubscriptionHandler>>,
    input: jsonschema::Validator,
    output: jsonschema::Validator,
    error: Arc<jsonschema::Validator>,
    event: Arc<jsonschema::Validator>,
}

/// A registry and dispatcher composed entirely in the calling process.
pub struct Dispatcher {
    entries: BTreeMap<CapabilityId, Entry>,
    authorizer: Arc<dyn Authorizer>,
    confirmer: Arc<dyn Confirmer>,
    clock: Arc<dyn Clock>,
    observer: Arc<dyn Observer>,
}

impl Dispatcher {
    /// Creates an empty dispatcher with product-owned policy and observability.
    pub fn new(
        authorizer: Arc<dyn Authorizer>,
        confirmer: Arc<dyn Confirmer>,
        clock: Arc<dyn Clock>,
        observer: Arc<dyn Observer>,
    ) -> Self {
        Self {
            entries: BTreeMap::new(),
            authorizer,
            confirmer,
            clock,
            observer,
        }
    }

    /// Registers a capability. Invalid schemas and duplicate identifiers are rejected.
    pub fn register(
        &mut self,
        contract: Contract,
        handler: Arc<dyn Handler>,
    ) -> Result<(), DispatchError> {
        if contract.kind == Kind::Subscription {
            return Err(DispatchError::WrongCapabilityKind);
        }
        self.register_inner(contract, Some(handler), None)
    }

    /// Registers a product-owned subscription source.
    pub fn register_subscription(
        &mut self,
        contract: Contract,
        handler: Arc<dyn SubscriptionHandler>,
    ) -> Result<(), DispatchError> {
        if contract.kind != Kind::Subscription {
            return Err(DispatchError::WrongCapabilityKind);
        }
        self.register_inner(contract, None, Some(handler))
    }

    fn register_inner(
        &mut self,
        contract: Contract,
        handler: Option<Arc<dyn Handler>>,
        subscription: Option<Arc<dyn SubscriptionHandler>>,
    ) -> Result<(), DispatchError> {
        validate_name(&contract.id.name)?;
        if self.entries.contains_key(&contract.id) {
            return Err(DispatchError::DuplicateCapability);
        }
        let compile = |schema: &Value| {
            crate::schema_refs::check_publishable(schema).map_err(DispatchError::InvalidSchema)?;
            jsonschema::validator_for(schema)
                .map_err(|e| DispatchError::InvalidSchema(e.to_string()))
        };
        let input = compile(&contract.input_schema)?;
        let output = compile(&contract.output_schema)?;
        let error = compile(&contract.error_schema)?;
        let event = compile(&contract.event_schema)?;
        self.entries.insert(
            contract.id.clone(),
            Entry {
                contract,
                handler,
                subscription,
                input,
                output,
                error: Arc::new(error),
                event: Arc::new(event),
            },
        );
        Ok(())
    }

    /// Whether the product's authoriser admits `request` for its registered capability. It checks nothing else.
    pub async fn authorise(&self, request: &Request) -> bool {
        match self.entries.get(&request.capability) {
            Some(entry) => self.authorizer.authorize(request, &entry.contract).await,
            None => false,
        }
    }

    /// As [`Dispatcher::authorise`], and reports a refusal to the observer as `Denied`, the same record in-process dispatch leaves, so a remote caller's denied calls are audited too. Reading an operation, or listing capabilities, authorises through the unaudited path and leaves no such record. An unknown capability is not reported: there is no contract to deny.
    pub async fn authorise_audited(&self, request: &Request) -> Result<(), DispatchError> {
        if self.authorise(request).await {
            return Ok(());
        }
        if self.entries.contains_key(&request.capability) {
            self.observer
                .finished(request, self.clock.now(), &Err(DispatchError::Denied));
        }
        Err(DispatchError::Denied)
    }

    /// Returns registered contracts. Exposure policy must be applied by the caller.
    pub fn contracts(&self) -> impl Iterator<Item = &Contract> {
        self.entries.values().map(|entry| &entry.contract)
    }

    /// Validates an event against a registered subscription's event schema.
    pub fn validate_event(&self, id: &CapabilityId, event: &Value) -> Result<(), DispatchError> {
        let entry = self.entries.get(id).ok_or(DispatchError::NotFound)?;
        if entry.contract.kind != Kind::Subscription {
            return Err(DispatchError::WrongCapabilityKind);
        }
        entry
            .event
            .validate(event)
            .map_err(|e| DispatchError::InvalidEvent(e.to_string()))
    }

    /// Authorises and opens a product-owned subscription.
    pub async fn subscribe(
        &self,
        request: Request,
        cancellation: Cancellation,
    ) -> Result<Subscription, DispatchError> {
        let mut in_flight = SubscriptionInFlight {
            observer: self.observer.as_ref(),
            clock: self.clock.as_ref(),
            request: &request,
            completed: false,
            started: false,
        };
        let result = self
            .subscribe_inner(&request, cancellation, &mut in_flight)
            .await;
        in_flight.completed = true;
        let audit = result.as_ref().map(|_| ()).map_err(Clone::clone);
        self.observer
            .subscription_opened(&request, self.clock.now(), &audit);
        result
    }

    async fn subscribe_inner(
        &self,
        request: &Request,
        cancellation: Cancellation,
        in_flight: &mut SubscriptionInFlight<'_>,
    ) -> Result<Subscription, DispatchError> {
        let entry = self
            .entries
            .get(&request.capability)
            .ok_or(DispatchError::NotFound)?;
        if !self.authorizer.authorize(request, &entry.contract).await {
            return Err(DispatchError::Denied);
        }
        let handler = entry
            .subscription
            .as_ref()
            .ok_or(DispatchError::WrongCapabilityKind)?;
        match entry.contract.support {
            Support::Supported => {}
            Support::Unsupported => return Err(DispatchError::Unsupported),
            Support::Unknown => return Err(DispatchError::SupportUnknown),
        }
        if entry.contract.confirmation_required
            && !self.confirmer.confirm(request, &entry.contract).await
        {
            return Err(DispatchError::ConfirmationRequired);
        }
        entry
            .input
            .validate(&request.input)
            .map_err(|e| DispatchError::InvalidInput(e.to_string()))?;
        if cancellation.is_cancelled() {
            return Err(DispatchError::CancelledBeforeDispatch);
        }
        in_flight.started = true;
        let result = handler.subscribe(request, cancellation).await;
        let receiver = match result {
            Ok(receiver) => receiver,
            Err(error) => {
                entry
                    .error
                    .validate(&error)
                    .map_err(|e| DispatchError::InvalidError(e.to_string()))?;
                return Err(DispatchError::SubscriptionSource(error));
            }
        };
        Ok(Subscription {
            receiver,
            validator: entry.event.clone(),
            error_validator: entry.error.clone(),
        })
    }

    #[cfg(feature = "runtime")]
    /// Starts an in-process operation independently of the caller's wait. Dropping the returned handle detaches the task; it does not cancel the operation. Runtime or process loss can still leave its outcome unknown.
    pub fn start(
        self: &Arc<Self>,
        request: Request,
        cancellation: Cancellation,
    ) -> tokio::task::JoinHandle<Result<Outcome, DispatchError>> {
        let dispatcher = Arc::clone(self);
        tokio::spawn(async move { dispatcher.dispatch(request, cancellation).await })
    }

    /// Validates and authorises a request before invoking its handler once.
    pub async fn dispatch(
        &self,
        request: Request,
        cancellation: Cancellation,
    ) -> Result<Outcome, DispatchError> {
        self.dispatch_with(request, cancellation, &NoGate).await
    }

    /// As [`Dispatcher::dispatch`], but a [`Gate`] decides after policy whether the handler runs.
    pub async fn dispatch_with(
        &self,
        request: Request,
        cancellation: Cancellation,
        gate: &dyn Gate,
    ) -> Result<Outcome, DispatchError> {
        let mut in_flight = InFlight {
            observer: self.observer.as_ref(),
            clock: self.clock.as_ref(),
            request: &request,
            completed: false,
            started: false,
        };
        let result = self
            .dispatch_inner(&request, cancellation, &mut in_flight, gate)
            .await;
        in_flight.completed = true;
        self.observer.finished(&request, self.clock.now(), &result);
        result
    }

    async fn dispatch_inner(
        &self,
        request: &Request,
        cancellation: Cancellation,
        in_flight: &mut InFlight<'_>,
        gate: &dyn Gate,
    ) -> Result<Outcome, DispatchError> {
        let entry = self
            .entries
            .get(&request.capability)
            .ok_or(DispatchError::NotFound)?;
        if !self.authorizer.authorize(request, &entry.contract).await {
            return Err(DispatchError::Denied);
        }
        match entry.contract.support {
            Support::Supported => {}
            Support::Unsupported => return Err(DispatchError::Unsupported),
            Support::Unknown => return Err(DispatchError::SupportUnknown),
        }
        if entry.contract.confirmation_required
            && !self.confirmer.confirm(request, &entry.contract).await
        {
            return Err(DispatchError::ConfirmationRequired);
        }
        entry
            .input
            .validate(&request.input)
            .map_err(|e| DispatchError::InvalidInput(e.to_string()))?;
        if cancellation.is_cancelled() {
            return Err(DispatchError::CancelledBeforeDispatch);
        }
        let handler = entry
            .handler
            .as_ref()
            .ok_or(DispatchError::WrongCapabilityKind)?;
        match gate.admit(request).await {
            Admission::Proceed => {}
            Admission::Replay(outcome) => return Ok(outcome),
            Admission::Reject(error) => return Err(error),
        }
        in_flight.started = true;
        // The holds a requester attached to the cancellation stay with this call until the handler's future is done, whether or not the handler keeps the cancellation it was given: a handler that ignores that argument drops it as `invoke` returns, before its future runs.
        let _holds = cancellation.clone();
        let outcome = handler.invoke(request, cancellation).await;
        let checked = match &outcome {
            Outcome::Success(value) => entry
                .output
                .validate(value)
                .map_err(|e| DispatchError::InvalidOutput(e.to_string())),
            Outcome::Error(value) | Outcome::Unknown(value) => entry
                .error
                .validate(value)
                .map_err(|e| DispatchError::InvalidError(e.to_string())),
        };
        if let Err(violation) = checked {
            // The handler ran, so its effects are unknown: record that instead of leaving the operation accepted.
            let unknown = Outcome::Unknown(
                json!({"source": "runtime", "reason": "the handler's response violated its contract"}),
            );
            gate.complete(request, &unknown).await;
            return Err(violation);
        }
        gate.complete(request, &outcome).await;
        Ok(outcome)
    }
}
