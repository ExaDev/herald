//! Herald capabilities as a versioned JSON API under `/v1`, behind the same boundary as the MCP network transport. Every handler calls [`Service`], so exposure, authorisation, consent, idempotency and error typing are the ones the MCP adapter has. Every failure the router itself produces, including a path, query or body that does not parse, a body that is too large and a route that does not exist, is a typed [`WireError`] as JSON. A connection the server refuses before it reaches the router, for example a malformed request line, is answered by the server.
//!
//! - `GET  /v1/capabilities`: the capabilities the caller may use.
//! - `POST /v1/capabilities/{name}/{version}/call`: run to completion.
//! - `POST /v1/capabilities/{name}/{version}/start`: return once an operation is running.
//! - `POST /v1/capabilities/{name}/{version}/subscribe`: stream a subscription as server-sent events. The body is the capability's input, with no envelope. Each `event` frame carries one event as JSON, each `error` frame a typed error the source reported, and the stream ends when the source does or the client goes away, which cancels the producer. A subscription is ephemeral: nothing is recorded, nothing is replayed and a client that reconnects subscribes again.
//! - `GET`, `HEAD`, `PUT` and `DELETE` `/v1/capabilities/{name}/{version}/content?input=<JSON>`: read, replace or remove content (see [`herald::content`]). The method must be the one the capability's contract declares, or the answer is `not_found`. The `input` query is the JSON metadata that names the content, the body is the bytes, and `If-Match` and `If-None-Match` are the preconditions the handler decides. A read answers with the bytes, `Content-Type`, `ETag` and, when it is known, `Content-Length`, or 304 when `If-None-Match` held; a write answers with the new metadata as JSON; a remove answers 204. An upload past the service's limit is refused with 413.
//! - `GET  /v1/operations/{id}` and `/v1/operations/{id}/events?cursor=N`: follow an operation.
//! - `POST /v1/operations/{id}/cancel`: ask the handler of a running operation you started to stop. It answers 202 with `{"state": "cancelling"}` when it asked, and 200 with `{"state": "not_running"}` when the operation is not running. Stopping is cooperative, so follow the operation for its outcome.
//! - `GET  /v1/openapi.json`: the client contract, generated for the caller from the descriptors.
//!
//! A request body is `{"input": ..., "idempotency_key"?: ...}`. Whether to wait is chosen by the route (`call` or `start`), so a body that also carries a `detach` flag is refused with `bad_request`, where MCP, which has one tool for both, takes the flag. A query whose input schema does not declare `type: object` at its root is in the capability list and the document but is not offered as an MCP tool. A completed call answers 200 with a [`CallResult`](herald::service::CallResult); one whose operation reported an error outcome is still a 200 carrying `"failed": true`, and one whose outcome is unknown carries `"uncertain": true`, exactly as the MCP adapter reports them. A started operation answers 202 with its id, or 200 with `"state": "finished"` and the call's result when it had already finished. Both adapters build the body with [`Executed::body`](herald::service::Executed::body).
//!
//! A `call` that the client abandons cancels the handler cooperatively, whether it is a query or an operation, and the request's in-flight slot is held until the handler returns. A `start` is detached: its request does not cancel it, and it gives the slot back at once.

mod streams;
pub use streams::{MAX_OUTSTANDING_TICKETS, TICKET_PROTOCOL, Tickets, ticketed};

use axum::{
    Extension, Json, Router,
    extract::{
        DefaultBodyLimit, FromRequest, Path, Query, Request, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use herald::{
    CapabilityId, Kind,
    contract_schema::{call_result, shared_schemas, start_arms},
    exposure::Surface,
    runtime::{Cancelled, OperationId},
    schema_refs::lift_schema,
    service::{
        Descriptor, Executed, MAX_KEY_BYTES, MAX_REQUEST_BYTES, Mode, Service, Shape, StartResult,
        UnboundedRuntime,
    },
    wire::{ErrorCode, WireError},
};
use herald_boundary::{Admitted, Authenticated, Boundary, Guarded, error_response};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

pub const API_PREFIX: &str = "/v1";
const SURFACE: Surface = Surface::Api;

/// A JSON body whose failure is a typed error, not axum's plain-text rejection. The body is read as a bare value so that [`Service::prepare`] decides its shape, after exposure and authorisation.
struct TypedJson(Value);

impl<S: Send + Sync> FromRequest<S> for TypedJson {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<Value>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(error_response(body_error(&rejection))),
        }
    }
}

fn body_error(rejection: &JsonRejection) -> WireError {
    // Fixed messages: serde's text can quote the offending bytes back.
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return WireError::new(ErrorCode::TooLarge, "the request is too large");
    }
    match rejection {
        JsonRejection::MissingJsonContentType(_) => WireError::new(
            ErrorCode::UnsupportedMedia,
            "the request must be application/json",
        ),
        JsonRejection::BytesRejection(_) => {
            WireError::new(ErrorCode::BadRequest, "the request body could not be read")
        }
        _ => WireError::new(ErrorCode::BadRequest, "the request body is not valid JSON"),
    }
}

fn bad_path(_: &PathRejection) -> Response {
    error_response(WireError::new(
        ErrorCode::BadRequest,
        "the path is not valid",
    ))
}

fn bad_query(_: &QueryRejection) -> Response {
    error_response(WireError::new(
        ErrorCode::BadRequest,
        "the query takes only `cursor`, a non-negative integer",
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    #[serde(default)]
    cursor: u64,
}

/// The capability a path names. Only the canonical decimal spelling of a version resolves, as in the MCP tool names, so `01` and `+1` are not `1`.
fn capability(name: String, version: &str) -> Result<CapabilityId, WireError> {
    version
        .parse::<u32>()
        .ok()
        .filter(|v| v.to_string() == version)
        .map(|version| CapabilityId { name, version })
        .ok_or_else(|| WireError::new(ErrorCode::NotFound, "no such capability"))
}

/// Calls the closure when dropped. A handler future dropped by the server because the client went away drops this with it.
struct OnDrop<F: FnMut()>(F);
impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// The API's routes with no boundary applied and no fallback of their own outside `/v1`. Compose them with other routes in [`Guarded`], which adds the boundary and the typed answers for what matches nothing; every handler refuses a request that did not come through the boundary.
///
/// Fails if the service's runtime has no bound on running operations: `/start` leaves work running after its request ends, and nothing else limits how much a caller can leave.
pub fn routes(service: Arc<Service>, boundary: &Boundary) -> Result<Router, UnboundedRuntime> {
    build(service, boundary, None)
}

/// As [`routes`], and serves streams too: `POST /v1/capabilities/{name}/{version}/stream` answers with a ticket, and `GET /v1/streams` opens the stream the ticket was issued for over WebSocket (see `streams`). The boundary's authenticator must be one [`ticketed`] with the same `tickets`, or a browser's WebSocket, which carries no credentials, is refused.
pub fn routes_with_streams(
    service: Arc<Service>,
    boundary: &Boundary,
    tickets: Tickets,
) -> Result<Router, UnboundedRuntime> {
    build(service, boundary, Some(tickets))
}

fn build(
    service: Arc<Service>,
    boundary: &Boundary,
    tickets: Option<Tickets>,
) -> Result<Router, UnboundedRuntime> {
    service.require_running_limit()?;
    let security = boundary.security_scheme();
    let mut api = Router::new()
        .route("/capabilities", get(list))
        .route("/capabilities/{name}/{version}/call", post(call))
        .route("/capabilities/{name}/{version}/start", post(start))
        .route("/capabilities/{name}/{version}/subscribe", post(subscribe))
        .route(
            "/capabilities/{name}/{version}/content",
            get(content_read)
                .head(content_read)
                .put(content_write)
                .delete(content_remove),
        )
        .route("/operations/{id}", get(operation))
        .route("/operations/{id}/events", get(events))
        .route("/operations/{id}/cancel", post(cancel))
        .route("/openapi.json", get(openapi));
    if let Some(tickets) = tickets {
        api = api
            .route("/capabilities/{name}/{version}/stream", post(stream_ticket))
            .route("/streams", get(stream_open))
            .layer(Extension(tickets));
    }
    let api = api
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(Extension(Scheme(security)))
        .with_state(service);
    Ok(Router::new().nest(API_PREFIX, api))
}

/// The API under `/v1`, behind the boundary.
pub fn router(service: Arc<Service>, boundary: Arc<Boundary>) -> Result<Guarded, UnboundedRuntime> {
    Ok(Guarded::new(routes(service, &boundary)?, boundary))
}

async fn not_found() -> Response {
    error_response(WireError::new(ErrorCode::NotFound, "no such route"))
}

async fn method_not_allowed() -> Response {
    error_response(WireError::new(
        ErrorCode::MethodNotAllowed,
        "method not allowed",
    ))
}

fn respond<T: serde::Serialize>(status: StatusCode, result: Result<T, WireError>) -> Response {
    match result {
        Ok(value) => (status, Json(value)).into_response(),
        Err(error) => error_response(error),
    }
}

async fn list(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
) -> Response {
    Json(json!({ "capabilities": service.list(&principal, SURFACE).await })).into_response()
}

/// Runs a capability for the `call` and `start` routes, which differ only in the mode.
async fn run(
    service: Arc<Service>,
    principal: herald::service::Principal,
    admitted: Admitted,
    path: Result<Path<(String, String)>, PathRejection>,
    body: Result<TypedJson, Response>,
    mode: Mode,
) -> Response {
    let TypedJson(payload) = match body {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Path((name, version)) = match path {
        Ok(path) => path,
        Err(rejection) => return bad_path(&rejection),
    };
    // Bounds apply before the version is read, as they do for every name on MCP.
    if let Err(error) = Service::check_bounds(&payload) {
        return error_response(error);
    }
    let capability = match capability(name, &version) {
        Ok(capability) => capability,
        Err(error) => return error_response(error),
    };
    let prepared = match service
        .prepare(&principal, SURFACE, &capability, payload, |_| {
            Shape::EnvelopeWait
        })
        .await
    {
        Ok(prepared) => prepared,
        Err(error) => return error_response(error),
    };
    // A call ends when the client goes away: the handler is told to stop. The service runs the handler on a task of its own, so it sees that signal and winds down.
    let (sender, cancellation) = herald::cancellation();
    // Only a synchronous call keeps the request's slot while its handler runs. A start is detached to outlive the request, so it gives the slot back and the runtime's own limit bounds it.
    let cancellation = if mode == Mode::Call {
        cancellation.with_hold(admitted)
    } else {
        cancellation
    };
    let _cancel_on_drop = (mode == Mode::Call).then(|| {
        OnDrop(move || {
            let _ = sender.send(true);
        })
    });
    match service.execute(prepared, mode, cancellation).await {
        Ok(executed) => {
            let status = match &executed {
                Executed::Start(StartResult::Running { .. }) => StatusCode::ACCEPTED,
                _ => StatusCode::OK,
            };
            (status, Json(executed.body())).into_response()
        }
        Err(error) => error_response(error),
    }
}

async fn call(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    admitted: Admitted,
    path: Result<Path<(String, String)>, PathRejection>,
    body: Result<TypedJson, Response>,
) -> Response {
    run(service, principal, admitted, path, body, Mode::Call).await
}

async fn start(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    admitted: Admitted,
    path: Result<Path<(String, String)>, PathRejection>,
    body: Result<TypedJson, Response>,
) -> Response {
    run(service, principal, admitted, path, body, Mode::Start).await
}

/// Streams a subscription as server-sent events. The client going away drops the stream, which cancels the producer, and the request's in-flight slot is held for as long as the stream is open.
async fn subscribe(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    admitted: Admitted,
    path: Result<Path<(String, String)>, PathRejection>,
    body: Result<TypedJson, Response>,
) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    let TypedJson(payload) = match body {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Path((name, version)) = match path {
        Ok(path) => path,
        Err(rejection) => return bad_path(&rejection),
    };
    if let Err(error) = Service::check_bounds(&payload) {
        return error_response(error);
    }
    let capability = match capability(name, &version) {
        Ok(capability) => capability,
        Err(error) => return error_response(error),
    };
    let prepared = match service
        .prepare(&principal, SURFACE, &capability, payload, |_| Shape::Direct)
        .await
    {
        Ok(prepared) => prepared,
        Err(error) => return error_response(error),
    };
    let (sender, cancellation) = herald::cancellation();
    let subscription = match service
        .subscribe(prepared, cancellation.with_hold(admitted))
        .await
    {
        Ok(subscription) => subscription,
        Err(error) => return error_response(error),
    };
    let guard = OnDrop(move || {
        let _ = sender.send(true);
    });
    let events = futures_util::stream::unfold(
        (subscription, guard),
        |(mut subscription, guard)| async move {
            let frame = match subscription.recv().await? {
                Ok(event) => Event::default().event("event").json_data(&event),
                Err(error) => Event::default().event("error").json_data(&error),
            };
            // A value that was just parsed from JSON serialises, so an unserialisable frame is a bug here, not a runtime case.
            let frame = frame.expect("a JSON value serialises");
            Some((
                Ok::<_, std::convert::Infallible>(frame),
                (subscription, guard),
            ))
        },
    );
    Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentQuery {
    #[serde(default)]
    input: Option<String>,
}

/// The preconditions a request's headers carry.
fn precondition(headers: &axum::http::HeaderMap) -> herald::content::Precondition {
    let header = |name: axum::http::HeaderName| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    herald::content::Precondition {
        if_match: header(axum::http::header::IF_MATCH),
        if_none_match: header(axum::http::header::IF_NONE_MATCH),
    }
}

/// Admits a content request: reads the metadata that names the content from the `input` query, and prepares it as the capability's input. `verb` is what the route does, and a capability that does something else is `not_found`.
async fn prepare_content(
    service: &Service,
    principal: &herald::service::Principal,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ContentQuery>, QueryRejection>,
    verb: herald::content::ContentVerb,
) -> Result<herald::service::Prepared, WireError> {
    let Path((name, version)) =
        path.map_err(|_| WireError::new(ErrorCode::BadRequest, "the path is not valid"))?;
    let Query(query) = query.map_err(|_| {
        WireError::new(
            ErrorCode::BadRequest,
            "the query takes only `input`, the JSON that names the content",
        )
    })?;
    let payload = match query.input {
        None => json!({}),
        Some(text) => serde_json::from_str(&text)
            .map_err(|_| WireError::new(ErrorCode::BadRequest, "`input` is not JSON"))?,
    };
    Service::check_bounds(&payload)?;
    let capability = capability(name, &version)?;
    let prepared = service
        .prepare(principal, SURFACE, &capability, payload, |_| Shape::Direct)
        .await?;
    // A route that does a verb the contract does not declare is the same answer as an unknown capability.
    if service.content_verb(&capability) != Some(verb) {
        return Err(WireError::new(ErrorCode::NotFound, "no such capability"));
    }
    Ok(prepared)
}

fn content_headers(meta: &herald::content::ContentMeta) -> axum::http::HeaderMap {
    use axum::http::{HeaderValue, header};
    let mut headers = axum::http::HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&meta.media_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Some(Ok(value)) = meta.etag.as_deref().map(HeaderValue::from_str) {
        headers.insert(header::ETAG, value);
    }
    if let Some(length) = meta.length {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    headers
}

async fn content_read(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    admitted: Admitted,
    method: axum::http::Method,
    headers: axum::http::HeaderMap,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ContentQuery>, QueryRejection>,
) -> Response {
    use herald::content::{ContentVerb, Download};
    let prepared = match prepare_content(&service, &principal, path, query, ContentVerb::Read).await
    {
        Ok(prepared) => prepared,
        Err(error) => return error_response(error),
    };
    // Dropping the body, or the client going away, tells the handler to stop.
    let (sender, cancellation) = herald::cancellation();
    let guard = OnDrop(move || {
        let _ = sender.send(true);
    });
    match service
        .read_content(
            prepared,
            precondition(&headers),
            cancellation.with_hold(admitted),
        )
        .await
    {
        Ok(Download::NotModified(meta)) => {
            (StatusCode::NOT_MODIFIED, content_headers(&meta)).into_response()
        }
        Ok(Download::Body { meta, body }) => {
            let response_headers = content_headers(&meta);
            if method == axum::http::Method::HEAD {
                return (StatusCode::OK, response_headers).into_response();
            }
            let chunks =
                futures_util::stream::unfold((body, guard), |(mut body, guard)| async move {
                    match body.recv().await {
                        Some(Ok(bytes)) => Some((
                            Ok::<_, std::io::Error>(axum::body::Bytes::from(bytes)),
                            (body, guard),
                        )),
                        // A body that fails part way cannot be told apart from one that was cut short by a status line already sent, so the connection is broken.
                        Some(Err(_)) => Some((
                            Err(std::io::Error::other("the content source failed")),
                            (body, guard),
                        )),
                        None => None,
                    }
                });
            (
                StatusCode::OK,
                response_headers,
                axum::body::Body::from_stream(chunks),
            )
                .into_response()
        }
        Err(error) => error_response(error),
    }
}

async fn content_write(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    admitted: Admitted,
    headers: axum::http::HeaderMap,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ContentQuery>, QueryRejection>,
    request: Request,
) -> Response {
    use futures_util::StreamExt as _;
    use herald::content::{ContentVerb, Upload};
    let max = service.max_upload();
    let declared = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let prepared =
        match prepare_content(&service, &principal, path, query, ContentVerb::Write).await {
            Ok(prepared) => prepared,
            Err(error) => return error_response(error),
        };
    if declared.is_some_and(|length| length > max) {
        return error_response(WireError::new(
            ErrorCode::TooLarge,
            "the upload is larger than the service accepts",
        ));
    }
    let media_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map_or_else(|| "application/octet-stream".to_owned(), str::to_owned);
    // The body is read on a task of its own into a bounded channel, so the handler's pace is the client's pace, and the count of bytes is the adapter's to keep.
    let (chunks, body) = tokio::sync::mpsc::channel(1);
    let too_large = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pump = {
        let too_large = Arc::clone(&too_large);
        tokio::spawn(async move {
            let mut stream = request.into_body().into_data_stream();
            let mut seen: u64 = 0;
            while let Some(next) = stream.next().await {
                let chunk = match next {
                    Ok(chunk) => chunk,
                    Err(_) => {
                        let _ = chunks
                            .send(Err(json!({"reason": "the request body failed"})))
                            .await;
                        return;
                    }
                };
                seen += chunk.len() as u64;
                if seen > max {
                    too_large.store(true, std::sync::atomic::Ordering::SeqCst);
                    let _ = chunks.send(Err(json!({"reason": "too_large"}))).await;
                    return;
                }
                if chunks.send(Ok(chunk.to_vec())).await.is_err() {
                    return;
                }
            }
        })
    };
    let (sender, cancellation) = herald::cancellation();
    let _cancel_on_drop = OnDrop(move || {
        let _ = sender.send(true);
        pump.abort();
    });
    let result = service
        .write_content(
            prepared,
            precondition(&headers),
            Upload {
                media_type,
                length: declared,
                body,
            },
            cancellation.with_hold(admitted),
        )
        .await;
    if too_large.load(std::sync::atomic::Ordering::SeqCst) {
        return error_response(WireError::new(
            ErrorCode::TooLarge,
            "the upload is larger than the service accepts",
        ));
    }
    match result {
        Ok(meta) => {
            // The response is the metadata as JSON, so only the tag is a header: the length and type in `meta` describe the stored bytes, not this body.
            let mut headers = axum::http::HeaderMap::new();
            if let Some(Ok(value)) = meta.etag.as_deref().map(axum::http::HeaderValue::from_str) {
                headers.insert(axum::http::header::ETAG, value);
            }
            (
                StatusCode::OK,
                headers,
                Json(json!({
                    "etag": meta.etag,
                    "media_type": meta.media_type,
                    "length": meta.length,
                    "location": meta.location
                })),
            )
                .into_response()
        }
        Err(error) => error_response(error),
    }
}

async fn content_remove(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    admitted: Admitted,
    headers: axum::http::HeaderMap,
    path: Result<Path<(String, String)>, PathRejection>,
    query: Result<Query<ContentQuery>, QueryRejection>,
) -> Response {
    use herald::content::ContentVerb;
    let prepared =
        match prepare_content(&service, &principal, path, query, ContentVerb::Remove).await {
            Ok(prepared) => prepared,
            Err(error) => return error_response(error),
        };
    let (sender, cancellation) = herald::cancellation();
    let _cancel_on_drop = OnDrop(move || {
        let _ = sender.send(true);
    });
    match service
        .remove_content(
            prepared,
            precondition(&headers),
            cancellation.with_hold(admitted),
        )
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error_response(error),
    }
}

/// Issues a ticket for a stream: the request is admitted as for a call, so a caller who may not open the stream learns nothing and gets no ticket.
async fn stream_ticket(
    State(service): State<Arc<Service>>,
    Extension(tickets): Extension<Tickets>,
    Authenticated(principal): Authenticated,
    path: Result<Path<(String, String)>, PathRejection>,
    body: Result<TypedJson, Response>,
) -> Response {
    let TypedJson(payload) = match body {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Path((name, version)) = match path {
        Ok(path) => path,
        Err(rejection) => return bad_path(&rejection),
    };
    if let Err(error) = Service::check_bounds(&payload) {
        return error_response(error);
    }
    let capability = match capability(name, &version) {
        Ok(capability) => capability,
        Err(error) => return error_response(error),
    };
    let prepared = match service
        .prepare(&principal, SURFACE, &capability, payload, |_| Shape::Direct)
        .await
    {
        Ok(prepared) => prepared,
        Err(error) => return error_response(error),
    };
    if *prepared.kind() != Kind::Stream {
        return error_response(WireError::new(ErrorCode::NotFound, "no such capability"));
    }
    if let Err(error) = service.check_input(&prepared) {
        return error_response(error);
    }
    match tickets.issue(principal, capability, prepared.input().clone()) {
        Some(ticket) => (
            StatusCode::CREATED,
            Json(json!({
                "ticket": ticket,
                "protocol": format!("{}{ticket}", TICKET_PROTOCOL),
                "expires_in": tickets.ttl().as_secs()
            })),
        )
            .into_response(),
        None => error_response(WireError::new(
            ErrorCode::Unavailable,
            "too many streams are waiting to be opened",
        )),
    }
}

/// Opens the stream a ticket was issued for. The ticket is used up whatever happens next, and the request is admitted again, so a caller the product no longer admits gets no stream.
async fn stream_open(
    State(service): State<Arc<Service>>,
    Extension(tickets): Extension<Tickets>,
    Authenticated(principal): Authenticated,
    admitted: Admitted,
    headers: axum::http::HeaderMap,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    let Some(ticket) = streams::ticket_of(&headers) else {
        return error_response(WireError::new(
            ErrorCode::Unauthenticated,
            "a stream needs a ticket",
        ));
    };
    let Some(issued) = tickets.redeem(&ticket) else {
        return error_response(WireError::new(
            ErrorCode::Unauthenticated,
            "the ticket is not valid",
        ));
    };
    // The caller the boundary named is the one the ticket was issued to, so this is a check that the two agree.
    if issued.principal.identity() != principal.identity() {
        return error_response(WireError::new(
            ErrorCode::Unauthenticated,
            "the ticket is not valid",
        ));
    }
    let prepared = match service
        .prepare(
            &issued.principal,
            SURFACE,
            &issued.capability,
            issued.input,
            |_| Shape::Direct,
        )
        .await
    {
        Ok(prepared) => prepared,
        Err(error) => return error_response(error),
    };
    let (stop, cancellation) = herald::cancellation();
    let connection = match service
        .open_stream(prepared, cancellation.with_hold(admitted))
        .await
    {
        Ok(connection) => connection,
        Err(error) => return error_response(error),
    };
    ws.protocols([format!("{TICKET_PROTOCOL}{ticket}")])
        .on_upgrade(move |socket| streams::bridge(socket, connection, stop))
}

async fn operation(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let Path(id) = match id {
        Ok(id) => id,
        Err(rejection) => return bad_path(&rejection),
    };
    respond(
        StatusCode::OK,
        service
            .operation(&principal, SURFACE, &OperationId(id))
            .await,
    )
}

async fn events(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    id: Result<Path<String>, PathRejection>,
    cursor: Result<Query<Cursor>, QueryRejection>,
) -> Response {
    let Path(id) = match id {
        Ok(id) => id,
        Err(rejection) => return bad_path(&rejection),
    };
    let Query(cursor) = match cursor {
        Ok(cursor) => cursor,
        Err(rejection) => return bad_query(&rejection),
    };
    let result = service
        .events_after(&principal, SURFACE, &OperationId(id), cursor.cursor)
        .await
        .map(|events| json!({ "events": events }));
    respond(StatusCode::OK, result)
}

async fn cancel(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let Path(id) = match id {
        Ok(id) => id,
        Err(rejection) => return bad_path(&rejection),
    };
    match service.cancel(&principal, SURFACE, &OperationId(id)).await {
        Ok(Cancelled::Requested) => {
            (StatusCode::ACCEPTED, Json(json!({"state": "cancelling"}))).into_response()
        }
        Ok(Cancelled::NotRunning) => {
            (StatusCode::OK, Json(json!({"state": "not_running"}))).into_response()
        }
        Err(error) => error_response(error),
    }
}

/// The security scheme the boundary advertises, carried to the document handler.
#[derive(Clone)]
struct Scheme(Value);

async fn openapi(
    State(service): State<Arc<Service>>,
    Authenticated(principal): Authenticated,
    Extension(Scheme(security)): Extension<Scheme>,
) -> Response {
    Json(document(
        &service.list(&principal, SURFACE).await,
        &security,
    ))
    .into_response()
}

/// Names for the document's operations that a client generator can use as identifiers: the capability's name with anything outside letters, digits and `_` folded to `_`, its version, and a number added only when two capabilities fold to the same name (`a.b` and `a-b`). The number depends on which capabilities the caller can see, so an id is stable for a fixed set of visible capabilities.
#[derive(Default)]
struct OperationIds(std::collections::HashSet<String>);

impl OperationIds {
    fn unique(&mut self, id: &CapabilityId, verb: &str) -> String {
        let folded: String = id
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let base = format!("{verb}_{folded}_v{}", id.version);
        let mut candidate = base.clone();
        let mut n = 2;
        while !self.0.insert(candidate.clone()) {
            candidate = format!("{base}_{n}");
            n += 1;
        }
        candidate
    }
}

/// What a listed capability looks like: its identity, kind and schemas.
fn descriptor_schema() -> Value {
    json!({
        "type": "object",
        "required": ["id", "kind", "input_schema", "output_schema", "error_schema",
                     "confirmation_required", "support", "metadata"],
        "properties": {
            "id": {"type": "object", "required": ["name", "version"],
                   "properties": {"name": {"type": "string"}, "version": {"type": "integer", "minimum": 0}}},
            "kind": {"enum": ["Query", "Operation", "Subscription", "Content", "Stream"]},
            "content": {},
            "input_schema": {},
            "output_schema": {},
            "error_schema": {},
            "event_schema": {},
            "confirmation_required": {"type": "boolean"},
            "support": {"enum": ["Supported", "Unsupported", "Unknown"]},
            "metadata": {
                "type": "object",
                "properties": {
                    "title": {"type": ["string", "null"]},
                    "description": {"type": ["string", "null"]},
                    "destructive": {"type": "boolean"},
                    "idempotent": {"type": "boolean"}
                }
            }
        }
    })
}

/// The path item for a content capability: its method is the contract's verb, its metadata travels in the `input` query, and its body is bytes.
fn content_route(
    d: &Descriptor,
    spec: &herald::content::ContentSpec,
    input: &Value,
    with_failures: &dyn Fn(Value) -> Value,
    operation_id: String,
) -> Value {
    use herald::content::ContentVerb;
    let parameters = json!([
        {"name": "input", "in": "query", "required": false,
         "description": "The JSON metadata that names the content.",
         "content": {"application/json": {"schema": input}}},
        {"name": "If-Match", "in": "header", "required": false, "schema": {"type": "string"},
         "description": "Proceed only if the content's entity tag is one of these."},
        {"name": "If-None-Match", "in": "header", "required": false, "schema": {"type": "string"},
         "description": "Proceed only if the content's entity tag is none of these."}
    ]);
    let meta = json!({"type": "object", "required": ["media_type"], "properties": {
        "etag": {"type": ["string", "null"]},
        "media_type": {"type": "string"},
        "length": {"type": ["integer", "null"], "minimum": 0}}});
    let operation = |summary: &str, extra: Value, responses: Value| {
        let mut route = json!({
            "operationId": operation_id,
            "summary": d.metadata.title.as_deref().unwrap_or(summary),
            "x-herald-kind": d.kind,
            "x-herald-confirmation-required": d.confirmation_required,
            "x-herald-support": d.support,
            "x-herald-destructive": d.metadata.destructive,
            "parameters": parameters,
            "responses": with_failures(responses)
        });
        if let Some(description) = &d.metadata.description {
            route["description"] = json!(description);
        }
        if let (Some(route), Some(extra)) = (route.as_object_mut(), extra.as_object()) {
            route.extend(extra.clone());
        }
        route
    };
    let bytes =
        json!({"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}});
    match spec.verb {
        ContentVerb::Read => json!({
            "get": operation("Read the content.", json!({}), json!({
                "200": {"description": "The bytes, with their media type, entity tag and, when known, length.", "content": bytes},
                "304": {"description": "`If-None-Match` held: nothing is sent."}
            })),
            "head": operation("Read the content's metadata.", json!({}), json!({
                "200": {"description": "The headers `GET` would send."},
                "304": {"description": "`If-None-Match` held."}
            }))
        }),
        ContentVerb::Write => json!({"put": operation("Replace the content.", json!({
            "requestBody": {"required": true, "content": bytes},
            "x-herald-media-types": spec.media_types
        }), json!({"200": {"description": "What is now stored.", "content": {"application/json": {"schema": meta}}}}))}),
        ContentVerb::Remove => json!({"delete": operation("Remove the content.", json!({}), json!({
            "204": {"description": "Removed."}
        }))}),
    }
}

/// The OpenAPI 3.1 document for exactly the capabilities in `descriptors`, with `security` as the scheme the boundary's authenticator advertises. Request and result shapes come from the same contracts the handlers validate against and from [`herald::contract_schema`], which is tested against real service values, and this crate's tests validate real responses against the document.
pub fn document(descriptors: &[Descriptor], security: &Value) -> Value {
    const BASE: &str = "#/components/schemas/";
    let mut paths = serde_json::Map::new();
    let mut schemas = shared_schemas(BASE);
    let reference = |name: &str| json!({"$ref": format!("{BASE}{name}")});
    let error = |description: &str| json!({"description": description, "content": {"application/json": {"schema": reference("ErrorResponse")}}});
    // Every failure is the same typed body; the status ranges say which kind.
    let failures = json!({
        "4XX": error("A typed error: the request was refused."),
        "5XX": error("A typed error: the server could not complete the request."),
        "default": error("A typed error.")
    });
    let with_failures = |mut responses: Value| {
        for (status, response) in failures.as_object().expect("an object") {
            responses[status] = response.clone();
        }
        responses
    };
    let mut operation_ids = OperationIds::default();
    let mut has_streams = false;
    for (index, d) in descriptors.iter().enumerate() {
        let base = format!("{API_PREFIX}/capabilities/{}/{}", d.id.name, d.id.version);
        let is_operation = d.kind == Kind::Operation;
        // The position in the list names the components, since names the product chose can collide once their punctuation is folded.
        let prefix = format!("c{index}");
        let input = lift_schema(
            &d.input_schema,
            &format!("{prefix}_input"),
            &mut schemas,
            BASE,
        );
        let output = lift_schema(
            &d.output_schema,
            &format!("{prefix}_output"),
            &mut schemas,
            BASE,
        );
        let failure = lift_schema(
            &d.error_schema,
            &format!("{prefix}_error"),
            &mut schemas,
            BASE,
        );
        let mut properties = json!({"input": input});
        let mut required = vec!["input"];
        if is_operation {
            properties["idempotency_key"] = json!({"type": "string", "minLength": 1,
                "description": format!("At most {MAX_KEY_BYTES} bytes. A retry with the same key replays the recorded outcome.")});
            required.push("idempotency_key");
        } else {
            // A query is not recorded, so a key does nothing. The body still accepts one, so a client that sends the same envelope for every capability keeps working, and its length is bounded all the same.
            properties["idempotency_key"] = json!({"type": "string",
                "description": format!("Optional. A query is not recorded, so a key does nothing, but one longer than {MAX_KEY_BYTES} bytes is refused.")});
        }
        if is_operation && d.confirmation_required {
            properties["confirmation"] = json!({"type": "string", "maxLength": herald::service::MAX_CONFIRMATION_BYTES,
                "description": "The challenge from a `confirmation_required` response, presented to confirm this exact request."});
        }
        let body = json!({
            "required": true,
            "content": {"application/json": {"schema": {
                "type": "object",
                "required": required,
                "additionalProperties": false,
                "properties": properties
            }}}
        });
        if d.kind == Kind::Subscription {
            let event = lift_schema(
                d.event_schema.as_ref().unwrap_or(&json!(true)),
                &format!("{prefix}_event"),
                &mut schemas,
                BASE,
            );
            let mut route = json!({
                "operationId": operation_ids.unique(&d.id, "subscribe"),
                "summary": d.metadata.title.as_deref().unwrap_or("Stream events."),
                "x-herald-kind": d.kind,
                "x-herald-confirmation-required": d.confirmation_required,
                "x-herald-support": d.support,
                "x-herald-destructive": d.metadata.destructive,
                "x-herald-idempotent": d.metadata.idempotent,
                // Each frame of the stream is `event: event` with one event as JSON data, or `event: error` with a typed error. The schemas are the data of those frames.
                "x-herald-event-schema": event,
                "x-herald-error-schema": failure,
                "requestBody": {"required": true, "content": {"application/json": {"schema": input}}},
                "responses": with_failures(json!({"200": {
                    "description": "A server-sent event stream: `event` frames carry the event schema as JSON, `error` frames a typed error.",
                    "content": {"text/event-stream": {"schema": {"type": "string"}}}
                }}))
            });
            if let Some(description) = &d.metadata.description {
                route["description"] = json!(description);
            }
            paths.insert(format!("{base}/subscribe"), json!({"post": route}));
            continue;
        }
        if d.kind == Kind::Stream {
            let mut route = json!({
                "operationId": operation_ids.unique(&d.id, "stream"),
                "summary": d.metadata.title.as_deref().unwrap_or("Open a stream."),
                "x-herald-kind": d.kind,
                "x-herald-confirmation-required": d.confirmation_required,
                "x-herald-support": d.support,
                "requestBody": {"required": true, "content": {"application/json": {"schema": input}}},
                "responses": with_failures(json!({"201": {
                    "description": "A single-use ticket. Open `GET /v1/streams` as a WebSocket offering the subprotocol in `protocol`.",
                    "content": {"application/json": {"schema": {"type": "object",
                        "required": ["ticket", "protocol", "expires_in"],
                        "properties": {"ticket": {"type": "string"}, "protocol": {"type": "string"},
                                       "expires_in": {"type": "integer", "minimum": 0}}}}}
                }}))
            });
            if let Some(description) = &d.metadata.description {
                route["description"] = json!(description);
            }
            paths.insert(format!("{base}/stream"), json!({"post": route}));
            has_streams = true;
            continue;
        }
        if d.kind == Kind::Content {
            if let Some(spec) = &d.content {
                let route = content_route(
                    d,
                    spec,
                    &input,
                    &with_failures,
                    operation_ids.unique(&d.id, "content"),
                );
                paths.insert(format!("{base}/content"), route);
            }
            continue;
        }
        let result = call_result(&output, &failure);
        let route = |id: String, summary: &str, responses: Value| {
            let mut route = json!({
                "operationId": id,
                "summary": d.metadata.title.as_deref().unwrap_or(summary),
                "x-herald-kind": d.kind,
                "x-herald-confirmation-required": d.confirmation_required,
                "x-herald-support": d.support,
                "x-herald-destructive": d.metadata.destructive,
                "x-herald-idempotent": d.metadata.idempotent,
                "requestBody": body,
                "responses": with_failures(responses)
            });
            if let Some(description) = &d.metadata.description {
                route["description"] = json!(description);
            }
            route
        };
        paths.insert(
            format!("{base}/call"),
            json!({"post": route(
                operation_ids.unique(&d.id, "call"),
                "Run to completion.",
                json!({"200": {"description": "The outcome.", "content": {"application/json": {"schema": result}}}}),
            )}),
        );
        if is_operation {
            let (running, finished) = start_arms(&result);
            paths.insert(
                format!("{base}/start"),
                json!({"post": route(
                    operation_ids.unique(&d.id, "start"),
                    "Start and follow.",
                    json!({
                        "200": {"description": "Already finished: `state` is `finished`.",
                            "content": {"application/json": {"schema": finished}}},
                        "202": {"description": "Running: `state` is `running`; follow it by id.",
                            "content": {"application/json": {"schema": running}}}
                    }),
                )}),
            );
        }
    }
    if has_streams {
        paths.insert(
            format!("{API_PREFIX}/streams"),
            json!({"get": {
                "operationId": "open_stream",
                "summary": "Open the stream a ticket was issued for, as a WebSocket.",
                "description": "Offer the subprotocol `herald.ticket.<ticket>` and no credentials. Messages are text or binary frames in order; a reader that falls behind slows its writer.",
                "responses": with_failures(json!({"101": {"description": "The stream is open."}}))
            }}),
        );
    }
    let id = json!({"name": "id", "in": "path", "required": true, "schema": {"type": "string"}});
    let json_response = |description: &str, schema: Value| json!({"description": description, "content": {"application/json": {"schema": schema}}});
    paths.insert(
        format!("{API_PREFIX}/capabilities"),
        json!({"get": {
            "operationId": "list_capabilities",
            "summary": "The capabilities the caller may use.",
            "responses": with_failures(json!({"200": json_response(
                "The capabilities, each with its schemas.",
                json!({"type": "object", "required": ["capabilities"],
                       "properties": {"capabilities": {"type": "array", "items": descriptor_schema()}}}),
            )}))
        }}),
    );
    paths.insert(
        format!("{API_PREFIX}/openapi.json"),
        json!({"get": {
            "operationId": "get_openapi_document",
            "summary": "This document, generated for the caller.",
            "responses": with_failures(json!({"200": json_response("The document.", json!({"type": "object"}))}))
        }}),
    );
    paths.insert(
        format!("{API_PREFIX}/operations/{{id}}"),
        json!({"get": {
            "operationId": "get_operation",
            "summary": "Read an operation you started.",
            "parameters": [id],
            "responses": with_failures(json!({"200": json_response("The operation.", reference("OperationView"))}))
        }}),
    );
    paths.insert(
        format!("{API_PREFIX}/operations/{{id}}/cancel"),
        json!({"post": {
            "operationId": "cancel_operation",
            "summary": "Ask a running operation you started to stop.",
            "parameters": [id],
            "responses": with_failures(json!({
                "202": json_response("The handler was asked to stop.", json!({"type": "object", "required": ["state"], "properties": {"state": {"const": "cancelling"}}})),
                "200": json_response("The operation is not running.", json!({"type": "object", "required": ["state"], "properties": {"state": {"const": "not_running"}}}))
            }))
        }}),
    );
    paths.insert(
        format!("{API_PREFIX}/operations/{{id}}/events"),
        json!({"get": {
            "operationId": "get_operation_events",
            "summary": "Read its events from a cursor.",
            "parameters": [
                id,
                {"name": "cursor", "in": "query", "required": false,
                 "schema": {"type": "integer", "minimum": 0, "default": 0},
                 "description": "The number of events already seen."}
            ],
            "responses": with_failures(json!({"200": json_response("The events.", reference("OperationEvents"))}))
        }}),
    );
    json!({
        "openapi": "3.1.0",
        "info": {"title": "Herald API", "version": "1"},
        "security": [{"credentials": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {"credentials": security},
            "schemas": schemas
        }
    })
}
