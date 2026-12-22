//! Content over HTTP: bytes beside their metadata, with preconditions, streaming both ways and a limit on uploads.

mod common;

use common::{id, serve, service};
use herald::{
    Cancellation, Contract, Dispatcher, Kind, PortFuture, Request, Support,
    content::{
        ContentFailure, ContentHandler, ContentMeta, ContentSpec, ContentVerb, Download,
        Precondition, Upload,
    },
    exposure::{Exposure, Surface},
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

type Stored = (Vec<u8>, String, u64);

/// A store of named byte strings, each with a media type and a version that is its entity tag.
#[derive(Default)]
struct Files {
    stored: Mutex<HashMap<String, Stored>>,
    /// How many downloads were stopped before their last chunk was sent.
    abandoned: Arc<AtomicUsize>,
}

fn tag(version: u64) -> String {
    format!("\"v{version}\"")
}

fn path_of(request: &Request) -> String {
    request.input["path"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Whether the preconditions hold for a thing that has `current` as its tag, or no tag when it is absent.
fn holds(precondition: &Precondition, current: Option<&str>) -> bool {
    let matches = |list: &str| {
        list.split(',')
            .map(str::trim)
            .any(|wanted| wanted == "*" && current.is_some() || Some(wanted) == current)
    };
    precondition.if_match.as_deref().is_none_or(matches)
        && precondition
            .if_none_match
            .as_deref()
            .is_none_or(|list| !matches(list))
}

impl ContentHandler for Files {
    fn read<'a>(
        &'a self,
        request: &'a Request,
        precondition: Precondition,
        _: Cancellation,
    ) -> PortFuture<'a, Result<Download, ContentFailure>> {
        Box::pin(async move {
            let found = self.stored.lock().unwrap().get(&path_of(request)).cloned();
            let Some((bytes, media_type, version)) = found else {
                return Err(ContentFailure::NotFound);
            };
            let meta = ContentMeta {
                etag: Some(tag(version)),
                media_type,
                length: Some(bytes.len() as u64),
                location: None,
            };
            if precondition.if_none_match.is_some() && !holds(&precondition, meta.etag.as_deref()) {
                return Ok(Download::NotModified(meta));
            }
            if !holds(&precondition, meta.etag.as_deref()) {
                return Err(ContentFailure::PreconditionFailed);
            }
            // Four bytes at a time, so a body of any size is several chunks and a reader that goes away is noticed.
            let (sender, body) = tokio::sync::mpsc::channel(1);
            let abandoned = Arc::clone(&self.abandoned);
            tokio::spawn(async move {
                for chunk in bytes.chunks(4) {
                    if sender.send(Ok(chunk.to_vec())).await.is_err() {
                        abandoned.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
            });
            Ok(Download::Body { meta, body })
        })
    }

    fn write<'a>(
        &'a self,
        request: &'a Request,
        precondition: Precondition,
        mut upload: Upload,
        _: Cancellation,
    ) -> PortFuture<'a, Result<ContentMeta, ContentFailure>> {
        Box::pin(async move {
            let path = path_of(request);
            let current = self.stored.lock().unwrap().get(&path).map(|f| tag(f.2));
            if !holds(&precondition, current.as_deref()) {
                return Err(ContentFailure::PreconditionFailed);
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = upload.body.recv().await {
                bytes.extend(chunk.map_err(ContentFailure::Source)?);
            }
            let mut stored = self.stored.lock().unwrap();
            let version = stored.get(&path).map_or(1, |f| f.2 + 1);
            let meta = ContentMeta {
                etag: Some(tag(version)),
                media_type: upload.media_type.clone(),
                length: Some(bytes.len() as u64),
                // A product that keeps a write as a copy names the copy.
                location: (path == "contested").then(|| "contested.copy".to_owned()),
            };
            stored.insert(path, (bytes, upload.media_type, version));
            Ok(meta)
        })
    }

    fn remove<'a>(
        &'a self,
        request: &'a Request,
        precondition: Precondition,
        _: Cancellation,
    ) -> PortFuture<'a, Result<(), ContentFailure>> {
        Box::pin(async move {
            let path = path_of(request);
            let mut stored = self.stored.lock().unwrap();
            let Some(current) = stored.get(&path).map(|f| tag(f.2)) else {
                return Err(ContentFailure::NotFound);
            };
            if !holds(&precondition, Some(&current)) {
                return Err(ContentFailure::PreconditionFailed);
            }
            stored.remove(&path);
            Ok(())
        })
    }
}

fn contract(name: &str, verb: ContentVerb, media_types: &[&str]) -> Contract {
    Contract {
        id: id(name),
        kind: Kind::Content,
        input_schema: json!({"type": "object", "required": ["path"],
            "properties": {"path": {"type": "string"}}, "additionalProperties": false}),
        output_schema: json!(true),
        error_schema: json!({"type": "object"}),
        event_schema: json!(true),
        required_capabilities: vec![],
        confirmation_required: false,
        support: Support::Supported,
        metadata: herald::Metadata::default(),
        resource: None,
        secrets: herald::Secrets::default(),
        content: Some(ContentSpec {
            verb,
            media_types: media_types.iter().map(|m| (*m).to_owned()).collect(),
        }),
    }
}

struct World {
    base: String,
    service: Arc<herald::service::Service>,
    files: Arc<Files>,
    _server: tokio::task::JoinHandle<()>,
}

async fn world(max_upload: Option<u64>) -> World {
    let policy = Arc::new(common::Policy);
    let files = Arc::new(Files::default());
    let mut d = Dispatcher::new(policy.clone(), policy.clone(), policy.clone(), policy);
    for (name, verb, media) in [
        ("file.read", ContentVerb::Read, &[][..]),
        (
            "file.write",
            ContentVerb::Write,
            &["text/plain", "application/octet-stream"][..],
        ),
        ("file.remove", ContentVerb::Remove, &[][..]),
    ] {
        d.register_content(contract(name, verb, media), files.clone())
            .unwrap();
    }
    let exposure = ["file.read", "file.write", "file.remove"]
        .into_iter()
        .fold(Exposure::none(), |e, n| {
            e.allow(Surface::Api, id(n)).allow(Surface::Mcp, id(n))
        });
    let service = service(Arc::new(d), exposure, max_upload).await;
    let (base, server) = serve(&service).await;
    World {
        base,
        service,
        files,
        _server: server,
    }
}

fn url(w: &World, name: &str, path: &str) -> String {
    let input = json!({"path": path}).to_string();
    format!(
        "{}/capabilities/{name}/1/content?input={}",
        w.base,
        input
            .replace('"', "%22")
            .replace('{', "%7B")
            .replace('}', "%7D")
    )
}

fn authed(builder: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    builder.header("authorization", format!("Bearer {token}"))
}

async fn put(w: &World, path: &str, body: &str, extra: &[(&str, &str)]) -> reqwest::Response {
    let mut request = authed(Client::new().put(url(w, "file.write", path)), "alice-token")
        .header("content-type", "text/plain")
        .body(body.to_owned());
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    request.send().await.unwrap()
}

#[tokio::test]
async fn bytes_written_are_read_back_whole_with_their_metadata() {
    let w = world(None).await;
    let written = put(&w, "a.txt", "hello, streaming world", &[]).await;
    assert_eq!(written.status(), 200);
    assert_eq!(written.headers()["etag"], "\"v1\"");
    let meta: Value = written.json().await.unwrap();
    assert_eq!(meta["length"], 22);
    assert_eq!(meta["location"], Value::Null);

    let read = authed(
        Client::new().get(url(&w, "file.read", "a.txt")),
        "alice-token",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(read.status(), 200);
    assert_eq!(read.headers()["content-type"], "text/plain");
    assert_eq!(read.headers()["etag"], "\"v1\"");
    assert_eq!(read.headers()["content-length"], "22");
    // The body arrives in several chunks and is whole.
    assert_eq!(read.text().await.unwrap(), "hello, streaming world");
}

#[tokio::test]
async fn a_write_the_product_kept_as_a_copy_names_the_copy() {
    let w = world(None).await;
    let written = put(&w, "contested", "mine", &[]).await;
    assert_eq!(written.status(), 200);
    let meta: Value = written.json().await.unwrap();
    assert_eq!(meta["location"], "contested.copy");
}

#[tokio::test]
async fn preconditions_decide_whether_a_request_proceeds() {
    let w = world(None).await;
    put(&w, "a.txt", "one", &[]).await;
    // A replacement that names the tag it saw succeeds once, and a stale tag is refused.
    let replaced = put(&w, "a.txt", "two", &[("if-match", "\"v1\"")]).await;
    assert_eq!(replaced.status(), 200);
    assert_eq!(replaced.headers()["etag"], "\"v2\"");
    let stale = put(&w, "a.txt", "three", &[("if-match", "\"v1\"")]).await;
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        stale.json::<Value>().await.unwrap()["error"]["code"],
        "precondition_failed"
    );
    // `If-None-Match: *` creates only what is not there.
    let exists = put(&w, "a.txt", "four", &[("if-none-match", "*")]).await;
    assert_eq!(exists.status(), StatusCode::PRECONDITION_FAILED);
    let created = put(&w, "b.txt", "new", &[("if-none-match", "*")]).await;
    assert_eq!(created.status(), 200);
    // A read that already has the current tag is told there is nothing to send.
    let unchanged = authed(
        Client::new().get(url(&w, "file.read", "a.txt")),
        "alice-token",
    )
    .header("if-none-match", "\"v2\"")
    .send()
    .await
    .unwrap();
    assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(unchanged.headers()["etag"], "\"v2\"");
    // A removal under a stale tag is refused and removes nothing.
    let kept = authed(
        Client::new().delete(url(&w, "file.remove", "a.txt")),
        "alice-token",
    )
    .header("if-match", "\"v1\"")
    .send()
    .await
    .unwrap();
    assert_eq!(kept.status(), StatusCode::PRECONDITION_FAILED);
    assert!(w.files.stored.lock().unwrap().contains_key("a.txt"));
}

#[tokio::test]
async fn head_answers_with_the_headers_and_no_bytes_and_remove_answers_204() {
    let w = world(None).await;
    put(&w, "a.txt", "twelve bytes", &[]).await;
    let head = authed(
        Client::new().head(url(&w, "file.read", "a.txt")),
        "alice-token",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(head.status(), 200);
    assert_eq!(head.headers()["content-length"], "12");
    assert!(head.bytes().await.unwrap().is_empty());
    let removed = authed(
        Client::new().delete(url(&w, "file.remove", "a.txt")),
        "alice-token",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    let gone = authed(
        Client::new().get(url(&w, "file.read", "a.txt")),
        "alice-token",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_denied_caller_a_wrong_method_and_a_bad_input_are_what_they_should_be() {
    let w = world(None).await;
    put(&w, "a.txt", "x", &[]).await;
    let denied = authed(
        Client::new().get(url(&w, "file.read", "a.txt")),
        "bob-token",
    )
    .send()
    .await
    .unwrap();
    let unknown = authed(
        Client::new().get(url(&w, "file.nothing", "a.txt")),
        "bob-token",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(denied.status(), unknown.status());
    assert_eq!(denied.text().await.unwrap(), unknown.text().await.unwrap());
    // A route that does a verb the contract does not declare is an unknown capability.
    let wrong = authed(
        Client::new().put(url(&w, "file.read", "a.txt")),
        "alice-token",
    )
    .body("x")
    .send()
    .await
    .unwrap();
    assert_eq!(wrong.status(), StatusCode::NOT_FOUND);
    let invalid = authed(
        Client::new().get(format!(
            "{}/capabilities/file.read/1/content?input=%7B%7D",
            w.base
        )),
        "alice-token",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let refused_type = authed(
        Client::new().put(url(&w, "file.write", "a.png")),
        "alice-token",
    )
    .header("content-type", "image/png")
    .body("x")
    .send()
    .await
    .unwrap();
    assert_eq!(refused_type.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn an_upload_past_the_limit_is_refused_declared_or_not_and_nothing_is_stored() {
    let w = world(Some(10)).await;
    let declared = put(&w, "big", "this is longer than ten bytes", &[]).await;
    assert_eq!(declared.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // A chunked body has no length to refuse up front, so the count is kept as the bytes arrive.
    let chunks = futures_util::stream::iter(
        ["0123456", "789abcd", "efghijk"]
            .map(|chunk| Ok::<_, std::io::Error>(chunk.as_bytes().to_vec())),
    );
    let chunked = authed(
        Client::new().put(url(&w, "file.write", "big")),
        "alice-token",
    )
    .header("content-type", "text/plain")
    .body(reqwest::Body::wrap_stream(chunks))
    .send()
    .await
    .unwrap();
    assert_eq!(chunked.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(w.files.stored.lock().unwrap().is_empty());
    // An upload within it is stored.
    assert_eq!(put(&w, "small", "0123456789", &[]).await.status(), 200);
}

#[tokio::test]
async fn a_reader_that_goes_away_stops_the_producer() {
    let w = world(None).await;
    put(&w, "a.txt", &"x".repeat(4096), &[]).await;
    let mut read = authed(
        Client::new().get(url(&w, "file.read", "a.txt")),
        "alice-token",
    )
    .send()
    .await
    .unwrap();
    assert!(read.chunk().await.unwrap().is_some());
    drop(read);
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while w.files.abandoned.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the producer noticed the reader was gone");
}

#[tokio::test]
async fn the_document_describes_each_content_route_by_its_verb() {
    let w = world(None).await;
    let document: Value = authed(
        Client::new().get(format!("{}/openapi.json", w.base)),
        "alice-token",
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let path = |name: &str| document["paths"][format!("/v1/capabilities/{name}/1/content")].clone();
    assert!(path("file.read")["get"].is_object() && path("file.read")["head"].is_object());
    assert!(path("file.write")["put"]["requestBody"].is_object());
    assert_eq!(
        path("file.write")["put"]["x-herald-media-types"],
        json!(["text/plain", "application/octet-stream"])
    );
    assert!(path("file.remove")["delete"]["responses"]["204"].is_object());
    assert!(document["paths"]["/v1/capabilities/file.read/1/call"].is_null());
}

async fn mcp(
    w: &World,
    identity: &str,
) -> herald_mcp::rmcp::service::RunningService<herald_mcp::rmcp::service::RoleClient, ()> {
    use herald_mcp::{HeraldMcp, rmcp::ServiceExt};
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handler = HeraldMcp::stdio(
        w.service.clone(),
        herald::service::Principal::new(identity).unwrap(),
    );
    tokio::spawn(async move {
        let _ = handler.serve(server_io).await.unwrap().waiting().await;
    });
    ().serve(client_io).await.unwrap()
}

fn resource_uri(name: &str, path: &str) -> String {
    let input = json!({"path": path}).to_string();
    format!(
        "herald://content/{name}/1?input={}",
        input
            .replace('"', "%22")
            .replace('{', "%7B")
            .replace('}', "%7D")
    )
}

#[tokio::test]
async fn mcp_offers_what_reads_as_a_resource_and_serves_text_and_binary() {
    use herald_mcp::rmcp::model::{ReadResourceRequestParams, ResourceContents};
    let w = world(None).await;
    put(&w, "a.txt", "hello, resource", &[]).await;
    let binary = authed(
        Client::new().put(url(&w, "file.write", "b.bin")),
        "alice-token",
    )
    .header("content-type", "application/octet-stream")
    .body(vec![0xff_u8, 0xfe, 0x00])
    .send()
    .await
    .unwrap();
    assert_eq!(binary.status(), 200);
    let client = mcp(&w, "alice").await;

    // Only the capability that reads is a resource, and content is not a tool.
    let templates = client.list_all_resource_templates().await.unwrap();
    assert_eq!(templates.len(), 1);
    assert_eq!(
        templates[0].uri_template,
        "herald://content/file.read/1{?input}"
    );
    assert!(
        client
            .list_all_tools()
            .await
            .unwrap()
            .iter()
            .all(|t| !t.name.starts_with("file."))
    );

    let text = client
        .read_resource(ReadResourceRequestParams::new(resource_uri(
            "file.read",
            "a.txt",
        )))
        .await
        .unwrap();
    assert!(matches!(
        &text.contents[0],
        ResourceContents::TextResourceContents { text, mime_type, .. }
            if text == "hello, resource" && mime_type.as_deref() == Some("text/plain")
    ));
    let blob = client
        .read_resource(ReadResourceRequestParams::new(resource_uri(
            "file.read",
            "b.bin",
        )))
        .await
        .unwrap();
    assert!(matches!(
        &blob.contents[0],
        ResourceContents::BlobResourceContents { blob, .. } if blob == "//4A"
    ));
}

#[tokio::test]
async fn mcp_refuses_a_resource_the_caller_may_not_read_or_that_does_not_read() {
    use herald_mcp::rmcp::model::ReadResourceRequestParams;
    let w = world(None).await;
    put(&w, "a.txt", "x", &[]).await;
    let stranger = mcp(&w, "bob").await;
    let denied = stranger
        .read_resource(ReadResourceRequestParams::new(resource_uri(
            "file.read",
            "a.txt",
        )))
        .await
        .unwrap_err();
    let unknown = stranger
        .read_resource(ReadResourceRequestParams::new(resource_uri(
            "file.nothing",
            "a.txt",
        )))
        .await
        .unwrap_err();
    assert_eq!(format!("{denied}"), format!("{unknown}"));
    let owner = mcp(&w, "alice").await;
    // A capability that writes is not a resource, and neither is a URI that is not ours.
    assert!(
        owner
            .read_resource(ReadResourceRequestParams::new(resource_uri(
                "file.write",
                "a.txt"
            )))
            .await
            .is_err()
    );
    assert!(
        owner
            .read_resource(ReadResourceRequestParams::new("https://example.test/a"))
            .await
            .is_err()
    );
}
