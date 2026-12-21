//! A conformance harness for Herald products.
//!
//! A product describes [`Case`]s: a caller, a capability, an input, an optional idempotency key and the [`Expect`]ed result. [`check`] runs every case, in order, through each surface the product exposes (the in-process service, the HTTP API and MCP), against a fresh service per surface so no surface replays another's records. It fails if a surface's answer differs from the expectation or from the other surfaces'.
//!
//! The harness authenticates a caller on the network surfaces by the bearer token `<identity>`, so the identity a case names is the identity the product's authoriser sees on every surface. It is a test authenticator and must not be used outside a test.

use herald::{
    CapabilityId, Outcome,
    exposure::Surface,
    service::{Principal, Service},
    wire::ErrorCode,
};
use herald_boundary::{Authentication, Authenticator, Boundary, Limits, OriginPolicy};
use herald_mcp::{HeraldMcp, rmcp};
use rmcp::{ServiceExt, model::CallToolRequestParams, service::RunningService};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt, future::Future, sync::Arc, time::Duration};

/// What a case must produce on every surface.
#[derive(Clone, Debug, PartialEq)]
pub enum Expect {
    /// The handler succeeded with this payload.
    Success(Value),
    /// The handler reported this error payload.
    Error(Value),
    /// The handler reported an unknown outcome with this payload.
    Unknown(Value),
    /// The service refused the request with this code, so nothing ran.
    Refused(ErrorCode),
}

/// One request and what it must produce.
#[derive(Clone, Debug)]
pub struct Case {
    /// Named in a failure report.
    pub name: &'static str,
    /// The identity the request is made as.
    pub caller: &'static str,
    pub capability: CapabilityId,
    pub input: Value,
    /// Required for an operation, absent for a query.
    pub key: Option<&'static str>,
    pub expect: Expect,
}

/// What a surface answered, reduced to what every surface must agree on. Operation ids differ between services, so they are not compared.
#[derive(Clone, Debug, PartialEq)]
pub enum Observed {
    Done(Outcome),
    Refused(ErrorCode),
}

impl Observed {
    fn matches(&self, expect: &Expect) -> bool {
        match (self, expect) {
            (Self::Done(Outcome::Success(a)), Expect::Success(b))
            | (Self::Done(Outcome::Error(a)), Expect::Error(b))
            | (Self::Done(Outcome::Unknown(a)), Expect::Unknown(b)) => a == b,
            (Self::Refused(a), Expect::Refused(b)) => a == b,
            _ => false,
        }
    }
}

/// A surface a product is exposed through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Via {
    InProcess,
    Http,
    Mcp,
}

/// A case whose answer was not the expected one, or differed between surfaces.
#[derive(Debug)]
pub struct Mismatch {
    pub case: &'static str,
    pub expected: Expect,
    pub observed: BTreeMap<Via, Observed>,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "case {:?}: expected {:?}", self.case, self.expected)?;
        for (via, observed) in &self.observed {
            writeln!(f, "  {via:?}: {observed:?}")?;
        }
        Ok(())
    }
}

struct Bearer;
impl Authenticator for Bearer {
    fn authenticate<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
    ) -> herald::PortFuture<'a, Authentication> {
        Box::pin(async move {
            let principal: Option<Principal> = (|| {
                let value = headers
                    .get(axum::http::header::AUTHORIZATION)?
                    .to_str()
                    .ok()?;
                Principal::new(value.strip_prefix("Bearer ")?).ok()
            })();
            principal.into()
        })
    }
}

/// Generous limits: a conformance run checks behaviour, not load.
fn limits() -> Limits {
    Limits::new(Duration::from_secs(60), 64, 64).expect("fixed limits are valid")
}

fn into_observed(body: &Value) -> Observed {
    if let Some(code) = body.get("error").and_then(|e| e.get("code")) {
        let code: ErrorCode = serde_json::from_value(code.clone())
            .unwrap_or_else(|e| panic!("an error code this harness does not know: {body}: {e}"));
        return Observed::Refused(code);
    }
    let outcome: Outcome = serde_json::from_value(
        body.get("outcome")
            .unwrap_or_else(|| panic!("neither an error nor an outcome: {body}"))
            .clone(),
    )
    .unwrap_or_else(|e| panic!("an outcome that does not parse: {body}: {e}"));
    Observed::Done(outcome)
}

async fn in_process(service: &Service, case: &Case) -> Observed {
    let principal = Principal::new(case.caller).expect("a non-empty caller");
    let (_keep, cancellation) = herald::cancellation();
    match service
        .call(
            &principal,
            Surface::Api,
            &case.capability,
            case.input.clone(),
            case.key.map(str::to_owned),
            cancellation,
        )
        .await
    {
        Ok(result) => Observed::Done(result.outcome),
        Err(error) => Observed::Refused(error.code),
    }
}

struct HttpSide {
    base: String,
    client: reqwest::Client,
    _server: tokio::task::JoinHandle<()>,
}

async fn http_side(service: Arc<Service>) -> HttpSide {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a loopback port");
    let port = listener.local_addr().expect("a bound address").port();
    let policy = OriginPolicy::new(
        [format!("127.0.0.1:{port}")],
        ["https://conformance.invalid".to_owned()],
    )
    .expect("a valid origin policy");
    let boundary = Boundary::new(Arc::new(Bearer), policy, limits()).expect("a valid boundary");
    let app = herald_http::router(service, boundary).expect("a service over a bounded runtime");
    let server = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .expect("serve");
    });
    HttpSide {
        base: format!("http://127.0.0.1:{port}/v1"),
        client: reqwest::Client::new(),
        _server: server,
    }
}

async fn over_http(side: &HttpSide, case: &Case) -> Observed {
    let mut body = Map::new();
    body.insert("input".into(), case.input.clone());
    if let Some(key) = case.key {
        body.insert("idempotency_key".into(), key.into());
    }
    let response = side
        .client
        .post(format!(
            "{}/capabilities/{}/{}/call",
            side.base, case.capability.name, case.capability.version
        ))
        .header("authorization", format!("Bearer {}", case.caller))
        .json(&Value::Object(body))
        .send()
        .await
        .expect("the server answers");
    into_observed(&response.json().await.expect("a JSON body"))
}

type McpClient = RunningService<rmcp::service::RoleClient, ()>;

async fn mcp_client(service: &Arc<Service>, caller: &str) -> McpClient {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handler = HeraldMcp::stdio(
        service.clone(),
        Principal::new(caller).expect("a non-empty caller"),
    );
    tokio::spawn(async move {
        let running = handler.serve(server_io).await.expect("the server starts");
        let _ = running.waiting().await;
    });
    ().serve(client_io).await.expect("the client connects")
}

async fn over_mcp(client: &McpClient, case: &Case) -> Observed {
    let mut arguments = Map::new();
    match (&case.input, case.key) {
        // An operation's tool takes the input beside its key; a query's tool takes the input itself.
        (input, Some(key)) => {
            arguments.insert("input".into(), input.clone());
            arguments.insert("idempotency_key".into(), key.into());
        }
        (Value::Object(map), None) => arguments = map.clone(),
        (other, None) => {
            panic!("a query input that is not an object cannot be a tool call: {other}")
        }
    }
    let result = client
        .call_tool(
            CallToolRequestParams::new(herald_mcp::tool_name(&case.capability))
                .with_arguments(arguments),
        )
        .await;
    match result {
        Ok(result) => into_observed(&result.structured_content.expect("structured content")),
        // An unknown tool is a protocol error, which is how MCP says the capability does not exist.
        Err(_) => Observed::Refused(ErrorCode::NotFound),
    }
}

/// Runs `cases` in order through every surface, building a fresh service for each from `build`, and returns each case that was not answered as expected or was answered differently by two surfaces. An empty result means the product conforms.
///
/// `build` must return a service exposing every capability the cases use on both [`Surface::Api`] and [`Surface::Mcp`], over a bounded runtime, with a deterministic product behind it.
pub async fn check<B, Fut>(build: B, cases: &[Case]) -> Vec<Mismatch>
where
    B: Fn() -> Fut,
    Fut: Future<Output = Arc<Service>>,
{
    let mut seen: Vec<BTreeMap<Via, Observed>> = vec![BTreeMap::new(); cases.len()];

    let service = build().await;
    for (case, row) in cases.iter().zip(&mut seen) {
        row.insert(Via::InProcess, in_process(&service, case).await);
    }

    let service = build().await;
    let side = http_side(service).await;
    for (case, row) in cases.iter().zip(&mut seen) {
        row.insert(Via::Http, over_http(&side, case).await);
    }

    let service = build().await;
    let mut clients: BTreeMap<&str, McpClient> = BTreeMap::new();
    for case in cases {
        if !clients.contains_key(case.caller) {
            clients.insert(case.caller, mcp_client(&service, case.caller).await);
        }
    }
    for (case, row) in cases.iter().zip(&mut seen) {
        row.insert(Via::Mcp, over_mcp(&clients[case.caller], case).await);
    }

    cases
        .iter()
        .zip(seen)
        .filter(|(case, row)| !row.values().all(|o| o.matches(&case.expect)))
        .map(|(case, observed)| Mismatch {
            case: case.name,
            expected: case.expect.clone(),
            observed,
        })
        .collect()
}

/// As [`check`], panicking with every mismatch so a test fails with the whole report.
pub async fn assert_conforms<B, Fut>(build: B, cases: &[Case])
where
    B: Fn() -> Fut,
    Fut: Future<Output = Arc<Service>>,
{
    let mismatches = check(build, cases).await;
    assert!(
        mismatches.is_empty(),
        "{} of {} cases did not conform:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches
            .iter()
            .map(ToString::to_string)
            .collect::<String>()
    );
}
