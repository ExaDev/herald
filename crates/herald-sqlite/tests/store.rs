//! Herald's durable runtime on SQLite, an independently implemented durable store. SQLite supplies
//! the persistence and transaction semantics; an exclusive file lock supplies single ownership. The
//! tests run in CI and cover replay, conflict, restart, concurrent delivery and a process killed
//! with SIGKILL.

use herald::runtime::{
    MAX_PROGRESS_EVENTS, OperationId, OperationRecord, OperationState, OperationStore, Reservation,
    Runtime, StoreBounds,
};
use herald::service::Principal;
use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Handler, Kind, Observer, Outcome, PortFuture, Request, Support, cancellation,
};
use herald_sqlite::SqliteStore;
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct Ports;
impl Authorizer for Ports {
    fn authorize<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { true })
    }
}
impl Confirmer for Ports {
    fn confirm<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { true })
    }
}
impl Clock for Ports {
    fn now(&self) -> u64 {
        0
    }
}
impl Observer for Ports {
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}
struct Work {
    calls: Arc<AtomicUsize>,
    stall: bool,
}
impl Handler for Work {
    fn invoke<'a>(&'a self, r: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        Box::pin(async move {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.stall {
                std::future::pending::<()>().await;
            }
            // Yield so concurrent deliveries of one key genuinely overlap.
            tokio::task::yield_now().await;
            Outcome::Success(json!({"run": n, "echo": r.input}))
        })
    }
}
fn dispatcher(calls: &Arc<AtomicUsize>, stall: bool) -> Arc<Dispatcher> {
    let ports = Arc::new(Ports);
    let mut d = Dispatcher::new(ports.clone(), ports.clone(), ports.clone(), ports);
    d.register(
        Contract {
            id: CapabilityId {
                name: "work".into(),
                version: 1,
            },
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
            content: None,
        },
        Arc::new(Work {
            calls: calls.clone(),
            stall,
        }),
    )
    .unwrap();
    Arc::new(d)
}
fn request(input: Value) -> Request {
    Request {
        capability: CapabilityId {
            name: "work".into(),
            version: 1,
        },
        identity: "alice".into(),
        input,
        confirmed: false,
        confirmation: None,
        context: None,
        resource: herald::Resource::Unscoped,
    }
}
fn live() -> Cancellation {
    cancellation().1
}
fn store(path: &std::path::Path) -> Arc<SqliteStore> {
    Arc::new(SqliteStore::new(path))
}
async fn runtime(path: &std::path::Path, calls: &Arc<AtomicUsize>, stall: bool) -> Runtime {
    Runtime::open(dispatcher(calls, stall), store(path))
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn sqlite_gives_idempotent_replay_conflict_and_scoped_reads() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let rt = runtime(&dir.path().join("ops.db"), &calls, false).await;
    let first = rt
        .submit(request(json!({"x": 1})), "k".into(), live())
        .await;
    let again = rt
        .submit(request(json!({"x": 1})), "k".into(), live())
        .await;
    assert_eq!(first.result, again.result);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let clash = rt
        .submit(request(json!({"x": 2})), "k".into(), live())
        .await;
    assert_eq!(clash.result, Err(DispatchError::KeyConflict));
    assert_eq!(
        rt.get(&Principal::new("alice").unwrap(), &first.id)
            .await
            .unwrap()
            .unwrap()
            .events
            .len(),
        2
    );
    assert_eq!(
        rt.get(&Principal::new("mallory").unwrap(), &first.id)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn a_completed_outcome_survives_closing_and_reopening_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ops.db");
    let calls = Arc::new(AtomicUsize::new(0));
    let first = {
        let rt = runtime(&path, &calls, false).await;
        let done = rt
            .submit(request(json!({"x": 1})), "k".into(), live())
            .await;
        rt.shutdown().await;
        done
    };
    let rt = runtime(&path, &calls, false).await;
    let replay = rt
        .submit(request(json!({"x": 1})), "k".into(), live())
        .await;
    assert_eq!(replay.result, first.result);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_deliveries_of_one_key_run_the_handler_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let rt = Arc::new(runtime(&dir.path().join("ops.db"), &calls, false).await);
    let deliveries: Vec<_> = (0..16)
        .map(|_| {
            let rt = rt.clone();
            tokio::spawn(async move {
                rt.submit(request(json!({"x": 1})), "k".into(), live())
                    .await
            })
        })
        .collect();
    let mut outcomes = Vec::new();
    for d in deliveries {
        outcomes.push(d.await.unwrap().result);
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the handler ran once for sixteen deliveries"
    );
    let successes = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(Outcome::Success(_))))
        .count();
    let unknown = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(Outcome::Unknown(v)) if v["source"] == "runtime"))
        .count();
    assert_eq!(
        successes + unknown,
        16,
        "every delivery got the outcome or the runtime's own accepted marker"
    );
    assert!(successes >= 1);
}

#[tokio::test]
async fn the_file_lock_stops_a_second_runtime_on_the_same_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ops.db");
    let calls = Arc::new(AtomicUsize::new(0));
    let first = runtime(&path, &calls, false).await;
    assert!(
        Runtime::open(dispatcher(&calls, false), store(&path))
            .await
            .is_err()
    );
    first.shutdown().await;
    assert!(
        Runtime::open(dispatcher(&calls, false), store(&path))
            .await
            .is_ok()
    );
}

/// Runs only in the child process the next test starts: it begins a stalled operation and waits to be killed.
#[tokio::test]
async fn child_stalls_forever() {
    let Ok(path) = std::env::var("HERALD_CHILD_DB") else {
        return;
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let rt = runtime(std::path::Path::new(&path), &calls, true).await;
    let mut caller = Box::pin(rt.submit(request(json!({})), "k".into(), live()));
    while calls.load(Ordering::SeqCst) == 0 {
        tokio::select! { _ = &mut caller => panic!("stalls"), _ = tokio::task::yield_now() => {} }
    }
    println!("CHILD-READY");
    std::future::pending::<()>().await;
}

#[tokio::test]
async fn a_sigkilled_process_leaves_an_operation_that_reads_as_unknown_and_is_never_rerun() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    if std::env::var("HERALD_CHILD_DB").is_ok() {
        return; // this is the child
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ops.db");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_stalls_forever",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("HERALD_CHILD_DB", &path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    loop {
        let line = lines
            .next()
            .expect("the child exited before it started the operation")
            .unwrap();
        if line.contains("CHILD-READY") {
            break;
        }
    }
    child.kill().unwrap(); // SIGKILL: no destructors, no shutdown
    child.wait().unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let (rt, interrupted) = Runtime::open(dispatcher(&calls, false), store(&path))
        .await
        .expect("the dead process's lock is gone");
    assert_eq!(
        interrupted.len(),
        1,
        "recovery found the operation the dead process left accepted"
    );
    let view = rt
        .get(&Principal::new("alice").unwrap(), &interrupted[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view.state(), &OperationState::Interrupted);
    let retry = rt.submit(request(json!({})), "k".into(), live()).await;
    match retry.result {
        Ok(Outcome::Unknown(v)) => assert_eq!(v["state"], "interrupted"),
        other => panic!("expected an unknown outcome, got {other:?}"),
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the replacement never ran the handler"
    );
}

struct Fixed(std::sync::atomic::AtomicU64);
impl Clock for Fixed {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn record(scope: &str, key: &str) -> OperationRecord {
    OperationRecord {
        id: OperationId(format!("op-{scope}-{key}")),
        scope: scope.into(),
        key: key.into(),
        digest: "d".into(),
        capability: CapabilityId {
            name: "work".into(),
            version: 1,
        },
        input: json!({}),
        events: vec![herald::runtime::OperationEvent {
            seq: 0,
            state: OperationState::Accepted,
        }],
    }
}

#[tokio::test]
async fn a_bounded_store_enforces_the_per_caller_quota_and_drops_only_expired_finished_records() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(Fixed(0.into()));
    let store = SqliteStore::bounded(
        dir.path().join("ops.db"),
        StoreBounds::new(2, 10).unwrap(),
        clock.clone(),
    );
    assert_eq!(store.bounds().map(|b| b.per_caller_records()), Some(2));
    store.acquire().await.unwrap();

    assert_eq!(
        store.reserve(record("a", "1")).await.unwrap(),
        Reservation::New
    );
    assert_eq!(
        store.reserve(record("a", "2")).await.unwrap(),
        Reservation::New
    );
    assert_eq!(
        store.reserve(record("a", "3")).await.unwrap(),
        Reservation::Full,
        "a third record exceeds the caller's quota"
    );
    assert_eq!(
        store.reserve(record("b", "1")).await.unwrap(),
        Reservation::New,
        "another caller has its own quota"
    );

    // Finish one at time 0. It is kept while the retention has not passed, and dropped after it.
    store
        .complete(&OperationId("op-a-1".into()), Outcome::Success(json!({})))
        .await
        .unwrap();
    clock.0.store(10, Ordering::SeqCst);
    assert_eq!(
        store.reserve(record("a", "3")).await.unwrap(),
        Reservation::Full,
        "the finished record is still within its retention"
    );
    clock.0.store(11, Ordering::SeqCst);
    assert_eq!(
        store.reserve(record("a", "3")).await.unwrap(),
        Reservation::New,
        "the finished record expired and freed a slot"
    );
    assert!(
        store
            .get(&OperationId("op-a-1".into()))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get(&OperationId("op-a-2".into()))
            .await
            .unwrap()
            .is_some(),
        "a record still accepted is never dropped"
    );
}

#[tokio::test]
async fn a_corrupt_stored_record_is_an_error_and_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ops.db");
    let store = SqliteStore::new(&path);
    store.acquire().await.unwrap();
    store.reserve(record("a", "1")).await.unwrap();
    store.release();
    let connection = rusqlite_open(&path);
    connection
        .execute("UPDATE operations SET events = 'not json'", [])
        .unwrap();
    drop(connection);
    store.acquire().await.unwrap();
    let error = store.get(&OperationId("op-a-1".into())).await.unwrap_err();
    assert!(error.0.contains("corrupt"), "{error:?}");
}

fn rusqlite_open(path: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

#[tokio::test]
async fn progress_notes_are_kept_in_order_and_never_change_where_the_operation_stands() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ops.db");
    let id = OperationId("op-a-1".into());
    let store = SqliteStore::new(&path);
    store.acquire().await.unwrap();
    store.reserve(record("a", "1")).await.unwrap();
    store
        .append_progress(&id, json!({"done": 1}))
        .await
        .unwrap();
    store
        .append_progress(&id, json!({"done": 2}))
        .await
        .unwrap();
    let read = store.get(&id).await.unwrap().unwrap();
    assert_eq!(read.state(), &OperationState::Accepted);
    assert_eq!(read.events.len(), 3);
    // A note, then the outcome: finishing an operation with notes recorded is not "already finished".
    store
        .complete(&id, Outcome::Success(json!({"ok": true})))
        .await
        .unwrap();
    // Nor does a note arriving after the outcome change anything.
    store
        .append_progress(&id, json!({"late": true}))
        .await
        .unwrap();
    store.release();

    // The notes survive the process, in order, before the outcome.
    let reopened = SqliteStore::new(&path);
    reopened.acquire().await.unwrap();
    let read = reopened.get(&id).await.unwrap().unwrap();
    assert_eq!(
        read.state(),
        &OperationState::Completed(Outcome::Success(json!({"ok": true})))
    );
    let notes: Vec<_> = read
        .events
        .iter()
        .filter_map(|e| match &e.state {
            OperationState::Progress(note) => Some(note.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(notes, [json!({"done": 1}), json!({"done": 2})]);
    assert_eq!(read.events.len(), 4);
}

#[tokio::test]
async fn an_operation_lost_after_progress_reads_as_interrupted_and_the_notes_stay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ops.db");
    let id = OperationId("op-a-1".into());
    let store = SqliteStore::new(&path);
    store.acquire().await.unwrap();
    store.reserve(record("a", "1")).await.unwrap();
    store.append_progress(&id, json!("half way")).await.unwrap();
    store.release();
    let reopened = SqliteStore::new(&path);
    reopened.acquire().await.unwrap();
    assert_eq!(reopened.recover().await.unwrap(), std::slice::from_ref(&id));
    let read = reopened.get(&id).await.unwrap().unwrap();
    assert_eq!(read.state(), &OperationState::Interrupted);
    assert!(
        read.events
            .iter()
            .any(|e| e.state == OperationState::Progress(json!("half way")))
    );
}

#[tokio::test]
async fn progress_is_capped_per_operation() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::new(dir.path().join("ops.db"));
    store.acquire().await.unwrap();
    store.reserve(record("a", "1")).await.unwrap();
    let id = OperationId("op-a-1".into());
    for n in 0..MAX_PROGRESS_EVENTS + 5 {
        store.append_progress(&id, json!(n)).await.unwrap();
    }
    let read = store.get(&id).await.unwrap().unwrap();
    assert_eq!(read.events.len(), 1 + MAX_PROGRESS_EVENTS);
    store
        .complete(&id, Outcome::Success(json!(1)))
        .await
        .unwrap();
}
