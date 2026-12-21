//! A durable [`OperationStore`] on SQLite.
//!
//! SQLite supplies persistence and transactions, and an exclusive lock on a sibling `.lock` file supplies single ownership: the operating system releases the lock when its holder dies, so a replacement runtime can open the database after a crash and [`OperationStore::recover`] marks what the dead process left running as interrupted. Every write is one `IMMEDIATE` transaction under `synchronous = FULL` in WAL mode, so two deliveries of one key serialise and a completed write survives power loss.
//!
//! A store built with [`SqliteStore::bounded`] enforces a per-caller quota and a retention period, which a runtime reachable from a network requires. One built with [`SqliteStore::new`] declares neither.

use herald::{
    Clock, PortFuture,
    runtime::{
        MAX_PROGRESS_EVENTS, OperationEvent, OperationId, OperationRecord, OperationState,
        OperationStore, Reservation, StoreBounds, StoreError, current_state,
    },
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{fs::File, path::PathBuf, sync::Arc, sync::Mutex};

const COLUMNS: &str = "id, scope, key, digest, capability, input, events";

/// A durable operation store backed by one SQLite database file.
pub struct SqliteStore {
    path: PathBuf,
    bounds: Option<(StoreBounds, Arc<dyn Clock>)>,
    held: Mutex<Option<(Connection, File)>>,
}

impl SqliteStore {
    /// A store at `path` that declares no bounds, so it is not for a runtime reachable from a network. The database and its lock file are created when a runtime acquires it.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            bounds: None,
            held: Mutex::new(None),
        }
    }

    /// As [`SqliteStore::new`], enforcing `bounds`: a caller may hold at most `per_caller_records` records, and a finished record is dropped once more than `retention` (in the units of `clock`) has passed since it finished.
    pub fn bounded(path: impl Into<PathBuf>, bounds: StoreBounds, clock: Arc<dyn Clock>) -> Self {
        Self {
            path: path.into(),
            bounds: Some((bounds, clock)),
            held: Mutex::new(None),
        }
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut held = self
            .held
            .lock()
            .map_err(|_| StoreError("the store's lock was poisoned".into()))?;
        let (connection, _) = held
            .as_mut()
            .ok_or_else(|| StoreError("the store is not acquired".into()))?;
        f(connection)
    }
}

fn fail(error: impl std::fmt::Display) -> StoreError {
    StoreError(error.to_string())
}

fn parse<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, StoreError> {
    serde_json::from_str(text).map_err(|e| StoreError(format!("a stored record is corrupt: {e}")))
}

fn record_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<OperationRecord, StoreError>> {
    let text = |i: usize| row.get::<_, String>(i);
    let (id, scope, key, digest) = (text(0)?, text(1)?, text(2)?, text(3)?);
    let (capability, input, events) = (text(4)?, text(5)?, text(6)?);
    Ok((|| {
        Ok(OperationRecord {
            id: OperationId(id),
            scope,
            key,
            digest,
            capability: parse(&capability)?,
            input: parse::<Value>(&input)?,
            events: parse(&events)?,
        })
    })())
}

fn append(events: &[OperationEvent], state: OperationState) -> Vec<OperationEvent> {
    let mut next = events.to_vec();
    next.push(OperationEvent {
        seq: next.len() as u64,
        state,
    });
    next
}

/// Whether the operation has finished: where it stands is the latest event that is not a progress note.
fn is_finished(events: &[OperationEvent]) -> bool {
    !events.is_empty() && current_state(events) != &OperationState::Accepted
}

impl OperationStore for SqliteStore {
    fn bounds(&self) -> Option<StoreBounds> {
        self.bounds.as_ref().map(|(bounds, _)| *bounds)
    }

    fn reserve<'a>(
        &'a self,
        r: OperationRecord,
    ) -> PortFuture<'a, Result<Reservation, StoreError>> {
        Box::pin(async move {
            self.with(|c| {
                // IMMEDIATE takes the write lock up front, so two deliveries of one key serialise here.
                let tx = c
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(fail)?;
                if let Some((bounds, clock)) = &self.bounds {
                    // Only the caller's own expired records are dropped, as the in-memory store does.
                    let cutoff = i128::from(clock.now()) - i128::from(bounds.retention());
                    tx.execute(
                        "DELETE FROM operations WHERE scope = ?1 AND finished_at IS NOT NULL AND ?2 > finished_at",
                        params![r.scope, i64::try_from(cutoff).unwrap_or(i64::MAX)],
                    )
                    .map_err(fail)?;
                }
                let existing = tx
                    .query_row(
                        &format!("SELECT {COLUMNS} FROM operations WHERE scope = ?1 AND key = ?2"),
                        params![r.scope, r.key],
                        record_from,
                    )
                    .optional()
                    .map_err(fail)?
                    .transpose()?;
                let reservation = match existing {
                    Some(e) if e.digest == r.digest => Reservation::Existing(e),
                    Some(_) => Reservation::Conflict,
                    None => {
                        let full = match &self.bounds {
                            Some((bounds, _)) => {
                                let held: i64 = tx
                                    .query_row(
                                        "SELECT COUNT(*) FROM operations WHERE scope = ?1",
                                        params![r.scope],
                                        |row| row.get(0),
                                    )
                                    .map_err(fail)?;
                                usize::try_from(held).unwrap_or(usize::MAX)
                                    >= bounds.per_caller_records()
                            }
                            None => false,
                        };
                        if full {
                            Reservation::Full
                        } else {
                            tx.execute(
                                &format!(
                                    "INSERT INTO operations ({COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7)"
                                ),
                                params![
                                    r.id.0,
                                    r.scope,
                                    r.key,
                                    r.digest,
                                    json!(r.capability).to_string(),
                                    r.input.to_string(),
                                    json!(r.events).to_string()
                                ],
                            )
                            .map_err(fail)?;
                            Reservation::New
                        }
                    }
                };
                tx.commit().map_err(fail)?;
                Ok(reservation)
            })
        })
    }

    fn complete<'a>(
        &'a self,
        id: &'a OperationId,
        outcome: herald::Outcome,
    ) -> PortFuture<'a, Result<(), StoreError>> {
        Box::pin(async move { self.finish(id, OperationState::Completed(outcome), true) })
    }

    fn append_progress<'a>(
        &'a self,
        id: &'a OperationId,
        note: serde_json::Value,
    ) -> PortFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.with(|c| {
                let tx = c
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(fail)?;
                let events: Option<String> = tx
                    .query_row(
                        "SELECT events FROM operations WHERE id = ?1",
                        params![id.0],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(fail)?;
                // A note for an operation that is gone or finished is dropped: progress is advisory and never changes where the operation stands.
                if let Some(text) = events {
                    let events: Vec<OperationEvent> = parse(&text)?;
                    let notes = events
                        .iter()
                        .filter(|e| matches!(e.state, OperationState::Progress(_)))
                        .count();
                    if !events.is_empty() && !is_finished(&events) && notes < MAX_PROGRESS_EVENTS {
                        let next = append(&events, OperationState::Progress(note));
                        tx.execute(
                            "UPDATE operations SET events = ?1 WHERE id = ?2",
                            params![json!(next).to_string(), id.0],
                        )
                        .map_err(fail)?;
                    }
                }
                tx.commit().map_err(fail)
            })
        })
    }

    fn get<'a>(
        &'a self,
        id: &'a OperationId,
    ) -> PortFuture<'a, Result<Option<OperationRecord>, StoreError>> {
        Box::pin(async move {
            self.with(|c| {
                c.query_row(
                    &format!("SELECT {COLUMNS} FROM operations WHERE id = ?1"),
                    params![id.0],
                    record_from,
                )
                .optional()
                .map_err(fail)?
                .transpose()
            })
        })
    }

    fn recover<'a>(&'a self) -> PortFuture<'a, Result<Vec<OperationId>, StoreError>> {
        Box::pin(async move {
            self.with(|c| {
                let tx = c
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(fail)?;
                let accepted: Vec<OperationRecord> = {
                    let mut statement = tx
                        .prepare(&format!("SELECT {COLUMNS} FROM operations"))
                        .map_err(fail)?;
                    let rows = statement.query_map([], record_from).map_err(fail)?;
                    let mut accepted = Vec::new();
                    for row in rows {
                        let record = row.map_err(fail)??;
                        if record.state() == &OperationState::Accepted {
                            accepted.push(record);
                        }
                    }
                    accepted
                };
                let now = self.now();
                let mut ids = Vec::new();
                for record in accepted {
                    let next = append(&record.events, OperationState::Interrupted);
                    tx.execute(
                        "UPDATE operations SET events = ?1, finished_at = ?2 WHERE id = ?3",
                        params![json!(next).to_string(), now, record.id.0],
                    )
                    .map_err(fail)?;
                    ids.push(record.id);
                }
                tx.commit().map_err(fail)?;
                Ok(ids)
            })
        })
    }

    fn abandon<'a>(&'a self, id: &'a OperationId) -> PortFuture<'a, Result<(), StoreError>> {
        Box::pin(async move { self.finish(id, OperationState::Interrupted, false) })
    }

    fn acquire<'a>(&'a self) -> PortFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // The OS releases this lock when the process dies, which is what lets a replacement open the store after a crash.
            let lock = File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .open(self.path.with_extension("lock"))
                .map_err(fail)?;
            lock.try_lock()
                .map_err(|e| StoreError(format!("the store is held: {e}")))?;
            let connection = Connection::open(&self.path).map_err(fail)?;
            connection
                .execute_batch(
                    "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
                     CREATE TABLE IF NOT EXISTS operations (
                         id TEXT PRIMARY KEY, scope TEXT NOT NULL, key TEXT NOT NULL, digest TEXT NOT NULL,
                         capability TEXT NOT NULL, input TEXT NOT NULL, events TEXT NOT NULL,
                         finished_at INTEGER,
                         UNIQUE (scope, key));",
                )
                .map_err(fail)?;
            *self
                .held
                .lock()
                .map_err(|_| StoreError("the store's lock was poisoned".into()))? =
                Some((connection, lock));
            Ok(())
        })
    }

    fn release(&self) {
        if let Ok(mut held) = self.held.lock() {
            *held = None;
        }
    }
}

impl SqliteStore {
    /// The bounds' clock, or zero for a store with none (no record is ever dropped then, so the stamp is unused).
    fn now(&self) -> i64 {
        self.bounds.as_ref().map_or(0, |(_, clock)| {
            i64::try_from(clock.now()).unwrap_or(i64::MAX)
        })
    }

    /// Appends `state` to an operation that is still `Accepted`. With `strict`, an operation that is missing or no longer accepted is an error (a completion); without it, it is left as it is (an abandonment).
    fn finish(
        &self,
        id: &OperationId,
        state: OperationState,
        strict: bool,
    ) -> Result<(), StoreError> {
        self.with(|c| {
            let tx = c
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(fail)?;
            let events: Option<String> = tx
                .query_row(
                    "SELECT events FROM operations WHERE id = ?1",
                    params![id.0],
                    |r| r.get(0),
                )
                .optional()
                .map_err(fail)?;
            match events {
                None if strict => return Err(StoreError("operation not found".into())),
                None => {}
                Some(text) => {
                    let events: Vec<OperationEvent> = parse(&text)?;
                    if is_finished(&events) || events.is_empty() {
                        if strict {
                            return Err(StoreError("operation is not accepted".into()));
                        }
                    } else {
                        let next = append(&events, state);
                        tx.execute(
                            "UPDATE operations SET events = ?1, finished_at = ?2 WHERE id = ?3",
                            params![json!(next).to_string(), self.now(), id.0],
                        )
                        .map_err(fail)?;
                    }
                }
            }
            tx.commit().map_err(fail)
        })
    }
}
