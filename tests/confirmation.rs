//! A confirmation over a network is a challenge bound to one request, never a flag the caller sets.

use herald::confirmation::{Challenges, WeakKey};
use herald::exposure::{Exposure, Surface};
use herald::runtime::{MemoryOperationStore, RunningLimit, Runtime, StoreBounds};
use herald::service::{Mode, Principal, Service, Shape};
use herald::wire::{ErrorCode, WireError};
use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Handler, Kind, Observer, Outcome, PortFuture, Request, Resource, Secrets, Support,
    cancellation,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

const KEY: &[u8] = &[7; 32];

fn request(identity: &str, capability: &str, input: Value) -> Request {
    Request {
        capability: id(capability),
        identity: identity.into(),
        input,
        confirmed: false,
        confirmation: None,
        context: None,
        resource: Resource::Unscoped,
    }
}

fn id(name: &str) -> CapabilityId {
    CapabilityId {
        name: name.into(),
        version: 1,
    }
}

#[test]
fn a_challenge_verifies_only_for_the_request_it_was_issued_for_and_only_until_it_expires() {
    let c = Challenges::new(KEY, 10).unwrap();
    let r = request("alice", "erase", json!({"folder": "a"}));
    let challenge = c.issue(&r, 100);
    assert!(c.verify(&r, &challenge, 100));
    assert!(
        c.verify(&r, &challenge, 110),
        "valid until the lifetime ends"
    );
    assert!(!c.verify(&r, &challenge, 111), "expired");
    assert!(
        !c.verify(
            &request("bob", "erase", json!({"folder": "a"})),
            &challenge,
            100
        ),
        "another caller"
    );
    assert!(
        !c.verify(
            &request("alice", "wipe", json!({"folder": "a"})),
            &challenge,
            100
        ),
        "another capability"
    );
    assert!(
        !c.verify(
            &request("alice", "erase", json!({"folder": "b"})),
            &challenge,
            100
        ),
        "another input"
    );
    let other_key = Challenges::new(&[8; 32], 10).unwrap();
    assert!(!other_key.verify(&r, &challenge, 100), "another key");
    for bad in [
        "",
        ".",
        "x.y",
        "110.zz",
        "110",
        &challenge[..challenge.len() - 2],
    ] {
        assert!(!c.verify(&r, bad, 100), "{bad:?}");
    }
    // The expiry is part of what is signed, so extending it breaks the tag.
    let (_, tag) = challenge.split_once('.').unwrap();
    assert!(!c.verify(&r, &format!("999999.{tag}"), 100));
}

#[test]
fn a_key_shorter_than_the_hash_is_refused() {
    assert_eq!(Challenges::new(&[1; 31], 10).err(), Some(WeakKey));
}

struct Product {
    challenges: Challenges,
    handled: AtomicUsize,
}
impl Authorizer for Product {
    fn authorize<'a>(&'a self, _: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async { true })
    }
}
impl Confirmer for Product {
    fn confirm<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        let ok = r
            .confirmation
            .as_deref()
            .is_some_and(|c| self.challenges.verify(r, c, 0));
        Box::pin(async move { ok })
    }
    fn challenge<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, Option<String>> {
        let challenge = self.challenges.issue(r, 0);
        Box::pin(async move { Some(challenge) })
    }
}
impl Clock for Product {
    fn now(&self) -> u64 {
        0
    }
}
impl Observer for Product {
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}
impl Handler for Product {
    fn invoke<'a>(&'a self, _: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        self.handled.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Outcome::Success(json!({})) })
    }
}

async fn service() -> (Service, Arc<Product>) {
    let p = Arc::new(Product {
        challenges: Challenges::new(KEY, 1000).unwrap(),
        handled: AtomicUsize::new(0),
    });
    let mut d = Dispatcher::new(p.clone(), p.clone(), p.clone(), p.clone());
    for (name, confirms) in [("erase", true), ("note", false)] {
        d.register(
            Contract {
                id: id(name),
                kind: Kind::Operation,
                input_schema: json!({"type": "object"}),
                output_schema: json!({"type": "object"}),
                error_schema: json!({"type": "object"}),
                event_schema: json!(true),
                required_capabilities: vec![],
                confirmation_required: confirms,
                support: Support::Supported,
                metadata: herald::Metadata::default(),
                resource: None,
                secrets: Secrets::default(),
                content: None,
            },
            p.clone(),
        )
        .unwrap();
    }
    let (runtime, _) = Runtime::open_limited(
        Arc::new(d),
        Arc::new(MemoryOperationStore::bounded(
            StoreBounds::new(100, 1).unwrap(),
            p.clone(),
        )),
        RunningLimit::new(8, 8, Duration::from_secs(60)).unwrap(),
    )
    .await
    .unwrap();
    let exposure = Exposure::none()
        .allow(Surface::Api, id("erase"))
        .allow(Surface::Api, id("note"));
    (Service::new(Arc::new(runtime), exposure), p)
}

async fn submit(
    service: &Service,
    capability: &str,
    payload: Value,
) -> Result<herald::service::CallResult, WireError> {
    let alice = Principal::new("alice").unwrap();
    let prepared = service
        .prepare(&alice, Surface::Api, &id(capability), payload, |_| {
            Shape::EnvelopeWait
        })
        .await?;
    match service
        .execute(prepared, Mode::Call, cancellation().1)
        .await?
    {
        herald::service::Executed::Call(result) => Ok(result),
        other => panic!("a call finishes: {other:?}"),
    }
}

fn challenge_of(error: &WireError) -> String {
    assert_eq!(error.code, ErrorCode::ConfirmationRequired);
    error.detail.as_ref().unwrap()["challenge"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn a_refused_request_carries_a_challenge_and_only_the_same_request_with_it_runs() {
    let (service, product) = service().await;
    let first = json!({"input": {"folder": "a"}, "idempotency_key": "k1"});
    let refused = submit(&service, "erase", first).await.unwrap_err();
    let challenge = challenge_of(&refused);
    assert_eq!(product.handled.load(Ordering::SeqCst), 0);

    // The same input with the challenge runs, under any key.
    let confirmed =
        json!({"input": {"folder": "a"}, "idempotency_key": "k2", "confirmation": challenge});
    assert!(submit(&service, "erase", confirmed).await.is_ok());
    assert_eq!(product.handled.load(Ordering::SeqCst), 1);

    // The challenge does not confirm another input: the caller is challenged afresh instead.
    let other =
        json!({"input": {"folder": "b"}, "idempotency_key": "k3", "confirmation": challenge});
    let again = submit(&service, "erase", other).await.unwrap_err();
    assert_ne!(challenge_of(&again), challenge);
    assert_eq!(product.handled.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_confirmation_for_a_capability_that_asks_for_none_is_refused_and_so_is_a_long_one() {
    let (service, _) = service().await;
    let note = json!({"input": {}, "idempotency_key": "k", "confirmation": "x"});
    let refused = submit(&service, "note", note).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::BadRequest);

    let long = "x".repeat(herald::service::MAX_CONFIRMATION_BYTES + 1);
    let erase = json!({"input": {}, "idempotency_key": "k", "confirmation": long});
    let refused = submit(&service, "erase", erase).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::TooLarge);
}

#[tokio::test]
async fn a_caller_cannot_confirm_by_setting_the_flag() {
    let (service, product) = service().await;
    // `confirmed` is not part of the envelope, so the request is malformed rather than confirmed.
    let claim = json!({"input": {}, "idempotency_key": "k", "confirmed": true});
    let refused = submit(&service, "erase", claim).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::BadRequest);
    assert_eq!(product.handled.load(Ordering::SeqCst), 0);
}
