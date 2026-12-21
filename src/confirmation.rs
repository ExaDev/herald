//! Challenges that bind a confirmation to one request, for a product whose confirmer must work over a network.
//!
//! A client that is refused with a challenge shows its user what is about to happen and resubmits the same request with the challenge. The challenge names the caller, the capability and the input, and expires, so it cannot be used for another request, by another caller, or later than the product allows. A product's [`crate::Confirmer`] verifies the challenge with [`Challenges::verify`] and issues one with [`Challenges::issue`] from its `challenge` method.

use crate::{Request, digest::payload_digest};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// The shortest key accepted: the size of the HMAC's output, so the key is not the weakest part of a challenge.
pub const MIN_KEY_BYTES: usize = 32;

/// A key shorter than [`MIN_KEY_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeakKey;

/// Issues and verifies challenges with a key only the product knows. Time is whatever unit the product's [`crate::Clock`] counts in, and `lifetime` is in the same unit.
#[derive(Clone)]
pub struct Challenges {
    key: Vec<u8>,
    lifetime: u64,
}

impl Challenges {
    /// `key` must be at least [`MIN_KEY_BYTES`] of secret random data, shared by every process that may issue or verify. A challenge stops verifying `lifetime` after it was issued.
    pub fn new(key: &[u8], lifetime: u64) -> Result<Self, WeakKey> {
        if key.len() < MIN_KEY_BYTES {
            return Err(WeakKey);
        }
        Ok(Self {
            key: key.to_vec(),
            lifetime,
        })
    }

    fn mac(&self, request: &Request, expires: u64) -> Hmac<Sha256> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("an HMAC takes any key length");
        // Each part is length-prefixed, so one part's end cannot be read as the next part's start.
        for part in [
            request.identity.as_bytes(),
            payload_digest(&request.capability, &request.input).as_bytes(),
            expires.to_string().as_bytes(),
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac
    }

    /// A challenge for exactly this caller, capability and input, valid until `now + lifetime`.
    pub fn issue(&self, request: &Request, now: u64) -> String {
        let expires = now.saturating_add(self.lifetime);
        let tag = self.mac(request, expires).finalize().into_bytes();
        format!("{expires}.{}", crate::digest::hex(&tag))
    }

    /// Whether `presented` is a challenge this key issued for exactly this caller, capability and input, and it has not expired at `now`. The comparison takes the same time whatever the tag.
    pub fn verify(&self, request: &Request, presented: &str, now: u64) -> bool {
        let Some((expires, tag)) = presented.split_once('.') else {
            return false;
        };
        let Ok(expires) = expires.parse::<u64>() else {
            return false;
        };
        if now > expires {
            return false;
        }
        let Some(tag) = from_hex(tag) else {
            return false;
        };
        self.mac(request, expires).verify_slice(&tag).is_ok()
    }
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}
