//! Authenticated handover of rule sets to an elevated process.
//!
//! No temporary file is involved: the caller sends the returned bytes over
//! its own authenticated channel and passes the digest obtained from
//! [`handover_hash`] (or a digest bound to the request by the caller) as
//! `expected_hash`. The digest covers a random nonce, the request context and
//! the exact payload, so a swapped or modified payload cannot be accepted.

use sha2::{Digest, Sha256};
use whymycmd_core::{Error, Result};

use crate::model::RuleSet;

const MAGIC: &[u8; 8] = b"WRHAND01";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 16;
const HASH_LEN: usize = 32;
const HEADER_LEN: usize = MAGIC.len() + 1 + NONCE_LEN;

fn digest(nonce: &[u8], context: &[u8], payload: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(MAGIC);
    hasher.update([VERSION]);
    hasher.update((context.len() as u32).to_le_bytes());
    hasher.update(context);
    hasher.update((payload.len() as u32).to_le_bytes());
    hasher.update(payload);
    hasher.update(nonce);
    hasher.finalize().into()
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| Error::Config("truncated handover envelope".into()))?;
    Ok(u32::from_le_bytes(
        slice.try_into().expect("slice is four bytes"),
    ))
}

struct Envelope {
    nonce: Vec<u8>,
    context: Vec<u8>,
    payload: Vec<u8>,
    embedded: [u8; HASH_LEN],
}

fn decode(bytes: &[u8]) -> Result<Envelope> {
    if bytes.len() < HEADER_LEN + HASH_LEN || &bytes[..MAGIC.len()] != MAGIC {
        return Err(Error::Config("not a whymycmd handover envelope".into()));
    }
    if bytes[MAGIC.len()] != VERSION {
        return Err(Error::Config("unsupported handover version".into()));
    }
    let nonce = bytes[MAGIC.len() + 1..HEADER_LEN].to_vec();
    let mut offset = HEADER_LEN;
    let context_len = read_u32(bytes, offset)? as usize;
    offset += 4;
    let context_end = offset
        .checked_add(context_len)
        .ok_or_else(|| Error::Config("invalid handover context length".into()))?;
    let context = bytes
        .get(offset..context_end)
        .ok_or_else(|| Error::Config("truncated handover context".into()))?
        .to_vec();
    offset = context_end;
    let payload_len = read_u32(bytes, offset)? as usize;
    offset += 4;
    let payload_end = offset
        .checked_add(payload_len)
        .ok_or_else(|| Error::Config("invalid handover payload length".into()))?;
    let payload = bytes
        .get(offset..payload_end)
        .ok_or_else(|| Error::Config("truncated handover payload".into()))?
        .to_vec();
    let embedded: [u8; HASH_LEN] = bytes
        .get(payload_end..payload_end + HASH_LEN)
        .ok_or_else(|| Error::Config("missing handover digest".into()))?
        .try_into()
        .expect("slice is 32 bytes");
    if payload_end + HASH_LEN != bytes.len() {
        return Err(Error::Config("trailing bytes in handover envelope".into()));
    }
    Ok(Envelope {
        nonce,
        context,
        payload,
        embedded,
    })
}

/// Constant-time equality so a failed digest check does not leak position.
fn equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b) {
        difference |= left ^ right;
    }
    difference == 0
}

/// Encode a rule set with a random nonce and no request context.
pub fn encode_handover(set: &RuleSet) -> Result<Vec<u8>> {
    encode_handover_with_context(set, &[])
}

/// Encode a rule set bound to request-specific context (request id, caller
/// session, timestamp, ...). The same bytes and the digest from
/// [`handover_hash`] must reach the elevated side through separate channels.
pub fn encode_handover_with_context(set: &RuleSet, context: &[u8]) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(set)?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|err| Error::Windows(format!("CSPRNG unavailable: {err}")))?;
    let hash = digest(&nonce, context, &payload);
    let mut bytes = Vec::with_capacity(HEADER_LEN + 8 + context.len() + payload.len() + HASH_LEN);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&(context.len() as u32).to_le_bytes());
    bytes.extend_from_slice(context);
    bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&hash);
    Ok(bytes)
}

/// Recompute and validate the digest of an envelope. Callers use this value
/// as the request-bound `expected_hash` when applying the handover.
pub fn handover_hash(bytes: &[u8]) -> Result<[u8; HASH_LEN]> {
    let envelope = decode(bytes)?;
    let computed = digest(&envelope.nonce, &envelope.context, &envelope.payload);
    if !equal(&computed, &envelope.embedded) {
        return Err(Error::Config(
            "handover digest does not match payload".into(),
        ));
    }
    Ok(computed)
}

/// Hex form of [`handover_hash`] for transports that carry strings.
pub fn handover_hash_hex(bytes: &[u8]) -> Result<String> {
    Ok(handover_hash(bytes)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn parse_hex(expected_hash_hex: &str) -> Result<[u8; HASH_LEN]> {
    if expected_hash_hex.len() != HASH_LEN * 2 {
        return Err(Error::InvalidInput(
            "handover hash must be 64 hex characters".into(),
        ));
    }
    let mut result = [0u8; HASH_LEN];
    let bytes = expected_hash_hex.as_bytes();
    for (index, slot) in result.iter_mut().enumerate() {
        let pair = &bytes[index * 2..index * 2 + 2];
        let text = std::str::from_utf8(pair)
            .map_err(|_| Error::InvalidInput("handover hash is not ASCII".into()))?;
        *slot = u8::from_str_radix(text, 16)
            .map_err(|_| Error::InvalidInput("handover hash is not hexadecimal".into()))?;
    }
    Ok(result)
}

/// Verify the request-bound digest and only then parse the rule set.
pub fn apply_handover(bytes: &[u8], expected_hash: &[u8]) -> Result<RuleSet> {
    let computed = handover_hash(bytes)?;
    if !equal(&computed, expected_hash) {
        return Err(Error::Config(
            "handover hash does not match the request".into(),
        ));
    }
    let envelope = decode(bytes)?;
    let json = std::str::from_utf8(&envelope.payload)
        .map_err(|err| Error::Config(format!("handover payload is not UTF-8: {err}")))?;
    RuleSet::from_json(json)
}

/// String-hex convenience wrapper around [`apply_handover`].
pub fn apply_handover_hex(bytes: &[u8], expected_hash_hex: &str) -> Result<RuleSet> {
    apply_handover(bytes, &parse_hex(expected_hash_hex)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Pattern, Predicate, Rule};
    use whymycmd_core::RuleAction;

    fn sample() -> RuleSet {
        RuleSet::new(
            "handover",
            vec![Rule::new(
                "log cmd",
                RuleAction::Log,
                vec![Predicate::CommandLine(Pattern::contains("whoami"))],
            )],
        )
    }

    #[test]
    fn roundtrip_and_context_binding() {
        let bytes = encode_handover_with_context(&sample(), b"request-42").unwrap();
        let hash = handover_hash(&bytes).unwrap();
        let hex = handover_hash_hex(&bytes).unwrap();
        assert_eq!(hex.len(), 64);
        assert_eq!(apply_handover(&bytes, &hash).unwrap(), sample());
        assert_eq!(apply_handover_hex(&bytes, &hex).unwrap(), sample());
    }

    #[test]
    fn random_nonce_changes_between_encodings() {
        let first = encode_handover(&sample()).unwrap();
        let second = encode_handover(&sample()).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let bytes = encode_handover(&sample()).unwrap();
        let hash = handover_hash(&bytes).unwrap();
        let mut tampered = bytes.clone();
        // Flip a byte inside the JSON payload, leaving digest and nonce intact.
        let index = HEADER_LEN + 8 + 5;
        tampered[index] ^= 0x20;
        assert!(apply_handover(&tampered, &hash).is_err());
        assert!(handover_hash(&tampered).is_err());
    }

    #[test]
    fn wrong_or_malformed_hash_is_rejected() {
        let bytes = encode_handover(&sample()).unwrap();
        let mut wrong = handover_hash(&bytes).unwrap();
        wrong[0] ^= 1;
        assert!(apply_handover(&bytes, &wrong).is_err());
        assert!(apply_handover(&bytes, &[0u8; 16]).is_err());
        assert!(apply_handover_hex(&bytes, "zzzz").is_err());
        assert!(apply_handover(b"garbage", &[0u8; 32]).is_err());
    }
}
