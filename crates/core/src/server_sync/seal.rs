//! Sealing between two devices' X25519 keys. Both long-term keys enter the derivation, so
//! opening a share also proves which key sent it.

use super::ServerSyncError;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEY_CONTEXT: &[u8] = b"SirinVPN server share v1";
const CODE_CONTEXT: &[u8] = b"SirinVPN sync code v1";
const KEY_LENGTH: usize = 32;
const NONCE_LENGTH: usize = 24;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct SharePayload {
    pub(super) name: String,
    pub(super) code: String,
}

pub(super) struct OpenedShare {
    pub(super) sender: String,
    pub(super) payload: SharePayload,
}

pub(crate) fn public_key(private_key: &str) -> Result<String, ServerSyncError> {
    crate::wireguard_public_key_from_private(private_key).map_err(|_| ServerSyncError::InvalidKey)
}

/// What the person compares on both screens: 64 bits of the key's hash as four groups.
pub(crate) fn key_code(public_key: &str) -> String {
    let digest = Sha256::new()
        .chain_update(CODE_CONTEXT)
        .chain_update(public_key)
        .finalize();
    let mut first = [0_u8; 8];
    first.copy_from_slice(&digest[..8]);
    let digits = format!("{:020}", u64::from_be_bytes(first));
    [&digits[..5], &digits[5..10], &digits[10..15], &digits[15..]].join(" ")
}

fn decode_key(value: &str) -> Result<Zeroizing<[u8; KEY_LENGTH]>, ServerSyncError> {
    let bytes = Zeroizing::new(
        STANDARD
            .decode(value)
            .map_err(|_| ServerSyncError::InvalidKey)?,
    );
    Ok(Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| ServerSyncError::InvalidKey)?,
    ))
}

fn cipher(
    private_key: &StaticSecret,
    peer: &PublicKey,
    sender: &PublicKey,
    recipient: &PublicKey,
) -> Result<XChaCha20Poly1305, ServerSyncError> {
    let shared = private_key.diffie_hellman(peer);
    if !shared.was_contributory() {
        return Err(ServerSyncError::InvalidKey);
    }
    let key = Zeroizing::new(<[u8; KEY_LENGTH]>::from(
        Sha256::new()
            .chain_update(KEY_CONTEXT)
            .chain_update(shared.as_bytes())
            .chain_update(sender.as_bytes())
            .chain_update(recipient.as_bytes())
            .finalize(),
    ));
    XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| ServerSyncError::InvalidKey)
}

pub(super) fn seal(
    private_key: &str,
    recipient: &str,
    payload: &SharePayload,
) -> Result<String, ServerSyncError> {
    let private_key = StaticSecret::from(*decode_key(private_key)?);
    let sender = PublicKey::from(&private_key);
    let recipient = PublicKey::from(*decode_key(recipient)?);
    let mut nonce = [0_u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut nonce);
    let plaintext =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| ServerSyncError::InvalidKey)?);
    let ciphertext = cipher(&private_key, &recipient, &sender, &recipient)?
        .encrypt(&XNonce::from(nonce), plaintext.as_slice())
        .map_err(|_| ServerSyncError::InvalidKey)?;
    Ok(STANDARD.encode([sender.as_bytes().as_slice(), &nonce, &ciphertext].concat()))
}

pub(super) fn open(private_key: &str, sealed: &str) -> Result<OpenedShare, ServerSyncError> {
    let private_key = StaticSecret::from(*decode_key(private_key)?);
    let bytes = STANDARD
        .decode(sealed)
        .map_err(|_| ServerSyncError::InvalidKey)?;
    let (sender, rest) = bytes
        .split_first_chunk::<KEY_LENGTH>()
        .ok_or(ServerSyncError::InvalidKey)?;
    let (nonce, ciphertext) = rest
        .split_first_chunk::<NONCE_LENGTH>()
        .ok_or(ServerSyncError::InvalidKey)?;
    let sender = PublicKey::from(*sender);
    let recipient = PublicKey::from(&private_key);
    let plaintext = Zeroizing::new(
        cipher(&private_key, &sender, &sender, &recipient)?
            .decrypt(&XNonce::from(*nonce), ciphertext)
            .map_err(|_| ServerSyncError::InvalidKey)?,
    );
    Ok(OpenedShare {
        sender: STANDARD.encode(sender.as_bytes()),
        payload: serde_json::from_slice(&plaintext).map_err(|_| ServerSyncError::InvalidKey)?,
    })
}
