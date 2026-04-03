use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use libp2p::PeerId;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::error::{Result, SessionError};

const NONCE_SIZE: usize = 12;

pub type PeeledLayer = (Option<PeerId>, Option<[u8; 32]>, Vec<u8>);

#[derive(Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct OnionLayer {
  pub next_hop: Vec<u8>,
  pub next_ephemeral: [u8; 32],
  pub encrypted_payload: Vec<u8>,
}

impl OnionLayer {
  pub fn serialize(&self) -> Result<Vec<u8>> {
    bincode::encode_to_vec(self, bincode::config::standard())
      .map_err(|e| crate::error::ChatError::Serialization(e.to_string()))
  }

  pub fn deserialize(data: &[u8]) -> Result<Self> {
    let (layer, _) = bincode::decode_from_slice(data, bincode::config::standard())
      .map_err(|e| crate::error::ChatError::Serialization(e.to_string()))?;
    Ok(layer)
  }
}

#[derive(Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct OnionPacket {
  pub circuit_id: [u8; 16],
  pub sequence: u64,
  pub ephemeral_public: [u8; 32],
  pub payload: Vec<u8>,
}

impl OnionPacket {
  pub fn create_multi_layer(
    hops: &[(PeerId, PublicKey)],
    final_payload: &[u8],
  ) -> Result<(Self, Vec<[u8; 32]>)> {
    if hops.is_empty() {
      return Err(crate::error::ChatError::Serialization(
        "No hops provided".into(),
      ));
    }

    let mut circuit_id = [0u8; 16];
    OsRng.fill_bytes(&mut circuit_id);

    let mut shared_secrets = Vec::with_capacity(hops.len());
    let mut ephemeral_publics = Vec::with_capacity(hops.len());

    for (_, hop_public) in hops.iter() {
      let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
      let ephemeral_public = PublicKey::from(&ephemeral_secret);
      let shared_secret = ephemeral_secret.diffie_hellman(hop_public);

      let mut key = [0u8; 32];
      let kdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
      kdf
        .expand(b"onion-layer-key", &mut key)
        .map_err(|_| SessionError::GenerateFailed)?;

      shared_secrets.push(key);
      ephemeral_publics.push(ephemeral_public);
    }

    let mut current_payload = final_payload.to_vec();

    for i in (0..hops.len()).rev() {
      let layer = if i == hops.len() - 1 {
        OnionLayer {
          next_hop: Vec::new(),
          next_ephemeral: [0u8; 32],
          encrypted_payload: current_payload.clone(),
        }
      } else {
        OnionLayer {
          next_hop: hops[i + 1].0.to_bytes(),
          next_ephemeral: *ephemeral_publics[i + 1].as_bytes(),
          encrypted_payload: current_payload.clone(),
        }
      };

      let layer_bytes = layer.serialize()?;
      let cipher = ChaCha20Poly1305::new((&shared_secrets[i]).into());

      let mut nonce_bytes = [0u8; NONCE_SIZE];
      OsRng.fill_bytes(&mut nonce_bytes);
      let nonce = Nonce::from(nonce_bytes);

      current_payload = cipher
        .encrypt(&nonce, layer_bytes.as_ref())
        .map_err(|_| SessionError::EncryptFailed)?;

      let mut prefixed = Vec::with_capacity(NONCE_SIZE + current_payload.len());
      prefixed.extend_from_slice(&nonce_bytes);
      prefixed.extend(current_payload);
      current_payload = prefixed;
    }

    let packet = OnionPacket {
      circuit_id,
      sequence: 0,
      ephemeral_public: *ephemeral_publics[0].as_bytes(),
      payload: current_payload,
    };

    Ok((packet, shared_secrets))
  }

  pub fn peel_layer(&self, private_key_bytes: &[u8; 32]) -> Result<PeeledLayer> {
    let ephemeral_public = PublicKey::from(self.ephemeral_public);

    let private_key = x25519_dalek::StaticSecret::from(*private_key_bytes);
    let shared_secret = private_key.diffie_hellman(&ephemeral_public);

    let mut key = [0u8; 32];
    let kdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    kdf
      .expand(b"onion-layer-key", &mut key)
      .map_err(|_| SessionError::GenerateFailed)?;

    let cipher = ChaCha20Poly1305::new((&key).into());

    if self.payload.len() < NONCE_SIZE {
      return Err(SessionError::DecryptFailed.into());
    }

    let nonce_bytes: [u8; NONCE_SIZE] = self.payload[..NONCE_SIZE]
      .try_into()
      .map_err(|_| SessionError::DecryptFailed)?;
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = &self.payload[NONCE_SIZE..];

    let decrypted = cipher
      .decrypt(&nonce, ciphertext)
      .map_err(|_| SessionError::DecryptFailed)?;

    let layer = OnionLayer::deserialize(&decrypted)?;

    let next_hop = if layer.next_hop.is_empty() {
      None
    } else {
      Some(
        PeerId::from_bytes(&layer.next_hop)
          .map_err(|_| crate::error::ChatError::Serialization("Invalid peer ID".into()))?,
      )
    };

    let next_ephemeral = if layer.next_ephemeral == [0u8; 32] {
      None
    } else {
      Some(layer.next_ephemeral)
    };

    Ok((next_hop, next_ephemeral, layer.encrypted_payload))
  }

  pub fn serialize(&self) -> Result<Vec<u8>> {
    bincode::encode_to_vec(self, bincode::config::standard())
      .map_err(|e| crate::error::ChatError::Serialization(e.to_string()))
  }

  pub fn deserialize(data: &[u8]) -> Result<Self> {
    let (packet, _) = bincode::decode_from_slice(data, bincode::config::standard())
      .map_err(|e| crate::error::ChatError::Serialization(e.to_string()))?;
    Ok(packet)
  }
}
