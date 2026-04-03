use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, ChaChaPoly1305, KeyInit, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};
use zeroize::Zeroizing;

use std::fmt;

use crate::error::Result;

#[derive(Error, Debug)]
pub enum SessionError {
  #[error("Used session as '{0}' when session was '{1}'")]
  InvalidState(String, String),

  #[error("Failed to verify peer public key")]
  VerifyFailed,

  #[error("HKDF expansion failed when generating symmetric key")]
  GenerateFailed,

  #[error("Failed to encrypt message")]
  EncryptFailed,

  #[error("Failed to decrypt message")]
  DecryptFailed,

  #[error("Session message limit exceeded")]
  CounterOverflow,

  #[error("Received {0} messages but was provided {1}")]
  InvalidCounter(u64, u64),
}

enum SessionState {
  Idle {
    secret: EphemeralSecret,
    my_public: PublicKey,
  },

  Verified {
    secret: Option<EphemeralSecret>,
    my_public: PublicKey,
    peer_public: PublicKey,
  },

  Active {
    symmetric_key: ChaCha20Poly1305,
    send_counter: u64,
    recv_counter: u64,
  },

  Closed,
}

impl fmt::Display for SessionState {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let s = match self {
      SessionState::Idle { .. } => "Idle",
      SessionState::Verified { .. } => "Verified",
      SessionState::Active { .. } => "Active",
      SessionState::Closed => "Closed",
    };
    write!(f, "{}", s)
  }
}

impl SessionState {
  fn verify(self, peer_public: PublicKey) -> Result<Self> {
    match self {
      SessionState::Idle { secret, my_public } => Ok(SessionState::Verified {
        secret: Some(secret),
        my_public,
        peer_public,
      }),
      other => Err(SessionError::InvalidState("Idle".into(), other.to_string()).into()),
    }
  }
  fn activate(self, symmetric_key: ChaCha20Poly1305) -> Result<Self> {
    match self {
      SessionState::Verified { .. } => Ok(SessionState::Active {
        symmetric_key,
        send_counter: 0,
        recv_counter: 0,
      }),
      other => Err(SessionError::InvalidState("Verified".into(), other.to_string()).into()),
    }
  }
  fn close(self) -> (SessionState, Option<ChaCha20Poly1305>) {
    match self {
      SessionState::Active { symmetric_key, .. } => (SessionState::Closed, Some(symmetric_key)),
      _ => (SessionState::Closed, None),
    }
  }
}

pub struct Session {
  state: SessionState,
}

impl Default for Session {
  fn default() -> Self {
    Self::new()
  }
}

impl Session {
  pub fn new() -> Self {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&secret);

    Self {
      state: SessionState::Idle {
        secret,
        my_public: public_key,
      },
    }
  }

  pub fn get_public_bytes(&self) -> Result<&[u8]> {
    match &self.state {
      SessionState::Idle { my_public, .. } | SessionState::Verified { my_public, .. } => {
        Ok(my_public.as_bytes())
      }
      other => Err(SessionError::InvalidState("Idle/Verified".into(), other.to_string()).into()),
    }
  }

  pub fn sign_public(&self, signing_key: &SigningKey) -> Result<Signature> {
    match &self.state {
      SessionState::Idle { my_public, .. } | SessionState::Verified { my_public, .. } => {
        Ok(signing_key.sign(my_public.as_bytes()))
      }
      other => Err(SessionError::InvalidState("Idle/Verified".into(), other.to_string()).into()),
    }
  }

  pub fn establish_peer(
    &mut self,
    peer_public_key: &PublicKey,
    signature: &Signature,
    peer_verifying_key: &VerifyingKey,
  ) -> Result<()> {
    match &self.state {
      SessionState::Idle { .. } => peer_verifying_key
        .verify(peer_public_key.as_bytes(), signature)
        .map_err(|_| SessionError::VerifyFailed)?,
      other => return Err(SessionError::InvalidState("Idle".into(), other.to_string()).into()),
    }

    let old_state = std::mem::replace(&mut self.state, SessionState::Closed);
    self.state = old_state.verify(*peer_public_key)?;

    Ok(())
  }

  fn derive_shared_secret(&mut self) -> Result<SharedSecret> {
    match &mut self.state {
      SessionState::Verified {
        secret,
        peer_public,
        ..
      } => {
        let secret = secret.take().ok_or_else(|| {
          SessionError::InvalidState("Verified w/ Secret".into(), "Verified w/out Secret".into())
        })?;

        Ok(secret.diffie_hellman(peer_public))
      }
      other => Err(SessionError::InvalidState("Verified".into(), other.to_string()).into()),
    }
  }

  fn order_keys<'a>(
    my_verify_key: &'a VerifyingKey,
    peer_verify_key: &'a VerifyingKey,
  ) -> (&'a [u8; 32], &'a [u8; 32]) {
    let my_verify_as_bytes = my_verify_key.as_bytes();
    let peer_verify_as_bytes = peer_verify_key.as_bytes();

    if my_verify_as_bytes < peer_verify_as_bytes {
      (my_verify_as_bytes, peer_verify_as_bytes)
    } else {
      (peer_verify_as_bytes, my_verify_as_bytes)
    }
  }

  pub fn derive_cipher(
    &mut self,
    my_verify_key: &VerifyingKey,
    peer_verify_key: &VerifyingKey,
  ) -> Result<()> {
    let shared_secret = Zeroizing::new(self.derive_shared_secret()?);

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    let kdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());

    let (first_key, second_key) = Session::order_keys(my_verify_key, peer_verify_key);

    let mut info = Vec::new();
    info.extend_from_slice(b"p2p-chat-session");
    info.extend_from_slice(first_key);
    info.extend_from_slice(second_key);

    kdf
      .expand(&info, &mut *key_bytes)
      .map_err(|_| SessionError::GenerateFailed)?;

    let symmetric_key = ChaChaPoly1305::new(&(*key_bytes).into());
    let old_state = std::mem::replace(&mut self.state, SessionState::Closed);
    self.state = old_state.activate(symmetric_key)?;

    Ok(())
  }

  pub fn close_session(&mut self) -> Option<ChaCha20Poly1305> {
    let old_state = std::mem::replace(&mut self.state, SessionState::Closed);
    old_state.close().1
  }

  pub fn encrypt_bytes(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>)> {
    let (key, send_counter) = match &mut self.state {
      SessionState::Active {
        symmetric_key,
        send_counter,
        ..
      } => {
        if *send_counter == u64::MAX {
          return Err(SessionError::CounterOverflow.into());
        }
        (symmetric_key, send_counter)
      }
      other => return Err(SessionError::InvalidState("Active".into(), other.to_string()).into()),
    };

    let nonce_val = *send_counter;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..].copy_from_slice(&nonce_val.to_be_bytes());
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = key
      .encrypt(&nonce, plaintext)
      .map_err(|_| SessionError::EncryptFailed)?;

    *send_counter += 1;

    Ok((nonce_val, ciphertext))
  }

  fn validate_expected(&self, expected_count: u64) -> Result<()> {
    let recv_count = match &self.state {
      SessionState::Active { recv_counter, .. } => *recv_counter,
      other => return Err(SessionError::InvalidState("Active".into(), other.to_string()).into()),
    };

    if expected_count != recv_count {
      return Err(SessionError::InvalidCounter(recv_count, expected_count).into());
    }

    Ok(())
  }

  pub fn decrypt_bytes(&mut self, expected_count: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
    self.validate_expected(expected_count)?;

    let key = match &self.state {
      SessionState::Active { symmetric_key, .. } => symmetric_key,
      _ => unreachable!(),
    };

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..].copy_from_slice(&expected_count.to_be_bytes());
    let nonce = Nonce::from(nonce_bytes);

    let plaintext = key
      .decrypt(&nonce, ciphertext)
      .map_err(|_| SessionError::DecryptFailed)?;

    if let SessionState::Active { recv_counter, .. } = &mut self.state {
      if *recv_counter == u64::MAX {
        return Err(SessionError::CounterOverflow.into());
      }
      *recv_counter += 1;
    }

    Ok(plaintext)
  }

  pub fn compute_shared_secret(&mut self, peer_public: &PublicKey) -> Result<[u8; 32]> {
    match &mut self.state {
      SessionState::Idle { .. } => {}
      SessionState::Verified { secret, .. } if secret.is_some() => {}
      other => {
        return Err(
          SessionError::InvalidState("Idle or Verified with secret".into(), other.to_string())
            .into(),
        )
      }
    }

    // Take ownership of the state to extract the secret
    let old_state = std::mem::replace(&mut self.state, SessionState::Closed);

    let secret = match old_state {
      SessionState::Idle { secret, .. } => secret,
      SessionState::Verified {
        secret: Some(secret),
        ..
      } => secret,
      _ => unreachable!(),
    };

    let shared = secret.diffie_hellman(peer_public);
    let mut result = [0u8; 32];
    result.copy_from_slice(shared.as_bytes());
    Ok(result)
  }

  pub fn is_idle(&self) -> bool {
    matches!(self.state, SessionState::Idle { .. })
  }

  pub fn is_verified(&self) -> bool {
    matches!(self.state, SessionState::Verified { .. })
  }

  pub fn is_active(&self) -> bool {
    matches!(self.state, SessionState::Active { .. })
  }

  pub fn is_closed(&self) -> bool {
    matches!(self.state, SessionState::Closed)
  }
}
