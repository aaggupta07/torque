use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, ChaChaPoly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, SessionError};

const NONCE_SIZE: usize = 12;
const CHAIN_KEY_INFO: &[u8] = b"ratchet-chain-key";
const MESSAGE_KEY_INFO: &[u8] = b"ratchet-message-key";
const ROOT_KEY_INFO: &[u8] = b"ratchet-root-key";

#[derive(ZeroizeOnDrop)]
pub struct ChainKey {
  key: [u8; 32],
}

impl ChainKey {
  pub fn new(key: [u8; 32]) -> Self {
    Self { key }
  }

  pub fn derive_message_key(&self) -> Result<MessageKey> {
    let kdf = Hkdf::<Sha256>::new(None, &self.key);
    let mut message_key_bytes = [0u8; 32];

    kdf
      .expand(MESSAGE_KEY_INFO, &mut message_key_bytes)
      .map_err(|_| SessionError::GenerateFailed)?;

    Ok(MessageKey::new(message_key_bytes))
  }

  pub fn ratchet(mut self) -> Result<ChainKey> {
    let kdf = Hkdf::<Sha256>::new(None, &self.key);
    let mut new_key = [0u8; 32];

    kdf
      .expand(CHAIN_KEY_INFO, &mut new_key)
      .map_err(|_| SessionError::GenerateFailed)?;

    self.key.zeroize();

    Ok(ChainKey::new(new_key))
  }

  pub fn derive_and_ratchet(self) -> Result<(MessageKey, ChainKey)> {
    let message_key = self.derive_message_key()?;
    let new_chain = self.ratchet()?;
    Ok((message_key, new_chain))
  }
}

#[derive(ZeroizeOnDrop)]
pub struct MessageKey {
  key: [u8; 32],
}

impl MessageKey {
  pub fn new(key: [u8; 32]) -> Self {
    Self { key }
  }

  pub fn into_cipher(self) -> ChaCha20Poly1305 {
    ChaChaPoly1305::new((&self.key).into())
  }
}

#[derive(ZeroizeOnDrop)]
struct RootKey {
  key: [u8; 32],
}

impl RootKey {
  fn new(key: [u8; 32]) -> Self {
    Self { key }
  }

  fn derive_chain_key(&self, dh_output: &[u8]) -> Result<(RootKey, ChainKey)> {
    let mut combined = Vec::with_capacity(self.key.len() + dh_output.len());
    combined.extend_from_slice(&self.key);
    combined.extend_from_slice(dh_output);

    let kdf = Hkdf::<Sha256>::new(None, &combined);

    let mut new_root = [0u8; 32];
    let mut chain_key = [0u8; 32];

    kdf
      .expand(ROOT_KEY_INFO, &mut new_root)
      .map_err(|_| SessionError::GenerateFailed)?;
    kdf
      .expand(CHAIN_KEY_INFO, &mut chain_key)
      .map_err(|_| SessionError::GenerateFailed)?;

    Ok((RootKey::new(new_root), ChainKey::new(chain_key)))
  }
}

pub struct RatchetSession {
  root_key: RootKey,
  send_chain: ChainKey,
  recv_chain: ChainKey,
  our_dh_private: StaticSecret,
  our_dh_public: PublicKey,
  their_dh_public: Option<PublicKey>,
  send_counter: u64,
  recv_counter: u64,
  need_dh_ratchet: bool,
  first_recv: bool,
}

impl RatchetSession {
  pub fn new(shared_secret: &[u8], is_initiator: bool) -> Result<Self> {
    let kdf = Hkdf::<Sha256>::new(None, shared_secret);

    let mut root_key = [0u8; 32];
    let mut send_key = [0u8; 32];
    let mut recv_key = [0u8; 32];

    kdf
      .expand(ROOT_KEY_INFO, &mut root_key)
      .map_err(|_| SessionError::GenerateFailed)?;
    kdf
      .expand(b"ratchet-chain-a", &mut send_key)
      .map_err(|_| SessionError::GenerateFailed)?;
    kdf
      .expand(b"ratchet-chain-b", &mut recv_key)
      .map_err(|_| SessionError::GenerateFailed)?;

    let our_dh_private = StaticSecret::random_from_rng(OsRng);
    let our_dh_public = PublicKey::from(&our_dh_private);

    let (send_chain, recv_chain) = if is_initiator {
      (ChainKey::new(send_key), ChainKey::new(recv_key))
    } else {
      (ChainKey::new(recv_key), ChainKey::new(send_key))
    };

    Ok(Self {
      root_key: RootKey::new(root_key),
      send_chain,
      recv_chain,
      our_dh_private,
      our_dh_public,
      their_dh_public: None,
      send_counter: 0,
      recv_counter: 0,
      need_dh_ratchet: false,
      first_recv: true,
    })
  }

  fn perform_dh_ratchet_send(&mut self) -> Result<()> {
    if let Some(their_public) = &self.their_dh_public {
      let dh_output = self.our_dh_private.diffie_hellman(their_public);
      let (new_root, new_send_chain) = self.root_key.derive_chain_key(dh_output.as_bytes())?;
      self.root_key = new_root;
      self.send_chain = new_send_chain;

      self.our_dh_private = StaticSecret::random_from_rng(OsRng);
      self.our_dh_public = PublicKey::from(&self.our_dh_private);
      self.need_dh_ratchet = false;
    }
    Ok(())
  }

  fn perform_dh_ratchet_recv(&mut self, their_new_public: PublicKey) -> Result<()> {
    let dh_output = self.our_dh_private.diffie_hellman(&their_new_public);
    let (new_root, new_recv_chain) = self.root_key.derive_chain_key(dh_output.as_bytes())?;
    self.root_key = new_root;
    self.recv_chain = new_recv_chain;
    self.their_dh_public = Some(their_new_public);
    self.need_dh_ratchet = true;
    Ok(())
  }

  pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>)> {
    if self.send_counter == u64::MAX {
      return Err(SessionError::CounterOverflow.into());
    }

    if self.need_dh_ratchet {
      self.perform_dh_ratchet_send()?;
    }

    let (message_key, new_chain) =
      std::mem::replace(&mut self.send_chain, ChainKey::new([0u8; 32])).derive_and_ratchet()?;
    self.send_chain = new_chain;

    let cipher = message_key.into_cipher();

    let mut nonce_bytes = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let mut ciphertext = cipher
      .encrypt(&nonce, plaintext)
      .map_err(|_| SessionError::EncryptFailed)?;

    let counter = self.send_counter;
    self.send_counter += 1;

    let mut output = Vec::with_capacity(NONCE_SIZE + 32 + ciphertext.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(self.our_dh_public.as_bytes());
    output.append(&mut ciphertext);

    Ok((counter, output))
  }

  pub fn decrypt(&mut self, expected_counter: u64, data: &[u8]) -> Result<Vec<u8>> {
    if self.recv_counter == u64::MAX {
      return Err(SessionError::CounterOverflow.into());
    }

    if expected_counter != self.recv_counter {
      return Err(SessionError::InvalidCounter(self.recv_counter, expected_counter).into());
    }

    if data.len() < NONCE_SIZE + 32 {
      return Err(SessionError::DecryptFailed.into());
    }

    let nonce_bytes: [u8; NONCE_SIZE] = data[..NONCE_SIZE]
      .try_into()
      .map_err(|_| SessionError::DecryptFailed)?;
    let their_dh_bytes: [u8; 32] = data[NONCE_SIZE..NONCE_SIZE + 32]
      .try_into()
      .map_err(|_| SessionError::DecryptFailed)?;
    let ciphertext = &data[NONCE_SIZE + 32..];

    let their_dh_public = PublicKey::from(their_dh_bytes);

    if self.first_recv {
      self.their_dh_public = Some(their_dh_public);
      self.first_recv = false;
    } else {
      let need_ratchet = self
        .their_dh_public
        .map(|p| p.as_bytes() != their_dh_public.as_bytes())
        .unwrap_or(false);

      if need_ratchet {
        self.perform_dh_ratchet_recv(their_dh_public)?;
      }
    }

    let (message_key, new_chain) =
      std::mem::replace(&mut self.recv_chain, ChainKey::new([0u8; 32])).derive_and_ratchet()?;
    self.recv_chain = new_chain;

    let cipher = message_key.into_cipher();
    let nonce = Nonce::from(nonce_bytes);

    let plaintext = cipher
      .decrypt(&nonce, ciphertext)
      .map_err(|_| SessionError::DecryptFailed)?;

    self.recv_counter += 1;

    Ok(plaintext)
  }

  pub fn send_counter(&self) -> u64 {
    self.send_counter
  }

  pub fn recv_counter(&self) -> u64 {
    self.recv_counter
  }

  pub fn our_dh_public(&self) -> &PublicKey {
    &self.our_dh_public
  }
}
