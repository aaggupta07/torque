use argon2::{password_hash::SaltString, Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, ChaChaPoly1305, KeyInit, Nonce};
use ed25519_dalek::{
  Signature, Signer, SigningKey, Verifier, VerifyingKey, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH,
};
use libp2p::identity;
use libp2p::PeerId;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::fs;
use tokio::task;
use zeroize::Zeroizing;

use std::fmt;

use crate::error::{ChatError::Serialization, Result};
use crate::storage::get_identity_path;
use crate::ChatError;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum IdentityError {
  #[error("Failed to generate keypair: {0}")]
  KeyGeneration(String),

  #[error("Failed to load keypair from storage. Additional info: {0}")]
  LoadFailed(String),

  #[error("Failed to save keypair to storage")]
  SaveFailed,

  #[error("Invalid keypair format")]
  InvalidFormat,

  #[error("Decryption Error")]
  DecryptFailed,

  #[error("Failed to generate key from password")]
  PasswordError,

  #[error("Failed to encrypt key from password")]
  EncryptFailed,

  #[error("Keypair file not found")]
  NotFound,
}

const NONCE_LENGTH: usize = 12;

#[derive(Clone)]
pub struct Identity {
  signing_key: SigningKey,
  verifying_key: VerifyingKey,
  libp2p_keypair: identity::Keypair,
  peer_id: PeerId,
}

#[derive(Serialize, Deserialize, bincode::Encode, bincode::Decode)]
struct SerializedIdentity {
  secret_key: [u8; SECRET_KEY_LENGTH],
}

impl Identity {
  pub fn generate() -> Result<Self> {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let libp2p_keypair = Self::ed25519_to_libp2p(&signing_key)?;
    let peer_id = PeerId::from_public_key(&libp2p_keypair.public());

    Ok(Identity {
      signing_key,
      verifying_key,
      libp2p_keypair,
      peer_id,
    })
  }

  fn serialize(&self) -> Result<Vec<u8>> {
    let serialized = SerializedIdentity {
      secret_key: self.signing_key.to_bytes(),
    };

    let config = bincode::config::standard();
    let data = bincode::encode_to_vec(&serialized, config)
      .map_err(|_| Serialization("Failed to serialize identity keypair".to_string()))?;

    Ok(data)
  }

  fn deserialize(data: &[u8]) -> Result<[u8; SECRET_KEY_LENGTH]> {
    if data.len() != SECRET_KEY_LENGTH {
      // indicates encryption
      return Err(ChatError::Identity(IdentityError::InvalidFormat));
    }
    let config = bincode::config::standard();
    let (serialized, _): (SerializedIdentity, _) =
      bincode::decode_from_slice(data, config).map_err(|_| IdentityError::InvalidFormat)?;

    Ok(serialized.secret_key)
  }

  async fn save_data(path: &std::path::PathBuf, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
      fs::create_dir_all(parent)
        .await
        .map_err(|_| IdentityError::SaveFailed)?;
    };

    fs::write(&path, data)
      .await
      .map_err(|_| IdentityError::SaveFailed)?;

    Ok(())
  }

  async fn load_data() -> Result<Vec<u8>> {
    let path = get_identity_path()?;

    if !path.exists() {
      return Err(IdentityError::NotFound.into());
    }

    let data = fs::read(&path)
      .await
      .map_err(|e| IdentityError::LoadFailed(e.to_string()))?;

    Ok(data)
  }

  async fn derive_cipher(password: String, salt: &[u8]) -> Result<ChaCha20Poly1305> {
    let owned_salt = salt.to_vec();

    let key = task::spawn_blocking(move || {
      let mut key_bytes = Zeroizing::new([0u8; 32]);

      let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| IdentityError::PasswordError)?;
      let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

      argon2
        .hash_password_into(password.as_bytes(), &owned_salt, &mut *key_bytes)
        .map_err(|_| IdentityError::PasswordError)?;
      Ok::<_, IdentityError>(ChaChaPoly1305::new((&*key_bytes).into()))
    })
    .await
    .map_err(|_| IdentityError::PasswordError)??;

    Ok(key)
  }

  async fn encrypt(&self, password: &str) -> Result<Vec<u8>> {
    let salt = SaltString::generate(&mut OsRng);
    let salt_bytes = salt.as_str().as_bytes();
    let passkey_future = Identity::derive_cipher(password.to_string(), salt_bytes);

    let mut nonce_bytes = [0u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let data = Zeroizing::new(self.serialize()?);
    let cipher = passkey_future.await?;

    let encrypted_identity = cipher
      .encrypt(&nonce, data.as_ref())
      .map_err(|_| IdentityError::EncryptFailed)?;

    debug_assert!(salt_bytes.len() <= 255, "Salt unexpectedly long");

    // stores: salt length (1) | salt | nonce (NONCE_LENGTH) | encrypted_identity
    let mut out: Vec<u8> =
      Vec::with_capacity(1 + salt_bytes.len() + NONCE_LENGTH + encrypted_identity.len());
    out.push(salt_bytes.len() as u8);
    out.extend(salt_bytes);
    out.extend(nonce);
    out.extend(encrypted_identity);

    Ok(out)
  }

  async fn decrypt(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < NONCE_LENGTH + 1 {
      return Err(IdentityError::LoadFailed("Invalid size".into()).into());
    }

    let salt_len = data[0] as usize;
    if data.len() < salt_len + NONCE_LENGTH + 1 {
      return Err(IdentityError::LoadFailed("Invalid size with salt".into()).into());
    }

    let salt = &data[1..1 + salt_len];
    let nonce_bytes: [u8; 12] = data[1 + salt_len..1 + salt_len + NONCE_LENGTH]
      .try_into()
      .map_err(|_| IdentityError::LoadFailed("Failed to load stored nonce".into()))?;
    let encrypted_identity = &data[1 + salt_len + NONCE_LENGTH..];

    let cipher = Identity::derive_cipher(password.to_string(), salt).await?;
    let nonce = Nonce::from(nonce_bytes);
    let decrypted_key = Zeroizing::new(
      cipher
        .decrypt(&nonce, encrypted_identity)
        .map_err(|_| IdentityError::DecryptFailed)?,
    ); // most likely fails b/c of invalid password

    Ok(decrypted_key)
  }

  pub async fn save_unencrypted(&self) -> Result<()> {
    let path = get_identity_path()?;
    let data = self.serialize()?;

    Identity::save_data(&path, &data).await?;

    Ok(())
  }

  // Should only be called once, when identity is created
  pub async fn save_encrypted(&self, password: &str) -> Result<()> {
    let path = get_identity_path()?;
    let data = self.encrypt(password).await?;

    Identity::save_data(&path, &data).await?;

    Ok(())
  }

  pub async fn load_unencrypted() -> Result<Self> {
    let data = Identity::load_data().await?;
    let secret_key = Zeroizing::new(Identity::deserialize(&data)?);

    Self::from_secret_key(&secret_key)
  }

  pub async fn load_encrypted(password: &str) -> Result<Self> {
    let data = Identity::load_data().await?;
    let decrypted = Identity::decrypt(&data, password).await?;

    let secret_key = Zeroizing::new(Identity::deserialize(&decrypted)?);

    Self::from_secret_key(&secret_key)
  }

  pub fn from_secret_key(secret_bytes: &[u8; SECRET_KEY_LENGTH]) -> Result<Self> {
    let signing_key = SigningKey::from_bytes(secret_bytes);
    let verifying_key = signing_key.verifying_key();

    let libp2p_keypair = Self::ed25519_to_libp2p(&signing_key)?;
    let peer_id = PeerId::from_public_key(&libp2p_keypair.public());

    Ok(Identity {
      signing_key,
      verifying_key,
      libp2p_keypair,
      peer_id,
    })
  }

  pub fn libp2p_keypair(&self) -> &identity::Keypair {
    &self.libp2p_keypair
  }

  pub fn peer_id(&self) -> PeerId {
    self.peer_id
  }

  pub fn public_key_bytes(&self) -> [u8; PUBLIC_KEY_LENGTH] {
    self.verifying_key.to_bytes()
  }

  pub fn public_key(&self) -> &VerifyingKey {
    &self.verifying_key
  }

  pub fn signing_key(&self) -> &SigningKey {
    &self.signing_key
  }

  pub fn sign(&self, message: &[u8]) -> [u8; 64] {
    self.signing_key.sign(message).to_bytes()
  }

  pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
    self
      .verifying_key
      .verify(message, &Signature::from_bytes(signature))
      .is_ok()
  }

  pub fn fingerprint(&self) -> String {
    hex::encode(self.public_key_bytes())
  }

  pub fn short_fingerprint(&self) -> String {
    let full = self.fingerprint();
    full.chars().take(16).collect()
  }

  fn ed25519_to_libp2p(signing_key: &SigningKey) -> Result<identity::Keypair> {
    let secret_bytes = signing_key.to_bytes();

    let mut keypair_bytes = [0u8; 64];
    keypair_bytes[..32].copy_from_slice(&secret_bytes);
    keypair_bytes[32..].copy_from_slice(&signing_key.verifying_key().to_bytes());

    let libp2p_keypair = identity::ed25519::Keypair::try_from_bytes(&mut keypair_bytes.to_vec())
      .map_err(|e| IdentityError::KeyGeneration(format!("Failed to convert keypair: {}", e)))?;

    Ok(identity::Keypair::from(libp2p_keypair))
  }
}

impl fmt::Debug for Identity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Identity")
      .field("peer_id", &self.peer_id)
      .field("public_key", &self.short_fingerprint())
      .finish()
  }
}

impl fmt::Display for Identity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "Identity(peer_id: {}, fingerprint: {})",
      self.peer_id,
      self.short_fingerprint()
    )
  }
}
