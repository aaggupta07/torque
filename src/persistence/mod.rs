use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use libp2p::PeerId;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::path::PathBuf;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::crypto::identity::Identity;
use crate::storage::get_base_dir;
use crate::tui::app::{Contact, ContactStatus, DisplayMessage};

const NONCE_LENGTH: usize = 12;
const STORAGE_KEY_CONTEXT: &[u8] = b"torque-storage-v1";

pub type AppData = (
  Vec<Contact>,
  HashMap<PeerId, Vec<DisplayMessage>>,
  Vec<(PeerId, Vec<String>)>,
);

#[derive(Debug, thiserror::Error)]
pub enum PersistenceError {
  #[error("I/O error: {0}")]
  IoError(String),

  #[error("Serialization error: {0}")]
  SerializationError(String),

  #[error("Deserialization error: {0}")]
  DeserializationError(String),

  #[error("Encryption error")]
  EncryptionError,

  #[error("Decryption error")]
  DecryptionError,
}

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct StoredContact {
  pub peer_id_bytes: Vec<u8>,
  pub nickname: Option<String>,
  pub addresses: Vec<String>,
}

impl StoredContact {
  pub fn from_contact(contact: &Contact) -> Self {
    Self {
      peer_id_bytes: contact.peer_id.to_bytes(),
      nickname: contact.nickname.clone(),
      addresses: contact.addresses.clone(),
    }
  }

  pub fn to_contact(&self) -> Option<Contact> {
    let peer_id = PeerId::from_bytes(&self.peer_id_bytes).ok()?;
    let mut contact = Contact::new(peer_id);
    contact.nickname = self.nickname.clone();
    contact.status = ContactStatus::Offline;
    contact.addresses = self.addresses.clone();
    Some(contact)
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct StoredPeer {
  pub peer_id_bytes: Vec<u8>,
  pub addresses: Vec<String>,
}

impl StoredPeer {
  pub fn new(peer_id: PeerId, addresses: Vec<String>) -> Self {
    Self {
      peer_id_bytes: peer_id.to_bytes(),
      addresses,
    }
  }

  pub fn from_peer(peer_id: PeerId, addresses: &[String]) -> Self {
    Self {
      peer_id_bytes: peer_id.to_bytes(),
      addresses: addresses.to_vec(),
    }
  }

  pub fn peer_id(&self) -> Option<PeerId> {
    PeerId::from_bytes(&self.peer_id_bytes).ok()
  }

  pub fn to_peer(&self) -> Option<(PeerId, Vec<String>)> {
    let peer_id = self.peer_id()?;
    Some((peer_id, self.addresses.clone()))
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct StoredMessage {
  pub from_bytes: Vec<u8>,
  pub content: String,
  pub timestamp_secs: u64,
  pub is_outgoing: bool,
}

impl StoredMessage {
  pub fn from_display_message(msg: &DisplayMessage) -> Self {
    let timestamp_secs = msg
      .timestamp
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .unwrap_or(0);

    Self {
      from_bytes: msg.from.to_bytes(),
      content: msg.content.clone(),
      timestamp_secs,
      is_outgoing: msg.is_outgoing,
    }
  }

  pub fn to_display_message(&self) -> Option<DisplayMessage> {
    let from = PeerId::from_bytes(&self.from_bytes).ok()?;
    let timestamp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(self.timestamp_secs);

    Some(DisplayMessage {
      from,
      content: self.content.clone(),
      timestamp,
      is_outgoing: self.is_outgoing,
    })
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct ChatHistory {
  pub peer_id_bytes: Vec<u8>,
  pub messages: Vec<StoredMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct AppState {
  pub contacts: Vec<StoredContact>,
  pub chat_histories: Vec<ChatHistory>,
  pub known_peers: Vec<StoredPeer>,
}

impl Default for AppState {
  fn default() -> Self {
    Self::new()
  }
}

impl AppState {
  pub fn new() -> Self {
    Self {
      contacts: Vec::new(),
      chat_histories: Vec::new(),
      known_peers: Vec::new(),
    }
  }

  pub fn from_app(
    contacts: &[Contact],
    messages: &HashMap<PeerId, Vec<DisplayMessage>>,
    known_peers: &[(PeerId, Vec<String>)],
  ) -> Self {
    let stored_contacts: Vec<StoredContact> =
      contacts.iter().map(StoredContact::from_contact).collect();

    let chat_histories: Vec<ChatHistory> = messages
      .iter()
      .map(|(peer_id, msgs)| ChatHistory {
        peer_id_bytes: peer_id.to_bytes(),
        messages: msgs
          .iter()
          .map(StoredMessage::from_display_message)
          .collect(),
      })
      .collect();

    let stored_peers: Vec<StoredPeer> = known_peers
      .iter()
      .map(|(peer_id, addrs)| StoredPeer::new(*peer_id, addrs.clone()))
      .collect();

    Self {
      contacts: stored_contacts,
      chat_histories,
      known_peers: stored_peers,
    }
  }

  pub fn to_app_data(&self) -> AppData {
    let contacts: Vec<Contact> = self
      .contacts
      .iter()
      .filter_map(|sc| sc.to_contact())
      .collect();

    let messages: HashMap<PeerId, Vec<DisplayMessage>> = self
      .chat_histories
      .iter()
      .filter_map(|ch| {
        let peer_id = PeerId::from_bytes(&ch.peer_id_bytes).ok()?;
        let msgs: Vec<DisplayMessage> = ch
          .messages
          .iter()
          .filter_map(|m| m.to_display_message())
          .collect();
        Some((peer_id, msgs))
      })
      .collect();

    let known_peers: Vec<(PeerId, Vec<String>)> = self
      .known_peers
      .iter()
      .filter_map(|sp| Some((sp.peer_id()?, sp.addresses.clone())))
      .collect();

    (contacts, messages, known_peers)
  }
}

#[derive(Debug, Clone, bincode::Encode, bincode::Decode)]
pub struct NetworkConfig {
  pub port: u16,
}

impl NetworkConfig {
  pub fn new(port: u16) -> Self {
    Self { port }
  }
}

pub struct Persistence {
  state_path: PathBuf,
  cipher: ChaCha20Poly1305,
}

impl Persistence {
  pub fn new(identity: &Identity) -> Self {
    let base_dir = get_base_dir()
      .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    Self::new_with_path(identity, base_dir.join("app_state.bin"))
  }

  pub fn new_with_path(identity: &Identity, state_path: PathBuf) -> Self {
    let cipher = derive_storage_key(identity);

    Self { state_path, cipher }
  }

  pub async fn save(&self, state: &AppState) -> Result<(), PersistenceError> {
    if let Some(parent) = self.state_path.parent() {
      fs::create_dir_all(parent)
        .await
        .map_err(|e| PersistenceError::IoError(format!("Failed to create directory: {}", e)))?;
    }

    let encoded = bincode::encode_to_vec(state, bincode::config::standard())
      .map_err(|e| PersistenceError::SerializationError(e.to_string()))?;

    let encrypted = encrypt(&self.cipher, &encoded)?;

    let mut file = fs::File::create(&self.state_path)
      .await
      .map_err(|e| PersistenceError::IoError(format!("Failed to create state file: {}", e)))?;

    file
      .write_all(&encrypted)
      .await
      .map_err(|e| PersistenceError::IoError(format!("Failed to write state file: {}", e)))?;

    file
      .sync_all()
      .await
      .map_err(|e| PersistenceError::IoError(format!("Failed to sync state file: {}", e)))?;

    Ok(())
  }

  pub async fn load(&self) -> Result<AppState, PersistenceError> {
    if !self.state_path.exists() {
      return Ok(AppState::new());
    }

    let mut file = fs::File::open(&self.state_path)
      .await
      .map_err(|e| PersistenceError::IoError(format!("Failed to open state file: {}", e)))?;

    let mut encrypted = Vec::new();
    file
      .read_to_end(&mut encrypted)
      .await
      .map_err(|e| PersistenceError::IoError(format!("Failed to read state file: {}", e)))?;

    let decrypted = decrypt(&self.cipher, &encrypted)?;

    let (state, _): (AppState, _) =
      bincode::decode_from_slice(&decrypted, bincode::config::standard())
        .map_err(|e| PersistenceError::DeserializationError(e.to_string()))?;

    Ok(state)
  }

  pub async fn save_app_state(
    &self,
    contacts: &[Contact],
    messages: &HashMap<PeerId, Vec<DisplayMessage>>,
    known_peers: &[(PeerId, Vec<String>)],
  ) -> Result<(), PersistenceError> {
    let state = AppState::from_app(contacts, messages, known_peers);
    self.save(&state).await
  }

  pub async fn load_app_state(&self) -> Result<AppData, PersistenceError> {
    let state = self.load().await?;
    Ok(state.to_app_data())
  }

  pub async fn save_network_config(&self, config: &NetworkConfig) -> Result<(), PersistenceError> {
    let base_dir = self
      .state_path
      .parent()
      .unwrap_or(std::path::Path::new("."));
    let config_path = base_dir.join("network_config.bin");

    let data = bincode::encode_to_vec(config, bincode::config::standard())
      .map_err(|e| PersistenceError::SerializationError(e.to_string()))?;

    let encrypted = encrypt(&self.cipher, &data)?;

    let mut file = fs::File::create(&config_path)
      .await
      .map_err(|e| PersistenceError::IoError(format!("Failed to create config file: {}", e)))?;

    file
      .write_all(&encrypted)
      .await
      .map_err(|e| PersistenceError::IoError(format!("Failed to write config file: {}", e)))?;

    Ok(())
  }

  pub async fn load_network_config(&self) -> Option<NetworkConfig> {
    let base_dir = self
      .state_path
      .parent()
      .unwrap_or(std::path::Path::new("."));
    let config_path = base_dir.join("network_config.bin");

    if !config_path.exists() {
      return None;
    }

    let encrypted = fs::read(&config_path).await.ok()?;
    let data = decrypt(&self.cipher, &encrypted).ok()?;
    let (config, _): (NetworkConfig, _) =
      bincode::decode_from_slice(&data, bincode::config::standard()).ok()?;
    Some(config)
  }
}

fn derive_storage_key(identity: &Identity) -> ChaCha20Poly1305 {
  let signing_key_bytes = identity.signing_key().to_bytes();
  let hkdf = Hkdf::<Sha256>::new(None, &signing_key_bytes);
  let mut key_bytes = [0u8; 32];
  hkdf
    .expand(STORAGE_KEY_CONTEXT, &mut key_bytes)
    .expect("32 bytes is valid for HKDF-SHA256");
  ChaCha20Poly1305::new((&key_bytes).into())
}

fn encrypt(cipher: &ChaCha20Poly1305, plaintext: &[u8]) -> Result<Vec<u8>, PersistenceError> {
  let mut nonce_bytes = [0u8; NONCE_LENGTH];
  OsRng.fill_bytes(&mut nonce_bytes);
  let nonce = Nonce::from(nonce_bytes);

  let ciphertext = cipher
    .encrypt(&nonce, plaintext)
    .map_err(|_| PersistenceError::EncryptionError)?;

  let mut out = Vec::with_capacity(NONCE_LENGTH + ciphertext.len());
  out.extend_from_slice(&nonce_bytes);
  out.extend(ciphertext);
  Ok(out)
}

fn decrypt(cipher: &ChaCha20Poly1305, data: &[u8]) -> Result<Vec<u8>, PersistenceError> {
  if data.len() < NONCE_LENGTH {
    return Err(PersistenceError::DecryptionError);
  }

  let nonce_bytes: [u8; NONCE_LENGTH] = data[..NONCE_LENGTH]
    .try_into()
    .map_err(|_| PersistenceError::DecryptionError)?;
  let nonce = Nonce::from(nonce_bytes);
  let ciphertext = &data[NONCE_LENGTH..];

  cipher
    .decrypt(&nonce, ciphertext)
    .map_err(|_| PersistenceError::DecryptionError)
}
