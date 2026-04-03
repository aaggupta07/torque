use libp2p::PeerId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub enum MessageType {
  Text,
  KeyExchange,
  KeyExchangeResponse,
  Ack,
}

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct ChatMessage {
  pub message_type: MessageType,
  pub counter: u64,
  pub payload: Vec<u8>,
  pub timestamp: u64,
}

impl ChatMessage {
  pub fn new_text(counter: u64, payload: Vec<u8>) -> Self {
    Self {
      message_type: MessageType::Text,
      counter,
      payload,
      timestamp: std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs(),
    }
  }

  pub fn new_key_exchange(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
    let mut payload = Vec::with_capacity(public_key.len() + signature.len() + 8);
    payload.extend_from_slice(&(public_key.len() as u32).to_be_bytes());
    payload.extend_from_slice(&public_key);
    payload.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    payload.extend_from_slice(&signature);

    Self {
      message_type: MessageType::KeyExchange,
      counter: 0,
      payload,
      timestamp: std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs(),
    }
  }

  pub fn new_key_exchange_response(public_key: Vec<u8>, signature: Vec<u8>) -> Self {
    let mut msg = Self::new_key_exchange(public_key, signature);
    msg.message_type = MessageType::KeyExchangeResponse;
    msg
  }

  pub fn new_ack(counter: u64) -> Self {
    Self {
      message_type: MessageType::Ack,
      counter,
      payload: Vec::new(),
      timestamp: std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs(),
    }
  }

  pub fn parse_key_exchange(&self) -> Option<(Vec<u8>, Vec<u8>)> {
    if self.payload.len() < 8 {
      return None;
    }

    let pk_len = u32::from_be_bytes(self.payload[0..4].try_into().ok()?) as usize;
    if self.payload.len() < 4 + pk_len + 4 {
      return None;
    }

    let public_key = self.payload[4..4 + pk_len].to_vec();

    let sig_start = 4 + pk_len;
    let sig_len =
      u32::from_be_bytes(self.payload[sig_start..sig_start + 4].try_into().ok()?) as usize;
    if self.payload.len() < sig_start + 4 + sig_len {
      return None;
    }

    let signature = self.payload[sig_start + 4..sig_start + 4 + sig_len].to_vec();

    Some((public_key, signature))
  }

  pub fn serialize(&self) -> Result<Vec<u8>, bincode::error::EncodeError> {
    bincode::encode_to_vec(self, bincode::config::standard())
  }

  pub fn deserialize(data: &[u8]) -> Result<Self, bincode::error::DecodeError> {
    let (msg, _) = bincode::decode_from_slice(data, bincode::config::standard())?;
    Ok(msg)
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, bincode::Encode, bincode::Decode)]
pub struct EncryptedEnvelope {
  pub sender: Vec<u8>,
  pub recipient: Vec<u8>,
  pub ciphertext: Vec<u8>,
}

impl EncryptedEnvelope {
  pub fn new(sender: &PeerId, recipient: &PeerId, ciphertext: Vec<u8>) -> Self {
    Self {
      sender: sender.to_bytes(),
      recipient: recipient.to_bytes(),
      ciphertext,
    }
  }

  pub fn serialize(&self) -> Result<Vec<u8>, bincode::error::EncodeError> {
    bincode::encode_to_vec(self, bincode::config::standard())
  }

  pub fn deserialize(data: &[u8]) -> Result<Self, bincode::error::DecodeError> {
    let (envelope, _) = bincode::decode_from_slice(data, bincode::config::standard())?;
    Ok(envelope)
  }

  pub fn sender_peer_id(&self) -> Option<PeerId> {
    PeerId::from_bytes(&self.sender).ok()
  }

  pub fn recipient_peer_id(&self) -> Option<PeerId> {
    PeerId::from_bytes(&self.recipient).ok()
  }
}
