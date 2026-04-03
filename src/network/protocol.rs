use libp2p::{
  request_response::{self, cbor, ProtocolSupport},
  StreamProtocol,
};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_NAME: StreamProtocol = StreamProtocol::new("/chat/msg/1.0.0");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatRequest {
  DirectMessage {
    counter: u64,
    ciphertext: Vec<u8>,
  },
  KeyExchange {
    public_key: [u8; 32],
    signature: Vec<u8>,
    signing_key: [u8; 32],
  },
  KeyExchangeResponse {
    public_key: [u8; 32],
    signature: Vec<u8>,
    signing_key: [u8; 32],
  },
  KeyConfirmation {
    confirmation: [u8; 32],
  },
  OnionPacket {
    circuit_id: [u8; 16],
    sequence: u64,
    ephemeral_public: [u8; 32],
    payload: Vec<u8>,
  },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatResponse {
  Ack,
  KeyExchangeAccepted {
    public_key: [u8; 32],
    signature: Vec<u8>,
    signing_key: [u8; 32],
  },
  Error(String),
}

pub type ChatRequestResponse = cbor::Behaviour<ChatRequest, ChatResponse>;

pub fn create_request_response() -> ChatRequestResponse {
  cbor::Behaviour::new(
    [(PROTOCOL_NAME, ProtocolSupport::Full)],
    request_response::Config::default(),
  )
}
