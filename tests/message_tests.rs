use libp2p::PeerId;
use torque::crypto::message::{ChatMessage, EncryptedEnvelope, MessageType};

#[test]
fn test_chat_message_text_serialize_deserialize() {
  let msg = ChatMessage::new_text(0, b"Hello, world!".to_vec());

  let serialized = msg.serialize().unwrap();
  let deserialized = ChatMessage::deserialize(&serialized).unwrap();

  assert!(matches!(deserialized.message_type, MessageType::Text));
  assert_eq!(deserialized.counter, 0);
  assert_eq!(deserialized.payload, b"Hello, world!");
}

#[test]
fn test_chat_message_key_exchange() {
  let public_key = vec![0x42u8; 32];
  let signature = vec![0x13u8; 64];

  let msg = ChatMessage::new_key_exchange(public_key.clone(), signature.clone());

  let (pk, sig) = msg.parse_key_exchange().unwrap();
  assert_eq!(pk, public_key);
  assert_eq!(sig, signature);
}

#[test]
fn test_chat_message_key_exchange_response() {
  let public_key = vec![0x42u8; 32];
  let signature = vec![0x13u8; 64];

  let msg = ChatMessage::new_key_exchange_response(public_key.clone(), signature.clone());

  assert!(matches!(msg.message_type, MessageType::KeyExchangeResponse));
  let (pk, sig) = msg.parse_key_exchange().unwrap();
  assert_eq!(pk, public_key);
  assert_eq!(sig, signature);
}

#[test]
fn test_chat_message_ack() {
  let msg = ChatMessage::new_ack(42);

  assert!(matches!(msg.message_type, MessageType::Ack));
  assert_eq!(msg.counter, 42);
  assert!(msg.payload.is_empty());
}

#[test]
fn test_chat_message_timestamp() {
  let msg = ChatMessage::new_text(0, vec![]);

  assert!(msg.timestamp > 0);
}

#[test]
fn test_encrypted_envelope_serialize_deserialize() {
  let sender = PeerId::random();
  let recipient = PeerId::random();
  let ciphertext = vec![0x01, 0x02, 0x03, 0x04];

  let envelope = EncryptedEnvelope::new(&sender, &recipient, ciphertext.clone());

  let serialized = envelope.serialize().unwrap();
  let deserialized = EncryptedEnvelope::deserialize(&serialized).unwrap();

  assert_eq!(deserialized.sender_peer_id().unwrap(), sender);
  assert_eq!(deserialized.recipient_peer_id().unwrap(), recipient);
  assert_eq!(deserialized.ciphertext, ciphertext);
}

#[test]
fn test_key_exchange_parse_invalid_payload() {
  let msg = ChatMessage {
    message_type: MessageType::KeyExchange,
    counter: 0,
    payload: vec![0x01, 0x02],
    timestamp: 0,
  };

  assert!(msg.parse_key_exchange().is_none());
}

#[test]
fn test_chat_message_large_payload() {
  let large_payload = vec![0xABu8; 65536];
  let msg = ChatMessage::new_text(100, large_payload.clone());

  let serialized = msg.serialize().unwrap();
  let deserialized = ChatMessage::deserialize(&serialized).unwrap();

  assert_eq!(deserialized.payload, large_payload);
  assert_eq!(deserialized.counter, 100);
}
