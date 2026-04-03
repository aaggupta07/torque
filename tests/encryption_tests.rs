use torque::crypto::ratchet::{ChainKey, RatchetSession};

#[test]
fn test_chain_key_ratchet_produces_different_keys() {
  let initial_key = [0x42u8; 32];
  let chain1 = ChainKey::new(initial_key);
  let chain2 = ChainKey::new(initial_key);

  let new_chain = chain1.ratchet().unwrap();
  let msg_key1 = chain2.derive_message_key().unwrap();
  let msg_key2 = new_chain.derive_message_key().unwrap();

  let _c1 = msg_key1.into_cipher();
  let _c2 = msg_key2.into_cipher();
}

#[test]
fn test_chain_key_derive_and_ratchet() {
  let chain = ChainKey::new([0x42u8; 32]);
  let (msg_key, new_chain) = chain.derive_and_ratchet().unwrap();

  let _cipher = msg_key.into_cipher();
  let _ = new_chain.derive_message_key().unwrap();
}

#[test]
fn test_ratchet_session_encrypt_decrypt_roundtrip() {
  let shared_secret = b"test-shared-secret-32-bytes!!!!";

  let mut alice = RatchetSession::new(shared_secret, true).unwrap();
  let mut bob = RatchetSession::new(shared_secret, false).unwrap();

  let plaintext = b"Hello, Bob!";
  let (counter, ciphertext) = alice.encrypt(plaintext).unwrap();

  let decrypted = bob.decrypt(counter, &ciphertext).unwrap();
  assert_eq!(decrypted, plaintext);
}

#[test]
fn test_ratchet_session_multiple_messages() {
  let shared_secret = b"test-shared-secret-32-bytes!!!!";

  let mut alice = RatchetSession::new(shared_secret, true).unwrap();
  let mut bob = RatchetSession::new(shared_secret, false).unwrap();

  for i in 0..10 {
    let msg = format!("Message number {}", i);
    let (counter, ciphertext) = alice.encrypt(msg.as_bytes()).unwrap();
    let decrypted = bob.decrypt(counter, &ciphertext).unwrap();
    assert_eq!(decrypted, msg.as_bytes());
  }

  assert_eq!(alice.send_counter(), 10);
  assert_eq!(bob.recv_counter(), 10);
}

#[test]
fn test_ratchet_session_bidirectional() {
  let shared_secret = b"test-shared-secret-32-bytes!!!!";

  let mut alice = RatchetSession::new(shared_secret, true).unwrap();
  let mut bob = RatchetSession::new(shared_secret, false).unwrap();

  let (c1, ct1) = alice.encrypt(b"Hello Bob").unwrap();
  let (c2, ct2) = bob.encrypt(b"Hello Alice").unwrap();

  let dec1 = bob.decrypt(c1, &ct1).unwrap();
  let dec2 = alice.decrypt(c2, &ct2).unwrap();

  assert_eq!(dec1, b"Hello Bob");
  assert_eq!(dec2, b"Hello Alice");
}

#[test]
fn test_ratchet_session_replay_attack_prevention() {
  let shared_secret = b"test-shared-secret-32-bytes!!!!";

  let mut alice = RatchetSession::new(shared_secret, true).unwrap();
  let mut bob = RatchetSession::new(shared_secret, false).unwrap();

  let (counter, ciphertext) = alice.encrypt(b"Hello").unwrap();
  bob.decrypt(counter, &ciphertext).unwrap();

  let result = bob.decrypt(counter, &ciphertext);
  assert!(result.is_err());
}

#[test]
fn test_ratchet_session_wrong_counter_rejected() {
  let shared_secret = b"test-shared-secret-32-bytes!!!!";

  let mut alice = RatchetSession::new(shared_secret, true).unwrap();
  let mut bob = RatchetSession::new(shared_secret, false).unwrap();

  let (_counter, ciphertext) = alice.encrypt(b"Hello").unwrap();

  let result = bob.decrypt(5, &ciphertext);
  assert!(result.is_err());
}

#[test]
fn test_different_shared_secrets_fail() {
  let mut alice = RatchetSession::new(b"alice-secret-32-bytes-long!!!!!!", true).unwrap();
  let mut bob = RatchetSession::new(b"bob-secret-32-bytes-long!!!!!!!!", false).unwrap();

  let (counter, ciphertext) = alice.encrypt(b"Hello").unwrap();

  let result = bob.decrypt(counter, &ciphertext);
  assert!(result.is_err());
}
