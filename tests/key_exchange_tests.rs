use torque::crypto::identity::Identity;
use torque::crypto::session::Session;
use x25519_dalek::PublicKey;

#[test]
fn test_session_new_is_idle() {
  let session = Session::new();
  assert!(session.is_idle());
  assert!(!session.is_verified());
  assert!(!session.is_active());
  assert!(!session.is_closed());
}

#[test]
fn test_session_get_public_bytes() {
  let session = Session::new();
  let public_bytes = session.get_public_bytes().unwrap();
  assert_eq!(public_bytes.len(), 32);
}

#[test]
fn test_session_sign_public() {
  let identity = Identity::generate().unwrap();
  let session = Session::new();

  let signature = session.sign_public(identity.signing_key()).unwrap();
  assert_eq!(signature.to_bytes().len(), 64);
}

#[test]
fn test_full_key_exchange() {
  let alice_identity = Identity::generate().unwrap();
  let bob_identity = Identity::generate().unwrap();

  let mut alice_session = Session::new();
  let mut bob_session = Session::new();

  let alice_public: [u8; 32] = alice_session
    .get_public_bytes()
    .unwrap()
    .try_into()
    .unwrap();
  let bob_public: [u8; 32] = bob_session.get_public_bytes().unwrap().try_into().unwrap();

  let alice_signature = alice_session
    .sign_public(alice_identity.signing_key())
    .unwrap();
  let bob_signature = bob_session.sign_public(bob_identity.signing_key()).unwrap();

  alice_session
    .establish_peer(
      &PublicKey::from(bob_public),
      &bob_signature,
      bob_identity.public_key(),
    )
    .unwrap();

  bob_session
    .establish_peer(
      &PublicKey::from(alice_public),
      &alice_signature,
      alice_identity.public_key(),
    )
    .unwrap();

  assert!(alice_session.is_verified());
  assert!(bob_session.is_verified());

  alice_session
    .derive_cipher(alice_identity.public_key(), bob_identity.public_key())
    .unwrap();
  bob_session
    .derive_cipher(bob_identity.public_key(), alice_identity.public_key())
    .unwrap();

  assert!(alice_session.is_active());
  assert!(bob_session.is_active());
}

#[test]
fn test_encrypt_decrypt_after_key_exchange() {
  let alice_identity = Identity::generate().unwrap();
  let bob_identity = Identity::generate().unwrap();

  let mut alice_session = Session::new();
  let mut bob_session = Session::new();

  let alice_public: [u8; 32] = alice_session
    .get_public_bytes()
    .unwrap()
    .try_into()
    .unwrap();
  let bob_public: [u8; 32] = bob_session.get_public_bytes().unwrap().try_into().unwrap();

  let alice_signature = alice_session
    .sign_public(alice_identity.signing_key())
    .unwrap();
  let bob_signature = bob_session.sign_public(bob_identity.signing_key()).unwrap();

  alice_session
    .establish_peer(
      &PublicKey::from(bob_public),
      &bob_signature,
      bob_identity.public_key(),
    )
    .unwrap();

  bob_session
    .establish_peer(
      &PublicKey::from(alice_public),
      &alice_signature,
      alice_identity.public_key(),
    )
    .unwrap();

  alice_session
    .derive_cipher(alice_identity.public_key(), bob_identity.public_key())
    .unwrap();
  bob_session
    .derive_cipher(bob_identity.public_key(), alice_identity.public_key())
    .unwrap();

  let plaintext = b"Hello, Bob! This is a secret message.";
  let (counter, ciphertext) = alice_session.encrypt_bytes(plaintext).unwrap();

  let decrypted = bob_session.decrypt_bytes(counter, &ciphertext).unwrap();
  assert_eq!(decrypted, plaintext);
}

#[test]
fn test_bidirectional_messaging() {
  let alice_identity = Identity::generate().unwrap();
  let bob_identity = Identity::generate().unwrap();

  let mut alice_session = Session::new();
  let mut bob_session = Session::new();

  let alice_public: [u8; 32] = alice_session
    .get_public_bytes()
    .unwrap()
    .try_into()
    .unwrap();
  let bob_public: [u8; 32] = bob_session.get_public_bytes().unwrap().try_into().unwrap();

  let alice_signature = alice_session
    .sign_public(alice_identity.signing_key())
    .unwrap();
  let bob_signature = bob_session.sign_public(bob_identity.signing_key()).unwrap();

  alice_session
    .establish_peer(
      &PublicKey::from(bob_public),
      &bob_signature,
      bob_identity.public_key(),
    )
    .unwrap();
  bob_session
    .establish_peer(
      &PublicKey::from(alice_public),
      &alice_signature,
      alice_identity.public_key(),
    )
    .unwrap();

  alice_session
    .derive_cipher(alice_identity.public_key(), bob_identity.public_key())
    .unwrap();
  bob_session
    .derive_cipher(bob_identity.public_key(), alice_identity.public_key())
    .unwrap();

  let (c1, ct1) = alice_session.encrypt_bytes(b"Hello Bob").unwrap();
  let (c2, ct2) = bob_session.encrypt_bytes(b"Hello Alice").unwrap();

  let dec1 = bob_session.decrypt_bytes(c1, &ct1).unwrap();
  let dec2 = alice_session.decrypt_bytes(c2, &ct2).unwrap();

  assert_eq!(dec1, b"Hello Bob");
  assert_eq!(dec2, b"Hello Alice");
}

#[test]
fn test_wrong_signature_fails() {
  let _alice_identity = Identity::generate().unwrap();
  let bob_identity = Identity::generate().unwrap();
  let eve_identity = Identity::generate().unwrap();

  let mut alice_session = Session::new();
  let bob_session = Session::new();

  let bob_public: [u8; 32] = bob_session.get_public_bytes().unwrap().try_into().unwrap();
  let eve_signature = Session::new()
    .sign_public(eve_identity.signing_key())
    .unwrap();

  let result = alice_session.establish_peer(
    &PublicKey::from(bob_public),
    &eve_signature,
    bob_identity.public_key(),
  );

  assert!(result.is_err());
}

#[test]
fn test_close_session() {
  let mut session = Session::new();
  let identity = Identity::generate().unwrap();

  let other_session = Session::new();
  let other_identity = Identity::generate().unwrap();

  let public: [u8; 32] = other_session
    .get_public_bytes()
    .unwrap()
    .try_into()
    .unwrap();
  let signature = other_session
    .sign_public(other_identity.signing_key())
    .unwrap();

  session
    .establish_peer(
      &PublicKey::from(public),
      &signature,
      other_identity.public_key(),
    )
    .unwrap();
  session
    .derive_cipher(identity.public_key(), other_identity.public_key())
    .unwrap();

  assert!(session.is_active());

  session.close_session();
  assert!(session.is_closed());
}

#[test]
fn test_replay_attack_prevention() {
  let alice_identity = Identity::generate().unwrap();
  let bob_identity = Identity::generate().unwrap();

  let mut alice_session = Session::new();
  let mut bob_session = Session::new();

  let alice_public: [u8; 32] = alice_session
    .get_public_bytes()
    .unwrap()
    .try_into()
    .unwrap();
  let bob_public: [u8; 32] = bob_session.get_public_bytes().unwrap().try_into().unwrap();

  let alice_signature = alice_session
    .sign_public(alice_identity.signing_key())
    .unwrap();
  let bob_signature = bob_session.sign_public(bob_identity.signing_key()).unwrap();

  alice_session
    .establish_peer(
      &PublicKey::from(bob_public),
      &bob_signature,
      bob_identity.public_key(),
    )
    .unwrap();
  bob_session
    .establish_peer(
      &PublicKey::from(alice_public),
      &alice_signature,
      alice_identity.public_key(),
    )
    .unwrap();

  alice_session
    .derive_cipher(alice_identity.public_key(), bob_identity.public_key())
    .unwrap();
  bob_session
    .derive_cipher(bob_identity.public_key(), alice_identity.public_key())
    .unwrap();

  let (counter, ciphertext) = alice_session.encrypt_bytes(b"Hello").unwrap();
  bob_session.decrypt_bytes(counter, &ciphertext).unwrap();

  let result = bob_session.decrypt_bytes(counter, &ciphertext);
  assert!(result.is_err());
}
