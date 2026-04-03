use ed25519_dalek::{Signature, Signer, Verifier, SECRET_KEY_LENGTH};
use torque::crypto::identity::Identity;

#[test]
fn test_identity_generation() {
  let identity = Identity::generate().unwrap();
  assert!(!identity.peer_id().to_string().is_empty());
}

#[test]
fn test_identity_unique_peer_ids() {
  let id1 = Identity::generate().unwrap();
  let id2 = Identity::generate().unwrap();
  assert_ne!(id1.peer_id(), id2.peer_id());
}

#[test]
fn test_identity_public_key_bytes() {
  let identity = Identity::generate().unwrap();
  let public_bytes = identity.public_key_bytes();
  assert_eq!(public_bytes.len(), 32);
}

#[test]
fn test_identity_signing() {
  let identity = Identity::generate().unwrap();
  let message = b"Hello, World!";
  let signature = identity.sign(message);
  assert_eq!(signature.len(), 64);
}

#[test]
fn test_identity_verify_valid_signature() {
  let identity = Identity::generate().unwrap();
  let message = b"Test message for signing";
  let signature = identity.sign(message);
  assert!(identity.verify(message, &signature));
}

#[test]
fn test_identity_verify_invalid_signature() {
  let identity = Identity::generate().unwrap();
  let message = b"Test message";
  let wrong_message = b"Wrong message";
  let signature = identity.sign(message);
  assert!(!identity.verify(wrong_message, &signature));
}

#[test]
fn test_identity_verify_tampered_signature() {
  let identity = Identity::generate().unwrap();
  let message = b"Test message";
  let mut signature = identity.sign(message);
  signature[0] ^= 0xFF;
  assert!(!identity.verify(message, &signature));
}

#[test]
fn test_identity_cross_verification() {
  let id1 = Identity::generate().unwrap();
  let id2 = Identity::generate().unwrap();

  let message = b"Cross verification test";
  let sig1 = id1.sign(message);

  assert!(id1.verify(message, &sig1));
  assert!(!id2.verify(message, &sig1));
}

#[test]
fn test_identity_fingerprint() {
  let identity = Identity::generate().unwrap();
  let fingerprint = identity.fingerprint();
  assert!(!fingerprint.is_empty());
  assert!(fingerprint.len() > 10);
}

#[test]
fn test_identity_fingerprint_unique() {
  let id1 = Identity::generate().unwrap();
  let id2 = Identity::generate().unwrap();
  assert_ne!(id1.fingerprint(), id2.fingerprint());
}

#[test]
fn test_identity_libp2p_keypair() {
  let identity = Identity::generate().unwrap();
  let keypair = identity.libp2p_keypair();
  let public_key = keypair.public();
  assert_eq!(
    libp2p::PeerId::from_public_key(&public_key),
    identity.peer_id()
  );
}

#[test]
fn test_identity_from_secret_key() {
  let original = Identity::generate().unwrap();
  let secret_bytes = original.signing_key().to_bytes();

  let restored = Identity::from_secret_key(&secret_bytes).unwrap();

  assert_eq!(original.peer_id(), restored.peer_id());
  assert_eq!(original.public_key_bytes(), restored.public_key_bytes());
}

#[test]
fn test_identity_from_secret_key_preserves_signing() {
  let original = Identity::generate().unwrap();
  let secret_bytes = original.signing_key().to_bytes();
  let restored = Identity::from_secret_key(&secret_bytes).unwrap();

  let message = b"Restored identity signing test";
  let sig_original = original.sign(message);
  let sig_restored = restored.sign(message);

  assert_eq!(sig_original, sig_restored);
  assert!(original.verify(message, &sig_restored));
  assert!(restored.verify(message, &sig_original));
}

#[test]
fn test_identity_signing_key_access() {
  let identity = Identity::generate().unwrap();
  let signing_key = identity.signing_key();

  let message = b"Direct signing key test";
  let signature = signing_key.sign(message);

  assert!(identity.public_key().verify(message, &signature).is_ok());
}

#[test]
fn test_identity_public_key_verification() {
  let identity = Identity::generate().unwrap();
  let public_key = identity.public_key();

  let message = b"Public key verification test";
  let sig_bytes = identity.sign(message);
  let signature = Signature::from_bytes(&sig_bytes);

  assert!(public_key.verify(message, &signature).is_ok());
}

#[test]
fn test_identity_deterministic_from_secret() {
  let mut secret_bytes = [0u8; SECRET_KEY_LENGTH];
  secret_bytes[0] = 1;
  secret_bytes[31] = 42;

  let id1 = Identity::from_secret_key(&secret_bytes).unwrap();
  let id2 = Identity::from_secret_key(&secret_bytes).unwrap();

  assert_eq!(id1.peer_id(), id2.peer_id());
  assert_eq!(id1.public_key_bytes(), id2.public_key_bytes());
  assert_eq!(id1.fingerprint(), id2.fingerprint());
}

#[test]
fn test_identity_empty_message_signing() {
  let identity = Identity::generate().unwrap();
  let message = b"";
  let signature = identity.sign(message);
  assert!(identity.verify(message, &signature));
}

#[test]
fn test_identity_large_message_signing() {
  let identity = Identity::generate().unwrap();
  let message = vec![0xABu8; 1024 * 1024];
  let signature = identity.sign(&message);
  assert!(identity.verify(&message, &signature));
}
