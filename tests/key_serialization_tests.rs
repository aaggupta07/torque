use ed25519_dalek::{SigningKey, VerifyingKey, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH};
use torque::crypto::identity::Identity;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

#[test]
fn test_ed25519_secret_key_serialization() {
  let identity = Identity::generate().unwrap();
  let secret_bytes = identity.signing_key().to_bytes();

  assert_eq!(secret_bytes.len(), SECRET_KEY_LENGTH);

  let restored_key = SigningKey::from_bytes(&secret_bytes);
  assert_eq!(restored_key.to_bytes(), secret_bytes);
}

#[test]
fn test_ed25519_public_key_serialization() {
  let identity = Identity::generate().unwrap();
  let public_bytes = identity.public_key_bytes();

  assert_eq!(public_bytes.len(), PUBLIC_KEY_LENGTH);

  let restored_key = VerifyingKey::from_bytes(&public_bytes).unwrap();
  assert_eq!(restored_key.to_bytes(), public_bytes);
}

#[test]
fn test_ed25519_keypair_roundtrip() {
  let identity = Identity::generate().unwrap();
  let secret_bytes = identity.signing_key().to_bytes();

  let restored_signing = SigningKey::from_bytes(&secret_bytes);
  let restored_verifying = restored_signing.verifying_key();

  assert_eq!(restored_verifying.to_bytes(), identity.public_key_bytes());
}

#[test]
fn test_x25519_secret_key_serialization() {
  let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let secret_bytes = secret.to_bytes();

  assert_eq!(secret_bytes.len(), 32);

  let restored = StaticSecret::from(secret_bytes);
  assert_eq!(restored.to_bytes(), secret_bytes);
}

#[test]
fn test_x25519_public_key_serialization() {
  let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let public = X25519PublicKey::from(&secret);
  let public_bytes = public.to_bytes();

  assert_eq!(public_bytes.len(), 32);

  let restored = X25519PublicKey::from(public_bytes);
  assert_eq!(restored.to_bytes(), public_bytes);
}

#[test]
fn test_x25519_keypair_roundtrip() {
  let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let public = X25519PublicKey::from(&secret);

  let secret_bytes = secret.to_bytes();
  let public_bytes = public.to_bytes();

  let restored_secret = StaticSecret::from(secret_bytes);
  let restored_public = X25519PublicKey::from(&restored_secret);

  assert_eq!(restored_public.to_bytes(), public_bytes);
}

#[test]
fn test_x25519_shared_secret_determinism() {
  let alice_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let alice_public = X25519PublicKey::from(&alice_secret);

  let bob_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let bob_public = X25519PublicKey::from(&bob_secret);

  let alice_shared = alice_secret.diffie_hellman(&bob_public);
  let bob_shared = bob_secret.diffie_hellman(&alice_public);

  assert_eq!(alice_shared.to_bytes(), bob_shared.to_bytes());
}

#[test]
fn test_x25519_shared_secret_after_serialization() {
  let alice_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let _alice_public = X25519PublicKey::from(&alice_secret);

  let bob_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let bob_public = X25519PublicKey::from(&bob_secret);

  let alice_secret_bytes = alice_secret.to_bytes();
  let bob_public_bytes = bob_public.to_bytes();

  let restored_alice_secret = StaticSecret::from(alice_secret_bytes);
  let restored_bob_public = X25519PublicKey::from(bob_public_bytes);

  let original_shared = alice_secret.diffie_hellman(&bob_public);
  let restored_shared = restored_alice_secret.diffie_hellman(&restored_bob_public);

  assert_eq!(original_shared.to_bytes(), restored_shared.to_bytes());
}

#[test]
fn test_identity_secret_key_hex_encoding() {
  let identity = Identity::generate().unwrap();
  let secret_bytes = identity.signing_key().to_bytes();

  let hex_encoded = hex::encode(secret_bytes);
  assert_eq!(hex_encoded.len(), SECRET_KEY_LENGTH * 2);

  let decoded = hex::decode(&hex_encoded).unwrap();
  let decoded_arr: [u8; SECRET_KEY_LENGTH] = decoded.try_into().unwrap();

  assert_eq!(decoded_arr, secret_bytes);
}

#[test]
fn test_identity_public_key_hex_encoding() {
  let identity = Identity::generate().unwrap();
  let public_bytes = identity.public_key_bytes();

  let hex_encoded = hex::encode(public_bytes);
  assert_eq!(hex_encoded.len(), PUBLIC_KEY_LENGTH * 2);

  let decoded = hex::decode(&hex_encoded).unwrap();
  let decoded_arr: [u8; PUBLIC_KEY_LENGTH] = decoded.try_into().unwrap();

  assert_eq!(decoded_arr, public_bytes);
}

#[test]
fn test_x25519_key_hex_encoding() {
  let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
  let public = X25519PublicKey::from(&secret);

  let secret_hex = hex::encode(secret.to_bytes());
  let public_hex = hex::encode(public.to_bytes());

  assert_eq!(secret_hex.len(), 64);
  assert_eq!(public_hex.len(), 64);

  let decoded_secret: [u8; 32] = hex::decode(&secret_hex).unwrap().try_into().unwrap();
  let decoded_public: [u8; 32] = hex::decode(&public_hex).unwrap().try_into().unwrap();

  assert_eq!(decoded_secret, secret.to_bytes());
  assert_eq!(decoded_public, public.to_bytes());
}

#[test]
fn test_peer_id_serialization() {
  let identity = Identity::generate().unwrap();
  let peer_id = identity.peer_id();

  let peer_id_string = peer_id.to_string();
  assert!(!peer_id_string.is_empty());

  let restored_peer_id: libp2p::PeerId = peer_id_string.parse().unwrap();
  assert_eq!(restored_peer_id, peer_id);
}

#[test]
fn test_peer_id_bytes_roundtrip() {
  let identity = Identity::generate().unwrap();
  let peer_id = identity.peer_id();

  let peer_id_bytes = peer_id.to_bytes();
  let restored_peer_id = libp2p::PeerId::from_bytes(&peer_id_bytes).unwrap();

  assert_eq!(restored_peer_id, peer_id);
}

#[test]
fn test_signature_serialization() {
  let identity = Identity::generate().unwrap();
  let message = b"Test message for signature serialization";

  let signature = identity.sign(message);
  assert_eq!(signature.len(), 64);

  let sig_hex = hex::encode(signature);
  assert_eq!(sig_hex.len(), 128);

  let decoded_sig: [u8; 64] = hex::decode(&sig_hex).unwrap().try_into().unwrap();
  assert_eq!(decoded_sig, signature);

  assert!(identity.verify(message, &decoded_sig));
}

#[test]
fn test_multiple_identities_unique_serialization() {
  let id1 = Identity::generate().unwrap();
  let id2 = Identity::generate().unwrap();

  assert_ne!(id1.signing_key().to_bytes(), id2.signing_key().to_bytes());
  assert_ne!(id1.public_key_bytes(), id2.public_key_bytes());
  assert_ne!(id1.peer_id().to_bytes(), id2.peer_id().to_bytes());
}

#[test]
fn test_deterministic_key_from_bytes() {
  let mut seed = [0u8; 32];
  seed[0] = 0x42;
  seed[15] = 0xFF;
  seed[31] = 0xAB;

  let key1 = SigningKey::from_bytes(&seed);
  let key2 = SigningKey::from_bytes(&seed);

  assert_eq!(key1.to_bytes(), key2.to_bytes());
  assert_eq!(
    key1.verifying_key().to_bytes(),
    key2.verifying_key().to_bytes()
  );
}

#[test]
fn test_all_zeros_key() {
  let zeros = [0u8; 32];
  let key = SigningKey::from_bytes(&zeros);
  let public = key.verifying_key();

  assert_eq!(key.to_bytes(), zeros);
  assert_ne!(public.to_bytes(), zeros);
}

#[test]
fn test_all_ones_key() {
  let ones = [0xFFu8; 32];
  let key = SigningKey::from_bytes(&ones);

  assert_eq!(key.to_bytes(), ones);
}

#[test]
fn test_bincode_serialization_of_public_key() {
  let identity = Identity::generate().unwrap();
  let public_bytes = identity.public_key_bytes();

  let encoded = bincode::encode_to_vec(public_bytes, bincode::config::standard()).unwrap();
  let (decoded, _): ([u8; 32], _) =
    bincode::decode_from_slice(&encoded, bincode::config::standard()).unwrap();

  assert_eq!(decoded, public_bytes);
}
