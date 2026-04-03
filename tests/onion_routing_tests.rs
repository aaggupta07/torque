use libp2p::PeerId;
use rand::rngs::OsRng;
use torque::onion::{Circuit, CircuitHop, OnionLayer, OnionPacket};
use x25519_dalek::{PublicKey, StaticSecret};

fn generate_keypair() -> (StaticSecret, PublicKey) {
  let secret = StaticSecret::random_from_rng(OsRng);
  let public = PublicKey::from(&secret);
  (secret, public)
}

#[test]
fn test_onion_layer_serialize_deserialize() {
  let layer = OnionLayer {
    next_hop: vec![0x01, 0x02, 0x03],
    next_ephemeral: [0x42u8; 32],
    encrypted_payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
  };

  let serialized = layer.serialize().unwrap();
  let deserialized = OnionLayer::deserialize(&serialized).unwrap();

  assert_eq!(deserialized.next_hop, layer.next_hop);
  assert_eq!(deserialized.next_ephemeral, layer.next_ephemeral);
  assert_eq!(deserialized.encrypted_payload, layer.encrypted_payload);
}

#[test]
fn test_onion_packet_serialize_deserialize() {
  let packet = OnionPacket {
    circuit_id: [0x42u8; 16],
    sequence: 0,
    ephemeral_public: [0x13u8; 32],
    payload: vec![0x01, 0x02, 0x03, 0x04],
  };

  let serialized = packet.serialize().unwrap();
  let deserialized = OnionPacket::deserialize(&serialized).unwrap();

  assert_eq!(deserialized.circuit_id, packet.circuit_id);
  assert_eq!(deserialized.ephemeral_public, packet.ephemeral_public);
  assert_eq!(deserialized.payload, packet.payload);
}

#[test]
fn test_circuit_hop_creation() {
  let peer_id = PeerId::random();
  let (_, public) = generate_keypair();

  let hop = CircuitHop::new(peer_id, public);

  assert_eq!(hop.peer_id, peer_id);
  assert_eq!(hop.public_key.as_bytes(), public.as_bytes());
}

#[test]
fn test_circuit_creation() {
  let (_, pk1) = generate_keypair();
  let (_, pk2) = generate_keypair();
  let (_, pk3) = generate_keypair();

  let hops = vec![
    CircuitHop::new(PeerId::random(), pk1),
    CircuitHop::new(PeerId::random(), pk2),
    CircuitHop::new(PeerId::random(), pk3),
  ];

  let destination = PeerId::random();
  let circuit = Circuit::new([0x42u8; 16], hops.clone(), destination);

  assert_eq!(circuit.hop_count(), 3);
  assert_eq!(circuit.destination, destination);
  assert!(circuit.entry_node().is_some());
  assert!(circuit.exit_node().is_some());
}

#[test]
fn test_circuit_to_hop_list() {
  let (_, pk1) = generate_keypair();
  let (_, pk2) = generate_keypair();

  let peer1 = PeerId::random();
  let peer2 = PeerId::random();

  let hops = vec![CircuitHop::new(peer1, pk1), CircuitHop::new(peer2, pk2)];

  let circuit = Circuit::new([0u8; 16], hops, PeerId::random());
  let hop_list = circuit.to_hop_list();

  assert_eq!(hop_list.len(), 2);
  assert_eq!(hop_list[0].0, peer1);
  assert_eq!(hop_list[1].0, peer2);
}

#[test]
fn test_select_random_hops() {
  let mut peers = Vec::new();
  for _ in 0..10 {
    let (_, pk) = generate_keypair();
    peers.push((PeerId::random(), pk));
  }

  let destination = PeerId::random();
  let hops = Circuit::select_random_hops(&peers, destination, 3).unwrap();

  assert_eq!(hops.len(), 3);

  for hop in &hops {
    assert_ne!(hop.peer_id, destination);
  }
}

#[test]
fn test_select_random_hops_not_enough_peers() {
  let peers = vec![
    (PeerId::random(), generate_keypair().1),
    (PeerId::random(), generate_keypair().1),
  ];

  let destination = PeerId::random();
  let result = Circuit::select_random_hops(&peers, destination, 5);

  assert!(result.is_err());
}

#[test]
fn test_onion_packet_single_hop_roundtrip() {
  let (secret, public) = generate_keypair();
  let peer_id = PeerId::random();

  let hops = vec![(peer_id, public)];
  let payload = b"secret message";

  let (packet, _secrets) = OnionPacket::create_multi_layer(&hops, payload).unwrap();

  let (next_hop, next_eph, decrypted) = packet.peel_layer(&secret.to_bytes()).unwrap();

  assert!(next_hop.is_none());
  assert!(next_eph.is_none());
  assert_eq!(decrypted, payload);
}

#[test]
fn test_onion_packet_multi_hop() {
  let (secret1, public1) = generate_keypair();
  let (secret2, public2) = generate_keypair();
  let (secret3, public3) = generate_keypair();

  let peer1 = PeerId::random();
  let peer2 = PeerId::random();
  let peer3 = PeerId::random();

  let hops = vec![(peer1, public1), (peer2, public2), (peer3, public3)];
  let payload = b"top secret message";

  let (packet, _secrets) = OnionPacket::create_multi_layer(&hops, payload).unwrap();

  let (next1, next_eph1, inner1) = packet.peel_layer(&secret1.to_bytes()).unwrap();
  assert_eq!(next1.unwrap(), peer2);
  let next_eph1 = next_eph1.unwrap();

  let packet2 = OnionPacket {
    circuit_id: packet.circuit_id,
    sequence: packet.sequence,
    ephemeral_public: next_eph1,
    payload: inner1,
  };

  let (next2, next_eph2, inner2) = packet2.peel_layer(&secret2.to_bytes()).unwrap();
  assert_eq!(next2.unwrap(), peer3);
  let next_eph2 = next_eph2.unwrap();

  let packet3 = OnionPacket {
    circuit_id: packet.circuit_id,
    sequence: packet.sequence,
    ephemeral_public: next_eph2,
    payload: inner2,
  };

  let (next3, next_eph3, final_payload) = packet3.peel_layer(&secret3.to_bytes()).unwrap();
  assert!(next3.is_none());
  assert!(next_eph3.is_none());
  assert_eq!(final_payload, payload);
}

#[test]
fn test_onion_packet_wrong_key_fails() {
  let (_secret, public) = generate_keypair();
  let (wrong_secret, _) = generate_keypair();

  let peer_id = PeerId::random();
  let hops = vec![(peer_id, public)];

  let (packet, _) = OnionPacket::create_multi_layer(&hops, b"secret").unwrap();

  let result = packet.peel_layer(&wrong_secret.to_bytes());
  assert!(result.is_err());
}

#[test]
fn test_onion_packet_empty_hops_fails() {
  let hops: Vec<(PeerId, PublicKey)> = vec![];
  let result = OnionPacket::create_multi_layer(&hops, b"test");
  assert!(result.is_err());
}

#[test]
fn test_circuit_id_is_random() {
  let (_, public) = generate_keypair();
  let hops = vec![(PeerId::random(), public)];

  let (packet1, _) = OnionPacket::create_multi_layer(&hops, b"test1").unwrap();
  let (packet2, _) = OnionPacket::create_multi_layer(&hops, b"test2").unwrap();

  assert_ne!(packet1.circuit_id, packet2.circuit_id);
}
