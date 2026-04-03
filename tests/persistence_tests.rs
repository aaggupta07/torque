use libp2p::PeerId;
use std::collections::HashMap;
use std::time::SystemTime;
use tempfile::TempDir;
use torque::crypto::identity::Identity;
use torque::persistence::{AppState, Persistence, StoredContact, StoredMessage, StoredPeer};
use torque::tui::app::{Contact, ContactStatus, DisplayMessage};

fn create_test_persistence(identity: &Identity, temp_dir: &TempDir) -> Persistence {
  Persistence::new_with_path(identity, temp_dir.path().join("app_state.bin"))
}

#[test]
fn test_stored_contact_roundtrip() {
  let peer_id = Identity::generate().unwrap().peer_id();
  let mut contact = Contact::new(peer_id);
  contact.nickname = Some("Alice".to_string());
  contact.status = ContactStatus::Connecting;

  let stored = StoredContact::from_contact(&contact);
  let restored = stored.to_contact().unwrap();

  assert_eq!(restored.peer_id, contact.peer_id);
  assert_eq!(restored.nickname, contact.nickname);
  assert_eq!(restored.status, ContactStatus::Offline);
}

#[test]
fn test_stored_message_roundtrip() {
  let peer_id = Identity::generate().unwrap().peer_id();
  let timestamp = SystemTime::now();

  let msg = DisplayMessage {
    from: peer_id,
    content: "Hello, world!".to_string(),
    timestamp,
    is_outgoing: true,
  };

  let stored = StoredMessage::from_display_message(&msg);
  let restored = stored.to_display_message().unwrap();

  assert_eq!(restored.from, msg.from);
  assert_eq!(restored.content, msg.content);
  assert_eq!(restored.is_outgoing, msg.is_outgoing);
}

#[test]
fn test_app_state_from_and_to_app() {
  let peer_id1 = Identity::generate().unwrap().peer_id();
  let peer_id2 = Identity::generate().unwrap().peer_id();

  let mut contact1 = Contact::new(peer_id1);
  contact1.nickname = Some("Bob".to_string());
  let contact2 = Contact::new(peer_id2);

  let contacts = vec![contact1, contact2];

  let mut messages: HashMap<PeerId, Vec<DisplayMessage>> = HashMap::new();
  messages.insert(
    peer_id1,
    vec![
      DisplayMessage {
        from: peer_id1,
        content: "Hello".to_string(),
        timestamp: SystemTime::now(),
        is_outgoing: false,
      },
      DisplayMessage {
        from: peer_id1,
        content: "World".to_string(),
        timestamp: SystemTime::now(),
        is_outgoing: true,
      },
    ],
  );

  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  let state = AppState::from_app(&contacts, &messages, &known_peers);
  let (restored_contacts, restored_messages, _) = state.to_app_data();

  assert_eq!(restored_contacts.len(), 2);
  assert_eq!(restored_messages.len(), 1);
  assert_eq!(restored_messages.get(&peer_id1).unwrap().len(), 2);
}

#[tokio::test]
async fn test_persistence_encrypt_decrypt_roundtrip() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let peer_id = Identity::generate().unwrap().peer_id();
  let mut contact = Contact::new(peer_id);
  contact.nickname = Some("TestUser".to_string());

  let contacts = vec![contact];
  let mut messages: HashMap<PeerId, Vec<DisplayMessage>> = HashMap::new();
  messages.insert(
    peer_id,
    vec![DisplayMessage {
      from: peer_id,
      content: "Secret message".to_string(),
      timestamp: SystemTime::now(),
      is_outgoing: false,
    }],
  );

  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence
    .save_app_state(&contacts, &messages, &known_peers)
    .await
    .unwrap();
  let (loaded_contacts, loaded_messages, _) = persistence.load_app_state().await.unwrap();

  assert_eq!(loaded_contacts.len(), 1);
  assert_eq!(loaded_contacts[0].nickname, Some("TestUser".to_string()));
  assert_eq!(loaded_messages.get(&peer_id).unwrap().len(), 1);
  assert_eq!(
    loaded_messages.get(&peer_id).unwrap()[0].content,
    "Secret message"
  );
}

#[tokio::test]
async fn test_different_identities_produce_different_encryption() {
  let identity1 = Identity::generate().unwrap();
  let identity2 = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();

  let persistence1 = create_test_persistence(&identity1, &temp_dir);

  let peer_id = Identity::generate().unwrap().peer_id();
  let contact = Contact::new(peer_id);
  let contacts = vec![contact];
  let messages: HashMap<PeerId, Vec<DisplayMessage>> = HashMap::new();

  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence1
    .save_app_state(&contacts, &messages, &known_peers)
    .await
    .unwrap();

  let persistence2 = create_test_persistence(&identity2, &temp_dir);
  let result = persistence2.load_app_state().await;

  assert!(result.is_err());
}

#[tokio::test]
async fn test_corrupted_data_fails_decryption() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let peer_id = Identity::generate().unwrap().peer_id();
  let contact = Contact::new(peer_id);
  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence
    .save_app_state(&[contact], &HashMap::new(), &known_peers)
    .await
    .unwrap();

  let state_path = temp_dir.path().join("app_state.bin");
  let mut data = tokio::fs::read(&state_path).await.unwrap();
  if !data.is_empty() {
    let idx = data.len() / 2;
    data[idx] ^= 0xFF;
  }
  tokio::fs::write(&state_path, &data).await.unwrap();

  let result = persistence.load_app_state().await;
  assert!(result.is_err());
}

#[tokio::test]
async fn test_empty_state_loads_successfully() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let (contacts, messages, _) = persistence.load_app_state().await.unwrap();

  assert!(contacts.is_empty());
  assert!(messages.is_empty());
}

#[tokio::test]
async fn test_save_and_load_multiple_contacts() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let contacts: Vec<Contact> = (0..5)
    .map(|i| {
      let peer_id = Identity::generate().unwrap().peer_id();
      let mut contact = Contact::new(peer_id);
      contact.nickname = Some(format!("User{}", i));
      contact
    })
    .collect();

  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence
    .save_app_state(&contacts, &HashMap::new(), &known_peers)
    .await
    .unwrap();
  let (loaded_contacts, _, _) = persistence.load_app_state().await.unwrap();

  assert_eq!(loaded_contacts.len(), 5);
}

#[tokio::test]
async fn test_save_and_load_large_message_history() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let peer_id = Identity::generate().unwrap().peer_id();
  let contact = Contact::new(peer_id);

  let messages_vec: Vec<DisplayMessage> = (0..100)
    .map(|i| DisplayMessage {
      from: peer_id,
      content: format!("Message number {} with some additional content", i),
      timestamp: SystemTime::now(),
      is_outgoing: i % 2 == 0,
    })
    .collect();

  let mut messages: HashMap<PeerId, Vec<DisplayMessage>> = HashMap::new();
  messages.insert(peer_id, messages_vec);

  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence
    .save_app_state(&[contact], &messages, &known_peers)
    .await
    .unwrap();
  let (_, loaded_messages, _) = persistence.load_app_state().await.unwrap();

  assert_eq!(loaded_messages.get(&peer_id).unwrap().len(), 100);
}

#[tokio::test]
async fn test_same_identity_can_decrypt_saved_state() {
  let identity = Identity::generate().unwrap();
  let secret_bytes = identity.signing_key().to_bytes();
  let temp_dir = TempDir::new().unwrap();

  let persistence1 = create_test_persistence(&identity, &temp_dir);

  let peer_id = Identity::generate().unwrap().peer_id();
  let mut contact = Contact::new(peer_id);
  contact.nickname = Some("Persistent".to_string());

  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence1
    .save_app_state(&[contact], &HashMap::new(), &known_peers)
    .await
    .unwrap();

  let restored_identity = Identity::from_secret_key(&secret_bytes).unwrap();
  let persistence2 = create_test_persistence(&restored_identity, &temp_dir);

  let (loaded_contacts, _, _) = persistence2.load_app_state().await.unwrap();

  assert_eq!(loaded_contacts.len(), 1);
  assert_eq!(loaded_contacts[0].nickname, Some("Persistent".to_string()));
}

#[tokio::test]
async fn test_truncated_data_fails_decryption() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let peer_id = Identity::generate().unwrap().peer_id();
  let contact = Contact::new(peer_id);
  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence
    .save_app_state(&[contact], &HashMap::new(), &known_peers)
    .await
    .unwrap();

  let state_path = temp_dir.path().join("app_state.bin");
  let data = tokio::fs::read(&state_path).await.unwrap();
  let truncated = &data[..data.len() / 2];
  tokio::fs::write(&state_path, truncated).await.unwrap();

  let result = persistence.load_app_state().await;
  assert!(result.is_err());
}

#[tokio::test]
async fn test_nonce_too_short_fails() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let state_path = temp_dir.path().join("app_state.bin");
  tokio::fs::write(&state_path, &[0u8; 5]).await.unwrap();

  let result = persistence.load_app_state().await;
  assert!(result.is_err());
}

#[test]
fn test_stored_peer_roundtrip() {
  let peer_id = Identity::generate().unwrap().peer_id();
  let addresses = vec![
    "/ip4/127.0.0.1/udp/4001/quic-v1".to_string(),
    "/ip4/192.168.1.1/udp/4001/quic-v1".to_string(),
  ];

  let stored = StoredPeer::from_peer(peer_id, &addresses);
  let (restored_peer_id, restored_addresses) = stored.to_peer().unwrap();

  assert_eq!(restored_peer_id, peer_id);
  assert_eq!(restored_addresses, addresses);
}

#[test]
fn test_stored_peer_empty_addresses() {
  let peer_id = Identity::generate().unwrap().peer_id();
  let addresses: Vec<String> = vec![];

  let stored = StoredPeer::from_peer(peer_id, &addresses);
  let (restored_peer_id, restored_addresses) = stored.to_peer().unwrap();

  assert_eq!(restored_peer_id, peer_id);
  assert!(restored_addresses.is_empty());
}

#[test]
fn test_app_state_with_known_peers() {
  let peer_id1 = Identity::generate().unwrap().peer_id();
  let peer_id2 = Identity::generate().unwrap().peer_id();

  let contacts: Vec<Contact> = vec![];
  let messages: HashMap<PeerId, Vec<DisplayMessage>> = HashMap::new();

  let known_peers = vec![
    (
      peer_id1,
      vec!["/ip4/127.0.0.1/udp/4001/quic-v1".to_string()],
    ),
    (
      peer_id2,
      vec![
        "/ip4/192.168.1.1/udp/4001/quic-v1".to_string(),
        "/ip4/10.0.0.1/udp/4001/quic-v1".to_string(),
      ],
    ),
  ];

  let state = AppState::from_app(&contacts, &messages, &known_peers);
  let (_, _, restored_peers) = state.to_app_data();

  assert_eq!(restored_peers.len(), 2);

  let peer1 = restored_peers.iter().find(|(p, _)| *p == peer_id1).unwrap();
  assert_eq!(peer1.1.len(), 1);
  assert_eq!(peer1.1[0], "/ip4/127.0.0.1/udp/4001/quic-v1");

  let peer2 = restored_peers.iter().find(|(p, _)| *p == peer_id2).unwrap();
  assert_eq!(peer2.1.len(), 2);
}

#[tokio::test]
async fn test_save_and_load_known_peers() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let peer_id1 = Identity::generate().unwrap().peer_id();
  let peer_id2 = Identity::generate().unwrap().peer_id();

  let known_peers = vec![
    (
      peer_id1,
      vec!["/ip4/127.0.0.1/udp/4001/quic-v1".to_string()],
    ),
    (
      peer_id2,
      vec![
        "/ip4/192.168.1.1/udp/4001/quic-v1".to_string(),
        "/ip4/10.0.0.1/udp/4001/quic-v1".to_string(),
      ],
    ),
  ];

  persistence
    .save_app_state(&[], &HashMap::new(), &known_peers)
    .await
    .unwrap();

  let (_, _, loaded_peers) = persistence.load_app_state().await.unwrap();

  assert_eq!(loaded_peers.len(), 2);

  let peer1 = loaded_peers.iter().find(|(p, _)| *p == peer_id1).unwrap();
  assert_eq!(peer1.1, vec!["/ip4/127.0.0.1/udp/4001/quic-v1"]);

  let peer2 = loaded_peers.iter().find(|(p, _)| *p == peer_id2).unwrap();
  assert_eq!(peer2.1.len(), 2);
}

#[tokio::test]
async fn test_save_and_load_contacts_with_addresses() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let peer_id = Identity::generate().unwrap().peer_id();
  let mut contact = Contact::new(peer_id);
  contact.nickname = Some("Alice".to_string());
  contact.addresses = vec![
    "/ip4/127.0.0.1/udp/4001/quic-v1".to_string(),
    "/ip4/192.168.1.1/udp/4001/quic-v1".to_string(),
  ];

  let known_peers: Vec<(PeerId, Vec<String>)> = vec![];
  persistence
    .save_app_state(&[contact], &HashMap::new(), &known_peers)
    .await
    .unwrap();

  let (loaded_contacts, _, _) = persistence.load_app_state().await.unwrap();

  assert_eq!(loaded_contacts.len(), 1);
  assert_eq!(loaded_contacts[0].nickname, Some("Alice".to_string()));
  assert_eq!(loaded_contacts[0].addresses.len(), 2);
  assert_eq!(
    loaded_contacts[0].addresses[0],
    "/ip4/127.0.0.1/udp/4001/quic-v1"
  );
}

#[tokio::test]
async fn test_full_state_persistence_with_peers() {
  let identity = Identity::generate().unwrap();
  let temp_dir = TempDir::new().unwrap();
  let persistence = create_test_persistence(&identity, &temp_dir);

  let peer_id1 = Identity::generate().unwrap().peer_id();
  let peer_id2 = Identity::generate().unwrap().peer_id();
  let peer_id3 = Identity::generate().unwrap().peer_id();

  let mut contact1 = Contact::new(peer_id1);
  contact1.nickname = Some("Alice".to_string());
  contact1.addresses = vec!["/ip4/127.0.0.1/udp/4001/quic-v1".to_string()];

  let mut contact2 = Contact::new(peer_id2);
  contact2.nickname = Some("Bob".to_string());

  let contacts = vec![contact1, contact2];

  let mut messages: HashMap<PeerId, Vec<DisplayMessage>> = HashMap::new();
  messages.insert(
    peer_id1,
    vec![DisplayMessage {
      from: peer_id1,
      content: "Hello from Alice".to_string(),
      timestamp: SystemTime::now(),
      is_outgoing: false,
    }],
  );

  let known_peers = vec![(peer_id3, vec!["/ip4/10.0.0.1/udp/4001/quic-v1".to_string()])];

  persistence
    .save_app_state(&contacts, &messages, &known_peers)
    .await
    .unwrap();

  let (loaded_contacts, loaded_messages, loaded_peers) =
    persistence.load_app_state().await.unwrap();

  assert_eq!(loaded_contacts.len(), 2);
  assert_eq!(loaded_messages.len(), 1);
  assert_eq!(loaded_peers.len(), 1);

  let alice = loaded_contacts
    .iter()
    .find(|c| c.nickname == Some("Alice".to_string()))
    .unwrap();
  assert_eq!(alice.addresses.len(), 1);

  assert_eq!(loaded_peers[0].0, peer_id3);
  assert_eq!(loaded_peers[0].1.len(), 1);
}
