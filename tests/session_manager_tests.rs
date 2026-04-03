use libp2p::PeerId;
use torque::network::{PeerSession, PeerSessionState, SessionManager};

#[test]
fn test_session_manager_new_empty() {
  let manager = SessionManager::new();
  let random_peer = PeerId::random();
  assert!(manager.get_session(&random_peer).is_none());
}

#[test]
fn test_get_or_create_session_creates_new() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  let session = manager.get_or_create_session(peer_id);
  assert_eq!(session.peer_id, peer_id);
  assert!(matches!(session.state, PeerSessionState::Idle));
  assert!(session.x25519_public.is_none());
}

#[test]
fn test_get_or_create_session_returns_existing() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  manager.get_or_create_session(peer_id);
  let session = manager.get_or_create_session(peer_id);

  assert_eq!(session.peer_id, peer_id);
}

#[test]
fn test_get_session_returns_created() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  manager.get_or_create_session(peer_id);

  let session = manager.get_session(&peer_id);
  assert!(session.is_some());
  assert_eq!(session.unwrap().peer_id, peer_id);
}

#[test]
fn test_get_session_mut() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  manager.get_or_create_session(peer_id);

  let session = manager.get_session_mut(&peer_id);
  assert!(session.is_some());
}

#[test]
fn test_remove_session() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  manager.get_or_create_session(peer_id);
  assert!(manager.get_session(&peer_id).is_some());

  let removed = manager.remove_session(&peer_id);
  assert!(removed.is_some());
  assert_eq!(removed.unwrap().peer_id, peer_id);

  assert!(manager.get_session(&peer_id).is_none());
}

#[test]
fn test_remove_nonexistent_session() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  let removed = manager.remove_session(&peer_id);
  assert!(removed.is_none());
}

#[test]
fn test_start_key_exchange() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  let result = manager.start_key_exchange(peer_id);
  assert!(result.is_ok());

  let session = manager.get_session(&peer_id).unwrap();
  assert!(matches!(
    session.state,
    PeerSessionState::AwaitingKeyExchange(_)
  ));
}

#[test]
fn test_has_active_session_false_for_idle() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  manager.get_or_create_session(peer_id);

  assert!(!manager.has_active_session(&peer_id));
}

#[test]
fn test_has_active_session_false_for_awaiting() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  manager.start_key_exchange(peer_id).unwrap();

  assert!(!manager.has_active_session(&peer_id));
}

#[test]
fn test_has_active_session_false_for_nonexistent() {
  let manager = SessionManager::new();
  let peer_id = PeerId::random();

  assert!(!manager.has_active_session(&peer_id));
}

#[test]
fn test_peer_session_new() {
  let peer_id = PeerId::random();
  let session = PeerSession::new(peer_id);

  assert_eq!(session.peer_id, peer_id);
  assert!(matches!(session.state, PeerSessionState::Idle));
  assert!(session.x25519_public.is_none());
}

#[test]
fn test_peer_session_is_active_idle() {
  let peer_id = PeerId::random();
  let session = PeerSession::new(peer_id);

  assert!(!session.is_active());
}

#[test]
fn test_multiple_sessions() {
  let mut manager = SessionManager::new();
  let peer1 = PeerId::random();
  let peer2 = PeerId::random();
  let peer3 = PeerId::random();

  manager.get_or_create_session(peer1);
  manager.get_or_create_session(peer2);
  manager.get_or_create_session(peer3);

  assert!(manager.get_session(&peer1).is_some());
  assert!(manager.get_session(&peer2).is_some());
  assert!(manager.get_session(&peer3).is_some());
}

#[test]
fn test_start_key_exchange_overwrites_idle() {
  let mut manager = SessionManager::new();
  let peer_id = PeerId::random();

  manager.get_or_create_session(peer_id);
  assert!(matches!(
    manager.get_session(&peer_id).unwrap().state,
    PeerSessionState::Idle
  ));

  manager.start_key_exchange(peer_id).unwrap();
  assert!(matches!(
    manager.get_session(&peer_id).unwrap().state,
    PeerSessionState::AwaitingKeyExchange(_)
  ));
}
