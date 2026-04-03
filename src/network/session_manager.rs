use libp2p::PeerId;
use x25519_dalek::PublicKey;

use std::collections::HashMap;

use crate::crypto::ratchet::RatchetSession;
use crate::crypto::session::Session;
use crate::error::Result;

pub enum PeerSessionState {
  Idle,
  AwaitingKeyExchange(Session),
  Active {
    session: Session,
    ratchet: Box<RatchetSession>,
  },
}

pub struct PeerSession {
  pub peer_id: PeerId,
  pub state: PeerSessionState,
  pub x25519_public: Option<PublicKey>,
}

impl PeerSession {
  pub fn new(peer_id: PeerId) -> Self {
    Self {
      peer_id,
      state: PeerSessionState::Idle,
      x25519_public: None,
    }
  }

  pub fn is_active(&self) -> bool {
    matches!(self.state, PeerSessionState::Active { .. })
  }
}

pub struct SessionManager {
  sessions: HashMap<PeerId, PeerSession>,
}

impl SessionManager {
  pub fn new() -> Self {
    Self {
      sessions: HashMap::new(),
    }
  }

  pub fn get_session(&self, peer_id: &PeerId) -> Option<&PeerSession> {
    self.sessions.get(peer_id)
  }

  pub fn get_session_mut(&mut self, peer_id: &PeerId) -> Option<&mut PeerSession> {
    self.sessions.get_mut(peer_id)
  }

  pub fn get_or_create_session(&mut self, peer_id: PeerId) -> &mut PeerSession {
    self
      .sessions
      .entry(peer_id)
      .or_insert_with(|| PeerSession::new(peer_id))
  }

  pub fn start_key_exchange(&mut self, peer_id: PeerId) -> Result<&Session> {
    let peer_session = self.get_or_create_session(peer_id);
    let session = Session::new();
    peer_session.state = PeerSessionState::AwaitingKeyExchange(session);

    if let PeerSessionState::AwaitingKeyExchange(ref session) = peer_session.state {
      Ok(session)
    } else {
      unreachable!()
    }
  }

  pub fn remove_session(&mut self, peer_id: &PeerId) -> Option<PeerSession> {
    self.sessions.remove(peer_id)
  }

  pub fn active_sessions(&self) -> impl Iterator<Item = &PeerId> {
    self
      .sessions
      .iter()
      .filter(|(_, s)| s.is_active())
      .map(|(id, _)| id)
  }

  pub fn has_active_session(&self, peer_id: &PeerId) -> bool {
    self
      .sessions
      .get(peer_id)
      .map(|s| s.is_active())
      .unwrap_or(false)
  }
}

impl Default for SessionManager {
  fn default() -> Self {
    Self::new()
  }
}
