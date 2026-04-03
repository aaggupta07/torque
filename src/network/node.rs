use std::collections::{HashMap, HashSet};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use futures_util::stream::StreamExt;
use libp2p::{Multiaddr, PeerId, Swarm};
use tokio::sync::mpsc;
use tokio::time;
use tracing::{debug, info, warn};
use x25519_dalek::PublicKey;

use crate::crypto::identity::Identity;
use crate::error::{NetworkError, Result};
use crate::network::{
  build_transport, parse_multiaddr, ChatBehaviour, PeerSessionState, SessionManager,
};
use crate::onion::OnionPacket;

use super::protocol::ChatRequest;

pub enum NodeEvent {
  MessageReceived {
    from: PeerId,
    message: Vec<u8>,
  },
  KeyExchangeCompleted {
    peer_id: PeerId,
  },
  PeerConnected {
    peer_id: PeerId,
  },
  PeerDisconnected {
    peer_id: PeerId,
  },
  PeerFound {
    peer_id: PeerId,
    addresses: Vec<String>,
  },
  PeerNotFound {
    peer_id: PeerId,
  },
  Error {
    message: String,
  },
  ConnectionFailed {
    peer_id: Option<PeerId>,
    error: String,
  },
  KeyExchangeFailed {
    peer_id: PeerId,
    error: String,
  },
  MessageSendFailed {
    peer_id: PeerId,
    error: String,
  },
  ExternalAddrDiscovered {
    address: String,
  },
  ExternalAddrExpired {
    address: String,
  },
  ListenAddrNew {
    address: String,
  },
}

pub struct Node {
  pub(crate) swarm: Swarm<ChatBehaviour>,
  pub(crate) identity: Identity,
  pub(crate) bootstrap_peers: HashSet<PeerId>,
  pub(crate) connected_peers: HashSet<PeerId>,
  pub(crate) peer_addresses: HashMap<PeerId, Vec<Multiaddr>>,
  pub(crate) pending_dial_addresses: HashMap<PeerId, Multiaddr>,
  pub(crate) pending_peer_lookups: HashMap<libp2p::kad::QueryId, PeerId>,
  pub(crate) peer_x25519_keys: HashMap<PeerId, PublicKey>,
  pub(crate) peer_ed25519_keys: HashMap<PeerId, VerifyingKey>,
  pub(crate) bootstrapped: bool,
  pub(crate) session_manager: SessionManager,
  pub(crate) onion_private_key: [u8; 32],
  pub(crate) event_tx: Option<mpsc::Sender<NodeEvent>>,
  pub(crate) circuit_sequences: HashMap<[u8; 16], u64>,
  pub(crate) pending_confirmations: HashMap<PeerId, [u8; 32]>,
  pub(crate) mdns_enabled: bool,
  pub(crate) server_mode_enabled: bool,
}

impl Node {
  pub async fn new(identity: Identity) -> Result<Self> {
    let local_peer_id = identity.peer_id();
    let local_key = identity.libp2p_keypair().clone();

    info!("Creating node with peer ID: {}", local_peer_id);

    let transport = build_transport(&local_key)
      .await
      .map_err(|e| NetworkError::Transport(e.to_string()))?;

    let behaviour = ChatBehaviour::new(local_peer_id, local_key.clone())
      .map_err(|e| NetworkError::SwarmInit(e.to_string()))?;

    let swarm = Swarm::new(
      transport,
      behaviour,
      local_peer_id,
      libp2p::swarm::Config::with_tokio_executor()
        .with_idle_connection_timeout(Duration::from_secs(60)),
    );

    let onion_private_key = {
      let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
      secret.to_bytes()
    };

    Ok(Node {
      swarm,
      identity,
      bootstrap_peers: HashSet::new(),
      connected_peers: HashSet::new(),
      peer_addresses: HashMap::new(),
      pending_dial_addresses: HashMap::new(),
      pending_peer_lookups: HashMap::new(),
      peer_x25519_keys: HashMap::new(),
      peer_ed25519_keys: HashMap::new(),
      bootstrapped: false,
      session_manager: SessionManager::new(),
      onion_private_key,
      event_tx: None,
      circuit_sequences: HashMap::new(),
      pending_confirmations: HashMap::new(),
      mdns_enabled: false,
      server_mode_enabled: false,
    })
  }

  pub fn set_event_tx(&mut self, event_tx: mpsc::Sender<NodeEvent>) {
    self.event_tx = Some(event_tx);
  }

  pub fn set_mdns_enabled(&mut self, enabled: bool) {
    self.mdns_enabled = enabled;
    info!("mDNS {}", if enabled { "enabled" } else { "disabled" });
  }

  pub fn peer_id(&self) -> PeerId {
    self.identity.peer_id()
  }

  pub fn identity(&self) -> &Identity {
    &self.identity
  }

  pub fn onion_public_key(&self) -> PublicKey {
    let secret = x25519_dalek::StaticSecret::from(self.onion_private_key);
    PublicKey::from(&secret)
  }

  pub fn listeners(&self) -> Vec<Multiaddr> {
    self.swarm.listeners().cloned().collect()
  }

  pub fn get_listening_port(&self) -> u16 {
    for addr in self.swarm.listeners() {
      for proto in addr.iter() {
        if let libp2p::multiaddr::Protocol::Udp(port) = proto {
          return port;
        }
      }
    }
    0
  }

  pub fn connected_peer_count(&self) -> usize {
    self.connected_peers.len()
  }

  pub fn connected_peers(&self) -> Vec<PeerId> {
    self.connected_peers.iter().cloned().collect()
  }

  pub fn is_connected(&self, peer_id: &PeerId) -> bool {
    self.connected_peers.contains(peer_id)
  }

  pub fn has_x25519_key(&self, peer_id: &PeerId) -> bool {
    self.peer_x25519_keys.contains_key(peer_id)
  }

  pub fn get_peer_x25519_key(&self, peer_id: &PeerId) -> Option<&PublicKey> {
    self.peer_x25519_keys.get(peer_id)
  }

  pub fn get_session_state(&self, peer_id: &PeerId) -> Option<&PeerSessionState> {
    self.session_manager.get_session(peer_id).map(|s| &s.state)
  }

  pub fn has_active_session(&self, peer_id: &PeerId) -> bool {
    self.session_manager.has_active_session(peer_id)
  }

  pub fn get_known_peers(&self) -> Vec<(PeerId, Vec<String>)> {
    self
      .peer_addresses
      .iter()
      .map(|(peer_id, addrs)| {
        let mut unique: Vec<String> = Vec::new();
        for addr in addrs {
          let s = addr.to_string();
          if !unique.contains(&s) {
            unique.push(s);
          }
        }
        (*peer_id, unique)
      })
      .collect()
  }

  pub async fn start_listening(&mut self) -> Result<()> {
    self.start_listening_on_port(0).await
  }

  pub async fn start_listening_on_port(&mut self, port: u16) -> Result<()> {
    let addr: Multiaddr = format!("/ip4/0.0.0.0/udp/{}/quic-v1", port)
      .parse()
      .unwrap();
    self
      .swarm
      .listen_on(addr.clone())
      .map_err(|e| NetworkError::Transport(format!("Failed to listen: {}", e)))?;
    info!("Listening on {}", addr);

    while let Some(event) = self.swarm.next().await {
      if let libp2p::swarm::SwarmEvent::NewListenAddr { .. } = &event {
        let _ = self.handle_event(event).await;
        break;
      }
      let _ = self.handle_event(event).await;
    }

    Ok(())
  }

  pub async fn add_bootstrap_peer(&mut self, addr_str: &str) -> Result<()> {
    let (addr, peer_id) = parse_multiaddr(addr_str)?;

    if let Some(peer_id) = peer_id {
      info!("Adding bootstrap peer: {} at {}", peer_id, addr);
      self
        .swarm
        .behaviour_mut()
        .add_address(&peer_id, addr.clone());
      self.bootstrap_peers.insert(peer_id);
      self.pending_dial_addresses.insert(peer_id, addr.clone());

      self
        .swarm
        .dial(addr.clone())
        .map_err(|e| NetworkError::DialFailed(format!("{}", e)))?;
    } else {
      warn!("Bootstrap address has no peer ID: {}", addr);
    }

    Ok(())
  }

  pub fn bootstrap_dht(&mut self) -> Result<()> {
    if self.bootstrap_peers.is_empty() {
      warn!("No bootstrap peers available for DHT bootstrap");
      return Ok(());
    }

    let connected_bootstrap_count = self
      .bootstrap_peers
      .iter()
      .filter(|p| self.connected_peers.contains(p))
      .count();

    if connected_bootstrap_count == 0 {
      warn!("Not connected to any bootstrap peers yet, deferring bootstrap");
      return Ok(());
    }

    let word = if connected_bootstrap_count == 1 {
      "peer"
    } else {
      "peers"
    };
    info!(
      "Bootstrapping Kademlia DHT with {} connected bootstrap {}",
      connected_bootstrap_count, word
    );

    self
      .swarm
      .behaviour_mut()
      .bootstrap()
      .map_err(|e| NetworkError::KademliaQueryFailed(format!("Bootstrap failed: {}", e)))?;

    self.bootstrapped = true;
    Ok(())
  }

  pub fn enable_server_mode(&mut self) {
    if !self.server_mode_enabled {
      self.swarm.behaviour_mut().set_server_mode();
      self.server_mode_enabled = true;
      info!("Kademlia DHT switched to server mode");
    }
  }

  pub async fn dial_peer(&mut self, addr: Multiaddr, peer_id: PeerId) -> Result<()> {
    self
      .swarm
      .behaviour_mut()
      .add_address(&peer_id, addr.clone());
    self
      .swarm
      .dial(addr)
      .map_err(|e| NetworkError::DialFailed(format!("{}", e)))?;
    Ok(())
  }

  pub fn initiate_key_exchange(&mut self, peer_id: PeerId) -> Result<()> {
    let session = self.session_manager.start_key_exchange(peer_id)?;

    let public_bytes: [u8; 32] = session
      .get_public_bytes()?
      .try_into()
      .map_err(|_| NetworkError::Transport("Invalid public key length".into()))?;

    let signature = session.sign_public(self.identity.signing_key())?;
    let signing_key = *self.identity.public_key().as_bytes();

    let request = ChatRequest::KeyExchange {
      public_key: public_bytes,
      signature: signature.to_vec(),
      signing_key,
    };

    self.swarm.behaviour_mut().send_request(&peer_id, request);
    info!("Initiated key exchange with peer: {}", peer_id);

    Ok(())
  }

  pub fn send_encrypted_message(&mut self, peer_id: &PeerId, message: &[u8]) -> Result<()> {
    let peer_session = self
      .session_manager
      .get_session_mut(peer_id)
      .ok_or_else(|| NetworkError::Transport("No session with peer".into()))?;

    match &mut peer_session.state {
      PeerSessionState::Active { ratchet, .. } => {
        let (counter, ciphertext) = ratchet.encrypt(message)?;

        let request = ChatRequest::DirectMessage {
          counter,
          ciphertext,
        };
        self.swarm.behaviour_mut().send_request(peer_id, request);

        Ok(())
      }
      _ => Err(NetworkError::Transport("Session not active".into()).into()),
    }
  }

  pub fn encrypt_message_for_peer(
    &mut self,
    peer_id: &PeerId,
    message: &[u8],
  ) -> Result<(u64, Vec<u8>)> {
    let peer_session = self
      .session_manager
      .get_session_mut(peer_id)
      .ok_or_else(|| NetworkError::Transport("No session with peer".into()))?;

    match &mut peer_session.state {
      PeerSessionState::Active { ratchet, .. } => {
        let (counter, ciphertext) = ratchet.encrypt(message)?;
        Ok((counter, ciphertext))
      }
      _ => Err(NetworkError::Transport("Session not active".into()).into()),
    }
  }

  pub fn send_onion_packet(&mut self, first_hop: &PeerId, packet: &OnionPacket) -> Result<()> {
    let sequence = self
      .circuit_sequences
      .entry(packet.circuit_id)
      .and_modify(|s| *s += 1)
      .or_insert(0);

    let request = ChatRequest::OnionPacket {
      circuit_id: packet.circuit_id,
      sequence: *sequence,
      ephemeral_public: packet.ephemeral_public,
      payload: packet.payload.clone(),
    };

    self.swarm.behaviour_mut().send_request(first_hop, request);
    info!(
      "Sent onion packet to first hop: {} (seq: {})",
      first_hop, sequence
    );

    Ok(())
  }

  pub fn onion_private_key(&self) -> &[u8; 32] {
    &self.onion_private_key
  }

  pub fn get_random_relay_peers(&self, count: usize, exclude: &PeerId) -> Vec<(PeerId, PublicKey)> {
    use rand::seq::SliceRandom;

    let available: Vec<_> = self
      .peer_x25519_keys
      .iter()
      .filter(|(id, _)| *id != exclude && self.connected_peers.contains(id))
      .map(|(id, pk)| (*id, *pk))
      .collect();

    let mut rng = rand::rngs::OsRng;
    available
      .choose_multiple(&mut rng, count.min(available.len()))
      .cloned()
      .collect()
  }

  pub fn available_relay_count(&self) -> usize {
    self
      .peer_x25519_keys
      .keys()
      .filter(|id| self.connected_peers.contains(id))
      .count()
  }

  pub async fn run(&mut self) -> Result<()> {
    self.start_listening().await?;

    let mut bootstrap_interval = time::interval(Duration::from_secs(300));

    info!("Node event loop started");

    loop {
      tokio::select! {
          event = self.swarm.next() => {
              if let Some(event) = event {
                  if let Err(e) = self.handle_event(event).await {
                      tracing::error!("Error handling event: {}", e);
                  }
              }
          }
          _ = bootstrap_interval.tick() => {
              if self.bootstrapped && !self.bootstrap_peers.is_empty() {
                  debug!("Periodic DHT re-bootstrap");
                  let _ = self.bootstrap_dht();

                  let peer_count = self.connected_peer_count();
                  let known_count = self.peer_addresses.len();
                  let connected = if peer_count == 1 { "peer" } else { "peers" };
                  let known = if known_count == 1 { "peer" } else { "peers" };
                  info!(
                      "DHT Status: {} connected {}, {} known {} total",
                      peer_count, connected, known_count, known
                  );
              }
          }
      }
    }
  }

  pub async fn poll_once(&mut self) -> Result<bool> {
    use futures_util::future::poll_fn;
    use std::task::Poll;

    let had_event = poll_fn(|cx| match self.swarm.poll_next_unpin(cx) {
      Poll::Ready(Some(event)) => Poll::Ready(Some(event)),
      Poll::Ready(None) => Poll::Ready(None),
      Poll::Pending => Poll::Ready(None),
    })
    .await;

    if let Some(event) = had_event {
      self.handle_event(event).await?;
      Ok(true)
    } else {
      Ok(false)
    }
  }

  pub fn add_known_peer(&mut self, peer_id: PeerId, addresses: Vec<String>) {
    let new_addrs: Vec<Multiaddr> = addresses.iter().filter_map(|a| a.parse().ok()).collect();

    if new_addrs.is_empty() {
      return;
    }

    self
      .peer_addresses
      .entry(peer_id)
      .and_modify(|existing| {
        for addr in &new_addrs {
          if !existing.contains(addr) {
            existing.push(addr.clone());
          }
        }
      })
      .or_insert(new_addrs);
  }

  pub fn remove_peer(&mut self, peer_id: &PeerId) {
    self.disconnect_peer(peer_id);
    self.peer_addresses.remove(peer_id);
    self.peer_x25519_keys.remove(peer_id);
    self.peer_ed25519_keys.remove(peer_id);
    self.session_manager.remove_session(peer_id);
    self.bootstrap_peers.remove(peer_id);
    info!("Removed peer: {}", peer_id);
  }

  pub fn remove_peer_address(&mut self, peer_id: &PeerId, address: &str) {
    if let Some(addrs) = self.peer_addresses.get_mut(peer_id) {
      addrs.retain(|a| a.to_string() != address);
      if addrs.is_empty() {
        self.disconnect_peer(peer_id);
        self.peer_addresses.remove(peer_id);
        self.peer_x25519_keys.remove(peer_id);
        self.peer_ed25519_keys.remove(peer_id);
        self.session_manager.remove_session(peer_id);
        self.bootstrap_peers.remove(peer_id);
        info!("Removed last address, disconnected peer {}", peer_id);
      }
    }
    info!("Removed address {} from peer {}", address, peer_id);
  }

  pub fn disconnect_peer(&mut self, peer_id: &PeerId) {
    if self.connected_peers.contains(peer_id) {
      let _ = self.swarm.disconnect_peer_id(*peer_id);
      self.connected_peers.remove(peer_id);
      info!("Disconnected peer: {}", peer_id);
    }
  }

  pub async fn find_peer(&mut self, peer_id: PeerId) {
    if let Some(addrs) = self.peer_addresses.get(&peer_id) {
      if !addrs.is_empty() {
        info!(
          "Peer {} already known with {} addresses, skipping DHT lookup",
          peer_id,
          addrs.len()
        );
        use super::address_utils::filter_routable_addresses;
        let routable_addrs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
        let filtered = filter_routable_addresses(&routable_addrs);
        if !filtered.is_empty() {
          self
            .send_event(NodeEvent::PeerFound {
              peer_id,
              addresses: filtered,
            })
            .await;
        } else {
          self.send_event(NodeEvent::PeerNotFound { peer_id }).await;
        }
        return;
      }
    }

    info!("Starting DHT lookup for peer: {}", peer_id);
    let query_id = self
      .swarm
      .behaviour_mut()
      .get_closest_peers(peer_id.to_bytes());
    self.pending_peer_lookups.insert(query_id, peer_id);
  }

  pub fn has_external_address(&self) -> bool {
    self.swarm.external_addresses().next().is_some()
  }
}
