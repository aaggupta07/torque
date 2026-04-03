use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use libp2p::{gossipsub, identify, kad, mdns, request_response, swarm::SwarmEvent, upnp, PeerId};
use sha2::Sha256;
use tracing::{debug, info, warn};
use x25519_dalek::PublicKey;

use crate::crypto::ratchet::RatchetSession;
use crate::crypto::session::Session;
use crate::error::{NetworkError, Result};
use crate::network::address_utils::filter_routable_addresses;
use crate::network::behaviour::ChatBehaviourEvent;
use crate::network::protocol::{ChatRequest, ChatResponse};
use crate::network::PeerSessionState;
use crate::onion::OnionPacket;

use super::node::{Node, NodeEvent};

impl Node {
  pub(crate) async fn handle_event(&mut self, event: SwarmEvent<ChatBehaviourEvent>) -> Result<()> {
    match event {
      SwarmEvent::NewListenAddr { address, .. } => {
        info!("Listening on: {}/p2p/{}", address, self.peer_id());
        self
          .send_event(NodeEvent::ListenAddrNew {
            address: address.to_string(),
          })
          .await;
      }

      SwarmEvent::ConnectionEstablished {
        peer_id,
        endpoint,
        num_established,
        ..
      } => {
        info!(
          "Connection established with peer: {} (address: {}, total: {})",
          peer_id,
          endpoint.get_remote_address(),
          num_established
        );
        self.connected_peers.insert(peer_id);

        if let Some(addr) = self.pending_dial_addresses.remove(&peer_id) {
          let addrs = self.peer_addresses.entry(peer_id).or_default();
          if !addrs.contains(&addr) {
            addrs.push(addr);
          }
        }

        self.send_event(NodeEvent::PeerConnected { peer_id }).await;
      }

      SwarmEvent::ConnectionClosed {
        peer_id,
        cause,
        num_established,
        ..
      } => {
        if num_established == 0 {
          info!(
            "Connection closed with peer: {} (cause: {:?})",
            peer_id, cause
          );
          self.connected_peers.remove(&peer_id);
          self.session_manager.remove_session(&peer_id);

          self
            .send_event(NodeEvent::PeerDisconnected { peer_id })
            .await;
        } else {
          debug!(
            "One connection closed with peer: {} (remaining: {})",
            peer_id, num_established
          );
        }
      }

      SwarmEvent::Behaviour(behaviour_event) => {
        self.handle_behaviour_event(behaviour_event).await?;
      }

      SwarmEvent::IncomingConnection {
        local_addr,
        send_back_addr,
        ..
      } => {
        debug!(
          "Incoming connection from {} to {}",
          send_back_addr, local_addr
        );
      }

      SwarmEvent::IncomingConnectionError {
        local_addr,
        send_back_addr,
        error,
        ..
      } => {
        warn!(
          "Incoming connection error from {} to {}: {}",
          send_back_addr, local_addr, error
        );
      }

      SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
        let error_msg = error.to_string();
        if let Some(peer_id) = peer_id {
          warn!("Outgoing connection error to {}: {}", peer_id, error_msg);
        } else {
          warn!("Outgoing connection error: {}", error_msg);
        }

        self
          .send_event(NodeEvent::ConnectionFailed {
            peer_id,
            error: error_msg,
          })
          .await;
      }

      SwarmEvent::Dialing { peer_id, .. } => {
        if let Some(peer_id) = peer_id {
          debug!("Dialing peer: {}", peer_id);
        }
      }

      SwarmEvent::ExternalAddrConfirmed { address } => {
        info!("External address confirmed: {}", address);
        if !self.server_mode_enabled {
          self.enable_server_mode();
        }
        self
          .send_event(NodeEvent::ExternalAddrDiscovered {
            address: address.to_string(),
          })
          .await;
      }

      SwarmEvent::ExternalAddrExpired { address } => {
        info!("External address expired: {}", address);
        self
          .send_event(NodeEvent::ExternalAddrExpired {
            address: address.to_string(),
          })
          .await;
      }

      _ => {
        debug!("Unhandled swarm event");
      }
    }

    Ok(())
  }

  async fn handle_behaviour_event(&mut self, event: ChatBehaviourEvent) -> Result<()> {
    match event {
      ChatBehaviourEvent::Kademlia(e) => self.handle_kademlia_event(e).await,
      ChatBehaviourEvent::Identify(e) => self.handle_identify_event(e).await,
      ChatBehaviourEvent::Gossipsub(e) => self.handle_gossipsub_event(e).await,
      ChatBehaviourEvent::RequestResponse(e) => self.handle_request_response_event(e).await,
      ChatBehaviourEvent::Upnp(e) => self.handle_upnp_event(e).await,
      ChatBehaviourEvent::Mdns(e) => self.handle_mdns_event(e).await,
    }
  }

  async fn handle_request_response_event(
    &mut self,
    event: request_response::Event<ChatRequest, ChatResponse>,
  ) -> Result<()> {
    match event {
      request_response::Event::Message { peer, message } => match message {
        request_response::Message::Request {
          request, channel, ..
        } => {
          self.handle_incoming_request(peer, request, channel).await?;
        }
        request_response::Message::Response { response, .. } => {
          self.handle_incoming_response(peer, response).await?;
        }
      },
      request_response::Event::OutboundFailure { peer, error, .. } => {
        let error_msg = format!("{:?}", error);
        warn!("Outbound request to {} failed: {}", peer, error_msg);

        self
          .send_event(NodeEvent::MessageSendFailed {
            peer_id: peer,
            error: error_msg,
          })
          .await;
      }
      request_response::Event::InboundFailure { peer, error, .. } => {
        let error_msg = format!("{:?}", error);
        warn!("Inbound request from {} failed: {}", peer, error_msg);

        self
          .send_event(NodeEvent::Error {
            message: format!("Request from {} failed: {}", peer, error_msg),
          })
          .await;
      }
      request_response::Event::ResponseSent { peer, .. } => {
        debug!("Response sent to {}", peer);
      }
    }

    Ok(())
  }

  async fn handle_incoming_request(
    &mut self,
    peer: PeerId,
    request: ChatRequest,
    channel: request_response::ResponseChannel<ChatResponse>,
  ) -> Result<()> {
    match request {
      ChatRequest::KeyExchange {
        public_key,
        signature,
        signing_key,
      } => {
        self
          .handle_key_exchange_request(peer, public_key, signature, signing_key, channel)
          .await?;
      }

      ChatRequest::KeyExchangeResponse { .. } => {
        warn!(
          "Received unexpected KeyExchangeResponse request from {}",
          peer
        );
        let _ = self.swarm.behaviour_mut().send_response(
          channel,
          ChatResponse::Error("Use ChatResponse for key exchange responses".into()),
        );
      }

      ChatRequest::DirectMessage {
        counter,
        ciphertext,
      } => {
        self
          .handle_direct_message(peer, counter, ciphertext, channel)
          .await?;
      }

      ChatRequest::KeyConfirmation { confirmation } => {
        self
          .handle_key_confirmation(peer, confirmation, channel)
          .await?;
      }

      ChatRequest::OnionPacket {
        circuit_id,
        sequence,
        ephemeral_public,
        payload,
      } => {
        self
          .handle_onion_packet(
            peer,
            circuit_id,
            sequence,
            ephemeral_public,
            payload,
            channel,
          )
          .await?;
      }
    }

    Ok(())
  }

  async fn handle_key_exchange_request(
    &mut self,
    peer: PeerId,
    public_key: [u8; 32],
    signature: Vec<u8>,
    signing_key: [u8; 32],
    channel: request_response::ResponseChannel<ChatResponse>,
  ) -> Result<()> {
    info!("Received key exchange request from {}", peer);

    let peer_verifying_key = VerifyingKey::from_bytes(&signing_key)
      .map_err(|_| NetworkError::Transport("Invalid Ed25519 public key".into()))?;

    let sig_bytes: [u8; 64] = signature
      .as_slice()
      .try_into()
      .map_err(|_| NetworkError::Transport("Invalid signature length".into()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    peer_verifying_key
      .verify(&public_key, &sig)
      .map_err(|_| NetworkError::Transport("Signature verification failed".into()))?;

    info!("Signature verified for key exchange from {}", peer);

    let peer_x25519_public = PublicKey::from(public_key);

    let mut session = Session::new();
    let my_public: [u8; 32] = session
      .get_public_bytes()?
      .try_into()
      .map_err(|_| NetworkError::Transport("Invalid key length".into()))?;
    let my_signature = session.sign_public(self.identity.signing_key())?;
    let my_signing_key = *self.identity.public_key().as_bytes();

    let shared_secret = session.compute_shared_secret(&peer_x25519_public)?;

    let confirmation = Self::compute_key_confirmation(&shared_secret, &my_public, &public_key);

    self.peer_x25519_keys.insert(peer, peer_x25519_public);
    self.peer_ed25519_keys.insert(peer, peer_verifying_key);

    let response = ChatResponse::KeyExchangeAccepted {
      public_key: my_public,
      signature: my_signature.to_vec(),
      signing_key: my_signing_key,
    };

    if self
      .swarm
      .behaviour_mut()
      .send_response(channel, response)
      .is_err()
    {
      warn!("Failed to send key exchange response");
      return Ok(());
    }

    self.pending_confirmations.insert(peer, confirmation);

    let ratchet = Box::new(RatchetSession::new(&shared_secret, false)?);

    let peer_session = self.session_manager.get_or_create_session(peer);
    peer_session.state = PeerSessionState::Active {
      session: Session::new(),
      ratchet,
    };
    peer_session.x25519_public = Some(peer_x25519_public);

    let request = ChatRequest::KeyConfirmation { confirmation };
    self.swarm.behaviour_mut().send_request(&peer, request);

    info!(
      "Key exchange completed with {} (as responder), sent confirmation",
      peer
    );

    Ok(())
  }

  fn compute_key_confirmation(
    shared_secret: &[u8; 32],
    my_public: &[u8; 32],
    peer_public: &[u8; 32],
  ) -> [u8; 32] {
    let kdf = Hkdf::<Sha256>::new(None, shared_secret);

    let (first, second) = if my_public < peer_public {
      (my_public, peer_public)
    } else {
      (peer_public, my_public)
    };

    let mut info = Vec::with_capacity(64 + 16);
    info.extend_from_slice(b"key-confirmation");
    info.extend_from_slice(first);
    info.extend_from_slice(second);

    let mut confirmation = [0u8; 32];
    kdf
      .expand(&info, &mut confirmation)
      .expect("HKDF expand failed");
    confirmation
  }

  async fn handle_key_confirmation(
    &mut self,
    peer: PeerId,
    confirmation: [u8; 32],
    channel: request_response::ResponseChannel<ChatResponse>,
  ) -> Result<()> {
    debug!("Received key confirmation from {}", peer);

    if let Some(expected) = self.pending_confirmations.remove(&peer) {
      if confirmation == expected {
        info!("Key confirmation verified for {}", peer);
        self
          .send_event(NodeEvent::KeyExchangeCompleted { peer_id: peer })
          .await;
      } else {
        warn!(
          "Key confirmation mismatch for {} - possible MITM attack!",
          peer
        );
        self.session_manager.remove_session(&peer);
        self
          .send_event(NodeEvent::KeyExchangeFailed {
            peer_id: peer,
            error: "Key confirmation failed".into(),
          })
          .await;
      }
    } else {
      debug!("Received unexpected key confirmation from {}", peer);
    }

    let _ = self
      .swarm
      .behaviour_mut()
      .send_response(channel, ChatResponse::Ack);

    Ok(())
  }

  async fn handle_direct_message(
    &mut self,
    peer: PeerId,
    counter: u64,
    ciphertext: Vec<u8>,
    channel: request_response::ResponseChannel<ChatResponse>,
  ) -> Result<()> {
    debug!(
      "Received encrypted message from {} (counter: {})",
      peer, counter
    );

    let peer_session = self.session_manager.get_session_mut(&peer);

    if let Some(ps) = peer_session {
      if let PeerSessionState::Active { ratchet, .. } = &mut ps.state {
        match ratchet.decrypt(counter, &ciphertext) {
          Ok(plaintext) => {
            self
              .send_event(NodeEvent::MessageReceived {
                from: peer,
                message: plaintext,
              })
              .await;
          }
          Err(e) => {
            warn!("Failed to decrypt message from {}: {}", peer, e);
          }
        }
      }
    }

    if self
      .swarm
      .behaviour_mut()
      .send_response(channel, ChatResponse::Ack)
      .is_err()
    {
      warn!("Failed to send ack");
    }

    Ok(())
  }

  async fn handle_onion_packet(
    &mut self,
    peer: PeerId,
    circuit_id: [u8; 16],
    sequence: u64,
    ephemeral_public: [u8; 32],
    payload: Vec<u8>,
    channel: request_response::ResponseChannel<ChatResponse>,
  ) -> Result<()> {
    debug!(
      "Received onion packet (circuit: {:?}, seq: {})",
      &circuit_id[..4],
      sequence
    );

    let last_seq = self
      .circuit_sequences
      .get(&circuit_id)
      .copied()
      .unwrap_or(0);
    if sequence <= last_seq && last_seq > 0 {
      warn!(
        "Replay detected on circuit {:?}: seq {} <= last {}",
        &circuit_id[..4],
        sequence,
        last_seq
      );
      let _ = self
        .swarm
        .behaviour_mut()
        .send_response(channel, ChatResponse::Error("Replay detected".into()));
      return Ok(());
    }
    self.circuit_sequences.insert(circuit_id, sequence);

    let packet = OnionPacket {
      circuit_id,
      sequence,
      ephemeral_public,
      payload,
    };

    match packet.peel_layer(&self.onion_private_key) {
      Ok((next_hop, next_ephemeral, inner_payload)) => {
        if let Some(next_peer) = next_hop {
          if let Some(next_eph) = next_ephemeral {
            let forward_request = ChatRequest::OnionPacket {
              circuit_id,
              sequence,
              ephemeral_public: next_eph,
              payload: inner_payload,
            };
            self
              .swarm
              .behaviour_mut()
              .send_request(&next_peer, forward_request);
            info!("Forwarded onion packet to {}", next_peer);
          }
        } else {
          info!("Received onion packet destined for us");
          self.process_final_onion_payload(peer, inner_payload).await;
        }
      }
      Err(e) => {
        warn!("Failed to peel onion layer: {}", e);
      }
    }

    if self
      .swarm
      .behaviour_mut()
      .send_response(channel, ChatResponse::Ack)
      .is_err()
    {
      warn!("Failed to send ack");
    }

    Ok(())
  }

  async fn process_final_onion_payload(&mut self, _peer: PeerId, inner_payload: Vec<u8>) {
    if inner_payload.len() < 4 {
      warn!("Onion payload missing sender information");
      return;
    }

    let sender_len = u32::from_be_bytes(inner_payload[0..4].try_into().unwrap_or([0; 4])) as usize;

    if inner_payload.len() < 4 + sender_len {
      warn!("Onion payload too short");
      return;
    }

    let sender_bytes = &inner_payload[4..4 + sender_len];
    let actual_sender = match PeerId::from_bytes(sender_bytes) {
      Ok(id) => id,
      Err(_) => {
        warn!("Invalid sender peer ID in onion payload");
        return;
      }
    };

    let message = inner_payload[4 + sender_len..].to_vec();

    self
      .send_event(NodeEvent::MessageReceived {
        from: actual_sender,
        message,
      })
      .await;
  }

  async fn handle_incoming_response(&mut self, peer: PeerId, response: ChatResponse) -> Result<()> {
    match response {
      ChatResponse::KeyExchangeAccepted {
        public_key,
        signature,
        signing_key,
      } => {
        self
          .handle_key_exchange_response(peer, public_key, signature, signing_key)
          .await?;
      }

      ChatResponse::Ack => {
        debug!("Received ack from {}", peer);
      }

      ChatResponse::Error(msg) => {
        warn!("Received error from {}: {}", peer, msg);
      }
    }

    Ok(())
  }

  async fn handle_key_exchange_response(
    &mut self,
    peer: PeerId,
    public_key: [u8; 32],
    signature: Vec<u8>,
    signing_key: [u8; 32],
  ) -> Result<()> {
    info!("Key exchange accepted by {}", peer);

    let peer_verifying_key = VerifyingKey::from_bytes(&signing_key)
      .map_err(|_| NetworkError::Transport("Invalid Ed25519 public key".into()))?;

    let sig_bytes: [u8; 64] = signature
      .as_slice()
      .try_into()
      .map_err(|_| NetworkError::Transport("Invalid signature length".into()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    peer_verifying_key
      .verify(&public_key, &sig)
      .map_err(|_| NetworkError::Transport("Signature verification failed".into()))?;

    info!("Signature verified for key exchange response from {}", peer);

    let peer_x25519_public = PublicKey::from(public_key);

    self.peer_x25519_keys.insert(peer, peer_x25519_public);
    self.peer_ed25519_keys.insert(peer, peer_verifying_key);

    if let Some(peer_session) = self.session_manager.get_session_mut(&peer) {
      if let PeerSessionState::AwaitingKeyExchange(ref mut session) = peer_session.state {
        let my_public: [u8; 32] = session
          .get_public_bytes()?
          .try_into()
          .map_err(|_| NetworkError::Transport("Invalid key length".into()))?;

        let shared_secret = session.compute_shared_secret(&peer_x25519_public)?;

        let confirmation = Self::compute_key_confirmation(&shared_secret, &my_public, &public_key);

        let ratchet = Box::new(RatchetSession::new(&shared_secret, true)?);

        peer_session.state = PeerSessionState::Active {
          session: Session::new(),
          ratchet,
        };
        peer_session.x25519_public = Some(peer_x25519_public);

        self.pending_confirmations.insert(peer, confirmation);

        let request = ChatRequest::KeyConfirmation { confirmation };
        self.swarm.behaviour_mut().send_request(&peer, request);

        info!(
          "Session with {} is now active (as initiator), sent confirmation",
          peer
        );
      }
    }

    Ok(())
  }

  async fn handle_kademlia_event(&mut self, event: kad::Event) -> Result<()> {
    match event {
      kad::Event::RoutingUpdated {
        peer,
        addresses,
        old_peer,
        ..
      } => {
        info!("DHT routing table updated: peer {} added", peer);
        let all_addrs: Vec<String> = addresses.iter().map(|a| a.to_string()).collect();
        let addr_word = if all_addrs.len() == 1 {
          "address"
        } else {
          "addresses"
        };
        info!("  {} total: {}", all_addrs.len(), addr_word);
        for addr in &all_addrs {
          debug!("    {}", addr);
        }
        if let Some(old_peer) = old_peer {
          debug!("  Replaced old peer: {}", old_peer);
        }

        let routable_addrs = filter_routable_addresses(&all_addrs);

        if !routable_addrs.is_empty() {
          let existing = self.peer_addresses.get(&peer);
          let has_new_addrs = if let Some(existing_addrs) = existing {
            routable_addrs.iter().any(|addr| {
              !existing_addrs
                .iter()
                .any(|existing| existing.to_string() == *addr)
            })
          } else {
            true
          };

          if has_new_addrs {
            let word = if routable_addrs.len() == 1 {
              "address"
            } else {
              "addresses"
            };
            info!(
              "  Filtered to {} globally routable {} (new for this peer)",
              routable_addrs.len(),
              word
            );
            self
              .send_event(NodeEvent::PeerFound {
                peer_id: peer,
                addresses: routable_addrs,
              })
              .await;
          } else {
            debug!(
              "  Peer {} already has these addresses, skipping PeerFound event",
              peer
            );
          }
        } else {
          debug!("  No globally routable addresses found for peer {}", peer);
        }
      }

      kad::Event::OutboundQueryProgressed {
        id, result, step, ..
      } => match result {
        kad::QueryResult::Bootstrap(Ok(kad::BootstrapOk {
          peer,
          num_remaining,
        })) => {
          info!(
            "DHT bootstrap successful with peer: {} ({} remaining)",
            peer, num_remaining
          );
          if num_remaining == 0 {
            info!("DHT bootstrap complete - routing table populated");
          }
        }
        kad::QueryResult::Bootstrap(Err(e)) => {
          warn!("Bootstrap error: {:?}", e);
        }
        kad::QueryResult::GetClosestPeers(Ok(kad::GetClosestPeersOk { key: _, peers })) => {
          if let Some(target_peer) = self.pending_peer_lookups.get(&id).copied() {
            let found_info = peers.iter().find(|info| info.peer_id == target_peer);

            if found_info.is_some() || step.last {
              self.pending_peer_lookups.remove(&id);

              if let Some(info) = found_info {
                let all_addrs: Vec<String> = info.addrs.iter().map(|a| a.to_string()).collect();
                let routable_addrs = filter_routable_addresses(&all_addrs);

                if !routable_addrs.is_empty() {
                  let word = if routable_addrs.len() == 1 {
                    "address"
                  } else {
                    "addresses"
                  };
                  info!(
                    "DHT lookup found peer {} with {} routable {}",
                    target_peer,
                    routable_addrs.len(),
                    word
                  );
                  self
                    .send_event(NodeEvent::PeerFound {
                      peer_id: target_peer,
                      addresses: routable_addrs,
                    })
                    .await;
                } else {
                  info!(
                    "DHT lookup found peer {} but no routable addresses",
                    target_peer
                  );
                  if let Some(addrs) = self.peer_addresses.get(&target_peer) {
                    if !addrs.is_empty() {
                      info!(
                        "Peer {} is in routing table with {} addresses, not reporting as not found",
                        target_peer,
                        addrs.len()
                      );
                    } else {
                      self
                        .send_event(NodeEvent::PeerNotFound {
                          peer_id: target_peer,
                        })
                        .await;
                    }
                  } else {
                    self
                      .send_event(NodeEvent::PeerNotFound {
                        peer_id: target_peer,
                      })
                      .await;
                  }
                }
              } else if let Some(addrs) = self.peer_addresses.get(&target_peer) {
                if !addrs.is_empty() {
                  let word = if addrs.len() == 1 {
                    "address"
                  } else {
                    "addresses"
                  };
                  info!(
                    "DHT lookup for {} completed with no results, but peer is in routing table with {} {}",
                    target_peer, addrs.len(), word
                  );
                  let routable_addrs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
                  let filtered = filter_routable_addresses(&routable_addrs);
                  if !filtered.is_empty() {
                    self
                      .send_event(NodeEvent::PeerFound {
                        peer_id: target_peer,
                        addresses: filtered,
                      })
                      .await;
                  } else {
                    self
                      .send_event(NodeEvent::PeerNotFound {
                        peer_id: target_peer,
                      })
                      .await;
                  }
                } else {
                  info!("DHT lookup for {} completed with no results", target_peer);
                  self
                    .send_event(NodeEvent::PeerNotFound {
                      peer_id: target_peer,
                    })
                    .await;
                }
              } else {
                info!("DHT lookup for {} completed with no results", target_peer);
                self
                  .send_event(NodeEvent::PeerNotFound {
                    peer_id: target_peer,
                  })
                  .await;
              }
            }
          } else {
            debug!("Found {} closest peers", peers.len());
          }
        }
        kad::QueryResult::GetClosestPeers(Err(e)) => {
          if let Some(target_peer) = self.pending_peer_lookups.remove(&id) {
            warn!("DHT lookup for {} failed: {:?}", target_peer, e);
            if let Some(addrs) = self.peer_addresses.get(&target_peer) {
              if !addrs.is_empty() {
                let word = if addrs.len() == 1 {
                  "address"
                } else {
                  "addresses"
                };
                info!(
                  "DHT lookup failed but peer {} is in routing table with {} {}",
                  target_peer,
                  addrs.len(),
                  word
                );
                let routable_addrs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
                let filtered = filter_routable_addresses(&routable_addrs);
                if !filtered.is_empty() {
                  self
                    .send_event(NodeEvent::PeerFound {
                      peer_id: target_peer,
                      addresses: filtered,
                    })
                    .await;
                } else {
                  self
                    .send_event(NodeEvent::PeerNotFound {
                      peer_id: target_peer,
                    })
                    .await;
                }
              } else {
                self
                  .send_event(NodeEvent::PeerNotFound {
                    peer_id: target_peer,
                  })
                  .await;
              }
            } else {
              self
                .send_event(NodeEvent::PeerNotFound {
                  peer_id: target_peer,
                })
                .await;
            }
          } else {
            warn!("Get closest peers error: {:?}", e);
          }
        }
        _ => {
          debug!("Other Kademlia query result");
        }
      },

      kad::Event::InboundRequest { request } => {
        debug!("Received inbound Kademlia request: {:?}", request);
      }

      _ => {
        debug!("Other Kademlia event");
      }
    }

    Ok(())
  }

  async fn handle_identify_event(&mut self, event: identify::Event) -> Result<()> {
    match event {
      identify::Event::Received {
        peer_id,
        info,
        connection_id: _,
      } => {
        info!(
          "Received identify from peer: {} (protocol: {}, agent: {})",
          peer_id, info.protocol_version, info.agent_version
        );
        info!("  Peer has {} listen addresses", info.listen_addrs.len());

        for addr in &info.listen_addrs {
          debug!("  Adding listen address to DHT: {}", addr);
          self
            .swarm
            .behaviour_mut()
            .add_address(&peer_id, addr.clone());
        }

        if self.bootstrap_peers.contains(&peer_id) && !self.bootstrapped {
          let word = if info.listen_addrs.len() == 1 {
            "address"
          } else {
            "addresses"
          };
          info!(
            "Bootstrap peer {} identified with {} {}, initiating DHT bootstrap",
            peer_id,
            info.listen_addrs.len(),
            word
          );
          let _ = self.bootstrap_dht();
        } else if !self.bootstrapped && self.connected_peer_count() > 0 {
          info!("Peer {} identified, attempting DHT bootstrap", peer_id);
          let _ = self.bootstrap_dht();
        }
      }

      identify::Event::Sent {
        peer_id,
        connection_id: _,
      } => {
        debug!("Sent identify to peer: {}", peer_id);
      }

      identify::Event::Pushed {
        peer_id,
        connection_id: _,
        ..
      } => {
        debug!("Pushed identify update to peer: {}", peer_id);
      }

      identify::Event::Error {
        peer_id,
        error,
        connection_id: _,
      } => {
        warn!("Identify error with peer {}: {}", peer_id, error);
      }
    }

    Ok(())
  }

  async fn handle_gossipsub_event(&mut self, event: gossipsub::Event) -> Result<()> {
    match event {
      gossipsub::Event::Message {
        propagation_source,
        message_id,
        message,
      } => {
        debug!(
          "Received gossipsub message from {}: {} bytes (id: {:?})",
          propagation_source,
          message.data.len(),
          message_id
        );
      }

      gossipsub::Event::Subscribed { peer_id, topic } => {
        debug!("Peer {} subscribed to topic: {}", peer_id, topic);
      }

      gossipsub::Event::Unsubscribed { peer_id, topic } => {
        debug!("Peer {} unsubscribed from topic: {}", peer_id, topic);
      }

      gossipsub::Event::GossipsubNotSupported { peer_id } => {
        debug!("Peer {} does not support gossipsub", peer_id);
      }
    }

    Ok(())
  }

  async fn handle_upnp_event(&mut self, event: upnp::Event) -> Result<()> {
    match event {
      upnp::Event::NewExternalAddr(addr) => {
        info!("UPnP: New external address mapped: {}", addr);
        self
          .send_event(NodeEvent::ExternalAddrDiscovered {
            address: addr.to_string(),
          })
          .await;
      }
      upnp::Event::ExpiredExternalAddr(addr) => {
        warn!("UPnP: External address mapping expired: {}", addr);
        self
          .send_event(NodeEvent::ExternalAddrExpired {
            address: addr.to_string(),
          })
          .await;
      }
      upnp::Event::GatewayNotFound => {
        debug!("UPnP: Gateway not found");
      }
      upnp::Event::NonRoutableGateway => {
        debug!("UPnP: Gateway is not routable");
      }
    }

    Ok(())
  }

  async fn handle_mdns_event(&mut self, event: mdns::Event) -> Result<()> {
    if !self.mdns_enabled {
      return Ok(());
    }

    match event {
      mdns::Event::Discovered(peers) => {
        for (peer_id, addr) in peers {
          if peer_id == self.peer_id() {
            continue;
          }
          info!("mDNS: Discovered peer {} at {}", peer_id, addr);
          self
            .swarm
            .behaviour_mut()
            .add_address(&peer_id, addr.clone());
          let addrs = self.peer_addresses.entry(peer_id).or_default();
          if !addrs.contains(&addr) {
            addrs.push(addr.clone());
          }
          let addr_str = addr.to_string();
          self
            .send_event(NodeEvent::PeerFound {
              peer_id,
              addresses: vec![addr_str],
            })
            .await;
        }
      }
      mdns::Event::Expired(peers) => {
        for (peer_id, addr) in peers {
          debug!("mDNS: Peer {} at {} expired", peer_id, addr);
        }
      }
    }

    Ok(())
  }

  pub(crate) async fn send_event(&self, event: NodeEvent) {
    if let Some(ref tx) = self.event_tx {
      if tx.send(event).await.is_err() {
        warn!("Failed to send event - channel closed");
      }
    }
  }
}
