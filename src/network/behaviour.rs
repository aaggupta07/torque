use libp2p::{gossipsub, identify, kad, mdns, request_response, swarm::NetworkBehaviour, upnp};

use std::time::Duration;

use super::protocol::{create_request_response, ChatRequest, ChatResponse};

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "ChatBehaviourEvent")]
pub struct ChatBehaviour {
  pub kademlia: kad::Behaviour<kad::store::MemoryStore>,
  pub identify: identify::Behaviour,
  pub gossipsub: gossipsub::Behaviour,
  pub request_response: request_response::cbor::Behaviour<ChatRequest, ChatResponse>,
  pub upnp: upnp::tokio::Behaviour,
  pub mdns: mdns::tokio::Behaviour,
}

impl ChatBehaviour {
  pub fn new(
    local_peer_id: libp2p::PeerId,
    local_key: libp2p::identity::Keypair,
  ) -> Result<Self, Box<dyn std::error::Error>> {
    let store = kad::store::MemoryStore::new(local_peer_id);

    let protocol_name = libp2p::StreamProtocol::new("/torque/kad/1.0.0");
    let mut kad_config = kad::Config::new(protocol_name);
    kad_config.set_query_timeout(Duration::from_secs(60));
    kad_config.set_replication_factor(std::num::NonZeroUsize::new(20).unwrap());
    kad_config.set_parallelism(std::num::NonZeroUsize::new(10).unwrap());

    let mut kademlia = kad::Behaviour::with_config(local_peer_id, store, kad_config);

    kademlia.set_mode(Some(kad::Mode::Client));

    let identify_config = identify::Config::new("/chat/id/1.0.0".to_string(), local_key.public())
      .with_agent_version(format!("torque/{}", env!("CARGO_PKG_VERSION")))
      .with_interval(Duration::from_secs(60));

    let identify = identify::Behaviour::new(identify_config);

    let gossipsub_config = gossipsub::ConfigBuilder::default()
      .heartbeat_interval(Duration::from_secs(10))
      .validation_mode(gossipsub::ValidationMode::Strict)
      .message_id_fn(|message: &gossipsub::Message| {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        message.data.hash(&mut hasher);
        gossipsub::MessageId::from(hasher.finish().to_string())
      })
      .build()
      .map_err(|e| format!("Failed to build gossipsub config: {}", e))?;

    let gossipsub = gossipsub::Behaviour::new(
      gossipsub::MessageAuthenticity::Signed(local_key),
      gossipsub_config,
    )
    .map_err(|e| format!("Failed to create gossipsub behaviour: {}", e))?;

    let request_response = create_request_response();

    let upnp = upnp::tokio::Behaviour::default();

    let mdns = mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)?;

    Ok(ChatBehaviour {
      kademlia,
      identify,
      gossipsub,
      request_response,
      upnp,
      mdns,
    })
  }

  pub fn add_address(&mut self, peer_id: &libp2p::PeerId, addr: libp2p::Multiaddr) {
    self.kademlia.add_address(peer_id, addr);
  }

  pub fn bootstrap(&mut self) -> Result<kad::QueryId, kad::NoKnownPeers> {
    self.kademlia.bootstrap()
  }

  pub fn set_server_mode(&mut self) {
    self.kademlia.set_mode(Some(kad::Mode::Server));
  }

  pub fn get_closest_peers(&mut self, key: Vec<u8>) -> kad::QueryId {
    self.kademlia.get_closest_peers(key)
  }

  pub fn send_request(
    &mut self,
    peer_id: &libp2p::PeerId,
    request: ChatRequest,
  ) -> request_response::OutboundRequestId {
    self.request_response.send_request(peer_id, request)
  }

  pub fn send_response(
    &mut self,
    channel: request_response::ResponseChannel<ChatResponse>,
    response: ChatResponse,
  ) -> Result<(), ChatResponse> {
    self.request_response.send_response(channel, response)
  }
}

#[derive(Debug)]
pub enum ChatBehaviourEvent {
  Kademlia(kad::Event),
  Identify(identify::Event),
  Gossipsub(gossipsub::Event),
  RequestResponse(request_response::Event<ChatRequest, ChatResponse>),
  Upnp(upnp::Event),
  Mdns(mdns::Event),
}

impl From<kad::Event> for ChatBehaviourEvent {
  fn from(event: kad::Event) -> Self {
    ChatBehaviourEvent::Kademlia(event)
  }
}

impl From<identify::Event> for ChatBehaviourEvent {
  fn from(event: identify::Event) -> Self {
    ChatBehaviourEvent::Identify(event)
  }
}

impl From<gossipsub::Event> for ChatBehaviourEvent {
  fn from(event: gossipsub::Event) -> Self {
    ChatBehaviourEvent::Gossipsub(event)
  }
}

impl From<request_response::Event<ChatRequest, ChatResponse>> for ChatBehaviourEvent {
  fn from(event: request_response::Event<ChatRequest, ChatResponse>) -> Self {
    ChatBehaviourEvent::RequestResponse(event)
  }
}

impl From<upnp::Event> for ChatBehaviourEvent {
  fn from(event: upnp::Event) -> Self {
    ChatBehaviourEvent::Upnp(event)
  }
}

impl From<mdns::Event> for ChatBehaviourEvent {
  fn from(event: mdns::Event) -> Self {
    ChatBehaviourEvent::Mdns(event)
  }
}
