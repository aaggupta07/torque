use crate::error::Result;
use libp2p::{identity as libp2p_identity, quic, Multiaddr, PeerId, Transport};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum NetworkError {
  #[error("Failed to initialize libp2p swarm: {0}")]
  SwarmInit(String),

  #[error("Failed to parse multiaddress: {0}")]
  InvalidMultiaddr(String),

  #[error("Failed to dial peer: {0}")]
  DialFailed(String),

  #[error("Kademlia query failed: {0}")]
  KademliaQueryFailed(String),

  #[error("Transport error: {0}")]
  Transport(String),
}

pub mod address_utils;
mod behaviour;
mod event_handlers;
mod node;
mod protocol;
mod session_manager;

pub use address_utils::filter_routable_addresses;
pub use behaviour::ChatBehaviour;
pub use node::{Node, NodeEvent};
pub use protocol::{create_request_response, ChatRequest, ChatRequestResponse, ChatResponse};
pub use session_manager::{PeerSession, PeerSessionState, SessionManager};

pub async fn build_transport(
  keypair: &libp2p_identity::Keypair,
) -> std::io::Result<libp2p::core::transport::Boxed<(PeerId, libp2p::core::muxing::StreamMuxerBox)>>
{
  let quic_config = quic::Config::new(keypair);
  let quic_transport = quic::tokio::Transport::new(quic_config);

  let dns_transport = libp2p::dns::tokio::Transport::system(quic_transport)?;

  let transport = dns_transport
    .map(|(peer_id, muxer), _| (peer_id, libp2p::core::muxing::StreamMuxerBox::new(muxer)))
    .boxed();

  Ok(transport)
}

pub fn parse_multiaddr(addr_str: &str) -> Result<(Multiaddr, Option<PeerId>)> {
  let addr: Multiaddr = addr_str
    .parse()
    .map_err(|e| NetworkError::InvalidMultiaddr(format!("{}", e)))?;

  let peer_id = addr.iter().find_map(|proto| {
    if let libp2p::multiaddr::Protocol::P2p(peer_id) = proto {
      Some(peer_id)
    } else {
      None
    }
  });

  Ok((addr, peer_id))
}
