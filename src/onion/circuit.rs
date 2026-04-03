use libp2p::PeerId;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use x25519_dalek::PublicKey;

use crate::error::Result;

#[derive(Debug, Clone)]
pub struct CircuitHop {
  pub peer_id: PeerId,
  pub public_key: PublicKey,
}

impl CircuitHop {
  pub fn new(peer_id: PeerId, public_key: PublicKey) -> Self {
    Self {
      peer_id,
      public_key,
    }
  }
}

#[derive(Debug, Clone)]
pub struct Circuit {
  pub id: [u8; 16],
  pub hops: Vec<CircuitHop>,
  pub destination: PeerId,
}

impl Circuit {
  pub fn new(id: [u8; 16], hops: Vec<CircuitHop>, destination: PeerId) -> Self {
    Self {
      id,
      hops,
      destination,
    }
  }

  pub fn select_random_hops(
    available_peers: &[(PeerId, PublicKey)],
    destination: PeerId,
    num_hops: usize,
  ) -> Result<Vec<CircuitHop>> {
    let filtered: Vec<_> = available_peers
      .iter()
      .filter(|(peer_id, _)| *peer_id != destination)
      .collect();

    if filtered.len() < num_hops {
      return Err(crate::error::ChatError::Serialization(format!(
        "Not enough peers for circuit: need {}, have {}",
        num_hops,
        filtered.len()
      )));
    }

    let mut rng = OsRng;
    let selected: Vec<_> = filtered
      .choose_multiple(&mut rng, num_hops)
      .map(|(peer_id, public_key)| CircuitHop::new(*peer_id, *public_key))
      .collect();

    Ok(selected)
  }

  pub fn entry_node(&self) -> Option<&CircuitHop> {
    self.hops.first()
  }

  pub fn exit_node(&self) -> Option<&CircuitHop> {
    self.hops.last()
  }

  pub fn hop_count(&self) -> usize {
    self.hops.len()
  }

  pub fn to_hop_list(&self) -> Vec<(PeerId, PublicKey)> {
    self
      .hops
      .iter()
      .map(|hop| (hop.peer_id, hop.public_key))
      .collect()
  }
}
