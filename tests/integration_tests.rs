use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time;
use torque::crypto::identity::Identity;
use torque::network::{Node, NodeEvent};
use torque::onion::{Circuit, CircuitHop, OnionPacket};

fn extract_port_from_addr(addr: &libp2p::Multiaddr, protocol: &str) -> Option<u16> {
  let addr_str = addr.to_string();
  let prefix = format!("/{}/", protocol);
  let start = addr_str.find(&prefix)? + prefix.len();
  let rest = &addr_str[start..];
  let end = rest.find('/').unwrap_or(rest.len());
  rest[..end].parse().ok()
}

async fn create_node() -> Node {
  let identity = Identity::generate().unwrap();
  Node::new(identity).await.unwrap()
}

async fn wait_for_listener(node: &mut Node, timeout_ms: u64) -> Option<libp2p::Multiaddr> {
  let start = std::time::Instant::now();
  let timeout = Duration::from_millis(timeout_ms);

  while start.elapsed() < timeout {
    node.poll_once().await.unwrap();
    let listeners = node.listeners();
    if let Some(addr) = listeners.iter().find(|a| a.to_string().contains("/quic")) {
      return Some(addr.clone());
    }
    time::sleep(Duration::from_millis(10)).await;
  }

  None
}

async fn wait_for_connection(node1: &mut Node, node2: &mut Node, timeout_ms: u64) {
  let start = std::time::Instant::now();
  let timeout = Duration::from_millis(timeout_ms);

  while start.elapsed() < timeout {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    if node1.is_connected(&node2.peer_id()) && node2.is_connected(&node1.peer_id()) {
      return;
    }
    time::sleep(Duration::from_millis(10)).await;
  }
}

async fn poll_nodes(node1: &mut Node, node2: &mut Node, iterations: u32, delay_ms: u64) {
  for _ in 0..iterations {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(delay_ms)).await;
  }
}

#[tokio::test]
async fn test_node_creation() {
  let node = create_node().await;
  assert!(node.connected_peer_count() == 0);
}

#[tokio::test]
async fn test_node_starts_listening() {
  let mut node = create_node().await;
  node.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node, 2000).await;
  assert!(addr.is_some());
}

#[tokio::test]
async fn test_two_nodes_connect() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;

  assert!(node2.is_connected(&node1.peer_id()));
  assert!(node1.is_connected(&node2.peer_id()));
}

#[tokio::test]
async fn test_key_exchange_between_nodes() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;
  assert!(node2.is_connected(&node1.peer_id()));

  node2.initiate_key_exchange(node1.peer_id()).unwrap();

  poll_nodes(&mut node1, &mut node2, 100, 20).await;

  assert!(node2.has_x25519_key(&node1.peer_id()));
  assert!(node1.has_x25519_key(&node2.peer_id()));
}

#[tokio::test]
async fn test_three_node_network() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;
  let mut node3 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();
  node3.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");
  let node2_addr = wait_for_listener(&mut node2, 2000)
    .await
    .expect("Node2 should have listener");

  let dial_addr1 = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  let dial_addr2 = format!("{}/p2p/{}", node2_addr, node2.peer_id());

  node2.add_bootstrap_peer(&dial_addr1).await.unwrap();
  node3.add_bootstrap_peer(&dial_addr2).await.unwrap();

  for _ in 0..100 {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    node3.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(node2.is_connected(&node1.peer_id()));
  assert!(node3.is_connected(&node2.peer_id()));
}

#[tokio::test]
async fn test_onion_packet_creation_and_peeling() {
  let relay1_secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
  let relay1_public = x25519_dalek::PublicKey::from(&relay1_secret);

  let relay2_secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
  let relay2_public = x25519_dalek::PublicKey::from(&relay2_secret);

  let dest_secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
  let dest_public = x25519_dalek::PublicKey::from(&dest_secret);

  let relay1_id = libp2p::PeerId::random();
  let relay2_id = libp2p::PeerId::random();
  let dest_id = libp2p::PeerId::random();

  let hops = vec![
    (relay1_id, relay1_public),
    (relay2_id, relay2_public),
    (dest_id, dest_public),
  ];

  let message = b"Hello through onion routing!";

  let (packet, _shared_secrets) = OnionPacket::create_multi_layer(&hops, message).unwrap();

  let (next_hop1, next_eph1, payload1) = packet.peel_layer(&relay1_secret.to_bytes()).unwrap();
  assert_eq!(next_hop1, Some(relay2_id));
  assert!(next_eph1.is_some());

  let packet2 = OnionPacket {
    circuit_id: packet.circuit_id,
    sequence: packet.sequence,
    ephemeral_public: next_eph1.unwrap(),
    payload: payload1,
  };

  let (next_hop2, next_eph2, payload2) = packet2.peel_layer(&relay2_secret.to_bytes()).unwrap();
  assert_eq!(next_hop2, Some(dest_id));
  assert!(next_eph2.is_some());

  let packet3 = OnionPacket {
    circuit_id: packet.circuit_id,
    sequence: packet.sequence,
    ephemeral_public: next_eph2.unwrap(),
    payload: payload2,
  };

  let (next_hop3, _, final_payload) = packet3.peel_layer(&dest_secret.to_bytes()).unwrap();
  assert_eq!(next_hop3, None);
  assert_eq!(final_payload, message);
}

#[tokio::test]
async fn test_node_events_channel() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (event_tx, mut event_rx) = mpsc::channel::<NodeEvent>(100);
  node1.set_event_tx(event_tx);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  for _ in 0..100 {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  let mut got_connected_event = false;
  while let Ok(event) = event_rx.try_recv() {
    if let NodeEvent::PeerConnected { peer_id } = event {
      if peer_id == node2.peer_id() {
        got_connected_event = true;
      }
    }
  }

  assert!(got_connected_event);
}

#[tokio::test]
async fn test_multiple_key_exchanges() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;
  let mut node3 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();
  node3.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());

  node2.add_bootstrap_peer(&dial_addr).await.unwrap();
  node3.add_bootstrap_peer(&dial_addr).await.unwrap();

  for _ in 0..100 {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    node3.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(node2.is_connected(&node1.peer_id()));
  assert!(node3.is_connected(&node1.peer_id()));

  node2.initiate_key_exchange(node1.peer_id()).unwrap();
  node3.initiate_key_exchange(node1.peer_id()).unwrap();

  for _ in 0..150 {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    node3.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(node2.has_x25519_key(&node1.peer_id()));
  assert!(node3.has_x25519_key(&node1.peer_id()));
  assert!(node1.has_x25519_key(&node2.peer_id()));
  assert!(node1.has_x25519_key(&node3.peer_id()));
}

#[tokio::test]
async fn test_peer_disconnect_cleanup() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;
  assert!(node1.is_connected(&node2.peer_id()));

  drop(node2);

  for _ in 0..50 {
    node1.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(50)).await;
  }
}

#[tokio::test]
async fn test_identity_persistence_across_nodes() {
  let identity1 = Identity::generate().unwrap();
  let peer_id1 = identity1.peer_id();

  let node1 = Node::new(identity1).await.unwrap();
  assert_eq!(node1.peer_id(), peer_id1);

  let identity2 = Identity::generate().unwrap();
  let peer_id2 = identity2.peer_id();

  let node2 = Node::new(identity2).await.unwrap();
  assert_eq!(node2.peer_id(), peer_id2);

  assert_ne!(peer_id1, peer_id2);
}

#[tokio::test]
async fn test_encrypted_message_exchange() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (event_tx1, mut event_rx1) = mpsc::channel::<NodeEvent>(100);
  let (event_tx2, _event_rx2) = mpsc::channel::<NodeEvent>(100);

  node1.set_event_tx(event_tx1);
  node2.set_event_tx(event_tx2);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;

  node2.initiate_key_exchange(node1.peer_id()).unwrap();
  poll_nodes(&mut node1, &mut node2, 150, 20).await;

  assert!(node1.has_active_session(&node2.peer_id()));
  assert!(node2.has_active_session(&node1.peer_id()));

  let test_message = b"Hello, this is a secure message!";
  node2
    .send_encrypted_message(&node1.peer_id(), test_message)
    .unwrap();

  poll_nodes(&mut node1, &mut node2, 50, 20).await;

  let mut received_message = None;
  while let Ok(event) = event_rx1.try_recv() {
    if let NodeEvent::MessageReceived { from, message } = event {
      if from == node2.peer_id() {
        received_message = Some(message);
      }
    }
  }

  assert!(received_message.is_some());
  assert_eq!(received_message.unwrap(), test_message);
}

#[tokio::test]
async fn test_bidirectional_encrypted_messaging() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (event_tx1, mut event_rx1) = mpsc::channel::<NodeEvent>(100);
  let (event_tx2, mut event_rx2) = mpsc::channel::<NodeEvent>(100);

  node1.set_event_tx(event_tx1);
  node2.set_event_tx(event_tx2);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;

  node2.initiate_key_exchange(node1.peer_id()).unwrap();
  poll_nodes(&mut node1, &mut node2, 150, 20).await;

  assert!(node1.has_active_session(&node2.peer_id()));
  assert!(node2.has_active_session(&node1.peer_id()));

  let msg_from_2 = b"Hello from node2!";
  let msg_from_1 = b"Hello from node1!";

  node2
    .send_encrypted_message(&node1.peer_id(), msg_from_2)
    .unwrap();
  node1
    .send_encrypted_message(&node2.peer_id(), msg_from_1)
    .unwrap();

  poll_nodes(&mut node1, &mut node2, 50, 20).await;

  let mut node1_received = None;
  while let Ok(event) = event_rx1.try_recv() {
    if let NodeEvent::MessageReceived { from, message } = event {
      if from == node2.peer_id() {
        node1_received = Some(message);
      }
    }
  }

  let mut node2_received = None;
  while let Ok(event) = event_rx2.try_recv() {
    if let NodeEvent::MessageReceived { from, message } = event {
      if from == node1.peer_id() {
        node2_received = Some(message);
      }
    }
  }

  assert_eq!(node1_received.unwrap(), msg_from_2);
  assert_eq!(node2_received.unwrap(), msg_from_1);
}

#[tokio::test]
async fn test_multiple_messages_in_sequence() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (event_tx1, mut event_rx1) = mpsc::channel::<NodeEvent>(100);
  node1.set_event_tx(event_tx1);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;

  node2.initiate_key_exchange(node1.peer_id()).unwrap();
  poll_nodes(&mut node1, &mut node2, 150, 20).await;

  assert!(node2.has_active_session(&node1.peer_id()));

  let messages: Vec<&[u8]> = vec![
    b"Message 1",
    b"Message 2",
    b"Message 3",
    b"Message 4",
    b"Message 5",
  ];

  for msg in &messages {
    node2.send_encrypted_message(&node1.peer_id(), msg).unwrap();
    poll_nodes(&mut node1, &mut node2, 30, 10).await;
  }

  let mut received: Vec<Vec<u8>> = Vec::new();
  while let Ok(event) = event_rx1.try_recv() {
    if let NodeEvent::MessageReceived { message, .. } = event {
      received.push(message);
    }
  }

  assert_eq!(received.len(), messages.len());
  for (i, msg) in messages.iter().enumerate() {
    assert_eq!(received[i], *msg);
  }
}

#[tokio::test]
async fn test_key_exchange_completed_event() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (event_tx1, mut event_rx1) = mpsc::channel::<NodeEvent>(100);
  let (event_tx2, mut event_rx2) = mpsc::channel::<NodeEvent>(100);

  node1.set_event_tx(event_tx1);
  node2.set_event_tx(event_tx2);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;

  node2.initiate_key_exchange(node1.peer_id()).unwrap();
  poll_nodes(&mut node1, &mut node2, 150, 20).await;

  let mut node1_got_kex_complete = false;
  let mut node2_got_kex_complete = false;

  while let Ok(event) = event_rx1.try_recv() {
    if let NodeEvent::KeyExchangeCompleted { peer_id } = event {
      if peer_id == node2.peer_id() {
        node1_got_kex_complete = true;
      }
    }
  }

  while let Ok(event) = event_rx2.try_recv() {
    if let NodeEvent::KeyExchangeCompleted { peer_id } = event {
      if peer_id == node1.peer_id() {
        node2_got_kex_complete = true;
      }
    }
  }

  assert!(node1_got_kex_complete);
  assert!(node2_got_kex_complete);
}

#[tokio::test]
async fn test_message_before_key_exchange_fails() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;

  let result = node2.send_encrypted_message(&node1.peer_id(), b"test");
  assert!(result.is_err());
}

#[tokio::test]
async fn test_three_node_secure_messaging() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;
  let mut node3 = create_node().await;

  let (event_tx1, mut event_rx1) = mpsc::channel::<NodeEvent>(100);
  let (event_tx3, mut event_rx3) = mpsc::channel::<NodeEvent>(100);

  node1.set_event_tx(event_tx1);
  node3.set_event_tx(event_tx3);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();
  node3.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();
  node3.add_bootstrap_peer(&dial_addr).await.unwrap();

  for _ in 0..100 {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    node3.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  node2.initiate_key_exchange(node1.peer_id()).unwrap();
  node3.initiate_key_exchange(node1.peer_id()).unwrap();

  for _ in 0..200 {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    node3.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(node1.has_active_session(&node2.peer_id()));
  assert!(node1.has_active_session(&node3.peer_id()));

  let msg_from_2 = b"Hello from node2";
  let msg_from_3 = b"Hello from node3";

  node2
    .send_encrypted_message(&node1.peer_id(), msg_from_2)
    .unwrap();
  node3
    .send_encrypted_message(&node1.peer_id(), msg_from_3)
    .unwrap();

  for _ in 0..50 {
    node1.poll_once().await.unwrap();
    node2.poll_once().await.unwrap();
    node3.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  let mut from_node2 = None;
  let mut from_node3 = None;

  while let Ok(event) = event_rx1.try_recv() {
    if let NodeEvent::MessageReceived { from, message } = event {
      if from == node2.peer_id() {
        from_node2 = Some(message);
      } else if from == node3.peer_id() {
        from_node3 = Some(message);
      }
    }
  }

  assert_eq!(from_node2.unwrap(), msg_from_2);
  assert_eq!(from_node3.unwrap(), msg_from_3);

  let reply_to_3 = b"Reply to node3";
  node1
    .send_encrypted_message(&node3.peer_id(), reply_to_3)
    .unwrap();

  for _ in 0..50 {
    node1.poll_once().await.unwrap();
    node3.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  let mut node3_received = None;
  while let Ok(event) = event_rx3.try_recv() {
    if let NodeEvent::MessageReceived { message, .. } = event {
      node3_received = Some(message);
    }
  }

  assert_eq!(node3_received.unwrap(), reply_to_3);
}

#[tokio::test]
async fn test_get_listening_port_returns_actual_port() {
  let mut node = create_node().await;
  node.start_listening().await.unwrap();

  let port = node.get_listening_port();

  assert!(port > 0, "Port should be non-zero");

  let listeners = node.listeners();
  let listener = listeners
    .iter()
    .find(|a| a.to_string().contains("/quic"))
    .expect("Should have QUIC listener");

  let actual_port = extract_port_from_addr(listener, "udp").unwrap();

  assert_eq!(port, actual_port);
}

#[tokio::test]
async fn test_start_listening_on_specific_port() {
  let identity = Identity::generate().unwrap();
  let mut node = Node::new(identity).await.unwrap();

  let requested_port: u16 = 19000 + (rand::random::<u16>() % 1000);

  node.start_listening_on_port(requested_port).await.unwrap();

  let actual_port = node.get_listening_port();

  assert_eq!(actual_port, requested_port);
}

#[tokio::test]
async fn test_port_zero_assigns_random_port() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening_on_port(0).await.unwrap();
  node2.start_listening_on_port(0).await.unwrap();

  let port1 = node1.get_listening_port();
  let port2 = node2.get_listening_port();

  assert!(port1 > 0);
  assert!(port2 > 0);

  assert_ne!(port1, port2, "Random ports should differ between nodes");
}

#[tokio::test]
async fn test_port_available_immediately_after_start_listening() {
  let identity = Identity::generate().unwrap();
  let mut node = Node::new(identity).await.unwrap();

  node.start_listening_on_port(0).await.unwrap();

  let port = node.get_listening_port();
  assert!(port > 0, "Port should be available immediately");
}

#[tokio::test]
async fn test_add_known_peer_merges_addresses() {
  let mut node = create_node().await;
  let peer_id = libp2p::PeerId::random();

  node.add_known_peer(peer_id, vec!["/ip4/10.0.0.1/udp/1234/quic-v1".to_string()]);

  let peers = node.get_known_peers();
  let (_, addrs) = peers.iter().find(|(id, _)| *id == peer_id).unwrap();
  assert_eq!(addrs.len(), 1);

  node.add_known_peer(peer_id, vec!["/ip4/10.0.0.2/udp/1234/quic-v1".to_string()]);

  let peers = node.get_known_peers();
  let (_, addrs) = peers.iter().find(|(id, _)| *id == peer_id).unwrap();
  assert_eq!(addrs.len(), 2);
}

#[tokio::test]
async fn test_add_known_peer_deduplicates_addresses() {
  let mut node = create_node().await;
  let peer_id = libp2p::PeerId::random();
  let addr = "/ip4/10.0.0.1/udp/1234/quic-v1".to_string();

  node.add_known_peer(peer_id, vec![addr.clone()]);
  node.add_known_peer(peer_id, vec![addr.clone()]);
  node.add_known_peer(peer_id, vec![addr.clone()]);

  let peers = node.get_known_peers();
  let (_, addrs) = peers.iter().find(|(id, _)| *id == peer_id).unwrap();
  assert_eq!(addrs.len(), 1);
}

#[tokio::test]
async fn test_add_known_peer_ignores_empty_addresses() {
  let mut node = create_node().await;
  let peer_id = libp2p::PeerId::random();

  node.add_known_peer(peer_id, vec![]);

  let peers = node.get_known_peers();
  assert!(!peers.iter().any(|(id, _)| *id == peer_id));
}

#[tokio::test]
async fn test_onion_routing_end_to_end() {
  let mut sender = create_node().await;
  let mut relay1 = create_node().await;
  let mut relay2 = create_node().await;
  let mut recipient = create_node().await;

  let (event_tx, mut event_rx) = mpsc::channel::<NodeEvent>(100);
  recipient.set_event_tx(event_tx);

  sender.start_listening().await.unwrap();
  relay1.start_listening().await.unwrap();
  relay2.start_listening().await.unwrap();
  recipient.start_listening().await.unwrap();

  let relay1_addr = wait_for_listener(&mut relay1, 2000)
    .await
    .expect("Relay1 should have listener");
  let relay2_addr = wait_for_listener(&mut relay2, 2000)
    .await
    .expect("Relay2 should have listener");
  let recipient_addr = wait_for_listener(&mut recipient, 2000)
    .await
    .expect("Recipient should have listener");

  let relay1_dial = format!("{}/p2p/{}", relay1_addr, relay1.peer_id());
  let relay2_dial = format!("{}/p2p/{}", relay2_addr, relay2.peer_id());
  let recipient_dial = format!("{}/p2p/{}", recipient_addr, recipient.peer_id());

  sender.add_bootstrap_peer(&relay1_dial).await.unwrap();
  relay1.add_bootstrap_peer(&relay2_dial).await.unwrap();
  relay2.add_bootstrap_peer(&recipient_dial).await.unwrap();

  for _ in 0..150 {
    sender.poll_once().await.unwrap();
    relay1.poll_once().await.unwrap();
    relay2.poll_once().await.unwrap();
    recipient.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(sender.is_connected(&relay1.peer_id()));
  assert!(relay1.is_connected(&relay2.peer_id()));
  assert!(relay2.is_connected(&recipient.peer_id()));

  let relay1_key = relay1.onion_public_key();
  let relay2_key = relay2.onion_public_key();
  let recipient_key = recipient.onion_public_key();

  let hops = vec![
    CircuitHop::new(relay1.peer_id(), relay1_key),
    CircuitHop::new(relay2.peer_id(), relay2_key),
    CircuitHop::new(recipient.peer_id(), recipient_key),
  ];

  let circuit = Circuit::new([0u8; 16], hops, recipient.peer_id());
  let hop_list = circuit.to_hop_list();

  let msg = b"Hello via onion routing!";
  let sender_bytes = sender.peer_id().to_bytes();
  let mut payload = Vec::with_capacity(4 + sender_bytes.len() + msg.len());
  payload.extend_from_slice(&(sender_bytes.len() as u32).to_be_bytes());
  payload.extend_from_slice(&sender_bytes);
  payload.extend_from_slice(msg);

  let (packet, _) = OnionPacket::create_multi_layer(&hop_list, &payload).unwrap();

  let entry_node = circuit.entry_node().unwrap();
  sender
    .send_onion_packet(&entry_node.peer_id, &packet)
    .unwrap();

  for _ in 0..100 {
    sender.poll_once().await.unwrap();
    relay1.poll_once().await.unwrap();
    relay2.poll_once().await.unwrap();
    recipient.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  let mut received_message = None;
  let mut received_from = None;
  while let Ok(event) = event_rx.try_recv() {
    if let NodeEvent::MessageReceived { from, message } = event {
      received_from = Some(from);
      received_message = Some(message);
    }
  }

  assert!(received_message.is_some(), "Should have received message");
  assert_eq!(
    received_message.unwrap(),
    msg,
    "Message content should match"
  );
  assert_eq!(
    received_from.unwrap(),
    sender.peer_id(),
    "Sender should be correctly attributed"
  );
}

#[tokio::test]
async fn test_onion_routing_with_single_relay() {
  let mut sender = create_node().await;
  let mut relay = create_node().await;
  let mut recipient = create_node().await;

  let (event_tx, mut event_rx) = mpsc::channel::<NodeEvent>(100);
  recipient.set_event_tx(event_tx);

  sender.start_listening().await.unwrap();
  relay.start_listening().await.unwrap();
  recipient.start_listening().await.unwrap();

  let relay_addr = wait_for_listener(&mut relay, 2000)
    .await
    .expect("Relay should have listener");
  let recipient_addr = wait_for_listener(&mut recipient, 2000)
    .await
    .expect("Recipient should have listener");

  let relay_dial = format!("{}/p2p/{}", relay_addr, relay.peer_id());
  let recipient_dial = format!("{}/p2p/{}", recipient_addr, recipient.peer_id());

  sender.add_bootstrap_peer(&relay_dial).await.unwrap();
  relay.add_bootstrap_peer(&recipient_dial).await.unwrap();

  for _ in 0..150 {
    sender.poll_once().await.unwrap();
    relay.poll_once().await.unwrap();
    recipient.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(sender.is_connected(&relay.peer_id()));
  assert!(relay.is_connected(&recipient.peer_id()));

  let relay_key = relay.onion_public_key();
  let recipient_key = recipient.onion_public_key();

  let hops = vec![
    CircuitHop::new(relay.peer_id(), relay_key),
    CircuitHop::new(recipient.peer_id(), recipient_key),
  ];

  let circuit = Circuit::new([0u8; 16], hops, recipient.peer_id());
  let hop_list = circuit.to_hop_list();

  let msg = b"Single relay test";
  let sender_bytes = sender.peer_id().to_bytes();
  let mut payload = Vec::with_capacity(4 + sender_bytes.len() + msg.len());
  payload.extend_from_slice(&(sender_bytes.len() as u32).to_be_bytes());
  payload.extend_from_slice(&sender_bytes);
  payload.extend_from_slice(msg);

  let (packet, _) = OnionPacket::create_multi_layer(&hop_list, &payload).unwrap();

  sender.send_onion_packet(&relay.peer_id(), &packet).unwrap();

  for _ in 0..100 {
    sender.poll_once().await.unwrap();
    relay.poll_once().await.unwrap();
    recipient.poll_once().await.unwrap();
    time::sleep(Duration::from_millis(20)).await;
  }

  let mut received_message = None;
  let mut received_from = None;
  while let Ok(event) = event_rx.try_recv() {
    if let NodeEvent::MessageReceived { from, message } = event {
      received_from = Some(from);
      received_message = Some(message);
    }
  }

  assert!(received_message.is_some(), "Should have received message");
  assert_eq!(received_message.unwrap(), msg);
  assert_eq!(received_from.unwrap(), sender.peer_id());
}

#[tokio::test]
async fn test_remove_peer_disconnects_and_cleans_up() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;
  assert!(node1.is_connected(&node2.peer_id()));

  node1.remove_peer(&node2.peer_id());

  assert!(!node1.is_connected(&node2.peer_id()));
  assert!(node1
    .get_known_peers()
    .iter()
    .all(|(id, _)| *id != node2.peer_id()));
}

#[tokio::test]
async fn test_remove_peer_address_single_address() {
  let mut node = create_node().await;
  let fake_peer_id: libp2p::PeerId = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
    .parse()
    .unwrap();

  node.add_known_peer(
    fake_peer_id,
    vec!["/ip4/1.2.3.4/udp/1234/quic-v1".to_string()],
  );

  let peers = node.get_known_peers();
  assert!(peers.iter().any(|(id, _)| *id == fake_peer_id));

  node.remove_peer_address(&fake_peer_id, "/ip4/1.2.3.4/udp/1234/quic-v1");

  let peers = node.get_known_peers();
  assert!(peers.iter().all(|(id, _)| *id != fake_peer_id));
}

#[tokio::test]
async fn test_remove_peer_address_multiple_addresses() {
  let mut node = create_node().await;
  let fake_peer_id: libp2p::PeerId = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
    .parse()
    .unwrap();

  node.add_known_peer(
    fake_peer_id,
    vec![
      "/ip4/1.2.3.4/udp/1234/quic-v1".to_string(),
      "/ip4/5.6.7.8/udp/5678/quic-v1".to_string(),
    ],
  );

  node.remove_peer_address(&fake_peer_id, "/ip4/1.2.3.4/udp/1234/quic-v1");

  let peers = node.get_known_peers();
  let peer = peers.iter().find(|(id, _)| *id == fake_peer_id);
  assert!(peer.is_some());
  let (_, addrs) = peer.unwrap();
  assert_eq!(addrs.len(), 1);
  assert_eq!(addrs[0], "/ip4/5.6.7.8/udp/5678/quic-v1");
}

#[tokio::test]
async fn test_disconnect_peer() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Should have listener");

  let dial_addr = format!("{}/p2p/{}", addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  wait_for_connection(&mut node1, &mut node2, 5000).await;
  assert!(node1.is_connected(&node2.peer_id()));

  node1.disconnect_peer(&node2.peer_id());

  assert!(!node1.is_connected(&node2.peer_id()));
}
