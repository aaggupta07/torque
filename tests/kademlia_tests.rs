use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time;
use torque::crypto::identity::Identity;
use torque::network::{Node, NodeEvent};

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

async fn poll_nodes(nodes: &mut [&mut Node], iterations: usize) {
  for _ in 0..iterations {
    for node in nodes.iter_mut() {
      node.poll_once().await.unwrap();
    }
    time::sleep(Duration::from_millis(20)).await;
  }
}

#[tokio::test]
async fn test_kademlia_peer_discovery_via_bootstrap() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;
  let mut node3 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();
  node3.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");

  let dial_addr1 = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr1).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2, &mut node3], 100).await;

  assert!(node2.is_connected(&node1.peer_id()));

  node3.add_bootstrap_peer(&dial_addr1).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2, &mut node3], 100).await;

  assert!(node3.is_connected(&node1.peer_id()));
}

#[tokio::test]
async fn test_kademlia_routing_table_update() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");

  let dial_addr = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2], 100).await;

  assert!(node1.is_connected(&node2.peer_id()));
  assert!(node2.is_connected(&node1.peer_id()));
}

#[tokio::test]
async fn test_kademlia_multi_hop_discovery() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;
  let mut node3 = create_node().await;
  let mut node4 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();
  node3.start_listening().await.unwrap();
  node4.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");
  let node2_addr = wait_for_listener(&mut node2, 2000)
    .await
    .expect("Node2 should have listener");
  let node3_addr = wait_for_listener(&mut node3, 2000)
    .await
    .expect("Node3 should have listener");

  let dial_addr1 = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  let dial_addr2 = format!("{}/p2p/{}", node2_addr, node2.peer_id());
  let dial_addr3 = format!("{}/p2p/{}", node3_addr, node3.peer_id());

  node2.add_bootstrap_peer(&dial_addr1).await.unwrap();
  poll_nodes(&mut [&mut node1, &mut node2, &mut node3, &mut node4], 50).await;

  node3.add_bootstrap_peer(&dial_addr2).await.unwrap();
  poll_nodes(&mut [&mut node1, &mut node2, &mut node3, &mut node4], 50).await;

  node4.add_bootstrap_peer(&dial_addr3).await.unwrap();
  poll_nodes(&mut [&mut node1, &mut node2, &mut node3, &mut node4], 100).await;

  assert!(node2.is_connected(&node1.peer_id()));
  assert!(node3.is_connected(&node2.peer_id()));
  assert!(node4.is_connected(&node3.peer_id()));
}

#[tokio::test]
async fn test_kademlia_bootstrap_with_dht() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");

  let dial_addr = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2], 50).await;

  assert!(node2.is_connected(&node1.peer_id()));

  node2.bootstrap_dht().unwrap();

  poll_nodes(&mut [&mut node1, &mut node2], 100).await;

  assert!(node2.is_connected(&node1.peer_id()));
}

#[tokio::test]
async fn test_kademlia_handles_no_bootstrap_peers() {
  let mut node = create_node().await;
  node.start_listening().await.unwrap();

  let result = node.bootstrap_dht();
  assert!(result.is_ok());

  assert_eq!(node.connected_peer_count(), 0);
}

#[tokio::test]
async fn test_kademlia_five_node_network() {
  let mut nodes: Vec<Node> = Vec::new();
  for _ in 0..5 {
    let mut node = create_node().await;
    node.start_listening().await.unwrap();
    nodes.push(node);
  }

  let mut addrs = Vec::new();
  for node in nodes.iter_mut() {
    let addr = wait_for_listener(node, 2000)
      .await
      .expect("Should have listener");
    addrs.push(addr);
  }

  let peer_ids: Vec<_> = nodes.iter().map(|n| n.peer_id()).collect();
  let dial_addr0 = format!("{}/p2p/{}", addrs[0], peer_ids[0]);

  for node in nodes.iter_mut().skip(1) {
    node.add_bootstrap_peer(&dial_addr0).await.unwrap();
  }

  for _ in 0..200 {
    for node in nodes.iter_mut() {
      node.poll_once().await.unwrap();
    }
    time::sleep(Duration::from_millis(20)).await;
  }

  for node in nodes.iter().skip(1) {
    assert!(node.is_connected(&peer_ids[0]));
  }

  assert!(nodes[0].connected_peer_count() >= 4);
}

#[tokio::test]
async fn test_kademlia_peer_addresses_stored() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");

  let dial_addr = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2], 100).await;

  assert!(node2.is_connected(&node1.peer_id()));
  assert!(node1.is_connected(&node2.peer_id()));

  assert!(node1.connected_peers().contains(&node2.peer_id()));
  assert!(node2.connected_peers().contains(&node1.peer_id()));
}

#[tokio::test]
async fn test_find_peer_triggers_dht_query() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (tx2, mut rx2) = mpsc::channel(100);
  node2.set_event_tx(tx2);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");

  let dial_addr1 = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr1).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2], 100).await;

  assert!(node2.is_connected(&node1.peer_id()));

  node2.bootstrap_dht().unwrap();
  poll_nodes(&mut [&mut node1, &mut node2], 50).await;

  let target_peer_id = node1.peer_id();
  node2.find_peer(target_peer_id).await;

  let mut got_response = false;
  for _ in 0..200 {
    for node in [&mut node1, &mut node2] {
      node.poll_once().await.unwrap();
    }

    while let Ok(event) = rx2.try_recv() {
      match event {
        NodeEvent::PeerFound { peer_id, .. } | NodeEvent::PeerNotFound { peer_id } => {
          if peer_id == target_peer_id {
            got_response = true;
          }
        }
        _ => {}
      }
    }

    if got_response {
      break;
    }

    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(
    got_response,
    "Should have received either PeerFound or PeerNotFound"
  );
}

#[tokio::test]
async fn test_find_peer_returns_not_found_for_unknown_peer() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (tx2, mut rx2) = mpsc::channel(100);
  node2.set_event_tx(tx2);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");

  let dial_addr1 = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr1).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2], 100).await;

  node2.bootstrap_dht().unwrap();
  poll_nodes(&mut [&mut node1, &mut node2], 50).await;

  let unknown_identity = Identity::generate().unwrap();
  let unknown_peer_id = unknown_identity.peer_id();

  node2.find_peer(unknown_peer_id).await;

  let mut not_found = false;
  for _ in 0..200 {
    for node in [&mut node1, &mut node2] {
      node.poll_once().await.unwrap();
    }

    while let Ok(event) = rx2.try_recv() {
      match event {
        NodeEvent::PeerNotFound { peer_id } => {
          if peer_id == unknown_peer_id {
            not_found = true;
          }
        }
        NodeEvent::PeerFound { peer_id, .. } => {
          if peer_id == unknown_peer_id {
            panic!("Unknown peer should not have been found");
          }
        }
        _ => {}
      }
    }

    if not_found {
      break;
    }

    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(
    not_found,
    "Should have received PeerNotFound for unknown peer"
  );
}

#[tokio::test]
async fn test_find_peer_multiple_queries() {
  let mut node1 = create_node().await;
  let mut node2 = create_node().await;

  let (tx2, mut rx2) = mpsc::channel(100);
  node2.set_event_tx(tx2);

  node1.start_listening().await.unwrap();
  node2.start_listening().await.unwrap();

  let node1_addr = wait_for_listener(&mut node1, 2000)
    .await
    .expect("Node1 should have listener");

  let dial_addr1 = format!("{}/p2p/{}", node1_addr, node1.peer_id());
  node2.add_bootstrap_peer(&dial_addr1).await.unwrap();

  poll_nodes(&mut [&mut node1, &mut node2], 100).await;

  node2.bootstrap_dht().unwrap();
  poll_nodes(&mut [&mut node1, &mut node2], 50).await;

  let unknown1 = Identity::generate().unwrap().peer_id();
  let unknown2 = Identity::generate().unwrap().peer_id();

  node2.find_peer(unknown1).await;
  node2.find_peer(unknown2).await;

  let mut responses = std::collections::HashSet::new();
  for _ in 0..300 {
    for node in [&mut node1, &mut node2] {
      node.poll_once().await.unwrap();
    }

    while let Ok(event) = rx2.try_recv() {
      match event {
        NodeEvent::PeerNotFound { peer_id } => {
          responses.insert(peer_id);
        }
        NodeEvent::PeerFound { peer_id, .. } => {
          responses.insert(peer_id);
        }
        _ => {}
      }
    }

    if responses.contains(&unknown1) && responses.contains(&unknown2) {
      break;
    }

    time::sleep(Duration::from_millis(20)).await;
  }

  assert!(
    responses.contains(&unknown1),
    "Should have received response for first peer"
  );
  assert!(
    responses.contains(&unknown2),
    "Should have received response for second peer"
  );
}
