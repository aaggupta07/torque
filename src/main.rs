use std::io;
use std::time::Duration;

use anyhow::Result;
use crossterm::{
  event::{DisableMouseCapture, EnableMouseCapture},
  execute,
  terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use torque::dns::DnsIdentityResolver;
use torque::network::{filter_routable_addresses, Node, NodeEvent};
use torque::onion::{Circuit, CircuitHop, OnionPacket};
use torque::persistence::{NetworkConfig, Persistence};
use torque::storage::{get_base_dir, get_port_override};
use torque::tui::{app::App, event::EventHandler, run_startup, ui};

fn setup_terminal() -> Result<Terminal<CrosstermBackend<io::Stdout>>> {
  enable_raw_mode()?;
  let mut stdout = io::stdout();
  execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
  let backend = CrosstermBackend::new(stdout);
  let terminal = Terminal::new(backend)?;
  Ok(terminal)
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> Result<()> {
  disable_raw_mode()?;
  execute!(
    terminal.backend_mut(),
    LeaveAlternateScreen,
    DisableMouseCapture
  )?;
  terminal.show_cursor()?;
  Ok(())
}

async fn run_app(
  terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
  mut app: App,
  mut node: Node,
  mut event_rx: mpsc::Receiver<NodeEvent>,
  bootstrap_nodes: Vec<String>,
  persistence: Persistence,
) -> Result<()> {
  let mut events = EventHandler::new(Duration::from_millis(100));
  let dns_resolver = match DnsIdentityResolver::new() {
    Ok(resolver) => Some(resolver),
    Err(e) => {
      warn!("DNS resolver unavailable: {}", e);
      app.status_message = String::from("DNS resolver unavailable - use :connect for peers");
      None
    }
  };

  let mut known_peers: Vec<(libp2p::PeerId, Vec<String>)> = Vec::new();

  match persistence.load_app_state().await {
    Ok((contacts, messages, peers)) => {
      app.contacts = contacts;
      app.messages = messages;
      known_peers = peers
        .into_iter()
        .map(|(peer_id, addrs)| {
          let filtered = filter_routable_addresses(&addrs);
          (peer_id, filtered)
        })
        .filter(|(_, addrs)| !addrs.is_empty())
        .collect();
      app.set_known_peers(known_peers.clone());
      let word = if app.contacts.len() == 1 {
        "contact"
      } else {
        "contacts"
      };
      app.status_message = format!("Loaded {} {}", app.contacts.len(), word);
    }
    Err(e) => {
      warn!("Failed to load saved state: {}", e);
      app.status_message = String::from("Starting fresh (no saved data found)");
    }
  }

  app.set_local_peer_id(node.peer_id());
  app.set_local_public_key(node.identity().public_key_bytes());

  let port_override = get_port_override();
  let using_override = port_override.is_some();

  let persisted_port = persistence
    .load_network_config()
    .await
    .map(|c| c.port)
    .unwrap_or(0);

  let port = port_override.unwrap_or(persisted_port);

  node.start_listening_on_port(port).await?;
  app.network_status = String::from("Listening");

  let actual_port = node.get_listening_port();
  if !using_override {
    if let Err(e) = persistence
      .save_network_config(&NetworkConfig::new(actual_port))
      .await
    {
      warn!("Failed to save network config: {}", e);
    }
  }

  let addrs: Vec<String> = node.listeners().iter().map(|a| a.to_string()).collect();
  app.set_listen_addrs(addrs);

  for addr in bootstrap_nodes {
    if let Err(e) = node.add_bootstrap_peer(&addr).await {
      app.status_message = format!("Failed to add bootstrap peer: {}", e);
    } else {
      app.status_message = format!("Connecting to {}", addr);
    }
  }

  let mut reconnect_count = 0;
  for (peer_id, addresses) in &known_peers {
    node.add_known_peer(*peer_id, addresses.clone());
    for addr in addresses {
      let dial_addr = format!(
        "{}/p2p/{}",
        addr.trim_end_matches(&format!("/p2p/{}", peer_id)),
        peer_id
      );
      if node.add_bootstrap_peer(&dial_addr).await.is_ok() {
        reconnect_count += 1;
        break;
      }
    }
  }
  if reconnect_count > 0 {
    let word = if reconnect_count == 1 {
      "peer"
    } else {
      "peers"
    };
    app.status_message = format!("Reconnecting to {} known {}...", reconnect_count, word);
  }

  let mut save_counter = 0u32;
  let mut reconnect_counter = 0u32;
  let mut reconnect_index = 0usize;

  loop {
    terminal.draw(|f| ui::render(&mut app, f))?;

    tokio::select! {
      Some(event) = events.next() => {
        match event {
          torque::Event::Key(key) => {
            app.handle_key_event(key);
          }
          torque::Event::Tick => {
            process_pending_actions(&mut app, &mut node, dns_resolver.as_ref()).await;
          }
          _ => {}
        }
      }

      Some(node_event) = event_rx.recv() => {
        app.handle_node_event(node_event);
      }

      _ = node.poll_once() => {}
    }

    if !app.running {
      break;
    }

    save_counter += 1;
    if save_counter >= 100 {
      save_counter = 0;
      let peers = node.get_known_peers();
      let filtered_peers: Vec<_> = peers
        .into_iter()
        .map(|(peer_id, addrs)| {
          let filtered = filter_routable_addresses(&addrs);
          (peer_id, filtered)
        })
        .filter(|(_, addrs)| !addrs.is_empty())
        .collect();
      app.set_known_peers(filtered_peers.clone());
      app.available_relay_count = node.available_relay_count();
      if let Err(e) = persistence
        .save_app_state(&app.contacts, &app.messages, &filtered_peers)
        .await
      {
        warn!("Failed to save state: {}", e);
      }
    }

    reconnect_counter += 1;
    if reconnect_counter >= 100 {
      reconnect_counter = 0;
      let known_peers = node.get_known_peers();
      let disconnected: Vec<_> = known_peers
        .iter()
        .filter(|(peer_id, addrs)| !node.is_connected(peer_id) && !addrs.is_empty())
        .collect();

      if !disconnected.is_empty() {
        reconnect_index %= disconnected.len();
        let (peer_id, addresses) = disconnected[reconnect_index];
        for addr in addresses {
          let dial_addr = format!(
            "{}/p2p/{}",
            addr.trim_end_matches(&format!("/p2p/{}", peer_id)),
            peer_id
          );
          if node.add_bootstrap_peer(&dial_addr).await.is_ok() {
            info!("Attempting reconnect to {}", peer_id);
            break;
          }
        }
        reconnect_index += 1;
      }
    }
  }

  if app.pending_wipe {
    if let Err(e) = torque::storage::wipe_all_data() {
      warn!("Failed to wipe data: {}", e);
    } else {
      info!("All data wiped successfully");
    }
  } else {
    let peers = node.get_known_peers();
    let filtered_peers: Vec<_> = peers
      .into_iter()
      .map(|(peer_id, addrs)| {
        let filtered = filter_routable_addresses(&addrs);
        (peer_id, filtered)
      })
      .filter(|(_, addrs)| !addrs.is_empty())
      .collect();
    if let Err(e) = persistence
      .save_app_state(&app.contacts, &app.messages, &filtered_peers)
      .await
    {
      warn!("Failed to save state on exit: {}", e);
    }
  }

  Ok(())
}

async fn process_pending_actions(
  app: &mut App,
  node: &mut Node,
  dns_resolver: Option<&DnsIdentityResolver>,
) {
  for (peer_id, message) in app.take_outgoing_messages() {
    let msg_bytes = message.as_bytes().to_vec();

    if app.use_onion_routing {
      let relay_peers = node.get_random_relay_peers(2, &peer_id);
      let dest_key = node.get_peer_x25519_key(&peer_id).copied();
      if let Some(dest_key) = dest_key {
        match Circuit::select_random_hops(&relay_peers, peer_id, 2) {
          Ok(relay_hops) => {
            let mut hops = relay_hops;
            hops.push(CircuitHop::new(peer_id, dest_key));

            let circuit = Circuit::new([0u8; 16], hops, peer_id);
            let hop_list = circuit.to_hop_list();

            let sender_bytes = node.peer_id().to_bytes();
            let mut payload = Vec::with_capacity(4 + sender_bytes.len() + msg_bytes.len());
            payload.extend_from_slice(&(sender_bytes.len() as u32).to_be_bytes());
            payload.extend_from_slice(&sender_bytes);
            payload.extend_from_slice(&msg_bytes);

            match OnionPacket::create_multi_layer(&hop_list, &payload) {
              Ok((packet, _shared_secrets)) => {
                if let Some(entry) = circuit.entry_node() {
                  if let Err(e) = node.send_onion_packet(&entry.peer_id, &packet) {
                    app.status_message = format!("Failed to send via onion: {}", e);
                  }
                }
              }
              Err(e) => {
                app.status_message = format!("Failed to create onion packet: {}", e);
              }
            }
          }
          Err(_) => {
            app.status_message = String::from("Not enough relay peers for onion routing");
          }
        }
      } else {
        app.status_message = String::from("No onion key for peer");
      }
    } else if let Err(e) = node.send_encrypted_message(&peer_id, &msg_bytes) {
      app.status_message = format!("Failed to send: {}", e);
    }
  }

  for addr_str in app.take_pending_connections() {
    if let Err(e) = node.add_bootstrap_peer(&addr_str).await {
      app.status_message = format!("Failed to connect: {}", e);
    }
  }

  for peer_id in app.take_pending_key_exchanges() {
    if let Err(e) = node.initiate_key_exchange(peer_id) {
      app.status_message = format!("Failed to initiate key exchange: {}", e);
    }
  }

  for domain in app.take_pending_dns_lookups() {
    if let Some(resolver) = dns_resolver {
      match resolver.lookup(&domain).await {
        Ok(Some(identity)) => {
          app.add_contact_from_dns(&domain, identity.public_key);
        }
        Ok(None) => {
          app.status_message = format!("No chat key found for {}", domain);
        }
        Err(e) => {
          app.status_message = format!("DNS lookup failed: {}", e);
        }
      }
    } else {
      app.status_message = String::from("DNS resolver not available");
    }
  }

  for peer_id in app.take_pending_peer_removals() {
    node.remove_peer(&peer_id);
  }

  for (peer_id, address) in app.take_pending_address_removals() {
    node.remove_peer_address(&peer_id, &address);
  }

  for peer_id in app.take_pending_peer_lookups() {
    node.find_peer(peer_id).await;
  }

  if let Some(enabled) = app.take_pending_mdns_toggle() {
    node.set_mdns_enabled(enabled);
  }

  app.clear_selected_unread();
}

#[tokio::main]
async fn main() -> Result<()> {
  let log_path = get_base_dir()
    .map(|p| p.join("torque.log"))
    .unwrap_or_else(|_| std::path::PathBuf::from("torque.log"));
  if let Some(parent) = log_path.parent() {
    let _ = std::fs::create_dir_all(parent);
  }
  let log_file = std::fs::File::create(&log_path).ok();
  if let Some(file) = log_file {
    tracing_subscriber::fmt()
      .with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env()
          .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
      )
      .with_writer(file)
      .with_ansi(false)
      .init();
  }

  info!("Starting Torque...");

  let mut terminal = setup_terminal()?;

  let identity = match run_startup(&mut terminal).await {
    Some(id) => id,
    None => {
      restore_terminal(&mut terminal)?;
      println!("Startup cancelled");
      return Ok(());
    }
  };

  info!("Identity loaded: {}", identity.peer_id());

  let bootstrap_nodes: Vec<String> = std::env::args().skip(1).collect();

  let persistence = Persistence::new(&identity);

  let mut node = Node::new(identity).await?;

  let (event_tx, event_rx) = mpsc::channel(100);
  node.set_event_tx(event_tx);

  let app = App::new();

  let result = run_app(
    &mut terminal,
    app,
    node,
    event_rx,
    bootstrap_nodes,
    persistence,
  )
  .await;

  restore_terminal(&mut terminal)?;

  if let Err(e) = result {
    error!("Application error: {}", e);
    eprintln!("Error: {}", e);
    return Err(e);
  }

  println!("Goodbye!");
  Ok(())
}
