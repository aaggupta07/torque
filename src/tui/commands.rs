use libp2p::PeerId;
use tracing::{info, warn};

use super::app::{copy_text_to_clipboard, App, Contact};

pub fn execute_command(app: &mut App, command_input: &str) {
  let parts: Vec<String> = command_input
    .trim()
    .splitn(2, ' ')
    .map(|s| s.to_string())
    .collect();
  let cmd = parts.first().map(|s| s.as_str()).unwrap_or("");
  let arg = parts.get(1).map(|s| s.as_str()).unwrap_or("");

  match cmd {
    "q" | "quit" => cmd_quit(app),
    "help" | "h" => cmd_help(app),
    "add" | "a" => cmd_add(app, arg),
    "nick" | "nickname" => cmd_nickname(app, arg),
    "remove" | "rm" => cmd_remove(app),
    "connect" | "c" => cmd_connect(app, arg),
    "fingerprint" | "fp" => cmd_fingerprint(app),
    "peers" | "known" => cmd_peers(app),
    "lookup" | "dns" => cmd_lookup(app, arg),
    "onion" | "tor" => cmd_onion(app),
    "mdns" => cmd_mdns(app),
    "id" | "peerid" => cmd_id(app),
    "addr" | "address" | "multiaddr" => cmd_addr(app),
    "dnsrec" | "record" => cmd_dnsrec(app),
    "wipe" => cmd_wipe(app),
    "clear" => cmd_clear(app),
    _ => {
      app.status_message = format!("Unknown command: {}", cmd);
    }
  }
}

fn cmd_quit(app: &mut App) {
  app.quit();
}

fn cmd_help(app: &mut App) {
  app.close_all_popups();
  app.show_help = true;
}

fn cmd_add(app: &mut App, arg: &str) {
  if !arg.is_empty() {
    add_contact_by_id(app, arg);
  } else {
    app.status_message = String::from("Usage: :add <peer_id or multiaddr>");
  }
}

fn cmd_nickname(app: &mut App, arg: &str) {
  if let Some(idx) = app.selected_contact {
    if !arg.is_empty() {
      if let Some(contact) = app.contacts.get_mut(idx) {
        contact.nickname = Some(arg.to_string());
        app.status_message = format!("Nickname set to '{}'", arg);
      }
    } else {
      app.status_message = String::from("Usage: :nick <nickname>");
    }
  } else {
    app.status_message = String::from("Select a contact first");
  }
}

fn cmd_remove(app: &mut App) {
  if let Some(idx) = app.selected_contact {
    let contact = app.contacts.remove(idx);
    app.messages.remove(&contact.peer_id);
    app.selected_contact = if app.contacts.is_empty() {
      None
    } else {
      Some(idx.min(app.contacts.len() - 1))
    };
    app.status_message = format!("Removed contact {}", contact.display_name());
  }
}

fn cmd_connect(app: &mut App, arg: &str) {
  if !arg.is_empty() {
    app.pending_connections.push(arg.to_string());
    app.status_message = format!("Connecting to {}", arg);
  } else {
    app.status_message = String::from("Usage: :connect <multiaddr>");
  }
}

fn cmd_fingerprint(app: &mut App) {
  app.close_all_popups();
  app.show_fingerprint = true;
}

fn cmd_peers(app: &mut App) {
  app.close_all_popups();
  app.show_peers = true;
}

fn cmd_lookup(app: &mut App, arg: &str) {
  if !arg.is_empty() {
    app.pending_dns_lookups.push(arg.to_string());
    app.status_message = format!("Looking up {}...", arg);
  } else {
    app.status_message = String::from("Usage: :lookup <domain>");
  }
}

fn cmd_onion(app: &mut App) {
  app.use_onion_routing = !app.use_onion_routing;
  if app.use_onion_routing {
    app.status_message = String::from("Onion routing enabled");
  } else {
    app.status_message = String::from("Onion routing disabled");
  }
}

fn cmd_mdns(app: &mut App) {
  app.mdns_enabled = !app.mdns_enabled;
  app.pending_mdns_toggle = true;
  if app.mdns_enabled {
    app.status_message = String::from("mDNS enabled");
  } else {
    app.status_message = String::from("mDNS disabled");
  }
}

fn cmd_id(app: &mut App) {
  if let Some(peer_id) = app.local_peer_id {
    app.copy_to_clipboard(&peer_id.to_string());
  } else {
    app.status_message = String::from("Peer ID not available yet");
  }
}

fn cmd_addr(app: &mut App) {
  if let Some(peer_id) = app.local_peer_id {
    if let Some(addr) = app.get_best_address() {
      let multiaddr = format!("{}/p2p/{}", addr, peer_id);
      app.copy_to_clipboard(&multiaddr);
    } else {
      app.status_message = String::from("No address available yet");
    }
  } else {
    app.status_message = String::from("Peer ID not available yet");
  }
}

fn cmd_dnsrec(app: &mut App) {
  if let Some(public_key) = app.local_public_key {
    let dns_record = format!("ed25519:{}", hex::encode(public_key));
    info!("DNS record: {}", dns_record);
    match copy_text_to_clipboard(&dns_record) {
      Ok(_) => {
        app.status_message = String::from("Copied! Add as TXT record at _chatkey.yourdomain.com");
      }
      Err(e) => {
        warn!("Failed to copy to clipboard: {}", e);
        app.status_message = String::from("Failed to copy (see logs for record)");
      }
    }
  } else {
    app.status_message = String::from("Public key not available yet");
  }
}

fn cmd_wipe(app: &mut App) {
  app.pending_wipe = true;
  app.status_message = String::from("Wiping all data and quitting...");
  app.quit();
}

fn cmd_clear(app: &mut App) {
  if let Some(idx) = app.selected_contact {
    if let Some(contact) = app.contacts.get(idx) {
      let display_name = contact.display_name();
      app.messages.remove(&contact.peer_id);
      app.chat_scroll = 0;
      app.chat_scroll_max = 0;
      app.status_message = format!("Cleared chat with {}", display_name);
    }
  } else {
    app.status_message = String::from("Select a contact first");
  }
}

fn add_contact_by_id(app: &mut App, id_str: &str) {
  if let Ok(peer_id) = id_str.parse::<PeerId>() {
    let is_new = !app.contacts.iter().any(|c| c.peer_id == peer_id);
    if is_new {
      app.contacts.push(Contact::new(peer_id));
    }

    app.pending_peer_lookups.push(peer_id);
    let short_id: String = id_str.chars().take(12).collect();
    if is_new {
      app.status_message = format!("Added {}, searching DHT...", short_id);
    } else {
      app.status_message = format!("Searching DHT for {}...", short_id);
    }
  } else if id_str.starts_with('/') {
    app.pending_connections.push(id_str.to_string());
    app.status_message = format!("Connecting to {}", id_str);
  } else {
    app.status_message = String::from("Invalid peer ID or multiaddr");
  }
}
