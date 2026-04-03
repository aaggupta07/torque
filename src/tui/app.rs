use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use libp2p::PeerId;
use tracing::{info, warn};

use crate::network::{address_utils, NodeEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
  Contacts,
  Chat,
  Input,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactStatus {
  Online,
  Offline,
  Connecting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
  Normal,
  Editing,
  Command,
  Search,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
  None,
  AddContact,
  RemoveContact,
  Nickname,
  Connect,
  Help,
}

#[derive(Debug, Clone)]
pub struct Contact {
  pub peer_id: PeerId,
  pub nickname: Option<String>,
  pub status: ContactStatus,
  pub has_session: bool,
  pub unread_count: usize,
  pub last_seen: Option<SystemTime>,
  pub addresses: Vec<String>,
}

impl Contact {
  pub fn new(peer_id: PeerId) -> Self {
    Self {
      peer_id,
      nickname: None,
      status: ContactStatus::Offline,
      has_session: false,
      unread_count: 0,
      last_seen: None,
      addresses: Vec::new(),
    }
  }

  pub fn display_name(&self) -> String {
    self.nickname.clone().unwrap_or_else(|| self.short_id())
  }

  pub fn short_id(&self) -> String {
    short_peer_id(&self.peer_id)
  }
}

#[derive(Debug, Clone)]
pub struct DisplayMessage {
  pub from: PeerId,
  pub content: String,
  pub timestamp: SystemTime,
  pub is_outgoing: bool,
}

pub struct App {
  pub running: bool,
  pub focus: Focus,
  pub input_mode: InputMode,
  pub input: String,
  pub cursor_position: usize,
  pub command_cursor_position: usize,
  pub command_input: String,
  pub current_command: Command,
  pub contacts: Vec<Contact>,
  pub selected_contact: Option<usize>,
  pub messages: HashMap<PeerId, Vec<DisplayMessage>>,
  pub chat_scroll: usize,
  pub chat_scroll_max: usize,
  pub contact_scroll: usize,
  pub local_peer_id: Option<PeerId>,
  pub local_public_key: Option<[u8; 32]>,
  pub status_message: String,
  pub network_status: String,
  pub connected_peers: usize,
  pub connected_peer_ids: HashSet<PeerId>,
  pub listen_addrs: Vec<String>,
  pub external_addrs: Vec<String>,
  pub outgoing_messages: Vec<(PeerId, String)>,
  pub pending_connections: Vec<String>,
  pub pending_key_exchanges: Vec<PeerId>,
  pub pending_dns_lookups: Vec<String>,
  pub use_onion_routing: bool,
  pub mdns_enabled: bool,
  pub pending_mdns_toggle: bool,
  pub available_relay_count: usize,
  pub show_help: bool,
  pub help_scroll: usize,
  pub help_scroll_max: usize,
  pub show_fingerprint: bool,
  pub show_peers: bool,
  pub peers_scroll: usize,
  pub peers_scroll_max: usize,
  pub known_peers: Vec<(PeerId, Vec<String>)>,
  pub selected_peer: Option<usize>,
  pub selected_address: Option<usize>,
  pub pending_peer_removals: Vec<PeerId>,
  pub pending_address_removals: Vec<(PeerId, String)>,
  pub pending_peer_lookups: Vec<PeerId>,
  pub search_query: String,
  pub search_matches: Vec<usize>,
  pub search_index: usize,
  pub pending_wipe: bool,
}

impl Default for App {
  fn default() -> Self {
    Self::new()
  }
}

impl App {
  pub fn new() -> Self {
    Self {
      running: true,
      focus: Focus::Input,
      input_mode: InputMode::Normal,
      input: String::new(),
      command_cursor_position: 0,
      cursor_position: 0,
      command_input: String::new(),
      current_command: Command::None,
      contacts: Vec::new(),
      selected_contact: None,
      messages: HashMap::new(),
      chat_scroll: 0,
      chat_scroll_max: 0,
      contact_scroll: 0,
      local_peer_id: None,
      local_public_key: None,
      status_message: String::from("Welcome to Torque"),
      network_status: String::from("Initializing..."),
      connected_peers: 0,
      connected_peer_ids: HashSet::new(),
      listen_addrs: Vec::new(),
      external_addrs: Vec::new(),
      outgoing_messages: Vec::new(),
      pending_connections: Vec::new(),
      pending_key_exchanges: Vec::new(),
      pending_dns_lookups: Vec::new(),
      use_onion_routing: false,
      mdns_enabled: false,
      pending_mdns_toggle: false,
      available_relay_count: 0,
      show_help: false,
      help_scroll: 0,
      help_scroll_max: 0,
      show_fingerprint: false,
      show_peers: false,
      peers_scroll: 0,
      peers_scroll_max: 0,
      known_peers: Vec::new(),
      selected_peer: None,
      selected_address: None,
      pending_peer_removals: Vec::new(),
      pending_address_removals: Vec::new(),
      pending_peer_lookups: Vec::new(),
      search_query: String::new(),
      search_matches: Vec::new(),
      search_index: 0,
      pending_wipe: false,
    }
  }

  pub fn set_local_peer_id(&mut self, peer_id: PeerId) {
    self.local_peer_id = Some(peer_id);
  }

  pub fn set_local_public_key(&mut self, public_key: [u8; 32]) {
    self.local_public_key = Some(public_key);
  }

  pub fn copy_to_clipboard(&mut self, text: &str) {
    info!("Copied to clipboard: {}", text);
    match copy_text_to_clipboard(text) {
      Ok(_) => {
        self.status_message = String::from("Copied to clipboard");
      }
      Err(e) => {
        warn!("Failed to copy to clipboard: {}", e);
        self.status_message = String::from("Failed to copy (see logs)");
      }
    }
  }

  pub fn set_listen_addrs(&mut self, addrs: Vec<String>) {
    self.listen_addrs = addrs;
    if !self.listen_addrs.is_empty() {
      self.network_status = String::from("Listening");
    }
  }

  pub fn set_known_peers(&mut self, peers: Vec<(PeerId, Vec<String>)>) {
    self.known_peers = peers;
  }

  pub fn quit(&mut self) {
    self.running = false;
  }

  pub fn close_all_popups(&mut self) {
    self.show_help = false;
    self.show_fingerprint = false;
    self.show_peers = false;
  }

  pub fn handle_key_event(&mut self, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
      match key.code {
        KeyCode::Char('c') | KeyCode::Char('q') => {
          self.quit();
          return;
        }
        KeyCode::Char('h') => {
          if self.show_help {
            self.show_help = false;
          } else {
            self.close_all_popups();
            self.show_help = true;
          }
          return;
        }
        _ => {}
      }
    }

    if key.code == KeyCode::Esc {
      if self.show_help {
        self.show_help = false;
        self.help_scroll = 0;
        return;
      }
      if self.show_fingerprint {
        self.show_fingerprint = false;
        return;
      }
      if self.show_peers {
        self.show_peers = false;
        self.selected_peer = None;
        self.selected_address = None;
        self.peers_scroll = 0;
        return;
      }

      if self.input_mode == InputMode::Command {
        self.input_mode = InputMode::Normal;
        self.command_input.clear();
        self.command_cursor_position = 0;
        self.current_command = Command::None;
        return;
      }
      if self.input_mode == InputMode::Editing {
        self.input_mode = InputMode::Normal;
        return;
      }
      if self.input_mode == InputMode::Search {
        self.input_mode = InputMode::Normal;
        self.search_query.clear();
        self.search_matches.clear();
        self.search_index = 0;
        return;
      }
    }

    if self.show_help {
      self.handle_help_popup_key(key);
      return;
    }

    if self.show_peers {
      self.handle_peers_popup_key(key);
      return;
    }

    match self.input_mode {
      InputMode::Normal => self.handle_normal_mode(key),
      InputMode::Editing => self.handle_editing_mode(key),
      InputMode::Command => self.handle_command_mode(key),
      InputMode::Search => self.handle_search_mode(key),
    }
  }

  fn handle_help_popup_key(&mut self, key: KeyEvent) {
    match key.code {
      KeyCode::Char('j') | KeyCode::Down => {
        if self.help_scroll < self.help_scroll_max {
          self.help_scroll = self.help_scroll.saturating_add(1);
        }
      }
      KeyCode::Char('k') | KeyCode::Up => {
        self.help_scroll = self.help_scroll.saturating_sub(1);
      }
      _ => {}
    }
  }

  fn handle_peers_popup_key(&mut self, key: KeyEvent) {
    let all_addrs: Vec<(usize, usize)> = self
      .known_peers
      .iter()
      .enumerate()
      .flat_map(|(peer_idx, (_, addrs))| {
        addrs
          .iter()
          .enumerate()
          .map(move |(addr_idx, _)| (peer_idx, addr_idx))
      })
      .collect();

    let current_flat_idx =
      if let (Some(peer_idx), Some(addr_idx)) = (self.selected_peer, self.selected_address) {
        all_addrs
          .iter()
          .position(|(p, a)| *p == peer_idx && *a == addr_idx)
      } else {
        None
      };

    match key.code {
      KeyCode::Char('j') | KeyCode::Down => {
        if all_addrs.is_empty() {
          return;
        }
        let new_idx = match current_flat_idx {
          None => 0,
          Some(i) => (i + 1).min(all_addrs.len() - 1),
        };
        if let Some((peer_idx, addr_idx)) = all_addrs.get(new_idx) {
          self.selected_peer = Some(*peer_idx);
          self.selected_address = Some(*addr_idx);
        }
        if self.peers_scroll < self.peers_scroll_max {
          self.peers_scroll = self.peers_scroll.saturating_add(1);
        }
      }
      KeyCode::Char('k') | KeyCode::Up => {
        if all_addrs.is_empty() {
          return;
        }
        let new_idx = match current_flat_idx {
          None => 0,
          Some(i) => i.saturating_sub(1),
        };
        if let Some((peer_idx, addr_idx)) = all_addrs.get(new_idx) {
          self.selected_peer = Some(*peer_idx);
          self.selected_address = Some(*addr_idx);
        }
        self.peers_scroll = self.peers_scroll.saturating_sub(1);
      }
      KeyCode::PageDown => {
        if self.peers_scroll < self.peers_scroll_max {
          self.peers_scroll = (self.peers_scroll + 10).min(self.peers_scroll_max);
        }
      }
      KeyCode::PageUp => {
        self.peers_scroll = self.peers_scroll.saturating_sub(10);
      }
      KeyCode::Char('d') | KeyCode::Delete => {
        if let (Some(peer_idx), Some(addr_idx)) = (self.selected_peer, self.selected_address) {
          if let Some((peer_id, addrs)) = self.known_peers.get_mut(peer_idx) {
            if addr_idx < addrs.len() {
              let removed = addrs.remove(addr_idx);
              self
                .pending_address_removals
                .push((*peer_id, removed.clone()));
              let short_addr = if removed.len() > 30 {
                format!("{}...", &removed[..27])
              } else {
                removed
              };
              self.status_message = format!("Removed: {}", short_addr);
              if addrs.is_empty() {
                let (peer_id, _) = self.known_peers.remove(peer_idx);
                self.pending_peer_removals.push(peer_id);
              }
              let new_all_addrs: Vec<(usize, usize)> = self
                .known_peers
                .iter()
                .enumerate()
                .flat_map(|(pi, (_, addrs))| addrs.iter().enumerate().map(move |(ai, _)| (pi, ai)))
                .collect();
              if new_all_addrs.is_empty() {
                self.selected_peer = None;
                self.selected_address = None;
              } else {
                let new_flat_idx = current_flat_idx.unwrap_or(0).min(new_all_addrs.len() - 1);
                if let Some((pi, ai)) = new_all_addrs.get(new_flat_idx) {
                  self.selected_peer = Some(*pi);
                  self.selected_address = Some(*ai);
                }
              }
            }
          }
        }
      }
      KeyCode::Char('y') => {
        if let (Some(peer_idx), Some(addr_idx)) = (self.selected_peer, self.selected_address) {
          if let Some((_, addrs)) = self.known_peers.get(peer_idx) {
            if let Some(addr) = addrs.get(addr_idx) {
              copy_text_to_clipboard(addr).ok();
              self.status_message = String::from("Copied address to clipboard");
            }
          }
        }
      }
      _ => {}
    }
  }

  fn handle_normal_mode(&mut self, key: KeyEvent) {
    match key.code {
      KeyCode::Char(':') => {
        self.input_mode = InputMode::Command;
        self.command_input.clear();
      }
      KeyCode::Char('i') | KeyCode::Enter => {
        if self.focus == Focus::Input || self.focus == Focus::Chat {
          self.input_mode = InputMode::Editing;
          self.focus = Focus::Input;
        }
      }
      KeyCode::Char('j') | KeyCode::Down => {
        self.move_selection_down();
      }
      KeyCode::Char('k') | KeyCode::Up => {
        self.move_selection_up();
      }
      KeyCode::Char('h') | KeyCode::Left => {
        self.focus = Focus::Contacts;
      }
      KeyCode::Char('l') | KeyCode::Right => {
        self.focus = Focus::Chat;
      }
      KeyCode::Tab => {
        self.cycle_focus();
      }
      KeyCode::Char('f') => {
        if self.selected_contact.is_some() {
          if self.show_fingerprint {
            self.show_fingerprint = false;
          } else {
            self.close_all_popups();
            self.show_fingerprint = true;
          }
        }
      }
      KeyCode::Char('c') => {
        if let Some(idx) = self.selected_contact {
          if let Some(contact) = self.contacts.get(idx) {
            if contact.has_session {
              self.status_message = String::from("Already have a secure session");
            } else if contact.status == ContactStatus::Online {
              self.pending_key_exchanges.push(contact.peer_id);
              self.status_message =
                format!("Initiating key exchange with {}", contact.display_name());
            } else {
              self.status_message =
                format!("Cannot connect: {} is offline", contact.display_name());
            }
          }
        } else {
          self.status_message = String::from("Select a contact first");
        }
      }
      KeyCode::Char('y') => {
        if let Some(peer_id) = self.local_peer_id {
          self.copy_to_clipboard(&peer_id.to_string());
        } else {
          self.status_message = String::from("Peer ID not available yet");
        }
      }
      KeyCode::Char('/') => {
        self.input_mode = InputMode::Search;
        self.search_query.clear();
        self.search_matches.clear();
        self.search_index = 0;
      }
      _ => {}
    }
  }

  /// Returns the index of the character before idx in s
  fn char_idx_before(&self, s: &str, idx: usize) -> usize {
    let range = std::ops::Range {
      start: idx.saturating_sub(4),
      end: idx,
    };
    for i in range.rev() {
      if s[i..].chars().next().is_some() {
        return i;
      }
    }
    panic!("Invalid idx");
  }

  fn handle_editing_mode(&mut self, key: KeyEvent) {
    match key.code {
      KeyCode::Enter => {
        self.send_current_message();
        self.cursor_position = 0;
      }
      KeyCode::Char(c) => {
        self.input.insert(self.cursor_position, c);
        self.cursor_position += c.len_utf8();
      }

      KeyCode::Backspace => {
        if self.cursor_position > 0 {
          let idx = self.char_idx_before(&self.input, self.cursor_position);
          self.input.remove(idx);
          self.cursor_position = idx;
        }
      }
      KeyCode::Delete => {
        if self.cursor_position < self.input.len() {
          self.input.remove(self.cursor_position);
        }
      }
      KeyCode::Left => {
        if self.cursor_position > 0 {
          self.cursor_position = self.char_idx_before(&self.input, self.cursor_position);
        }
      }
      KeyCode::Right => {
        if self.cursor_position < self.input.len() {
          let c: char = self.input[self.cursor_position..].chars().next().unwrap();
          self.cursor_position += c.len_utf8();
        }
      }
      KeyCode::Home => {
        self.cursor_position = 0;
      }
      KeyCode::End => {
        self.cursor_position = self.input.len();
      }
      _ => {}
    }
  }

  fn handle_command_mode(&mut self, key: KeyEvent) {
    match key.code {
      KeyCode::Enter => {
        self.execute_command();
        self.command_cursor_position = 0;
      }

      KeyCode::Char(c) => {
        self.command_input.insert(self.command_cursor_position, c);
        self.command_cursor_position += c.len_utf8();
      }

      KeyCode::Backspace => {
        if self.command_cursor_position > 0 {
          let idx = self.char_idx_before(&self.command_input, self.command_cursor_position);
          self.command_input.remove(idx);
          self.command_cursor_position = idx;
        }
      }
      KeyCode::Delete => {
        if self.command_cursor_position < self.command_input.len() {
          self.command_input.remove(self.command_cursor_position);
        }
      }
      KeyCode::Left => {
        if self.command_cursor_position > 0 {
          self.command_cursor_position =
            self.char_idx_before(&self.command_input, self.command_cursor_position);
        }
      }
      KeyCode::Right => {
        if self.command_cursor_position < self.command_input.len() {
          let c: char = self.command_input[self.cursor_position..]
            .chars()
            .next()
            .unwrap();
          self.command_cursor_position += c.len_utf8();
        }
      }
      KeyCode::Home => {
        self.command_cursor_position = 0;
      }
      KeyCode::End => {
        self.command_cursor_position = self.command_input.len();
      }
      _ => {}
    }
  }

  fn handle_search_mode(&mut self, key: KeyEvent) {
    match key.code {
      KeyCode::Enter => {
        if !self.search_matches.is_empty() {
          self.next_search_match();
        }
        self.input_mode = InputMode::Normal;
      }
      KeyCode::Down => {
        self.next_search_match();
      }
      KeyCode::Up => {
        self.prev_search_match();
      }
      KeyCode::Char('n') if key.modifiers.contains(KeyModifiers::CONTROL) => {
        self.next_search_match();
      }
      KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
        self.prev_search_match();
      }
      KeyCode::Char(c) => {
        self.search_query.push(c);
        self.update_search_matches();
      }
      KeyCode::Backspace => {
        self.search_query.pop();
        self.update_search_matches();
      }
      _ => {}
    }
  }

  fn update_search_matches(&mut self) {
    self.search_matches.clear();
    self.search_index = 0;

    if self.search_query.is_empty() {
      return;
    }

    let query = self.search_query.to_lowercase();

    if let Some(peer_id) = self.selected_peer_id() {
      if let Some(messages) = self.messages.get(&peer_id) {
        for (idx, msg) in messages.iter().enumerate() {
          if msg.content.to_lowercase().contains(&query) {
            self.search_matches.push(idx);
          }
        }
      }
    }
  }

  fn next_search_match(&mut self) {
    if self.search_matches.is_empty() {
      return;
    }
    self.search_index = (self.search_index + 1) % self.search_matches.len();
    self.scroll_to_search_match();
  }

  fn prev_search_match(&mut self) {
    if self.search_matches.is_empty() {
      return;
    }
    self.search_index = if self.search_index == 0 {
      self.search_matches.len() - 1
    } else {
      self.search_index - 1
    };
    self.scroll_to_search_match();
  }

  fn scroll_to_search_match(&mut self) {
    if let Some(&msg_idx) = self.search_matches.get(self.search_index) {
      if let Some(peer_id) = self.selected_peer_id() {
        if let Some(messages) = self.messages.get(&peer_id) {
          let total = messages.len();
          if msg_idx < total {
            self.chat_scroll = total.saturating_sub(msg_idx + 1);
          }
        }
      }
    }
  }

  fn execute_command(&mut self) {
    super::commands::execute_command(self, &self.command_input.clone());
    self.input_mode = InputMode::Normal;
    self.command_input.clear();
    self.command_cursor_position = 0;
  }

  fn send_current_message(&mut self) {
    if self.input.trim().is_empty() {
      return;
    }

    if let Some(idx) = self.selected_contact {
      if let Some(contact) = self.contacts.get(idx) {
        if !contact.has_session {
          if contact.status == ContactStatus::Online {
            self.status_message =
              String::from("No secure session. Press 'c' to initiate key exchange.");
          } else {
            self.status_message = String::from("Cannot send: peer is offline");
          }
          return;
        }

        if self.use_onion_routing && self.available_relay_count < 2 {
          self.status_message = String::from("Not enough relay peers for onion routing");
          return;
        }

        let peer_id = contact.peer_id;
        let content = self.input.clone();

        let msg = DisplayMessage {
          from: self.local_peer_id.unwrap_or(peer_id),
          content: content.clone(),
          timestamp: SystemTime::now(),
          is_outgoing: true,
        };
        self.messages.entry(peer_id).or_default().push(msg);
        self.outgoing_messages.push((peer_id, content));

        self.input.clear();
        self.cursor_position = 0;
        self.scroll_chat_to_bottom();
      }
    } else {
      self.status_message = String::from("Select a contact first");
    }
  }

  fn move_selection_down(&mut self) {
    match self.focus {
      Focus::Contacts => {
        if !self.contacts.is_empty() {
          self.selected_contact = Some(
            self
              .selected_contact
              .map(|i| (i + 1).min(self.contacts.len() - 1))
              .unwrap_or(0),
          );
        }
      }
      Focus::Chat => {
        self.chat_scroll = self.chat_scroll.saturating_sub(1);
      }
      Focus::Input => {}
    }
  }

  fn move_selection_up(&mut self) {
    match self.focus {
      Focus::Contacts => {
        if let Some(i) = self.selected_contact {
          self.selected_contact = Some(i.saturating_sub(1));
        }
      }
      Focus::Chat => {
        if self.chat_scroll < self.chat_scroll_max {
          self.chat_scroll = self.chat_scroll.saturating_add(1);
        }
      }
      Focus::Input => {
        self.focus = Focus::Chat;
      }
    }
  }

  fn cycle_focus(&mut self) {
    self.focus = match self.focus {
      Focus::Contacts => Focus::Chat,
      Focus::Chat => Focus::Input,
      Focus::Input => Focus::Contacts,
    };
  }

  pub fn scroll_chat_to_bottom(&mut self) {
    self.chat_scroll = 0;
  }

  pub fn handle_node_event(&mut self, event: NodeEvent) {
    match event {
      NodeEvent::PeerConnected { peer_id } => {
        self.connected_peer_ids.insert(peer_id);
        self.connected_peers = self.connected_peer_ids.len();
        self.network_status = pluralize(self.connected_peers, "peer", "peers");

        if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
          contact.status = ContactStatus::Online;
          contact.last_seen = Some(SystemTime::now());
        }

        self.status_message = format!("Peer connected: {}", short_peer_id(&peer_id));
      }
      NodeEvent::PeerDisconnected { peer_id } => {
        self.connected_peer_ids.remove(&peer_id);
        self.connected_peers = self.connected_peer_ids.len();
        self.network_status = pluralize(self.connected_peers, "peer", "peers");

        if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
          contact.status = ContactStatus::Offline;
          contact.has_session = false;
        }

        self.status_message = format!("Peer disconnected: {}", short_peer_id(&peer_id));
      }
      NodeEvent::PeerFound { peer_id, addresses } => {
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
          contact.addresses = addresses.clone();
        }

        for addr in &addresses {
          let dial_addr = format!(
            "{}/p2p/{}",
            addr.trim_end_matches(&format!("/p2p/{}", peer_id)),
            peer_id
          );
          self.pending_connections.push(dial_addr);
        }

        self.status_message = format!(
          "Found {} via DHT ({})",
          short_peer_id(&peer_id),
          pluralize(addresses.len(), "address", "addresses")
        );
      }
      NodeEvent::PeerNotFound { peer_id } => {
        let is_connected = self
          .contacts
          .iter()
          .any(|c| c.peer_id == peer_id && c.status == ContactStatus::Online);
        if !is_connected {
          self.status_message = format!("Peer {} not found in DHT", short_peer_id(&peer_id));
        }
      }
      NodeEvent::KeyExchangeCompleted { peer_id } => {
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
          contact.has_session = true;
          self.status_message =
            format!("Secure session established with {}", contact.display_name());
        }
      }
      NodeEvent::MessageReceived { from, message } => {
        let content = String::from_utf8_lossy(&message).to_string();
        let msg = DisplayMessage {
          from,
          content,
          timestamp: SystemTime::now(),
          is_outgoing: false,
        };

        self.messages.entry(from).or_default().push(msg);

        if !self.contacts.iter().any(|c| c.peer_id == from) {
          let mut contact = Contact::new(from);
          contact.status = ContactStatus::Online;
          contact.last_seen = Some(SystemTime::now());
          contact.unread_count = 1;
          self.contacts.push(contact);
          self.status_message = format!("New message from {}", short_peer_id(&from));
        } else {
          let is_selected = self
            .selected_contact
            .and_then(|i| self.contacts.get(i))
            .map(|c| c.peer_id == from)
            .unwrap_or(false);

          if !is_selected {
            if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == from) {
              contact.unread_count += 1;
            }
          } else {
            self.scroll_chat_to_bottom();
          }

          self.status_message = format!("Message from {}", short_peer_id(&from));
        }
      }
      NodeEvent::Error { message } => {
        self.status_message = format!("Error: {}", message);
      }
      NodeEvent::ConnectionFailed { peer_id, error: _ } => {
        if let Some(peer_id) = peer_id {
          if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
            contact.status = ContactStatus::Offline;
          }
        }
      }
      NodeEvent::KeyExchangeFailed { peer_id, error } => {
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
          self.status_message = format!(
            "Key exchange failed with {}: {}",
            contact.display_name(),
            Self::simplify_error(&error)
          );
        } else {
          self.status_message = format!("Key exchange failed: {}", Self::simplify_error(&error));
        }
      }
      NodeEvent::MessageSendFailed { peer_id, error } => {
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
          self.status_message = format!(
            "Failed to send to {}: {}",
            contact.display_name(),
            Self::simplify_error(&error)
          );
        } else {
          self.status_message = format!("Message send failed: {}", Self::simplify_error(&error));
        }
      }
      NodeEvent::ExternalAddrDiscovered { address } => {
        if !self.external_addrs.contains(&address) {
          self.external_addrs.push(address.clone());
          self.status_message = format!("External address: {}", address);
          if self.connected_peers == 0 {
            self.network_status = String::from("External");
          }
        }
      }
      NodeEvent::ExternalAddrExpired { address } => {
        self.external_addrs.retain(|a| a != &address);
        self.status_message = format!("External address expired: {}", address);
        if self.external_addrs.is_empty() && self.connected_peers == 0 {
          self.network_status = String::from("Listening");
        }
      }
      NodeEvent::ListenAddrNew { address } => {
        if !self.listen_addrs.contains(&address) {
          self.listen_addrs.push(address);
        }
      }
    }
  }

  pub fn selected_peer_id(&self) -> Option<PeerId> {
    self
      .selected_contact
      .and_then(|i| self.contacts.get(i))
      .map(|c| c.peer_id)
  }

  pub fn clear_selected_unread(&mut self) {
    if let Some(idx) = self.selected_contact {
      if let Some(contact) = self.contacts.get_mut(idx) {
        contact.unread_count = 0;
      }
    }
  }

  pub fn take_outgoing_messages(&mut self) -> Vec<(PeerId, String)> {
    std::mem::take(&mut self.outgoing_messages)
  }

  pub fn get_best_address(&self) -> Option<&String> {
    let all_addrs: Vec<&String> = self
      .external_addrs
      .iter()
      .chain(self.listen_addrs.iter())
      .collect();

    let wan = all_addrs
      .iter()
      .find(|addr| address_utils::is_wan_address(addr));
    if let Some(addr) = wan {
      return Some(addr);
    }

    let lan = all_addrs
      .iter()
      .find(|addr| address_utils::is_lan_address(addr));
    if let Some(addr) = lan {
      return Some(addr);
    }

    all_addrs.into_iter().next()
  }

  pub fn take_pending_connections(&mut self) -> Vec<String> {
    std::mem::take(&mut self.pending_connections)
  }

  pub fn take_pending_key_exchanges(&mut self) -> Vec<PeerId> {
    std::mem::take(&mut self.pending_key_exchanges)
  }

  pub fn take_pending_dns_lookups(&mut self) -> Vec<String> {
    std::mem::take(&mut self.pending_dns_lookups)
  }

  pub fn take_pending_peer_removals(&mut self) -> Vec<PeerId> {
    std::mem::take(&mut self.pending_peer_removals)
  }

  pub fn take_pending_address_removals(&mut self) -> Vec<(PeerId, String)> {
    std::mem::take(&mut self.pending_address_removals)
  }

  pub fn take_pending_peer_lookups(&mut self) -> Vec<PeerId> {
    std::mem::take(&mut self.pending_peer_lookups)
  }

  pub fn take_pending_mdns_toggle(&mut self) -> Option<bool> {
    if self.pending_mdns_toggle {
      self.pending_mdns_toggle = false;
      Some(self.mdns_enabled)
    } else {
      None
    }
  }

  pub fn add_contact_from_dns(&mut self, domain: &str, public_key: [u8; 32]) {
    if let Ok(ed25519_pubkey) = libp2p::identity::ed25519::PublicKey::try_from_bytes(&public_key) {
      let libp2p_pubkey = libp2p::identity::PublicKey::from(ed25519_pubkey);
      let peer_id = PeerId::from_public_key(&libp2p_pubkey);

      if !self.contacts.iter().any(|c| c.peer_id == peer_id) {
        let mut contact = Contact::new(peer_id);
        contact.nickname = Some(domain.to_string());
        self.contacts.push(contact);
        self.status_message = format!("Added {} from DNS", domain);
      } else {
        self.status_message = format!("{} already in contacts", domain);
      }
    } else {
      self.status_message = format!("Invalid public key for {}", domain);
    }
  }

  fn simplify_error(error: &str) -> &str {
    if error.contains("timed out") || error.contains("Timeout") {
      "Connection timed out"
    } else if error.contains("ConnectionRefused") {
      "Connection refused"
    } else if error.contains("negotiate transport") || error.contains("DialError") {
      "Failed to connect"
    } else if error.contains("NoAddresses") {
      "No known addresses"
    } else if error.len() > 50 {
      &error[..50]
    } else {
      error
    }
  }
}

pub fn copy_text_to_clipboard(text: &str) -> Result<(), arboard::Error> {
  let mut clipboard = arboard::Clipboard::new()?;
  clipboard.set_text(text.to_string())?;
  std::thread::spawn(move || {
    std::thread::sleep(std::time::Duration::from_secs(5));
    drop(clipboard);
  });
  Ok(())
}

fn short_peer_id(peer_id: &PeerId) -> String {
  let id = peer_id.to_string();
  let chars: Vec<char> = id.chars().collect();
  if chars.len() > 12 {
    let prefix: String = chars[..6].iter().collect();
    let suffix: String = chars[chars.len() - 6..].iter().collect();
    format!("{}...{}", prefix, suffix)
  } else {
    id
  }
}

fn pluralize(count: usize, singular: &str, plural: &str) -> String {
  let word = if count == 1 { singular } else { plural };
  format!("{} {}", count, word)
}
