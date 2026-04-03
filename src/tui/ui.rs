use ratatui::{
  layout::{Alignment, Constraint, Direction, Layout, Rect},
  style::{Color, Modifier, Style},
  text::{Line, Span},
  widgets::{
    Block, Borders, Clear, List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Wrap,
  },
  Frame,
};

use crate::tui::app::{App, ContactStatus, Focus, InputMode};

pub fn render(app: &mut App, frame: &mut Frame) {
  // Layout: [main_content | status_bar]
  let main_chunks = Layout::default()
    .direction(Direction::Vertical)
    .constraints([Constraint::Min(3), Constraint::Length(3)])
    .split(frame.area());

  // Main content: [contacts | chat_area]
  let content_chunks = Layout::default()
    .direction(Direction::Horizontal)
    .constraints([Constraint::Length(30), Constraint::Min(40)])
    .split(main_chunks[0]);

  // Chat area: [messages | input]
  let chat_chunks = Layout::default()
    .direction(Direction::Vertical)
    .constraints([Constraint::Min(5), Constraint::Length(3)])
    .split(content_chunks[1]);

  render_contacts(app, frame, content_chunks[0]);
  render_chat(app, frame, chat_chunks[0]);
  render_input(app, frame, chat_chunks[1]);
  render_status_bar(app, frame, main_chunks[1]);

  if app.show_help {
    render_help_popup(app, frame);
  }

  if app.show_fingerprint {
    render_fingerprint_popup(app, frame);
  }

  if app.show_peers {
    render_peers_popup(app, frame);
  }

  if app.input_mode == InputMode::Command {
    render_command_line(app, frame);
  }

  if app.input_mode == InputMode::Search {
    render_search_line(app, frame);
  }
}

fn render_contacts(app: &App, frame: &mut Frame, area: Rect) {
  let is_focused = app.focus == Focus::Contacts;

  let items: Vec<ListItem> = app
    .contacts
    .iter()
    .enumerate()
    .map(|(i, contact)| {
      let status_icon = match contact.status {
        ContactStatus::Online => "[+]",
        ContactStatus::Offline => "[-]",
        ContactStatus::Connecting => "[~]",
      };

      let is_selected = app.selected_contact == Some(i);

      let status_color = match contact.status {
        ContactStatus::Online => Color::Green,
        ContactStatus::Offline => {
          if is_selected {
            Color::Gray
          } else {
            Color::DarkGray
          }
        }
        ContactStatus::Connecting => Color::Yellow,
      };

      let session_icon = if contact.has_session { " *" } else { "" };

      let unread = if contact.unread_count > 0 {
        format!(" ({})", contact.unread_count)
      } else {
        String::new()
      };

      let bg_color = if is_selected {
        Color::DarkGray
      } else {
        Color::Reset
      };

      let name_style = if is_selected {
        Style::default().bg(bg_color).add_modifier(Modifier::BOLD)
      } else {
        Style::default()
      };

      let line = Line::from(vec![
        Span::styled(
          format!("{} ", status_icon),
          Style::default().fg(status_color).bg(bg_color),
        ),
        Span::styled(contact.display_name(), name_style),
        Span::styled(session_icon, Style::default().bg(bg_color)),
        Span::styled(unread, Style::default().fg(Color::Red).bg(bg_color)),
      ]);

      ListItem::new(line)
    })
    .collect();

  let border_style = if is_focused {
    Style::default().fg(Color::Cyan)
  } else {
    Style::default().fg(Color::DarkGray)
  };

  let contacts_block = Block::default()
    .title(" Contacts ")
    .borders(Borders::ALL)
    .border_style(border_style);

  let contacts_list = List::new(items).block(contacts_block);

  frame.render_widget(contacts_list, area);
}

fn render_chat(app: &mut App, frame: &mut Frame, area: Rect) {
  let is_focused = app.focus == Focus::Chat;

  let border_style = if is_focused {
    Style::default().fg(Color::Cyan)
  } else {
    Style::default().fg(Color::DarkGray)
  };

  let title = if let Some(idx) = app.selected_contact {
    if let Some(contact) = app.contacts.get(idx) {
      format!(" Chat: {} ", contact.display_name())
    } else {
      String::from(" Chat ")
    }
  } else {
    String::from(" Chat ")
  };

  let chat_block = Block::default()
    .title(title)
    .borders(Borders::ALL)
    .border_style(border_style);

  let inner_area = chat_block.inner(area);
  frame.render_widget(chat_block, area);

  let messages = app
    .selected_contact
    .and_then(|i| app.contacts.get(i))
    .and_then(|c| app.messages.get(&c.peer_id));

  if let Some(messages) = messages {
    let search_active = app.input_mode == InputMode::Search && !app.search_query.is_empty();

    let msg_lines: Vec<Line> = messages
      .iter()
      .enumerate()
      .flat_map(|(idx, msg)| {
        let prev_msg = if idx > 0 { messages.get(idx - 1) } else { None };

        let same_sender = prev_msg
          .map(|p| p.is_outgoing == msg.is_outgoing && p.from == msg.from)
          .unwrap_or(false);

        let within_time_threshold = prev_msg
          .and_then(|p| msg.timestamp.duration_since(p.timestamp).ok())
          .map(|d| d.as_secs() < 300)
          .unwrap_or(false);

        let show_header = !same_sender || !within_time_threshold;

        let (prefix, style) = if msg.is_outgoing {
          ("You", Style::default().fg(Color::Cyan))
        } else {
          let name = app
            .contacts
            .iter()
            .find(|c| c.peer_id == msg.from)
            .map(|c| c.display_name())
            .unwrap_or_else(|| String::from("Unknown"));
          (name.leak() as &str, Style::default().fg(Color::Green))
        };

        let is_match = search_active && app.search_matches.contains(&idx);
        let is_current = is_match
          && app
            .search_matches
            .get(app.search_index)
            .map(|&i| i == idx)
            .unwrap_or(false);

        let content_style = if is_current {
          Style::default().fg(Color::Black).bg(Color::Yellow)
        } else if is_match {
          Style::default().fg(Color::Yellow)
        } else {
          Style::default()
        };

        let mut lines = Vec::new();

        if show_header {
          if idx > 0 {
            lines.push(Line::from(""));
          }

          let time = format_timestamp(msg.timestamp);

          lines.push(Line::from(vec![
            Span::styled(format!("{} ", prefix), style),
            Span::styled(time, Style::default().fg(Color::DarkGray)),
          ]));
        }

        lines.push(Line::from(vec![Span::styled(
          format!("  {}", msg.content),
          content_style,
        )]));

        lines
      })
      .collect();

    let total_lines = msg_lines.len();
    let visible_height = inner_area.height as usize;
    let max_scroll = total_lines.saturating_sub(visible_height);
    app.chat_scroll_max = max_scroll;
    app.chat_scroll = app.chat_scroll.min(max_scroll);
    let scroll_from_bottom = app.chat_scroll;
    let scroll_offset = max_scroll.saturating_sub(scroll_from_bottom);

    let messages_paragraph = Paragraph::new(msg_lines)
      .wrap(Wrap { trim: false })
      .scroll((scroll_offset as u16, 0));

    frame.render_widget(messages_paragraph, inner_area);

    if total_lines > visible_height {
      let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight);
      let scrollbar_position = max_scroll.saturating_sub(scroll_from_bottom);
      let mut scrollbar_state = ScrollbarState::new(max_scroll).position(scrollbar_position);
      frame.render_stateful_widget(
        scrollbar,
        area.inner(ratatui::layout::Margin {
          vertical: 1,
          horizontal: 0,
        }),
        &mut scrollbar_state,
      );
    }
  } else {
    let placeholder = Paragraph::new("Select a contact to start chatting")
      .style(Style::default().fg(Color::DarkGray))
      .alignment(Alignment::Center);
    frame.render_widget(placeholder, inner_area);
  }
}

fn render_input(app: &App, frame: &mut Frame, area: Rect) {
  let is_focused = app.focus == Focus::Input;
  let is_editing = app.input_mode == InputMode::Editing;

  let border_style = if is_focused || is_editing {
    Style::default().fg(Color::Cyan)
  } else {
    Style::default().fg(Color::DarkGray)
  };

  let title = if is_editing {
    " Input (Esc to exit) "
  } else {
    " Input (i to type) "
  };

  let input_block = Block::default()
    .title(title)
    .borders(Borders::ALL)
    .border_style(border_style);

  let input_paragraph = Paragraph::new(app.input.as_str())
    .block(input_block)
    .style(Style::default());

  frame.render_widget(input_paragraph, area);

  if is_editing {
    frame.set_cursor_position((area.x + 1 + app.cursor_position as u16, area.y + 1));
  }
}

fn render_status_bar(app: &App, frame: &mut Frame, area: Rect) {
  let chunks = Layout::default()
    .direction(Direction::Horizontal)
    .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
    .split(area);

  let status_block = Block::default()
    .title(" Status ")
    .borders(Borders::ALL)
    .border_style(Style::default().fg(Color::DarkGray));

  let status = Paragraph::new(app.status_message.as_str())
    .block(status_block)
    .style(Style::default().fg(Color::Yellow));

  frame.render_widget(status, chunks[0]);

  let network_block = Block::default()
    .title(" Network ")
    .borders(Borders::ALL)
    .border_style(Style::default().fg(Color::DarkGray));

  let peer_id_short = app
    .local_peer_id
    .map(|id| {
      let s = id.to_string();
      format!("ID: {}...", &s[..8.min(s.len())])
    })
    .unwrap_or_else(|| String::from("ID: unknown"));

  let addr_short = app
    .get_best_address()
    .map(|addr| {
      if addr.len() > 25 {
        format!("{}...", &addr[..25])
      } else {
        addr.clone()
      }
    })
    .unwrap_or_else(|| String::from("No address"));

  let network_info = format!(
    "{} | {} | {}",
    peer_id_short, addr_short, app.network_status
  );
  let network = Paragraph::new(network_info)
    .block(network_block)
    .style(Style::default().fg(Color::Green));

  frame.render_widget(network, chunks[1]);
}

fn render_help_popup(app: &mut App, frame: &mut Frame) {
  let area = centered_rect(60, 70, frame.area());

  frame.render_widget(Clear, area);

  let help_text = vec![
    Line::from(vec![Span::styled(
      "Torque - Help",
      Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD),
    )]),
    Line::from(""),
    Line::from(vec![Span::styled(
      "Navigation:",
      Style::default().add_modifier(Modifier::BOLD),
    )]),
    Line::from("  h/←     - Focus contacts"),
    Line::from("  l/→     - Focus chat"),
    Line::from("  j/↓     - Move down / scroll"),
    Line::from("  k/↑     - Move up / scroll"),
    Line::from("  Tab     - Cycle focus"),
    Line::from(""),
    Line::from(vec![Span::styled(
      "Actions:",
      Style::default().add_modifier(Modifier::BOLD),
    )]),
    Line::from("  i/Enter - Start typing message"),
    Line::from("  /       - Search messages"),
    Line::from("  c       - Initiate key exchange"),
    Line::from("  f       - Show key fingerprint"),
    Line::from("  y       - Copy your peer ID"),
    Line::from("  Esc     - Exit current mode"),
    Line::from("  Ctrl+h  - Toggle this help"),
    Line::from("  Ctrl+c  - Quit"),
    Line::from(""),
    Line::from(vec![Span::styled(
      "Commands (press ':'):",
      Style::default().add_modifier(Modifier::BOLD),
    )]),
    Line::from("  :add <peer_id>     - Add contact"),
    Line::from("  :connect <addr>    - Connect to peer"),
    Line::from("  :nick <name>       - Set nickname"),
    Line::from("  :remove            - Remove contact"),
    Line::from("  :fingerprint       - Show fingerprint"),
    Line::from("  :lookup <domain>   - DNS identity lookup"),
    Line::from("  :peers             - Show known peers"),
    Line::from("  :onion             - Toggle onion routing"),
    Line::from("  :mdns              - Toggle mDNS discovery"),
    Line::from("  :id                - Copy your peer ID"),
    Line::from("  :addr              - Copy your multiaddr"),
    Line::from("  :dnsrec            - Copy DNS record"),
    Line::from("  :clear             - Clear chat history"),
    Line::from("  :wipe              - Delete all data and quit"),
    Line::from("  :quit              - Exit"),
    Line::from(""),
    Line::from(vec![Span::styled(
      "Search (press '/'):",
      Style::default().add_modifier(Modifier::BOLD),
    )]),
    Line::from("  Type to search messages"),
    Line::from("  ↑/↓     - Navigate matches"),
    Line::from("  Enter   - Exit search"),
    Line::from("  Esc     - Cancel search"),
    Line::from(""),
    Line::from(vec![Span::styled(
      "Addresses Popup (in :peers):",
      Style::default().add_modifier(Modifier::BOLD),
    )]),
    Line::from("  j/↓     - Navigate down"),
    Line::from("  k/↑     - Navigate up"),
    Line::from("  d       - Remove address"),
    Line::from("  y       - Copy address"),
    Line::from(""),
    Line::from(vec![Span::styled(
      "j/k/↑/↓ to scroll | Esc to close",
      Style::default().fg(Color::DarkGray),
    )]),
  ];

  let block = Block::default()
    .title(" Help ")
    .borders(Borders::ALL)
    .border_style(Style::default().fg(Color::Cyan));

  let inner_area = block.inner(area);
  let total_lines = help_text.len();
  let visible_height = inner_area.height as usize;
  let max_scroll = total_lines.saturating_sub(visible_height);

  app.help_scroll_max = max_scroll;
  app.help_scroll = app.help_scroll.min(max_scroll);

  let help_paragraph = Paragraph::new(help_text)
    .block(block)
    .scroll((app.help_scroll as u16, 0));

  frame.render_widget(help_paragraph, area);
}

fn render_fingerprint_popup(app: &App, frame: &mut Frame) {
  let area = centered_rect(50, 40, frame.area());

  frame.render_widget(Clear, area);

  let content = if let Some(idx) = app.selected_contact {
    if let Some(contact) = app.contacts.get(idx) {
      let peer_id = contact.peer_id.to_string();
      let fingerprint = format_fingerprint(&peer_id);

      vec![
        Line::from(vec![Span::styled(
          "Key Fingerprint Verification",
          Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from(vec![Span::styled(
          format!("Contact: {}", contact.display_name()),
          Style::default().add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from("Peer ID:"),
        Line::from(vec![Span::styled(
          peer_id,
          Style::default().fg(Color::Yellow),
        )]),
        Line::from(""),
        Line::from("Fingerprint:"),
        Line::from(vec![Span::styled(
          fingerprint,
          Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from(vec![Span::styled(
          if contact.has_session {
            "[OK] Secure session established"
          } else {
            "[X] No secure session"
          },
          Style::default().fg(if contact.has_session {
            Color::Green
          } else {
            Color::Red
          }),
        )]),
        Line::from(""),
        Line::from(vec![Span::styled(
          "Verify this fingerprint through a",
          Style::default().fg(Color::DarkGray),
        )]),
        Line::from(vec![Span::styled(
          "separate secure channel!",
          Style::default().fg(Color::DarkGray),
        )]),
        Line::from(""),
        Line::from(vec![Span::styled(
          "Press Esc to close",
          Style::default().fg(Color::DarkGray),
        )]),
      ]
    } else {
      vec![Line::from("No contact selected")]
    }
  } else {
    vec![Line::from("No contact selected")]
  };

  let popup = Paragraph::new(content)
    .block(
      Block::default()
        .title(" Fingerprint ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan)),
    )
    .alignment(Alignment::Center);

  frame.render_widget(popup, area);
}

fn render_peers_popup(app: &mut App, frame: &mut Frame) {
  let area = centered_rect(60, 60, frame.area());

  frame.render_widget(Clear, area);

  let mut lines: Vec<Line> = vec![
    Line::from(vec![Span::styled(
      "Known Addresses",
      Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD),
    )]),
    Line::from(""),
  ];

  let all_addrs: Vec<(usize, usize, &str)> = app
    .known_peers
    .iter()
    .enumerate()
    .flat_map(|(peer_idx, (_, addrs))| {
      addrs
        .iter()
        .enumerate()
        .map(move |(addr_idx, addr)| (peer_idx, addr_idx, addr.as_str()))
    })
    .collect();

  if all_addrs.is_empty() {
    lines.push(Line::from(vec![Span::styled(
      "No known addresses yet",
      Style::default().fg(Color::DarkGray),
    )]));
    lines.push(Line::from(""));
  } else {
    let word = if all_addrs.len() == 1 {
      "address"
    } else {
      "addresses"
    };
    lines.push(Line::from(vec![Span::styled(
      format!("Total: {} {}", all_addrs.len(), word),
      Style::default().add_modifier(Modifier::BOLD),
    )]));
    lines.push(Line::from(""));

    for (idx, (peer_idx, addr_idx, addr)) in all_addrs.iter().enumerate() {
      let is_selected =
        app.selected_peer == Some(*peer_idx) && app.selected_address == Some(*addr_idx);
      let display_addr = if addr.len() > 70 {
        format!("{}...", &addr[..67])
      } else {
        addr.to_string()
      };
      let addr_style = if is_selected {
        Style::default().fg(Color::Black).bg(Color::Cyan)
      } else if idx % 2 == 0 {
        Style::default().fg(Color::White)
      } else {
        Style::default().fg(Color::Gray)
      };
      lines.push(Line::from(vec![Span::styled(display_addr, addr_style)]));
    }
    lines.push(Line::from(""));
  }

  lines.push(Line::from(vec![Span::styled(
    "j/k: navigate | d: remove | y: copy | Esc: close",
    Style::default().fg(Color::DarkGray),
  )]));

  let block = Block::default()
    .title(" Addresses ")
    .borders(Borders::ALL)
    .border_style(Style::default().fg(Color::Cyan));

  let inner_area = block.inner(area);
  let total_lines = lines.len();
  let visible_height = inner_area.height as usize;
  let max_scroll = total_lines.saturating_sub(visible_height);

  app.peers_scroll_max = max_scroll;
  app.peers_scroll = app.peers_scroll.min(max_scroll);

  let popup = Paragraph::new(lines)
    .block(block)
    .scroll((app.peers_scroll as u16, 0));

  frame.render_widget(popup, area);
}

fn render_command_line(app: &App, frame: &mut Frame) {
  let area = Rect {
    x: 0,
    y: frame.area().height - 1,
    width: frame.area().width,
    height: 1,
  };

  frame.render_widget(Clear, area);

  let command_line = Paragraph::new(format!(":{}", app.command_input))
    .style(Style::default().fg(Color::White).bg(Color::DarkGray));

  frame.render_widget(command_line, area);

  frame.set_cursor_position((
    1 + app.command_cursor_position as u16,
    frame.area().height - 1,
  ));
}

fn render_search_line(app: &App, frame: &mut Frame) {
  let area = Rect {
    x: 0,
    y: frame.area().height - 1,
    width: frame.area().width,
    height: 1,
  };

  frame.render_widget(Clear, area);

  let match_info = if app.search_matches.is_empty() {
    if app.search_query.is_empty() {
      String::new()
    } else {
      String::from(" (no matches)")
    }
  } else {
    format!(" ({}/{})", app.search_index + 1, app.search_matches.len())
  };

  let search_line = Paragraph::new(format!("/{}{}", app.search_query, match_info))
    .style(Style::default().fg(Color::White).bg(Color::DarkGray));

  frame.render_widget(search_line, area);

  frame.set_cursor_position((1 + app.search_query.len() as u16, frame.area().height - 1));
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
  let popup_layout = Layout::default()
    .direction(Direction::Vertical)
    .constraints([
      Constraint::Percentage((100 - percent_y) / 2),
      Constraint::Percentage(percent_y),
      Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(area);

  Layout::default()
    .direction(Direction::Horizontal)
    .constraints([
      Constraint::Percentage((100 - percent_x) / 2),
      Constraint::Percentage(percent_x),
      Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(popup_layout[1])[1]
}

fn format_fingerprint(peer_id: &str) -> String {
  let chars: Vec<char> = peer_id.chars().collect();
  let start = if chars.len() > 32 {
    chars.len() - 32
  } else {
    0
  };

  chars[start..]
    .chunks(4)
    .map(|chunk| chunk.iter().collect::<String>())
    .collect::<Vec<_>>()
    .join(" ")
    .to_uppercase()
}

fn format_timestamp(timestamp: std::time::SystemTime) -> String {
  let datetime = chrono::DateTime::<chrono::Local>::from(timestamp);
  let now = chrono::Local::now();

  let ts_date = datetime.date_naive();
  let now_date = now.date_naive();

  let day_diff = (now_date - ts_date).num_days();

  let time_str = datetime.format("%H:%M").to_string();

  if day_diff == 0 {
    format!("Today at {}", time_str)
  } else if day_diff == 1 {
    format!("Yesterday at {}", time_str)
  } else {
    datetime.format("%x, %H:%M").to_string()
  }
}
