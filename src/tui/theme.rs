use ratatui::style::{Color, Modifier, Style};

pub struct Theme;

impl Theme {
  pub const PRIMARY: Color = Color::Cyan;
  pub const SECONDARY: Color = Color::Green;
  pub const ACCENT: Color = Color::Yellow;
  pub const ERROR: Color = Color::Red;
  pub const MUTED: Color = Color::DarkGray;
  pub const MUTED_LIGHT: Color = Color::Gray;

  pub const TEXT: Color = Color::White;
  pub const TEXT_MUTED: Color = Color::DarkGray;

  pub const BG_SELECTED: Color = Color::DarkGray;
  pub const BG_HIGHLIGHT: Color = Color::Yellow;

  pub const STATUS_ONLINE: Color = Color::Green;
  pub const STATUS_OFFLINE: Color = Color::DarkGray;
  pub const STATUS_OFFLINE_SELECTED: Color = Color::Gray;
  pub const STATUS_CONNECTING: Color = Color::Yellow;

  pub const MSG_OUTGOING: Color = Color::Cyan;
  pub const MSG_INCOMING: Color = Color::Green;
  pub const MSG_SEARCH_MATCH: Color = Color::Yellow;

  pub fn border_focused() -> Style {
    Style::default().fg(Self::PRIMARY)
  }

  pub fn border_unfocused() -> Style {
    Style::default().fg(Self::MUTED)
  }

  pub fn title() -> Style {
    Style::default()
      .fg(Self::PRIMARY)
      .add_modifier(Modifier::BOLD)
  }

  pub fn section_header() -> Style {
    Style::default().add_modifier(Modifier::BOLD)
  }

  pub fn selected() -> Style {
    Style::default()
      .bg(Self::BG_SELECTED)
      .add_modifier(Modifier::BOLD)
  }

  pub fn muted_text() -> Style {
    Style::default().fg(Self::TEXT_MUTED)
  }

  pub fn timestamp() -> Style {
    Style::default().fg(Self::MUTED)
  }

  pub fn search_match() -> Style {
    Style::default().fg(Self::MSG_SEARCH_MATCH)
  }

  pub fn search_current() -> Style {
    Style::default().fg(Color::Black).bg(Self::BG_HIGHLIGHT)
  }

  pub fn status_message() -> Style {
    Style::default().fg(Self::ACCENT)
  }

  pub fn network_info() -> Style {
    Style::default().fg(Self::SECONDARY)
  }

  pub fn unread_count() -> Style {
    Style::default().fg(Self::ERROR)
  }
}
