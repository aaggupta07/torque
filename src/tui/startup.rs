use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::{
  layout::{Alignment, Constraint, Direction, Layout, Rect},
  style::{Color, Modifier, Style},
  text::{Line, Span},
  widgets::{Block, Borders, Clear, Paragraph},
  Frame,
};
use std::time::Duration;

use crate::error::{ChatError, IdentityError};
use crate::Identity;

#[derive(Debug, Clone)]
pub enum StartupState {
  CheckingIdentity,
  NoIdentity,
  NeedsPassword,
  CreatingIdentity,
  AskEncrypt,
  EnterNewPassword,
  ConfirmPassword,
  Ready(Box<Identity>),
  Error(String),
}

pub struct StartupScreen {
  pub state: StartupState,
  pub password_input: String,
  pub password_confirm: String,
  pub encrypt_choice: bool,
  pub error_message: Option<String>,
  pub cursor_visible: bool,
  pub is_verifying: bool,
  pub show_unlocked: bool,
}

impl Default for StartupScreen {
  fn default() -> Self {
    Self::new()
  }
}

impl StartupScreen {
  pub fn new() -> Self {
    Self {
      state: StartupState::CheckingIdentity,
      password_input: String::new(),
      password_confirm: String::new(),
      encrypt_choice: false,
      error_message: None,
      cursor_visible: true,
      is_verifying: false,
      show_unlocked: false,
    }
  }

  pub async fn check_identity(&mut self) {
    match Identity::load_unencrypted().await {
      Ok(identity) => {
        self.state = StartupState::Ready(Box::new(identity));
      }
      Err(ChatError::Identity(IdentityError::NotFound)) => {
        self.state = StartupState::NoIdentity;
      }
      Err(ChatError::Identity(IdentityError::InvalidFormat)) => {
        self.state = StartupState::NeedsPassword;
      }
      Err(e) => {
        self.state = StartupState::Error(e.to_string());
      }
    }
  }

  pub fn start_decrypt(&mut self) {
    self.is_verifying = true;
  }

  pub async fn try_decrypt(&mut self) {
    match Identity::load_encrypted(&self.password_input).await {
      Ok(identity) => {
        self.password_input.clear();
        self.is_verifying = false;
        self.show_unlocked = true;
        self.state = StartupState::Ready(Box::new(identity));
      }
      Err(ChatError::Identity(IdentityError::DecryptFailed)) => {
        self.error_message = Some("Incorrect password".to_string());
        self.password_input.clear();
        self.is_verifying = false;
      }
      Err(e) => {
        self.error_message = Some(e.to_string());
        self.password_input.clear();
        self.is_verifying = false;
      }
    }
  }

  pub async fn create_identity(&mut self) {
    match Identity::generate() {
      Ok(identity) => {
        if self.encrypt_choice {
          if let Err(e) = identity.save_encrypted(&self.password_input).await {
            self.state = StartupState::Error(e.to_string());
            return;
          }
        } else if let Err(e) = identity.save_unencrypted().await {
          self.state = StartupState::Error(e.to_string());
          return;
        }
        self.password_input.clear();
        self.password_confirm.clear();
        self.state = StartupState::Ready(Box::new(identity));
      }
      Err(e) => {
        self.state = StartupState::Error(e.to_string());
      }
    }
  }

  pub fn handle_key(&mut self, key: KeyEvent) -> bool {
    if key.code == KeyCode::Esc {
      return false;
    }

    if key.kind == KeyEventKind::Release {
      return true;
    }

    match &self.state {
      StartupState::NoIdentity => match key.code {
        KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
          self.state = StartupState::AskEncrypt;
        }
        KeyCode::Char('q') => return false,
        _ => {}
      },

      StartupState::AskEncrypt => match key.code {
        KeyCode::Char('y') | KeyCode::Char('Y') => {
          self.encrypt_choice = true;
          self.state = StartupState::EnterNewPassword;
        }
        KeyCode::Char('n') | KeyCode::Char('N') => {
          self.encrypt_choice = false;
          self.state = StartupState::CreatingIdentity;
        }
        KeyCode::Char('q') => return false,
        _ => {}
      },

      StartupState::NeedsPassword => match key.code {
        KeyCode::Enter => {
          if !self.password_input.is_empty() {
            self.error_message = None;
          }
        }
        KeyCode::Char(c) => {
          self.password_input.push(c);
          self.error_message = None;
        }
        KeyCode::Backspace => {
          self.password_input.pop();
        }
        _ => {}
      },

      StartupState::EnterNewPassword => match key.code {
        KeyCode::Enter => {
          if !self.password_input.is_empty() {
            self.state = StartupState::ConfirmPassword;
          }
        }
        KeyCode::Char(c) => {
          self.password_input.push(c);
        }
        KeyCode::Backspace => {
          self.password_input.pop();
        }
        _ => {}
      },

      StartupState::ConfirmPassword => match key.code {
        KeyCode::Enter => {
          if self.password_input == self.password_confirm {
            self.state = StartupState::CreatingIdentity;
          } else {
            self.error_message = Some("Passwords do not match".to_string());
            self.password_confirm.clear();
          }
        }
        KeyCode::Char(c) => {
          self.password_confirm.push(c);
          self.error_message = None;
        }
        KeyCode::Backspace => {
          self.password_confirm.pop();
        }
        _ => {}
      },

      StartupState::Error(_) => match key.code {
        KeyCode::Enter | KeyCode::Char('q') => return false,
        _ => {}
      },

      _ => {}
    }

    true
  }

  pub fn is_creating(&self) -> bool {
    matches!(self.state, StartupState::CreatingIdentity)
  }

  pub fn needs_password_input(&self) -> bool {
    matches!(self.state, StartupState::NeedsPassword) && !self.password_input.is_empty()
  }

  pub fn is_ready(&self) -> Option<&Identity> {
    if let StartupState::Ready(ref identity) = self.state {
      Some(identity.as_ref())
    } else {
      None
    }
  }

  pub fn take_identity(&mut self) -> Option<Identity> {
    if let StartupState::Ready(identity) =
      std::mem::replace(&mut self.state, StartupState::CheckingIdentity)
    {
      Some(*identity)
    } else {
      None
    }
  }
}

pub fn render_startup(screen: &StartupScreen, frame: &mut Frame) {
  let area = centered_rect(60, 50, frame.area());
  frame.render_widget(Clear, area);

  let block = Block::default()
    .title(" Torque ")
    .borders(Borders::ALL)
    .border_style(Style::default().fg(Color::Cyan));

  let inner = block.inner(area);
  frame.render_widget(block, area);

  if screen.show_unlocked {
    let lines = vec![
      Line::from(""),
      Line::from(vec![Span::styled(
        "Identity is encrypted",
        Style::default()
          .fg(Color::Yellow)
          .add_modifier(Modifier::BOLD),
      )]),
      Line::from(""),
      Line::from("Enter password:"),
      Line::from(""),
      Line::from(vec![Span::styled(
        "*".repeat(screen.password_input.len()),
        Style::default().fg(Color::Cyan),
      )]),
      Line::from(""),
      Line::from(vec![Span::styled(
        "Identity loaded!",
        Style::default()
          .fg(Color::Green)
          .add_modifier(Modifier::BOLD),
      )]),
    ];
    let text = Paragraph::new(lines).alignment(Alignment::Center);
    frame.render_widget(text, inner);
    return;
  }

  match &screen.state {
    StartupState::CheckingIdentity => {
      let text = Paragraph::new("Loading identity...")
        .alignment(Alignment::Center)
        .style(Style::default().fg(Color::Yellow));
      frame.render_widget(text, inner);
    }

    StartupState::NoIdentity => {
      let lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "No identity found",
          Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from("Would you like to create a new identity?"),
        Line::from(""),
        Line::from(vec![
          Span::styled("[Y]", Style::default().fg(Color::Green)),
          Span::raw(" Yes  "),
          Span::styled("[Q]", Style::default().fg(Color::Red)),
          Span::raw(" Quit"),
        ]),
      ];
      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }

    StartupState::AskEncrypt => {
      let lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "Encrypt your identity with a password?",
          Style::default().add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from("This protects your identity if someone accesses your files."),
        Line::from("You will need to enter the password each time you start."),
        Line::from(""),
        Line::from(vec![
          Span::styled("[Y]", Style::default().fg(Color::Green)),
          Span::raw(" Yes  "),
          Span::styled("[N]", Style::default().fg(Color::Yellow)),
          Span::raw(" No"),
        ]),
      ];
      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }

    StartupState::NeedsPassword => {
      let mut lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "Identity is encrypted",
          Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from("Enter password:"),
        Line::from(""),
        Line::from(vec![Span::styled(
          "*".repeat(screen.password_input.len()),
          Style::default().fg(Color::Cyan),
        )]),
      ];

      if let Some(ref err) = screen.error_message {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![Span::styled(
          err.clone(),
          Style::default().fg(Color::Red),
        )]));
      }

      lines.push(Line::from(""));
      if screen.show_unlocked {
        lines.push(Line::from(vec![Span::styled(
          "Identity loaded!",
          Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        )]));
      } else if screen.is_verifying {
        lines.push(Line::from(vec![Span::styled(
          "Verifying password...",
          Style::default().fg(Color::Yellow),
        )]));
      } else if !screen.password_input.is_empty() && screen.error_message.is_none() {
        lines.push(Line::from(vec![Span::styled(
          "Press Enter to unlock",
          Style::default().fg(Color::DarkGray),
        )]));
      }

      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }

    StartupState::EnterNewPassword => {
      let lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "Create password",
          Style::default().add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from("Enter a password to encrypt your identity:"),
        Line::from(""),
        Line::from(vec![Span::styled(
          "*".repeat(screen.password_input.len()),
          Style::default().fg(Color::Cyan),
        )]),
        Line::from(""),
        Line::from(vec![Span::styled(
          "Press Enter to continue",
          Style::default().fg(Color::DarkGray),
        )]),
      ];
      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }

    StartupState::ConfirmPassword => {
      let mut lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "Confirm password",
          Style::default().add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from("Enter your password again:"),
        Line::from(""),
        Line::from(vec![Span::styled(
          "*".repeat(screen.password_confirm.len()),
          Style::default().fg(Color::Cyan),
        )]),
      ];

      if let Some(ref err) = screen.error_message {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![Span::styled(
          err.clone(),
          Style::default().fg(Color::Red),
        )]));
      }

      lines.push(Line::from(""));
      lines.push(Line::from(vec![Span::styled(
        "Press Enter to confirm",
        Style::default().fg(Color::DarkGray),
      )]));

      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }

    StartupState::CreatingIdentity => {
      let lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "Creating identity...",
          Style::default().fg(Color::Yellow),
        )]),
        Line::from(""),
        Line::from("Generating Ed25519 keypair"),
      ];
      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }

    StartupState::Ready(_) => {
      let lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "Identity loaded!",
          Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        )]),
      ];
      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }

    StartupState::Error(msg) => {
      let lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
          "Error",
          Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )]),
        Line::from(""),
        Line::from(msg.clone()),
        Line::from(""),
        Line::from(vec![Span::styled(
          "Press Enter or Q to exit",
          Style::default().fg(Color::DarkGray),
        )]),
      ];
      let text = Paragraph::new(lines).alignment(Alignment::Center);
      frame.render_widget(text, inner);
    }
  }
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

pub async fn run_startup(
  terminal: &mut ratatui::Terminal<ratatui::backend::CrosstermBackend<std::io::Stdout>>,
) -> Option<Identity> {
  let mut screen = StartupScreen::new();

  screen.check_identity().await;

  loop {
    terminal.draw(|f| render_startup(&screen, f)).ok()?;

    if let Some(identity) = screen.is_ready() {
      if screen.show_unlocked {
        terminal.draw(|f| render_startup(&screen, f)).ok()?;
      }
      tokio::time::sleep(Duration::from_millis(300)).await;
      return Some(identity.clone());
    }

    if screen.is_creating() {
      screen.create_identity().await;
      continue;
    }

    if screen.is_verifying {
      screen.try_decrypt().await;
      continue;
    }

    if event::poll(Duration::from_millis(100)).ok()? {
      if let Event::Key(key) = event::read().ok()? {
        let should_decrypt = screen.needs_password_input() && key.code == KeyCode::Enter;

        if !screen.handle_key(key) {
          return None;
        }

        if should_decrypt {
          screen.start_decrypt();
        }
      }
    }
  }
}
