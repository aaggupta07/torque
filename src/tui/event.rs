use crossterm::event::{self, Event as CrosstermEvent, KeyEvent, KeyEventKind, MouseEvent};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub enum Event {
  Tick,
  Key(KeyEvent),
  Mouse(MouseEvent),
  Resize(u16, u16),
}

pub struct EventHandler {
  rx: mpsc::UnboundedReceiver<Event>,
  _tx: mpsc::UnboundedSender<Event>,
}

impl EventHandler {
  pub fn new(tick_rate: Duration) -> Self {
    let (tx, rx) = mpsc::unbounded_channel();
    let event_tx = tx.clone();

    tokio::spawn(async move {
      loop {
        if event::poll(tick_rate).unwrap_or(false) {
          match event::read() {
            Ok(CrosstermEvent::Key(key)) => {
              // taken from https://github.com/ratatui/ratatui/issues/347#issuecomment-1651028733
              if (key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat)
                && event_tx.send(Event::Key(key)).is_err()
              {
                break;
              }
            }
            Ok(CrosstermEvent::Mouse(mouse)) => {
              if event_tx.send(Event::Mouse(mouse)).is_err() {
                break;
              }
            }
            Ok(CrosstermEvent::Resize(w, h)) => {
              if event_tx.send(Event::Resize(w, h)).is_err() {
                break;
              }
            }
            _ => {}
          }
        } else if event_tx.send(Event::Tick).is_err() {
          break;
        }
      }
    });

    Self { rx, _tx: tx }
  }

  pub async fn next(&mut self) -> Option<Event> {
    self.rx.recv().await
  }
}
