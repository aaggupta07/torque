use thiserror::Error;

pub use crate::crypto::identity::IdentityError;
pub use crate::crypto::session::SessionError;
pub use crate::network::NetworkError;
pub use crate::storage::StorageError;

#[derive(Error, Debug)]
pub enum ChatError {
  #[error("Identity error: {0}")]
  Identity(#[from] IdentityError),

  #[error("Session error: {0}")]
  Session(#[from] SessionError),

  #[error("Network error: {0}")]
  Network(#[from] NetworkError),

  #[error("Storage error: {0}")]
  Storage(#[from] StorageError),

  #[error("Serialization error: {0}")]
  Serialization(String),

  #[error("I/O error: {0}")]
  Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ChatError>;
