use crate::error::Result;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum StorageError {
  #[error("Storage path not found")]
  PathNotFound,
}

pub fn get_base_dir() -> Result<PathBuf> {
  if let Ok(custom_path) = std::env::var("TORQUE_DATA_DIR") {
    return Ok(PathBuf::from(custom_path));
  }

  dirs::data_dir()
    .map(|mut path| {
      path.push("torque");
      path
    })
    .ok_or_else(|| StorageError::PathNotFound.into())
}

pub fn get_identity_path() -> Result<PathBuf> {
  if let Ok(custom_path) = std::env::var("TORQUE_IDENTITY_PATH") {
    return Ok(PathBuf::from(custom_path));
  }

  let mut path = get_base_dir()?;
  path.push("identity.bin");
  Ok(path)
}

pub fn get_port_override() -> Option<u16> {
  std::env::var("TORQUE_PORT")
    .ok()
    .and_then(|s| s.parse().ok())
}

pub fn wipe_all_data() -> Result<()> {
  let base_dir = get_base_dir()?;
  if base_dir.exists() {
    std::fs::remove_dir_all(&base_dir).map_err(|_| StorageError::PathNotFound)?;
  }
  Ok(())
}
