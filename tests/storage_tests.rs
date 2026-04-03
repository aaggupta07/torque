use std::env;
use std::sync::Mutex;
use torque::storage::{get_base_dir, get_identity_path, get_port_override};

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_storage_env_vars() {
  let _guard = ENV_LOCK.lock().unwrap();

  env::remove_var("TORQUE_DATA_DIR");
  env::remove_var("TORQUE_IDENTITY_PATH");

  let default_base = get_base_dir().unwrap();
  assert!(default_base.to_string_lossy().contains("torque"));

  let default_identity = get_identity_path().unwrap();
  assert!(default_identity.to_string_lossy().contains("identity.bin"));

  let temp_dir = env::temp_dir();
  let custom_base = temp_dir.join("test-chat-data");
  env::set_var("TORQUE_DATA_DIR", &custom_base);
  let result = get_base_dir().unwrap();
  assert_eq!(result, custom_base);

  env::remove_var("TORQUE_IDENTITY_PATH");
  let identity_with_base = get_identity_path().unwrap();
  assert!(identity_with_base.starts_with(&custom_base));
  assert!(identity_with_base
    .to_string_lossy()
    .contains("identity.bin"));

  let custom_identity = temp_dir.join("custom-identity.bin");
  env::set_var("TORQUE_IDENTITY_PATH", &custom_identity);
  let result = get_identity_path().unwrap();
  assert_eq!(result, custom_identity);

  let override_base = temp_dir.join("base-dir");
  let override_identity = temp_dir.join("override").join("identity.bin");
  env::set_var("TORQUE_DATA_DIR", &override_base);
  env::set_var("TORQUE_IDENTITY_PATH", &override_identity);
  let result = get_identity_path().unwrap();
  assert_eq!(result, override_identity);
  assert!(!result.starts_with(&override_base));

  env::remove_var("TORQUE_DATA_DIR");
  env::remove_var("TORQUE_IDENTITY_PATH");
}

#[test]
fn test_port_override_env_vars() {
  let _guard = ENV_LOCK.lock().unwrap();

  env::remove_var("TORQUE_PORT");

  assert_eq!(get_port_override(), None);

  env::set_var("TORQUE_PORT", "8080");
  assert_eq!(get_port_override(), Some(8080));

  env::set_var("TORQUE_PORT", "not_a_number");
  assert_eq!(get_port_override(), None);

  env::set_var("TORQUE_PORT", "");
  assert_eq!(get_port_override(), None);

  env::set_var("TORQUE_PORT", "99999");
  assert_eq!(get_port_override(), None);

  env::remove_var("TORQUE_PORT");
}
