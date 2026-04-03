use torque::dns::DnsIdentityResolver;

fn parse_txt_record(data: &[u8]) -> Option<[u8; 32]> {
  let text = std::str::from_utf8(data).ok()?;

  let key_str = if let Some(rest) = text.strip_prefix("ed25519:") {
    rest
  } else if let Some(rest) = text.strip_prefix("chatkey=") {
    rest
  } else {
    return None;
  };

  let key_bytes = hex::decode(key_str.trim()).ok()?;
  if key_bytes.len() != 32 {
    return None;
  }

  let mut key = [0u8; 32];
  key.copy_from_slice(&key_bytes);
  Some(key)
}

#[test]
fn test_dns_resolver_creation() {
  let resolver = DnsIdentityResolver::new();
  assert!(resolver.is_ok());
}

#[test]
fn test_parse_txt_record_ed25519_prefix() {
  let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let record = format!("ed25519:{}", key_hex);

  let result = parse_txt_record(record.as_bytes());
  assert!(result.is_some());

  let key = result.unwrap();
  assert_eq!(key[0], 0x01);
  assert_eq!(key[15], 0xef);
}

#[test]
fn test_parse_txt_record_chatkey_prefix() {
  let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let record = format!("chatkey={}", key_hex);

  let result = parse_txt_record(record.as_bytes());
  assert!(result.is_some());
}

#[test]
fn test_parse_txt_record_with_whitespace() {
  let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let record = format!("ed25519:{}  ", key_hex);

  let result = parse_txt_record(record.as_bytes());
  assert!(result.is_some());
}

#[test]
fn test_parse_txt_record_raw_hex_rejected() {
  let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  let result = parse_txt_record(key_hex.as_bytes());
  assert!(result.is_none());
}

#[test]
fn test_parse_txt_record_wrong_prefix() {
  let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let record = format!("wrongprefix:{}", key_hex);

  let result = parse_txt_record(record.as_bytes());
  assert!(result.is_none());
}

#[test]
fn test_parse_txt_record_wrong_length() {
  let short_key = "0123456789abcdef";
  let record = format!("ed25519:{}", short_key);

  let result = parse_txt_record(record.as_bytes());
  assert!(result.is_none());
}

#[test]
fn test_parse_txt_record_invalid_hex() {
  let invalid_hex = "ghijklmnopqrstuv0123456789abcdef0123456789abcdef0123456789abcdef";
  let result = parse_txt_record(invalid_hex.as_bytes());
  assert!(result.is_none());
}

#[test]
fn test_parse_txt_record_empty() {
  let result = parse_txt_record(b"");
  assert!(result.is_none());
}
