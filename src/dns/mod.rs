use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;

use crate::error::Result;

pub struct DnsIdentityResolver {
  resolver: TokioAsyncResolver,
}

#[derive(Debug, Clone)]
pub struct DnsIdentity {
  pub domain: String,
  pub public_key: [u8; 32],
}

impl DnsIdentityResolver {
  pub fn new() -> Result<Self> {
    let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());
    Ok(Self { resolver })
  }

  pub async fn lookup(&self, domain: &str) -> Result<Option<DnsIdentity>> {
    let lookup_name = format!("_chatkey.{}", domain);

    let txt_records = match self.resolver.txt_lookup(&lookup_name).await {
      Ok(records) => records,
      Err(_) => return Ok(None),
    };

    for record in txt_records.iter() {
      for txt_data in record.txt_data() {
        if let Some(key) = self.parse_txt_record(txt_data) {
          return Ok(Some(DnsIdentity {
            domain: domain.to_string(),
            public_key: key,
          }));
        }
      }
    }

    Ok(None)
  }

  fn parse_txt_record(&self, data: &[u8]) -> Option<[u8; 32]> {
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

  pub async fn lookup_multiple(&self, domains: &[&str]) -> Vec<DnsIdentity> {
    let mut results = Vec::new();

    for domain in domains {
      if let Ok(Some(identity)) = self.lookup(domain).await {
        results.push(identity);
      }
    }

    results
  }
}
