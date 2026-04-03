use torque::dns::DnsIdentityResolver;

#[tokio::test]
async fn test_dns_lookup_mewski_dev() {
  let resolver = DnsIdentityResolver::new().unwrap();
  let identity = resolver.lookup("mewski.dev").await.unwrap().unwrap();

  assert_eq!(identity.domain, "mewski.dev");
  assert_eq!(identity.public_key.len(), 32);

  let expected_key =
    hex::decode("a337b9adca5fa2bde3ec74444d9a37fe55cd37cda2a540437949a0acfa9c3059").unwrap();
  assert_eq!(identity.public_key.as_slice(), expected_key.as_slice());
}

#[tokio::test]
async fn test_dns_lookup_nonexistent_domain() {
  let resolver = DnsIdentityResolver::new().unwrap();
  let result = resolver
    .lookup("this-domain-definitely-does-not-exist-12345.invalid")
    .await
    .unwrap();

  assert!(result.is_none());
}

#[tokio::test]
async fn test_dns_lookup_domain_without_chatkey_record() {
  let resolver = DnsIdentityResolver::new().unwrap();
  let result = resolver.lookup("google.com").await.unwrap();

  assert!(result.is_none());
}
