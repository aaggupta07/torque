use std::net::IpAddr;

use libp2p::Multiaddr;

pub fn is_wan_address(addr: &str) -> bool {
  if let Some(ip) = extract_ip_from_multiaddr(addr) {
    !ip.is_loopback() && !is_private(&ip) && !is_link_local(&ip)
  } else {
    false
  }
}

pub fn is_lan_address(addr: &str) -> bool {
  if let Some(ip) = extract_ip_from_multiaddr(addr) {
    !ip.is_loopback() && is_private(&ip) && !is_link_local(&ip)
  } else {
    false
  }
}

fn is_private(ip: &IpAddr) -> bool {
  match ip {
    IpAddr::V4(v4) => v4.is_private(),
    IpAddr::V6(v6) => is_unique_local(v6),
  }
}

fn is_unique_local(v6: &std::net::Ipv6Addr) -> bool {
  let segments = v6.segments();
  (segments[0] & 0xfe00) == 0xfc00
}

fn is_link_local(ip: &IpAddr) -> bool {
  match ip {
    IpAddr::V4(v4) => v4.is_link_local(),
    IpAddr::V6(v6) => {
      let segments = v6.segments();
      (segments[0] & 0xffc0) == 0xfe80
    }
  }
}

pub fn extract_ip_from_multiaddr(addr: &str) -> Option<IpAddr> {
  let multiaddr: Multiaddr = addr.parse().ok()?;
  for proto in multiaddr.iter() {
    match proto {
      libp2p::multiaddr::Protocol::Ip4(ip) => return Some(IpAddr::V4(ip)),
      libp2p::multiaddr::Protocol::Ip6(ip) => return Some(IpAddr::V6(ip)),
      _ => {}
    }
  }
  None
}

pub fn filter_routable_addresses(addresses: &[String]) -> Vec<String> {
  addresses
    .iter()
    .filter(|addr| is_globally_routable(addr))
    .cloned()
    .collect()
}

pub fn is_globally_routable(addr: &str) -> bool {
  if let Some(ip) = extract_ip_from_multiaddr(addr) {
    match ip {
      IpAddr::V4(v4) => {
        !v4.is_loopback()
          && !v4.is_private()
          && !v4.is_link_local()
          && !v4.is_broadcast()
          && !v4.is_documentation()
          && !v4.is_unspecified()
      }
      IpAddr::V6(v6) => {
        !v6.is_loopback() && !v6.is_unspecified() && !is_unique_local(&v6) && !is_link_local(&ip)
      }
    }
  } else {
    false
  }
}
