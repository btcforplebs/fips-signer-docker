//! The FIPS form of a NIP-46 bunker link, the one Clave FIPS shows and Nostr
//! Vault signs in with (NV #3816/#3819). It names no relay:
//!
//! ```text
//! bunker://<account-hex>?fips=<node-npub>&fips_addr=<host:port>&secret=<s>
//! ```
//!
//! `fips` is this signer's FIPS node (its own key, never an account key).
//! `fips_addr` (repeatable) is a UDP address the client dials directly. At
//! least one is required: clients refuse a link without one rather than fall
//! back to relays, so with no address there is no link.

pub fn bunker(account_hex: &str, node_npub: &str, addrs: &[String], secret: &str) -> Option<String> {
    if addrs.is_empty() || node_npub.is_empty() {
        return None;
    }
    let mut s = format!("bunker://{account_hex}?fips={}", enc(node_npub));
    for a in addrs {
        s.push_str("&fips_addr=");
        s.push_str(&enc(a));
    }
    s.push_str("&secret=");
    s.push_str(&enc(secret));
    Some(s)
}

/// Percent-encodes everything but unreserved characters and `:` (kept so an
/// IPv4 `host:port` reads as it does in Clave FIPS links).
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `SIGNER_ADVERTISE`: comma-separated `host:port` entries; a bare host gets
/// the node's UDP port. IPv6 hosts are bracketed.
pub fn parse_advertise(raw: &str, udp_port: u16) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.parse::<std::net::SocketAddr>().is_ok() {
                return s.to_string();
            }
            match s.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V6(v6)) => format!("[{v6}]:{udp_port}"),
                Ok(std::net::IpAddr::V4(v4)) => format!("{v4}:{udp_port}"),
                // A host name, with or without a port.
                Err(_) if s.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) => s.to_string(),
                Err(_) => format!("{s}:{udp_port}"),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_shape() {
        let l = bunker("ab", "npub1x", &["127.0.0.1:4846".into(), "[fd00::1]:4846".into()], "s3").unwrap();
        assert_eq!(l, "bunker://ab?fips=npub1x&fips_addr=127.0.0.1:4846&fips_addr=%5Bfd00::1%5D:4846&secret=s3");
        assert!(bunker("ab", "npub1x", &[], "s").is_none(), "a link with no address");
    }

    #[test]
    fn advertise() {
        assert_eq!(
            parse_advertise("127.0.0.1, 10.0.2.2:5000,, fd00::1, box.lan", 4846),
            vec!["127.0.0.1:4846", "10.0.2.2:5000", "[fd00::1]:4846", "box.lan:4846"]
        );
    }
}
