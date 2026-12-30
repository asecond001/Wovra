//! Which addresses may be connected to. One rule for the relay, the account service and Homes,
//! whoever names them: the user, a QR code or a stored identity.

use std::net::IpAddr;

/// Where to connect: scheme, host and port, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub secure: bool,
    /// Without brackets.
    pub host: String,
    pub port: u16,
    scheme: String,
}

impl Origin {
    /// Takes `secure` origins, and with `allow_loopback` also `plain` ones, but only to an IP
    /// address of this computer: a name could be made to point elsewhere.
    ///
    /// The error starts with `ERR_ENDPOINT_NOT_ALLOWED` and does not repeat the address, which
    /// could contain a password.
    pub fn parse(url: &str, [secure, plain]: [&str; 2], allow_loopback: bool) -> Result<Self, String> {
        let bad = |why: &str| format!("ERR_ENDPOINT_NOT_ALLOWED: {why}; use {secure}://host[:port]");
        let (scheme, rest) = url.split_once("://").ok_or_else(|| bad("the address has no scheme"))?;
        let is_secure = scheme == secure;
        if !is_secure && scheme != plain {
            return Err(bad("the scheme is not supported"));
        }
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b)) {
            return Err(bad("the address may only name a host and a port"));
        }
        let (host, port) = split_host_port(rest).ok_or_else(|| bad("the host is invalid"))?;
        let port = match port {
            None => default_port(is_secure),
            Some(p) => parse_port(p).ok_or_else(|| bad("the port is invalid"))?,
        };
        if !is_connectable_host(host) {
            return Err(bad("the host is invalid or cannot be a server"));
        }
        let loopback = host.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback());
        if !is_secure && !loopback {
            return Err(bad("unencrypted connections may not leave this computer"));
        }
        if !is_secure && !allow_loopback {
            return Err(bad("unencrypted connections have to be allowed explicitly"));
        }
        Ok(Self { secure: is_secure, host: host.to_ascii_lowercase(), port, scheme: scheme.to_owned() })
    }

    /// `host[:port]` as in a `Host` header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == default_port(self.secure) { host } else { format!("{host}:{}", self.port) }
    }

    pub fn url(&self) -> String {
        format!("{}://{}", self.scheme, self.authority())
    }
}

fn default_port(secure: bool) -> u16 {
    if secure { 443 } else { 80 }
}

fn parse_port(p: &str) -> Option<u16> {
    let digits = p.bytes().all(|b| b.is_ascii_digit());
    p.parse().ok().filter(|p| digits && *p > 0)
}

/// `None` for the port if there is none, `Some("")` if only the colon is there.
fn split_host_port(text: &str) -> Option<(&str, Option<&str>)> {
    let Some(v6) = text.strip_prefix('[') else {
        return Some(text.split_once(':').map_or((text, None), |(h, p)| (h, Some(p))));
    };
    let (host, rest) = v6.split_once(']')?;
    host.parse::<std::net::Ipv6Addr>().ok()?;
    match rest.strip_prefix(':') {
        Some(port) => Some((host, Some(port))),
        None => rest.is_empty().then_some((host, None)),
    }
}

/// `host:port` or `[v6]:port` of something that can be a server, and nothing that could be taken
/// for a URL.
pub fn is_host_port(addr: &str) -> bool {
    split_host_port(addr).is_some_and(|(host, port)| {
        is_connectable_host(host) && port.is_some_and(|p| parse_port(p).is_some())
    })
}

/// Link-local addresses are none: they include the metadata services of cloud providers.
fn is_connectable_host(host: &str) -> bool {
    match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(ip) if ip.is_unspecified() || ip.is_multicast() => false,
        Ok(IpAddr::V4(v4)) => !v4.is_link_local() && !v4.is_broadcast(),
        Ok(IpAddr::V6(v6)) => !v6.is_unicast_link_local(),
        Err(_) => is_host_name(host),
    }
}

/// `127.1` or `0x7f000001` are no names, but some resolvers take them for addresses.
fn is_host_name(host: &str) -> bool {
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    host.len() <= 253
        && host.split('.').all(label)
        && host.rsplit('.').next().is_some_and(|last| !last.starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_name_a_server_and_nothing_else() {
        let parse = |u, l| Origin::parse(u, ["wss", "ws"], l);
        assert_eq!(parse("wss://Relay.example.com/", false).unwrap().url(), "wss://relay.example.com");
        assert_eq!(parse("wss://10.0.0.5:8443", false).unwrap().url(), "wss://10.0.0.5:8443");
        assert_eq!(parse("wss://[fd00::1]:8443", false).unwrap().url(), "wss://[fd00::1]:8443");
        assert_eq!(parse("ws://127.0.0.1:9000", true).unwrap().url(), "ws://127.0.0.1:9000");
        assert_eq!(parse("ws://[::1]:9000", true).unwrap().port, 9000);
        assert!(parse("ws://127.0.0.1:9000", false).is_err(), "has to be allowed");
        for bad in [
            "",
            "relay.example.com",
            "https://relay.example.com",
            "ws://relay.example.com",
            "ws://localhost:1",
            "ws://10.0.0.5:1",
            "wss://",
            "wss://user@relay.example.com",
            "wss://user:pw@relay.example.com",
            "wss://relay.example.com/path",
            "wss://relay.example.com?x=1",
            "wss://relay.example.com#x",
            "wss://relay.example.com:0",
            "wss://relay.example.com:99999",
            "wss://relay.example.com:",
            "wss://relay.example.com:+1",
            "wss://0.0.0.0",
            "wss://169.254.169.254",
            "wss://[fe80::1]",
            "wss://[::]",
            "wss://224.0.0.1",
            "wss://127.1",
            "wss://2130706433",
            "wss://0x7f000001",
            "wss://a..b",
            "wss://[::1",
            "wss://[::1]x",
            "wss://relay.example.com\r\nX: y",
            "ws://127.0.0.1.evil.com",
            "wss://[::ffff:169.254.169.254]",
        ] {
            let e = parse(bad, true).expect_err(bad);
            assert!(e.starts_with("ERR_ENDPOINT_NOT_ALLOWED: ") && !e.contains("pw"), "{bad}");
        }
    }

    #[test]
    fn addresses_are_a_host_and_a_port() {
        for good in ["192.168.1.4:7001", "[fd00::1]:7001", "mac-mini.local:7001", "127.0.0.1:1"] {
            assert!(is_host_port(good), "{good}");
        }
        for bad in [
            "",
            "x",
            ":7001",
            "x:",
            "x:0",
            "x:+1",
            "http://x:1",
            "x/y:1",
            "a@x:1",
            "0.0.0.0:1",
            "169.254.169.254:80",
            "[fe80::1]:1",
            "127.1:1",
            "::1:7001",
            "[::1]7001",
        ] {
            assert!(!is_host_port(bad), "{bad}");
        }
    }
}
