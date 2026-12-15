//! [INPUT]: Separate host and port fields and the standard library IP address types.
//! [OUTPUT]: OllamaEndpoint supplies a numeric socket address and HTTP authority. OllamaOperation supplies fixed methods and paths.
//! [POS]: Defines the allowed destinations and routes for the native Ollama adapter.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OllamaEndpoint {
    socket_addr: SocketAddr,
}

impl OllamaEndpoint {
    pub fn new(host: &str, port: u16) -> Option<Self> {
        if port == 0 {
            return None;
        }

        let ip = match host {
            "127.0.0.1" => IpAddr::V4(Ipv4Addr::LOCALHOST),
            "::1" => IpAddr::V6(Ipv6Addr::LOCALHOST),
            _ => return None,
        };

        Some(Self {
            socket_addr: SocketAddr::new(ip, port),
        })
    }

    pub const fn socket_addr(&self) -> SocketAddr {
        self.socket_addr
    }

    pub fn authority(&self) -> String {
        self.socket_addr.to_string()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OllamaOperation {
    Version,
    Tags,
    Show,
    Chat,
}

impl OllamaOperation {
    pub const fn method(self) -> &'static str {
        match self {
            Self::Version | Self::Tags => "GET",
            Self::Show | Self::Chat => "POST",
        }
    }

    pub const fn path(self) -> &'static str {
        match self {
            Self::Version => "/api/version",
            Self::Tags => "/api/tags",
            Self::Show => "/api/show",
            Self::Chat => "/api/chat",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_loopback_addresses_and_fixed_routes_are_accepted() {
        for host in [
            "localhost",
            "127.0.0.2",
            "[::1]",
            "::ffff:127.0.0.1",
            "192.0.2.1",
            "127.0.0.1\n",
        ] {
            assert!(OllamaEndpoint::new(host, 11434).is_none());
        }
        assert!(OllamaEndpoint::new("::1", 0).is_none());
        for (host, authority) in [("127.0.0.1", "127.0.0.1:11434"), ("::1", "[::1]:11434")] {
            let endpoint = OllamaEndpoint::new(host, 11434).unwrap();
            assert!(endpoint.socket_addr().ip().is_loopback());
            assert_eq!(endpoint.authority(), authority);
        }
        for (operation, method, path) in [
            (OllamaOperation::Version, "GET", "/api/version"),
            (OllamaOperation::Tags, "GET", "/api/tags"),
            (OllamaOperation::Show, "POST", "/api/show"),
            (OllamaOperation::Chat, "POST", "/api/chat"),
        ] {
            assert_eq!((operation.method(), operation.path()), (method, path));
        }
    }
}
