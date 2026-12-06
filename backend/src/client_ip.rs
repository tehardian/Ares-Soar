use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

use crate::app::AppState;
use crate::error::AppError;

/// Client IP: the peer address, or the rightmost untrusted X-Forwarded-For entry
/// when the peer is a trusted proxy.
pub fn resolve_client_ip(peer: IpAddr, xff: Option<&str>, trusted: &[IpAddr]) -> IpAddr {
    if !trusted.contains(&peer) {
        return peer;
    }
    xff.unwrap_or("")
        .rsplit(',')
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .find(|ip| !trusted.contains(ip))
        .unwrap_or(peer)
}

pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, AppError> {
        // The extractor (not extensions.get) also honours MockConnectInfo in tests.
        let peer = ConnectInfo::<SocketAddr>::from_request_parts(parts, st)
            .await
            .map_err(|e| anyhow::anyhow!("missing ConnectInfo: {e}"))?
            .0
            .ip();
        let xff = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok());
        Ok(ClientIp(resolve_client_ip(
            peer,
            xff,
            &st.config.trusted_proxies,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn local() -> Vec<IpAddr> {
        vec![ip("127.0.0.1")]
    }

    #[test]
    fn untrusted_peer_ignores_xff() {
        assert_eq!(
            resolve_client_ip(ip("1.2.3.4"), Some("9.9.9.9"), &local()),
            ip("1.2.3.4")
        );
    }

    #[test]
    fn trusted_peer_uses_xff() {
        assert_eq!(
            resolve_client_ip(ip("127.0.0.1"), Some("9.9.9.9"), &local()),
            ip("9.9.9.9")
        );
    }

    #[test]
    fn rightmost_untrusted_wins() {
        assert_eq!(
            resolve_client_ip(
                ip("127.0.0.1"),
                Some("6.6.6.6, 9.9.9.9, 127.0.0.1"),
                &local()
            ),
            ip("9.9.9.9")
        );
    }

    #[test]
    fn garbage_xff_falls_back() {
        assert_eq!(
            resolve_client_ip(ip("127.0.0.1"), Some("nope"), &local()),
            ip("127.0.0.1")
        );
    }
}
