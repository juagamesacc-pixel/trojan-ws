use sha2::{Digest, Sha224};
use std::net::{Ipv4Addr, Ipv6Addr};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const HASH_HEX_LEN: usize = 56;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;
pub const MAX_UDP_PAYLOAD: usize = 65507;

#[derive(Debug, Error)]
pub enum TrojanError {
    #[error("authentication failed")]
    AuthFailed,
    #[error("malformed CRLF delimiter")]
    InvalidCrlf,
    #[error("unsupported command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("unsupported address type: 0x{0:02x}")]
    UnsupportedAddressType(u8),
    #[error("invalid domain name (empty or non-UTF-8)")]
    InvalidDomain,
    #[error("UDP payload exceeds max size: {0}")]
    UdpPayloadTooLarge(usize),
    #[error("unexpected EOF while reading Trojan header")]
    UnexpectedEof,
    #[error("WebSocket error: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Ipv4(ip) => write!(f, "{ip}"),
            TargetAddr::Ipv6(ip) => write!(f, "[{ip}]"),
            TargetAddr::Domain(d) => write!(f, "{d}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Connect,
    UdpAssociate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanRequest {
    pub command: Command,
    pub target: TargetAddr,
    pub port: u16,
}

/// Compute lowercase hex SHA-224 digest (56 ASCII bytes) as specified by Trojan.
pub fn hash_password_hex(password: &str) -> [u8; HASH_HEX_LEN] {
    let digest = Sha224::digest(password.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; HASH_HEX_LEN];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// Constant-time verification of the 56-byte Trojan password hash.
/// Normalizes uppercase hex to lowercase safely without branching on secret data.
pub fn verify_password_hash(received: &[u8; HASH_HEX_LEN], expected: &[u8; HASH_HEX_LEN]) -> bool {
    let mut lowered = [0u8; HASH_HEX_LEN];
    for (i, &b) in received.iter().enumerate() {
        lowered[i] = b.to_ascii_lowercase();
    }
    lowered.ct_eq(expected).into()
}

/// Encode a Trojan target address + port + UDP length + CRLF + payload into `dst`.
pub fn encode_udp_packet(
    dst: &mut Vec<u8>,
    addr: &TargetAddr,
    port: u16,
    payload: &[u8],
) -> Result<(), TrojanError> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(TrojanError::UdpPayloadTooLarge(payload.len()));
    }
    match addr {
        TargetAddr::Ipv4(ip) => {
            dst.push(ATYP_IPV4);
            dst.extend_from_slice(&ip.octets());
        }
        TargetAddr::Ipv6(ip) => {
            dst.push(ATYP_IPV6);
            dst.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(d) => {
            let bytes = d.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(TrojanError::InvalidDomain);
            }
            dst.push(ATYP_DOMAIN);
            dst.push(bytes.len() as u8);
            dst.extend_from_slice(bytes);
        }
    }
    dst.extend_from_slice(&port.to_be_bytes());
    dst.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    dst.extend_from_slice(b"\r\n");
    dst.extend_from_slice(payload);
    Ok(())
}

/// Read an exact number of bytes using the async WS buffered reader.
pub async fn read_trojan_request<S>(
    reader: &mut crate::protocol::ws_stream::WsBufferedReader<S>,
    expected_hash: &[u8; HASH_HEX_LEN],
) -> Result<TrojanRequest, TrojanError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut hash_buf = [0u8; HASH_HEX_LEN];
    reader.read_exact(&mut hash_buf).await?;
    if !verify_password_hash(&hash_buf, expected_hash) {
        return Err(TrojanError::AuthFailed);
    }

    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(TrojanError::InvalidCrlf);
    }

    let mut cmd_buf = [0u8; 1];
    reader.read_exact(&mut cmd_buf).await?;
    let command = match cmd_buf[0] {
        CMD_CONNECT => Command::Connect,
        CMD_UDP_ASSOCIATE => Command::UdpAssociate,
        other => return Err(TrojanError::UnsupportedCommand(other)),
    };

    let (target, port) = read_addr_and_port(reader).await?;

    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(TrojanError::InvalidCrlf);
    }

    Ok(TrojanRequest {
        command,
        target,
        port,
    })
}

pub async fn read_addr_and_port<S>(
    reader: &mut crate::protocol::ws_stream::WsBufferedReader<S>,
) -> Result<(TargetAddr, u16), TrojanError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;

    let target = match atyp[0] {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            TargetAddr::Ipv4(Ipv4Addr::from(octets))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            TargetAddr::Ipv6(Ipv6Addr::from(octets))
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            reader.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            if len == 0 {
                return Err(TrojanError::InvalidDomain);
            }
            let mut dom_buf = vec![0u8; len];
            reader.read_exact(&mut dom_buf).await?;
            let domain = String::from_utf8(dom_buf).map_err(|_| TrojanError::InvalidDomain)?;
            if domain.is_empty() || domain.contains('\0') {
                return Err(TrojanError::InvalidDomain);
            }
            TargetAddr::Domain(domain)
        }
        other => return Err(TrojanError::UnsupportedAddressType(other)),
    };

    let mut port_buf = [0u8; 2];
    reader.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    Ok((target, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha224_matches_known_vector() {
        // SHA-224("password")
        let hex = hash_password_hex("password");
        let s = std::str::from_utf8(&hex).unwrap();
        assert_eq!(
            s,
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
        assert!(verify_password_hash(&hex, &hex));

        let wrong = hash_password_hex("wrong");
        assert!(!verify_password_hash(&wrong, &hex));
    }

    #[test]
    fn udp_encode_round_trip_header() {
        let mut buf = Vec::new();
        encode_udp_packet(
            &mut buf,
            &TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            b"hello",
        )
        .unwrap();
        assert_eq!(buf[0], ATYP_IPV4);
        assert_eq!(&buf[1..5], &[8, 8, 8, 8]);
        assert_eq!(&buf[5..7], &53u16.to_be_bytes());
        assert_eq!(&buf[7..9], &5u16.to_be_bytes());
        assert_eq!(&buf[9..11], b"\r\n");
        assert_eq!(&buf[11..], b"hello");
    }
}
