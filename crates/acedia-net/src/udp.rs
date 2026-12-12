#![forbid(unsafe_code)]
//! rfc 1928 udp associate packet handling. fragments are not reassembled and
//! ipv6 destinations are not supported; both are dropped.

use std::net::Ipv4Addr;

pub const MAX_DATAGRAM: usize = 65_535;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramRefusal {
    Short,
    Reserved,
    Fragmented,
    UnsupportedAddress,
    BadDestination,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Destination {
    Ip(Ipv4Addr),
    /// a domain name; the relay resolves it to one ipv4 address.
    Domain(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Datagram {
    pub destination: Destination,
    pub port: u16,
    pub payload: Vec<u8>,
}

/// decodes `rsv(2) frag atyp dst.addr dst.port data`. only an ipv4 destination
/// or a domain name is accepted; ipv6 is refused.
pub fn parse_client_packet(bytes: &[u8]) -> Result<Datagram, DatagramRefusal> {
    if bytes.len() < 4 {
        return Err(DatagramRefusal::Short);
    }
    if bytes[..2] != [0, 0] {
        return Err(DatagramRefusal::Reserved);
    }
    if bytes[2] != 0 {
        return Err(DatagramRefusal::Fragmented);
    }
    let rest = &bytes[4..];
    match bytes[3] {
        1 => {
            let octets: [u8; 4] = rest
                .get(..4)
                .ok_or(DatagramRefusal::Short)?
                .try_into()
                .expect("four octets");
            let address = Ipv4Addr::from(octets);
            if address.is_unspecified() {
                return Err(DatagramRefusal::BadDestination);
            }
            let port = port(rest.get(4..))?;
            Ok(Datagram {
                destination: Destination::Ip(address),
                port,
                payload: rest[6..].to_vec(),
            })
        }
        3 => {
            let length = *rest.first().ok_or(DatagramRefusal::Short)? as usize;
            if length == 0 {
                return Err(DatagramRefusal::BadDestination);
            }
            let domain = rest.get(1..1 + length).ok_or(DatagramRefusal::Short)?;
            let port = port(rest.get(1 + length..))?;
            let host = String::from_utf8_lossy(domain).trim().to_owned();
            if host.is_empty() {
                return Err(DatagramRefusal::BadDestination);
            }
            Ok(Datagram {
                destination: Destination::Domain(host),
                port,
                payload: rest[3 + length..].to_vec(),
            })
        }
        _ => Err(DatagramRefusal::UnsupportedAddress),
    }
}

fn port(bytes: Option<&[u8]>) -> Result<u16, DatagramRefusal> {
    let Some(bytes) = bytes.and_then(|bytes| bytes.get(..2)) else {
        return Err(DatagramRefusal::Short);
    };
    let port = u16::from_be_bytes([bytes[0], bytes[1]]);
    if port == 0 {
        return Err(DatagramRefusal::BadDestination);
    }
    Ok(port)
}

impl DatagramRefusal {
    pub fn label(self) -> &'static str {
        match self {
            Self::Short => "malformed_datagram",
            Self::Reserved => "malformed_datagram",
            Self::Fragmented => "fragmented",
            Self::UnsupportedAddress => "unsupported_address",
            Self::BadDestination => "malformed_datagram",
        }
    }
}

/// wraps an upstream reply in an ipv4 udp header for the client.
pub fn build_reply_packet(source: std::net::SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let address = match source.ip() {
        std::net::IpAddr::V4(address) => address,
        std::net::IpAddr::V6(_) => return None,
    };
    if source.port() == 0 {
        return None;
    }
    let mut packet = Vec::with_capacity(10 + payload.len());
    packet.extend_from_slice(&[0, 0, 0, 1]);
    packet.extend_from_slice(&address.octets());
    packet.extend_from_slice(&source.port().to_be_bytes());
    packet.extend_from_slice(payload);
    Some(packet)
}

/// an upstream datagram that the relay accepts as a reply.
pub fn parse_reply_packet(bytes: &[u8]) -> Option<(Option<std::net::SocketAddr>, &[u8])> {
    let [0, 0, 0, address_type, rest @ ..] = bytes else {
        return None;
    };
    match address_type {
        1 => {
            let octets: [u8; 4] = rest.get(..4)?.try_into().ok()?;
            let port_bytes = rest.get(4..6)?;
            let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
            Some((
                Some(std::net::SocketAddr::from((Ipv4Addr::from(octets), port))),
                &rest[6..],
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_packets_are_decoded_refused_or_deferred_to_resolution() {
        let packet = parse_client_packet(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 80, b'x']).unwrap();
        assert_eq!(packet.destination, Destination::Ip(Ipv4Addr::LOCALHOST));
        assert_eq!((packet.port, packet.payload), (80, b"x".to_vec()));
        let domain = parse_client_packet(&[
            0, 0, 0, 3, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0, 53, b'q',
        ])
        .unwrap();
        assert_eq!(
            domain.destination,
            Destination::Domain("localhost".to_owned())
        );
        assert_eq!((domain.port, domain.payload), (53, b"q".to_vec()));
        assert_eq!(DatagramRefusal::Fragmented.label(), "fragmented");
        assert_eq!(
            parse_client_packet(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 80]),
            Err(DatagramRefusal::Fragmented)
        );
        assert_eq!(
            parse_client_packet(&[0, 1, 0, 1, 127, 0, 0, 1, 0, 80]),
            Err(DatagramRefusal::Reserved)
        );
        assert_eq!(
            parse_client_packet(&[0, 0, 0, 4, 0, 0]),
            Err(DatagramRefusal::UnsupportedAddress)
        );
        assert_eq!(
            parse_client_packet(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 80]),
            Err(DatagramRefusal::BadDestination)
        );
        assert_eq!(
            parse_client_packet(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 0]),
            Err(DatagramRefusal::BadDestination)
        );
        assert_eq!(parse_client_packet(&[0, 0]), Err(DatagramRefusal::Short));
    }

    #[test]
    fn reply_packets_round_trip_an_ipv4_source() {
        let source: std::net::SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let packet = build_reply_packet(source, b"answer").unwrap();
        assert_eq!(packet.len(), 16);
        assert_eq!(
            parse_reply_packet(&packet),
            Some((Some(source), &b"answer"[..]))
        );
        let ipv6: std::net::SocketAddr = "[::1]:53".parse().unwrap();
        assert!(build_reply_packet(ipv6, b"x").is_none());
        assert!(parse_reply_packet(&[0, 0, 0, 4, 0, 0]).is_none());
    }
}
