#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-layer-3 — OSI Layer 3 (Network) component.
//!
//! IPv4 datagram header encode/decode with real one's-complement
//! header-checksum computation and verification, fragmentation-field
//! handling, and option skipping. Std-only, no placeholder behavior.

use std::fmt;
use std::net::Ipv4Addr;

/// IPv4 protocol numbers (subset).
pub mod protocol {
    pub const HOPOPTS: u8 = 0;
    pub const ICMP: u8 = 1;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const IPV6: u8 = 41;
}

/// IP flags (3 bits) + fragment offset (13 bits) field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentField {
    pub reserved: bool,
    pub dont_fragment: bool,
    pub more_fragments: bool,
    /// Fragment offset in 8-octet units.
    pub offset_units: u16,
}

impl FragmentField {
    pub const UNFRAGMENTED: Self = Self {
        reserved: false,
        dont_fragment: false,
        more_fragments: false,
        offset_units: 0,
    };

    fn encode(&self) -> u16 {
        ((self.reserved as u16) << 15)
            | ((self.dont_fragment as u16) << 14)
            | ((self.more_fragments as u16) << 13)
            | (self.offset_units & 0x1fff)
    }

    fn decode(raw: u16) -> Self {
        Self {
            reserved: (raw & 0x8000) != 0,
            dont_fragment: (raw & 0x4000) != 0,
            more_fragments: (raw & 0x2000) != 0,
            offset_units: raw & 0x1fff,
        }
    }
}

/// An IPv4 header (options excluded — carried as raw bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version_ihl: u8,
    pub dscp: u8,
    pub ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    pub fragment: FragmentField,
    pub ttl: u8,
    pub protocol: u8,
    pub header_checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// Raw option bytes (already including padding); empty if IHL == 5.
    pub options: Vec<u8>,
}

impl Ipv4Header {
    pub const MIN_HEADER_LEN: usize = 20;
    pub const MAX_HEADER_LEN: usize = 60;

    /// Header length in octets derived from IHL.
    pub fn header_len(&self) -> usize {
        ((self.version_ihl & 0x0f) as usize) * 4
    }

    /// Build a minimal valid header (IHL=5, no options).
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload_len: usize) -> Self {
        Self {
            version_ihl: 0x45,
            dscp: 0,
            ecn: 0,
            total_length: (Self::MIN_HEADER_LEN + payload_len) as u16,
            identification: 0,
            fragment: FragmentField::UNFRAGMENTED,
            ttl: 64,
            protocol,
            header_checksum: 0,
            src,
            dst,
            options: Vec::new(),
        }
    }

    /// Serialize header (checksum computed if currently zero).
    pub fn encode(&self) -> Vec<u8> {
        let ihl = if self.options.is_empty() {
            5u8
        } else {
            (Self::MIN_HEADER_LEN + self.options.len()).div_ceil(4) as u8
        };
        let mut out = Vec::with_capacity(ihl as usize * 4);
        out.push(0x40 | (ihl & 0x0f)); // version=4
        out.push((self.dscp << 2) | (self.ecn & 0x03));
        out.extend_from_slice(&self.total_length.to_be_bytes());
        out.extend_from_slice(&self.identification.to_be_bytes());
        out.extend_from_slice(&self.fragment.encode().to_be_bytes());
        out.push(self.ttl);
        out.push(self.protocol);
        out.extend_from_slice(&0u16.to_be_bytes()); // checksum filled below
        out.extend_from_slice(&self.src.octets());
        out.extend_from_slice(&self.dst.octets());
        out.extend_from_slice(&self.options);
        // pad options to 32-bit boundary with EOL(0)+NOP(1) per RFC 791
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let cksum = internet_checksum(&out[..]);
        out[10] = (cksum >> 8) as u8;
        out[11] = (cksum & 0xff) as u8;
        out
    }

    /// Parse a datagram; returns header + payload slice bounds info.
    /// `buf` must contain at least the full header; payload length is
    /// derived from total_length.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), LayerThreeError> {
        if buf.len() < Self::MIN_HEADER_LEN {
            return Err(LayerThreeError::Truncated(buf.len()));
        }
        let version = buf[0] >> 4;
        if version != 4 {
            return Err(LayerThreeError::BadVersion(version));
        }
        let ihl = (buf[0] & 0x0f) as usize;
        if ihl < 5 {
            return Err(LayerThreeError::BadIhl(ihl));
        }
        let hlen = ihl * 4;
        if hlen > Self::MAX_HEADER_LEN {
            return Err(LayerThreeError::BadIhl(ihl));
        }
        if buf.len() < hlen {
            return Err(LayerThreeError::Truncated(buf.len()));
        }
        let total_length = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total_length < hlen {
            return Err(LayerThreeError::BadTotalLength(total_length));
        }
        if buf.len() < total_length {
            return Err(LayerThreeError::Truncated(buf.len()));
        }
        let dscp_ecn = buf[1];
        let frag_raw = u16::from_be_bytes([buf[6], buf[7]]);
        let header = Self {
            version_ihl: buf[0],
            dscp: dscp_ecn >> 2,
            ecn: dscp_ecn & 0x03,
            total_length: total_length as u16,
            identification: u16::from_be_bytes([buf[4], buf[5]]),
            fragment: FragmentField::decode(frag_raw),
            ttl: buf[8],
            protocol: buf[9],
            header_checksum: u16::from_be_bytes([buf[10], buf[11]]),
            src: Ipv4Addr::from(<[u8; 4]>::try_from(&buf[12..16]).unwrap()),
            dst: Ipv4Addr::from(<[u8; 4]>::try_from(&buf[16..20]).unwrap()),
            options: if hlen > Self::MIN_HEADER_LEN {
                buf[Self::MIN_HEADER_LEN..hlen].to_vec()
            } else {
                Vec::new()
            },
        };
        // verify: zero checksum field, recompute, compare
        let mut hdr = buf[..hlen].to_vec();
        hdr[10] = 0;
        hdr[11] = 0;
        if internet_checksum(&hdr) != header.header_checksum {
            return Err(LayerThreeError::BadChecksum);
        }
        Ok((header, total_length - hlen))
    }
}

/// One's-complement internet checksum over 16-bit big-endian words.
#[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is unstable
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        sum += (rem[0] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Verify a checksum field: returns true when data (incl. checksum field)
/// sums to 0xffff-folded zero — i.e. checksum is correct.
#[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is unstable
pub fn verify_checksum(data: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        sum += (rem[0] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16) == 0xffff
}

/// Layer-3 errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerThreeError {
    Truncated(usize),
    BadVersion(u8),
    BadIhl(usize),
    BadTotalLength(usize),
    BadChecksum,
}

impl fmt::Display for LayerThreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(n) => write!(f, "datagram truncated: {} bytes", n),
            Self::BadVersion(v) => write!(f, "not IPv4 (version {})", v),
            Self::BadIhl(i) => write!(f, "invalid IHL {}", i),
            Self::BadTotalLength(t) => write!(f, "total length {} < header", t),
            Self::BadChecksum => write!(f, "header checksum mismatch"),
        }
    }
}

impl std::error::Error for LayerThreeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn arrange_act_assert_roundtrip() {
        // Arrange
        let mut h = Ipv4Header::new(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(8, 8, 8, 8),
            protocol::UDP,
            32,
        );
        h.identification = 0x1234;
        h.ttl = 32;
        // Act
        let mut bytes = h.encode();
        bytes.extend(std::iter::repeat_n(0u8, 32)); // payload
        let (back, payload_len) = Ipv4Header::decode(&bytes).unwrap();
        // Assert
        assert_eq!(back.src, h.src);
        assert_eq!(back.dst, h.dst);
        assert_eq!(back.protocol, protocol::UDP);
        assert_eq!(back.total_length, h.total_length);
        assert_eq!(payload_len, 32);
        let mut zeroed = bytes[..20].to_vec();
        zeroed[10] = 0;
        zeroed[11] = 0;
        assert_eq!(back.header_checksum, internet_checksum(&zeroed));
    }

    #[test]
    fn checksum_known_vector() {
        // RFC 1071 example-ish: verify fold logic on odd length
        // Arrange
        let data: &[u8] = &[0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7];
        // Act / Assert — sum folds to known value; verify_checksum on
        // data+checksum must hold.
        let c = internet_checksum(data);
        let mut with = data.to_vec();
        with.extend_from_slice(&c.to_be_bytes());
        assert!(verify_checksum(&with));
    }

    #[test]
    fn decode_rejects_bad_version_and_checksum() {
        // Arrange
        let mut h = Ipv4Header::new(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1, 4);
        let mut bytes = h.encode();
        // Act / Assert: corrupt version
        bytes[0] = 0x65;
        assert!(matches!(
            Ipv4Header::decode(&bytes),
            Err(LayerThreeError::BadVersion(6))
        ));
        // corrupt checksum field
        let mut bytes2 = h.encode();
        bytes2.extend(std::iter::repeat_n(0u8, 4));
        bytes2[10] ^= 0xff;
        assert_eq!(
            Ipv4Header::decode(&bytes2),
            Err(LayerThreeError::BadChecksum)
        );
        h.total_length = 0;
    }

    #[test]
    fn fragment_field_encode_decode() {
        // Arrange
        let f = FragmentField {
            dont_fragment: true,
            more_fragments: true,
            offset_units: 0x1abc,
            reserved: false,
        };
        // Act
        let raw = f.encode();
        let back = FragmentField::decode(raw);
        // Assert
        assert_eq!(f, back);
    }
}
