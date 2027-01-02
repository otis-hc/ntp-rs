//! The `NTPv4` header (RFC 5905 §7.3) and extension fields (RFC 7822).

pub(crate) const HEADER_LEN: usize = 48;
pub(crate) const VERSION: u8 = 4;
pub(crate) const MODE_CLIENT: u8 = 3;
pub(crate) const MODE_SERVER: u8 = 4;
/// RFC 5905 §7.3: leap indicator 3, the server's clock is not synchronized.
pub(crate) const LEAP_UNSYNCHRONIZED: u8 = 3;
/// RFC 5905 §7.3: stratum 16 and above is unsynchronized.
pub(crate) const MAX_STRATUM: u8 = 16;
/// RFC 7822 §3: no extension field is shorter.
#[cfg(feature = "nts")]
const MIN_EXTENSION_LEN: usize = 16;

/// The fixed 48-byte header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Header {
    pub(crate) leap: u8,
    pub(crate) version: u8,
    pub(crate) mode: u8,
    pub(crate) stratum: u8,
    pub(crate) poll: i8,
    pub(crate) precision: i8,
    pub(crate) root_delay: u32,
    pub(crate) root_dispersion: u32,
    pub(crate) reference_id: [u8; 4],
    pub(crate) reference: u64,
    pub(crate) origin: u64,
    pub(crate) receive: u64,
    pub(crate) transmit: u64,
}

impl Header {
    /// A client request revealing nothing but a random transmit timestamp
    /// (draft-ietf-ntp-data-minimization-04 §3).
    #[cfg(feature = "client")]
    pub(crate) fn client(transmit: u64) -> Self {
        Self {
            version: VERSION,
            mode: MODE_CLIENT,
            transmit,
            ..Self::default()
        }
    }

    pub(crate) fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        let fields = [
            &[
                (self.leap << 6) | ((self.version & 7) << 3) | (self.mode & 7),
                self.stratum,
                self.poll.to_be_bytes()[0],
                self.precision.to_be_bytes()[0],
            ][..],
            &self.root_delay.to_be_bytes(),
            &self.root_dispersion.to_be_bytes(),
            &self.reference_id,
            &self.reference.to_be_bytes(),
            &self.origin.to_be_bytes(),
            &self.receive.to_be_bytes(),
            &self.transmit.to_be_bytes(),
        ];
        let mut rest = &mut out[..];
        for field in fields {
            let (head, tail) = rest.split_at_mut(field.len());
            head.copy_from_slice(field);
            rest = tail;
        }
        out
    }

    /// Parses the header, returning it and whatever follows it.
    pub(crate) fn decode(packet: &[u8]) -> Option<(Self, &[u8])> {
        let (header, rest) = packet.split_first_chunk::<HEADER_LEN>()?;
        let mut reader = Reader(header);
        let [first, stratum, poll, precision] = reader.take()?;
        let header = Self {
            leap: first >> 6,
            version: (first >> 3) & 7,
            mode: first & 7,
            stratum,
            poll: i8::from_be_bytes([poll]),
            precision: i8::from_be_bytes([precision]),
            root_delay: u32::from_be_bytes(reader.take()?),
            root_dispersion: u32::from_be_bytes(reader.take()?),
            reference_id: reader.take()?,
            reference: u64::from_be_bytes(reader.take()?),
            origin: u64::from_be_bytes(reader.take()?),
            receive: u64::from_be_bytes(reader.take()?),
            transmit: u64::from_be_bytes(reader.take()?),
        };
        Some((header, rest))
    }

    /// The kiss code of a Kiss-o'-Death packet (RFC 5905 §7.4).
    #[cfg(feature = "client")]
    pub(crate) fn kiss_code(&self) -> Option<[u8; 4]> {
        (self.stratum == 0).then_some(self.reference_id)
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.0.split_first_chunk::<N>()?;
        self.0 = tail;
        Some(*head)
    }
}

#[cfg(feature = "nts")]
/// One extension field: its type and its value, padding included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Extension<'a> {
    pub(crate) kind: u16,
    pub(crate) value: &'a [u8],
    /// Where the field starts within the parsed buffer.
    pub(crate) start: usize,
}

/// The extension fields in `data`, or `None` if they do not tile it exactly.
#[cfg(feature = "nts")]
pub(crate) fn extensions(data: &[u8]) -> Option<Vec<Extension<'_>>> {
    let (fields, rest) = leading_extensions(data);
    rest.is_empty().then_some(fields)
}

/// The extension fields `data` starts with, and what follows them: the MAC of a symmetric
/// key, or garbage.
///
/// Lengths below the RFC 7822 minimum are allowed: encrypted fields may be shorter
/// (RFC 8915 §5.6).
#[cfg(feature = "nts")]
pub(crate) fn leading_extensions(data: &[u8]) -> (Vec<Extension<'_>>, &[u8]) {
    let mut fields = Vec::new();
    let mut start = 0usize;
    let mut rest = data;
    while let Some((&[k0, k1, l0, l1], _)) = rest.split_first_chunk::<4>() {
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let Some((field, after)) = rest.split_at_checked(len) else {
            break;
        };
        let Some(value) = field.get(4..).filter(|_| len.is_multiple_of(4)) else {
            break;
        };
        fields.push(Extension {
            kind: u16::from_be_bytes([k0, k1]),
            value,
            start,
        });
        start = start.saturating_add(len);
        rest = after;
    }
    (fields, rest)
}

#[cfg(feature = "nts")]
/// Appends an extension field, zero-padded to a word and to the RFC 7822 minimum.
pub(crate) fn push_extension(out: &mut Vec<u8>, kind: u16, value: &[u8]) -> Option<()> {
    let len = value
        .len()
        .checked_add(4)?
        .next_multiple_of(4)
        .max(MIN_EXTENSION_LEN);
    out.extend(kind.to_be_bytes());
    out.extend(u16::try_from(len).ok()?.to_be_bytes());
    out.extend(value);
    out.resize(
        out.len()
            .checked_add(len.checked_sub(value.len())?.checked_sub(4)?)?,
        0,
    );
    Some(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::Header;
    #[cfg(feature = "nts")]
    use super::{extensions, push_extension};

    #[test]
    fn header_round_trips() {
        let header = Header {
            leap: rand::random_range(0..4),
            version: rand::random_range(0..8),
            mode: rand::random_range(0..8),
            stratum: rand::random(),
            poll: rand::random(),
            precision: rand::random(),
            root_delay: rand::random(),
            root_dispersion: rand::random(),
            reference_id: rand::random(),
            reference: rand::random(),
            origin: rand::random(),
            receive: rand::random(),
            transmit: rand::random(),
        };
        let tail: [u8; 8] = rand::random();
        let mut packet = header.encode().to_vec();
        packet.extend(tail);
        assert_eq!(Header::decode(&packet), Some((header, &tail[..])));
        assert_eq!(Header::decode(&packet[..47]), None);
    }

    #[cfg(feature = "nts")]
    #[test]
    fn extensions_pad_and_tile() {
        let value: Vec<u8> = (0..rand::random_range(0..40))
            .map(|_| rand::random())
            .collect();
        let mut data = Vec::new();
        push_extension(&mut data, 0x0104, &value).unwrap();
        push_extension(&mut data, 0x0204, &[]).unwrap();
        assert_eq!(data.len() % 4, 0);

        let fields = extensions(&data).unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].kind, 0x0104);
        assert!(fields[0].value.starts_with(&value));
        assert!(fields[0].value[value.len()..].iter().all(|&b| b == 0));
        assert_eq!(fields[1].value, [0; 12]);

        // A length that overruns the buffer, or is not a whole number of words.
        assert_eq!(extensions(&data[..data.len() - 4]), None);
        data[3] = 17;
        assert_eq!(extensions(&data), None);
    }
}
