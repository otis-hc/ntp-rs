//! Reference IDs of upstream servers (RFC 5905 §7.3).

use std::net::IpAddr;

/// An IPv4 address as it is, or the first four bytes of the MD5 of an IPv6 address. They
/// only reveal timing loops, so MD5's weakness does not matter.
pub(super) fn of(addr: IpAddr) -> [u8; 4] {
    match addr {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(v6) => md5_prefix(v6.octets()),
    }
}

/// RFC 1321 §3.4: `floor(2^32 × |sin(i + 1)|)`, four to a row as each round's shifts are.
const SINES: [[u32; 4]; 16] = [
    [0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee],
    [0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501],
    [0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be],
    [0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821],
    [0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa],
    [0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8],
    [0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed],
    [0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a],
    [0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c],
    [0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70],
    [0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05],
    [0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665],
    [0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039],
    [0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1],
    [0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1],
    [0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391],
];
const SHIFTS: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// The first four bytes of the MD5 (RFC 1321) of 16 bytes, which pad to a single block.
fn md5_prefix(input: [u8; 16]) -> [u8; 4] {
    const A: u32 = 0x6745_2301;
    let mut block = [0u32; 16];
    for (word, bytes) in block.iter_mut().zip(input.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    block[4] = 0x80;
    block[14] = 128; // The input's length in bits.

    let (mut a, mut b, mut c, mut d) = (A, 0xefcd_ab89_u32, 0x98ba_dcfe_u32, 0x1032_5476_u32);
    for (row, sines) in (0usize..).zip(SINES) {
        let round = row >> 2;
        let shifts = SHIFTS.get(round).copied().unwrap_or_default();
        for (column, (sine, shift)) in (0usize..).zip(sines.into_iter().zip(shifts)) {
            let step = (row << 2) | column;
            let (mix, word) = match round {
                0 => ((b & c) | (!b & d), step),
                1 => ((b & d) | (c & !d), step.wrapping_mul(5).wrapping_add(1)),
                2 => (b ^ c ^ d, step.wrapping_mul(3).wrapping_add(5)),
                _ => (c ^ (b | !d), step.wrapping_mul(7)),
            };
            let word = block.get(word & 15).copied().unwrap_or_default();
            let sum = a.wrapping_add(mix).wrapping_add(sine).wrapping_add(word);
            (a, d, c, b) = (d, c, b, b.wrapping_add(sum.rotate_left(shift)));
        }
    }
    a.wrapping_add(A).to_le_bytes()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::of;

    #[test]
    fn identifies_upstream_servers() {
        let v4: [u8; 4] = rand::random();
        assert_eq!(of(Ipv4Addr::from(v4).into()), v4);
        // From `md5sum`.
        for (addr, md5) in V6 {
            assert_eq!(of(addr.into()), md5, "{addr}");
        }
    }

    const V6: [(Ipv6Addr, [u8; 4]); 2] = [
        (Ipv6Addr::LOCALHOST, [0xcf, 0x40, 0x4d, 0xc8]),
        (
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0xabcd, 0x1234),
            [0xfe, 0xed, 0xcb, 0x08],
        ),
    ];
}
