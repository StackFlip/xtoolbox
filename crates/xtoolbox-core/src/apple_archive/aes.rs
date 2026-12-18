//! AES-256-CTR (FIPS 197 and SP 800-38A). Each bit plane spans four
//! counters. No key-dependent addresses or branches are needed.

use zeroize::Zeroizing;

type Planes = [u64; 8];
type Nibble = [u64; 4];

fn add<const N: usize>(mut left: [u64; N], right: [u64; N]) -> [u64; N] {
    for (a, b) in left.iter_mut().zip(right) {
        *a ^= b;
    }
    left
}

// The subfield uses t^4 = t + 1.
fn product([coef0, coef1, coef2, coef3]: Nibble, [coef4, coef5, coef6, coef7]: Nibble) -> Nibble {
    let fourth = (coef1 & coef7) ^ (coef2 & coef6) ^ (coef3 & coef5);
    let fifth = (coef2 & coef7) ^ (coef3 & coef6);
    let sixth = coef3 & coef7;
    [
        (coef0 & coef4) ^ fourth,
        (coef0 & coef5) ^ (coef1 & coef4) ^ fourth ^ fifth,
        (coef0 & coef6) ^ (coef1 & coef5) ^ (coef2 & coef4) ^ fifth ^ sixth,
        (coef0 & coef7) ^ (coef1 & coef6) ^ (coef2 & coef5) ^ (coef3 & coef4) ^ sixth,
    ]
}

fn square([a, b, c, d]: Nibble) -> Nibble {
    [a ^ c, c, b ^ d, d]
}

// In the AES field choose t = 0x5c and u = 0xa2, so u² = u + t³.
// Invert x + yu by multiplying its conjugate by its inverse norm.
// The two linear maps convert bases and include the AES affine map.
fn substitute([bit0, bit1, bit2, bit3, bit4, bit5, bit6, bit7]: Planes) -> Planes {
    let x = [
        bit0 ^ bit5 ^ bit7,
        bit2,
        bit2 ^ bit3 ^ bit4 ^ bit5 ^ bit6 ^ bit7,
        bit3 ^ bit4,
    ];
    let y = [
        bit4 ^ bit5 ^ bit6,
        bit1 ^ bit4 ^ bit6 ^ bit7,
        bit2 ^ bit3 ^ bit5 ^ bit7,
        bit5 ^ bit7,
    ];
    let conjugate = add(x, y);
    let norm = add(
        product(x, conjugate),
        product(square(y), [0, 0, 0, u64::MAX]),
    );
    let second = square(norm);
    let sixth = product(second, square(second));
    let inverse = product(square(sixth), second);
    let [bit0, bit1, bit2, bit3] = product(conjugate, inverse);
    let [bit4, bit5, bit6, bit7] = product(y, inverse);
    [
        !(bit0 ^ bit2 ^ bit6),
        !(bit0 ^ bit1 ^ bit2 ^ bit3 ^ bit4 ^ bit5),
        bit0 ^ bit3 ^ bit5 ^ bit6,
        bit0 ^ bit2 ^ bit5,
        bit0 ^ bit1 ^ bit3 ^ bit4 ^ bit5,
        !(bit1 ^ bit2 ^ bit3 ^ bit5 ^ bit6 ^ bit7),
        !(bit4 ^ bit6 ^ bit7),
        bit1 ^ bit2,
    ]
}

fn shift_rows(word: u64) -> u64 {
    // Rotate each row within its 16-bit block.
    let mask = 0x0001_0001_0001_0001;
    (word & (mask * 0x1111))
        | ((word >> 4) & (mask * 0x0222))
        | ((word << 12) & (mask * 0x2000))
        | ((word >> 8) & (mask * 0x0044))
        | ((word << 8) & (mask * 0x4400))
        | ((word >> 12) & (mask * 0x0008))
        | ((word << 4) & (mask * 0x8880))
}

fn next_row(word: u64) -> u64 {
    ((word >> 1) & 0x7777_7777_7777_7777) | ((word << 3) & 0x8888_8888_8888_8888)
}

fn mix(state: Planes) -> Planes {
    let pairs = add(state, state.map(next_row));
    let [bit0, bit1, bit2, bit3, bit4, bit5, bit6, bit7] = pairs;
    let doubled = [
        bit7,
        bit0 ^ bit7,
        bit1,
        bit2 ^ bit7,
        bit3 ^ bit7,
        bit4,
        bit5,
        bit6,
    ];
    let parity = add(pairs, pairs.map(next_row).map(next_row));
    add(add(state, parity), doubled)
}

fn pack(bytes: &[u8]) -> Planes {
    let mut planes = [0; 8];
    for (i, &byte) in bytes.iter().enumerate() {
        for (bit, plane) in planes.iter_mut().enumerate() {
            *plane |= u64::from((byte >> bit) & 1) << i;
        }
    }
    planes
}

fn unpack(planes: Planes, bytes: &mut [u8]) {
    for (i, byte) in bytes.iter_mut().enumerate() {
        for (bit, plane) in planes.iter().enumerate() {
            *byte ^= ((plane >> i) & 1).to_le_bytes()[0] << bit;
        }
    }
}

fn schedule(key: &[u8; 32]) -> Zeroizing<[Planes; 15]> {
    let mut rounds = Zeroizing::new([[0; 8]; 15]);
    let mut halves = Zeroizing::new(*key);
    let mut previous = Zeroizing::new([0u8; 4]);
    let mut rcon = 1u8;
    for (round, planes) in rounds.iter_mut().enumerate() {
        let (left, right) = halves.split_at_mut(16);
        let half = if round % 2 == 0 { left } else { right };
        if round >= 2 {
            if round % 2 == 0 {
                previous.rotate_left(1);
            }
            let sub = substitute(pack(previous.as_slice()));
            previous.fill(0);
            unpack(sub, previous.as_mut_slice());
            if round % 2 == 0 {
                let [first, ..] = &mut *previous;
                *first ^= rcon;
                rcon <<= 1;
            }
            for word in half.as_chunks_mut::<4>().0 {
                for (dst, src) in word.iter_mut().zip(previous.iter()) {
                    *dst ^= src;
                }
                *previous = *word;
            }
        }
        if let Some(last) = half.last_chunk::<4>() {
            *previous = *last;
        }
        *planes = pack(half).map(|word| word * 0x0001_0001_0001_0001);
    }
    rounds
}

pub(super) fn apply(key: &[u8; 32], iv: [u8; 16], data: &mut [u8]) {
    let keys = schedule(key);
    let mut counter = u128::from_be_bytes(iv);
    for chunk in data.chunks_mut(64) {
        let mut counters = [0; 64];
        for block in counters.as_chunks_mut::<16>().0 {
            *block = counter.to_be_bytes();
            counter = counter.wrapping_add(1);
        }
        let mut state = add(pack(&counters), (*keys)[0]);
        for round in keys.iter().skip(1).take(13) {
            state = add(mix(substitute(state).map(shift_rows)), *round);
        }
        unpack(add(substitute(state).map(shift_rows), (*keys)[14]), chunk);
    }
}
