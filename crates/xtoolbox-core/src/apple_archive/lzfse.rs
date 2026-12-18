//! LZFSE block decoder. The history window is the current AEA segment.
//! Frequency codes run forward, entropy-coded payloads run backward.

use super::{check, invalid, io, number, read, take};

pub(super) fn decode(mut input: &[u8], size: usize, out: &mut Vec<u8>) -> io::Result<()> {
    while !input.is_empty() {
        let magic = read::<4>(&mut input)?;
        if &magic == b"bvx$" {
            return check(input.is_empty() && out.len() == size);
        }
        let raw = number(&mut input)? as usize;
        let end = out.len().checked_add(raw).ok_or_else(invalid)?;
        check(end <= size)?;
        match &magic {
            b"bvx-" => out.extend_from_slice(take(&mut input, raw)?),
            b"bvxn" => {
                let len = number(&mut input)? as usize;
                lzvn(take(&mut input, len)?, out, end)?;
            }
            b"bvx1" | b"bvx2" => fse(&mut input, out, end, &magic == b"bvx2")?,
            _ => return Err(invalid()),
        }
        check(out.len() == end)?;
    }
    Err(invalid())
}

fn emit(
    out: &mut Vec<u8>,
    end: usize,
    literals: &[u8],
    distance: usize,
    count: usize,
) -> io::Result<()> {
    check(literals.len() + count <= end.saturating_sub(out.len()))?;
    out.extend_from_slice(literals);
    if count > 0 {
        check(distance > 0 && distance <= out.len())?;
        for _ in 0..count {
            out.push(*out.get(out.len() - distance).ok_or_else(invalid)?);
        }
    }
    Ok(())
}

fn lzvn(mut input: &[u8], out: &mut Vec<u8>, end: usize) -> io::Result<()> {
    let mut distance = 0;
    while let Some((&op, rest)) = input.split_first() {
        input = rest;
        let code = usize::from(op);
        let (literal, count) = match op {
            6 => return check(input.len() == 7),
            14 | 22 => continue,
            0x70..=0x7f | 0xd0..=0xdf => return Err(invalid()),
            0xe0..=0xff => {
                let len = if code.is_multiple_of(16) {
                    16 + usize::from(read::<1>(&mut input)?[0])
                } else {
                    code & 15
                };
                if op < 0xf0 { (len, 0) } else { (0, len) }
            }
            0xa0..=0xbf => {
                let word = usize::from(u16::from_le_bytes(read(&mut input)?));
                distance = word >> 2;
                ((code >> 3) & 3, 3 + ((code & 7) << 2) + (word & 3))
            }
            _ => {
                distance = match code & 7 {
                    7 => usize::from(u16::from_le_bytes(read(&mut input)?)),
                    6 if code >= 64 => distance,
                    6 => return Err(invalid()),
                    hi => (hi << 8) + usize::from(read::<1>(&mut input)?[0]),
                };
                (code >> 6, 3 + ((code >> 3) & 7))
            }
        };
        emit(out, end, take(&mut input, literal)?, distance, count)?;
    }
    Err(invalid())
}

struct Header {
    literals: usize,
    matches: usize,
    literal_bytes: usize,
    match_bytes: usize,
    literal_pad: usize,
    match_pad: usize,
    lanes: [usize; 4],
    states: [usize; 3],
    frequencies: [u16; 360],
}

fn padding(input: &mut &[u8]) -> io::Result<usize> {
    let bits = i32::from_le_bytes(read(input)?);
    check((-7..=0).contains(&bits))?;
    Ok(bits.unsigned_abs() as usize)
}

fn unpacked(input: &mut &[u8]) -> io::Result<Header> {
    let total = number(input)?;
    let literals = number(input)? as usize;
    let matches = number(input)? as usize;
    let literal_bytes = number(input)?;
    let match_bytes = number(input)?;
    check(literal_bytes.checked_add(match_bytes) == Some(total))?;
    let literal_pad = padding(input)?;
    let mut lanes = [0; 4];
    for state in &mut lanes {
        *state = usize::from(u16::from_le_bytes(read(&mut *input)?));
    }
    let match_pad = padding(input)?;
    let mut states = [0; 3];
    for state in &mut states {
        *state = usize::from(u16::from_le_bytes(read(&mut *input)?));
    }
    let mut frequencies = [0; 360];
    for freq in &mut frequencies {
        *freq = u16::from_le_bytes(read(&mut *input)?);
    }
    take(input, 2)?;
    Ok(Header {
        literals,
        matches,
        literal_bytes: literal_bytes as usize,
        match_bytes: match_bytes as usize,
        literal_pad,
        match_pad,
        lanes,
        states,
        frequencies,
    })
}

fn packed(input: &mut &[u8]) -> io::Result<Header> {
    let a = u64::from_le_bytes(read(&mut *input)?);
    let b = u64::from_le_bytes(read(&mut *input)?);
    let c = u64::from_le_bytes(read(&mut *input)?);
    let bits = |v: u64, n: u32, mask: u64| usize::try_from((v >> n) & mask).unwrap_or(usize::MAX);
    let length = bits(c, 0, 0xffff_ffff)
        .checked_sub(32)
        .ok_or_else(invalid)?;
    let mut stream = take(input, length)?;
    let mut frequencies = [0; 360];
    let mut buffer = 0u32;
    let mut available = 0;
    for freq in &mut frequencies {
        while available < 14 && !stream.is_empty() {
            buffer |= u32::from(read::<1>(&mut stream)?[0]) << available;
            available += 8;
        }
        let (width, value) = match buffer.trailing_ones() {
            0 => (2, (buffer >> 1) & 1),
            1 => (3, 2 + ((buffer >> 2) & 1)),
            2 => (5, 4 + ((buffer >> 3) & 3)),
            3 => (8, 8 + ((buffer >> 4) & 15)),
            _ => (14, 24 + ((buffer >> 4) & 1023)),
        };
        check(width <= available)?;
        *freq = u16::try_from(value).map_err(|_| invalid())?;
        available -= width;
        buffer >>= width;
    }
    check(stream.is_empty() && available < 8)?;
    Ok(Header {
        literals: bits(a, 0, 0xfffff),
        matches: bits(a, 40, 0xfffff),
        literal_bytes: bits(a, 20, 0xfffff),
        match_bytes: bits(b, 40, 0xfffff),
        literal_pad: 7 - bits(a, 60, 7),
        match_pad: 7 - bits(b, 60, 7),
        lanes: [0, 10, 20, 30].map(|n| bits(b, n, 1023)),
        states: [32, 42, 52].map(|n| bits(c, n, 1023)),
        frequencies,
    })
}

struct Bits<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8], pad: usize) -> io::Result<Self> {
        check(pad <= 7)?;
        let offset = (data.len() * 8).checked_sub(pad).ok_or_else(invalid)?;
        Ok(Self { data, offset })
    }

    fn pop(&mut self, width: usize) -> io::Result<usize> {
        self.offset = self.offset.checked_sub(width).ok_or_else(invalid)?;
        let mut word = 0usize;
        for (i, &b) in self
            .data
            .get(self.offset / 8..)
            .ok_or_else(invalid)?
            .iter()
            .take(3)
            .enumerate()
        {
            word |= usize::from(b) << (8 * i);
        }
        Ok((word >> (self.offset % 8)) & ((1 << width) - 1))
    }
}

struct Transition {
    symbol: usize,
    width: usize,
    base: usize,
}

fn table(freq: &[u16], size: usize) -> io::Result<Vec<Transition>> {
    let mut result = Vec::with_capacity(size);
    for (symbol, &frequency) in freq.iter().enumerate() {
        let count = usize::from(frequency);
        check(result.len() + count <= size)?;
        // Normalize each rank into [size, 2*size), filling its low bits
        // from the backwards stream to obtain the next state.
        for rank in count..2 * count {
            let width = (size.ilog2() - rank.ilog2()) as usize;
            result.push(Transition {
                symbol,
                width,
                base: (rank << width) - size,
            });
        }
    }
    check(result.len() == size)?;
    Ok(result)
}

fn symbol(table: &[Transition], bits: &mut Bits<'_>, state: &mut usize) -> io::Result<usize> {
    let item = table.get(*state).ok_or_else(invalid)?;
    *state = item.base + bits.pop(item.width)?;
    Ok(item.symbol)
}

fn length(code: usize, bits: &mut Bits<'_>, ranges: [(usize, usize); 4]) -> io::Result<usize> {
    if code < 16 {
        return Ok(code);
    }
    let &(base, width) = ranges.get(code - 16).ok_or_else(invalid)?;
    Ok(base + bits.pop(width)?)
}

fn fse(input: &mut &[u8], out: &mut Vec<u8>, end: usize, v2: bool) -> io::Result<()> {
    let mut header = if v2 { packed(input)? } else { unpacked(input)? };
    check(
        header.literals <= 40000 && header.literals.is_multiple_of(4) && header.matches <= 10000,
    )?;
    let (l, rest) = header.frequencies.split_at(20);
    let (m, rest) = rest.split_at(20);
    let (d, lit) = rest.split_at(64);
    let literal_table = table(lit, 1024)?;
    let mut literals = Vec::with_capacity(header.literals);
    let mut bits = Bits::new(take(input, header.literal_bytes)?, header.literal_pad)?;
    for _ in 0..header.literals / 4 {
        for lane in &mut header.lanes {
            literals.push(
                u8::try_from(symbol(&literal_table, &mut bits, lane)?).map_err(|_| invalid())?,
            );
        }
    }
    let mut bytes = literals.as_slice();
    let mut bits = Bits::new(take(input, header.match_bytes)?, header.match_pad)?;
    let (lt, mt, dt) = (table(l, 64)?, table(m, 64)?, table(d, 256)?);
    let [mut ls, mut ms, mut ds] = header.states;
    let mut distance = 0;
    for _ in 0..header.matches {
        let num = length(
            symbol(&lt, &mut bits, &mut ls)?,
            &mut bits,
            [(16, 2), (20, 3), (28, 5), (60, 8)],
        )?;
        let count = length(
            symbol(&mt, &mut bits, &mut ms)?,
            &mut bits,
            [(16, 3), (24, 5), (56, 8), (312, 11)],
        )?;
        let code = symbol(&dt, &mut bits, &mut ds)?;
        if code != 0 {
            distance = ((4 + code % 4) << (code / 4)) - 4 + bits.pop(code / 4)?;
        }
        emit(out, end, take(&mut bytes, num)?, distance, count)?;
    }
    check(bytes.len() < 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacked_bit_counts_are_signed_padding_in_both_streams() {
        for offset in [20, 32] {
            for bits in [i32::MIN, -8, -7, 0, 1, 7, i32::MAX] {
                let mut header = [0; 764];
                header[offset..offset + 4].copy_from_slice(&bits.to_le_bytes());
                assert_eq!(
                    unpacked(&mut header.as_slice()).is_ok(),
                    (-7..=0).contains(&bits)
                );
            }
        }
    }
}
