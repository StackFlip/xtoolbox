//! `AppleArchive` file records and `MobileAsset` manifest/extract envelopes.

use super::{MAX_BYTES, check, invalid, read, take, xz};
use std::io::{self, Read, Write};

// Allow many more entries than a Restore tree, including metadata records.
const MAX_ENTRIES: u32 = 65536;
const MAX_CHUNK: u64 = 8 << 20;

#[derive(Default)]
struct Entry {
    kind: u8,
    operation: u8,
    path: Option<String>,
    size: Option<u64>,
    extra: u64,
}

fn field<'a>(data: &mut &'a [u8], ty: u8) -> io::Result<&'a [u8]> {
    let len = match ty {
        b'1' => 1,
        b'2' | b'A' => 2,
        b'4' | b'B' => 4,
        b'8' | b'C' | b'S' => 8,
        b'T' => 12,
        b'H' => 32,
        b'P' => usize::from(u16::from_le_bytes(read(&mut *data)?)),
        _ => return Err(invalid()),
    };
    take(data, len)
}

fn length(value: &[u8]) -> io::Result<u64> {
    let mut bytes = [0; 8];
    bytes
        .get_mut(..value.len())
        .ok_or_else(invalid)?
        .copy_from_slice(value);
    Ok(u64::from_le_bytes(bytes))
}

fn next(input: &mut impl Read) -> io::Result<Option<Entry>> {
    let mut magic = [0; 4];
    let n = input.read(&mut magic)?;
    if n == 0 {
        return Ok(None);
    }
    // A Read may end at any byte of a segment or PBZX chunk.
    input.read_exact(magic.get_mut(n..).ok_or_else(invalid)?)?;
    parse_header(input, magic).map(Some)
}

fn parse_header(input: &mut impl Read, magic: [u8; 4]) -> io::Result<Entry> {
    check(matches!(&magic, b"AA01" | b"YAA1"))?;
    let size = u16::from_le_bytes(read(&mut *input)?);
    let mut bytes = vec![0; usize::from(size.checked_sub(6).ok_or_else(invalid)?)];
    input.read_exact(&mut bytes)?;
    let mut data = bytes.as_slice();
    let mut entry = Entry::default();
    while !data.is_empty() {
        let name = take(&mut data, 3)?;
        let [ty] = read(&mut data)?;
        let value = field(&mut data, ty)?;
        match name {
            b"TYP" if ty == b'1' && entry.kind == 0 => entry.kind = read::<1>(value)?[0],
            b"YOP" if ty == b'1' && entry.operation == 0 => entry.operation = read::<1>(value)?[0],
            b"PAT" if ty == b'P' && entry.path.is_none() => {
                let path = std::str::from_utf8(value).map_err(|_| invalid())?;
                check(path.len() <= 4096 && !path.contains(['\\', '\0', ':']))?;
                check(
                    path.split('/').count() <= 128
                        && !path.split('/').any(|s| matches!(s, "" | "..")),
                )?;
                entry.path = Some(path.to_owned());
            }
            b"DAT" if entry.size.is_none() && matches!(ty, b'A'..=b'C') => {
                entry.size = Some(length(value)?);
            }
            b"YEC" | b"XAT" => {
                entry.extra = entry
                    .extra
                    .checked_add(length(value)?)
                    .ok_or_else(invalid)?;
            }
            b"TYP" | b"YOP" | b"PAT" | b"DAT" | b"LNK" | b"HLO" | b"HLC" => return Err(invalid()),
            _ if matches!(ty, b'A'..=b'C') => return Err(invalid()),
            _ => {}
        }
    }
    Ok(entry)
}

struct Target<'a, W> {
    out: &'a mut W,
    dmg_bytes: Option<u64>,
    progress: &'a mut dyn FnMut(u64, u64),
    limit: u64,
    budget: u64,
    entries: u32,
}

fn transfer(input: &mut impl Read, size: u64, out: &mut impl Write) -> io::Result<()> {
    check(io::copy(&mut input.take(size), out)? == size)
}

impl<W: Write> Target<'_, W> {
    fn charge(&mut self, entry: &Entry) -> io::Result<u64> {
        self.entries = self.entries.checked_sub(1).ok_or_else(invalid)?;
        let size = entry.size.unwrap_or(0);
        self.budget = self
            .budget
            .checked_sub(size)
            .and_then(|n| n.checked_sub(entry.extra))
            .ok_or_else(invalid)?;
        Ok(size)
    }

    fn envelope(&mut self, mut input: io::Take<impl Read>) -> io::Result<()> {
        let magic = read::<4>(&mut input)?;
        if &magic == b"pbzx" {
            let mut nested = Pbzx::new(input)?;
            while let Some(file) = next(&mut nested)? {
                self.file(&mut nested, &file)?;
            }
            return check(nested.input.limit() == 0);
        }
        let first = parse_header(&mut input, magic)?;
        self.file(&mut input, &first)?;
        while let Some(file) = next(&mut input)? {
            self.file(&mut input, &file)?;
        }
        check(input.limit() == 0)
    }

    fn file(&mut self, input: &mut impl Read, entry: &Entry) -> io::Result<()> {
        let size = self.charge(entry)?;
        check(matches!(entry.kind, b'F' | b'D') && entry.operation == 0)?;
        check(entry.kind == b'F' || size == 0)?;
        let path = entry.path.as_deref().ok_or_else(invalid)?;
        if path.to_ascii_lowercase().ends_with(".dmg") {
            check(self.dmg_bytes.is_none() && size > 0)?;
            if size > self.limit {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!(
                        "insufficient disk space for {size}-byte runtime DMG after reserve ({} bytes available)",
                        self.limit
                    ),
                ));
            }
            self.dmg_bytes = Some(size);
            // At most one hundred updates, regardless of stream fragmentation.
            // The caller reports completion only after the archive authenticates.
            let step = size.div_ceil(100);
            let mut done = 0;
            while done < size {
                (self.progress)(done, size);
                let count = step.min(size - done);
                transfer(input, count, self.out)?;
                done += count;
            }
        } else {
            transfer(input, size, &mut io::sink())?;
        }
        transfer(input, entry.extra, &mut io::sink())
    }
}

pub(super) fn extract(
    mut input: impl Read,
    limit: u64,
    out: &mut impl Write,
    progress: &mut dyn FnMut(u64, u64),
) -> io::Result<u64> {
    let mut target = Target {
        out,
        dmg_bytes: None,
        progress,
        limit,
        budget: MAX_BYTES,
        entries: MAX_ENTRIES,
    };
    while let Some(entry) = next(&mut input)? {
        if entry.kind != b'M' {
            target.file(&mut input, &entry)?;
            continue;
        }
        let size = target.charge(&entry)?;
        match entry.operation {
            b'M' | b'O' => transfer(&mut input, size, &mut io::sink())?,
            b'E' => target.envelope((&mut input).take(size))?,
            _ => return Err(invalid()),
        }
        transfer(&mut input, entry.extra, &mut io::sink())?;
    }
    target.dmg_bytes.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "AppleArchive has no runtime DMG",
        )
    })
}

struct Pbzx<R> {
    input: io::Take<R>,
    chunk: u64,
    buffer: io::Cursor<Vec<u8>>,
    packed: Vec<u8>,
    budget: u64,
}

impl<R: Read> Pbzx<R> {
    fn new(mut input: io::Take<R>) -> io::Result<Self> {
        let chunk = u64::from_be_bytes(read(&mut input)?);
        check((1..=MAX_CHUNK).contains(&chunk))?;
        Ok(Self {
            input,
            chunk,
            buffer: io::Cursor::new(Vec::new()),
            packed: Vec::new(),
            budget: MAX_BYTES,
        })
    }

    fn refill(&mut self) -> io::Result<()> {
        let size = u64::from_be_bytes(read(&mut self.input)?);
        let len = u64::from_be_bytes(read(&mut self.input)?);
        check((1..=self.chunk).contains(&size) && len <= MAX_CHUNK && len <= self.input.limit())?;
        self.budget = self.budget.checked_sub(size).ok_or_else(invalid)?;
        self.packed
            .resize(usize::try_from(len).map_err(|_| invalid())?, 0);
        self.input.read_exact(&mut self.packed)?;
        self.buffer.set_position(0);
        let output = self.buffer.get_mut();
        output.clear();
        if size == len {
            std::mem::swap(output, &mut self.packed);
        } else {
            xz::decode(
                &self.packed,
                usize::try_from(size).map_err(|_| invalid())?,
                output,
            )?;
        }
        check(output.len() as u64 == size)
    }
}

impl<R: Read> Read for Pbzx<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !buf.is_empty()
            && self.buffer.position() == self.buffer.get_ref().len() as u64
            && self.input.limit() > 0
        {
            self.refill()?;
        }
        self.buffer.read(buf)
    }
}
