//! Bounded Profile 1 AEA reader for Pallas simulator downloads. Only verified
//! plaintext reaches the `AppleArchive` parser. No entry controls a host path.

use std::io::{self, Read, Write};

use hmac::{Hmac, Mac};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

mod aes;
mod lzfse;
#[cfg(test)]
mod tests;
mod xz;
mod yaa;

// Current runtimes are about 10 GiB, with 1 MiB segments in groups of 256.
pub(crate) const MAX_BYTES: u64 = 64 << 30;
const MAX_SEGMENT: u32 = 4 << 20;
const MAX_CLUSTER: u32 = 1024;
const MAX_SEGMENTS: u64 = 1 << 20;
type Key = Zeroizing<[u8; 32]>;
type Auth = Hmac<Sha256>;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid AppleArchive data or size",
    )
}

fn check(ok: bool) -> io::Result<()> {
    if ok { Ok(()) } else { Err(invalid()) }
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> io::Result<&'a [u8]> {
    data.split_off(..len).ok_or_else(invalid)
}

fn read<const N: usize>(mut stream: impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn number(data: &mut &[u8]) -> io::Result<u32> {
    Ok(u32::from_le_bytes(read(data)?))
}

fn mac(key: &[u8]) -> io::Result<Auth> {
    Auth::new_from_slice(key).map_err(|_| invalid())
}

// RFC 5869. AEA appends little-endian indices to the info label.
fn derive<const N: usize>(
    key: &Key,
    salt: &[u8],
    label: &[u8],
    suffix: &[u8],
) -> io::Result<Zeroizing<[u8; N]>> {
    let mut extract = mac(salt)?;
    extract.update(key.as_ref());
    let prk = Zeroizing::new(<[u8; 32]>::from(extract.finalize().into_bytes()));
    let mut block = Zeroizing::new([0; 32]);
    let mut output = Zeroizing::new([0; N]);
    for (counter, chunk) in (1u8..).zip(output.chunks_mut(32)) {
        let mut expand = mac(prk.as_ref())?;
        if counter > 1 {
            expand.update(block.as_ref());
        }
        expand.update(label);
        expand.update(suffix);
        expand.update(&[counter]);
        block.copy_from_slice(&expand.finalize().into_bytes());
        chunk.copy_from_slice(block.get(..chunk.len()).ok_or_else(invalid)?);
    }
    Ok(output)
}

// The MAC covers the next tag and child tags (or root auth data), then
// ciphertext, then the little-endian length of that prefix.
fn open(
    key: &Key,
    label: &[u8],
    suffix: &[u8],
    salt: &[u8],
    tag: &[u8],
    data: &mut [u8],
) -> io::Result<()> {
    let material = derive::<80>(key, &[], label, suffix)?;
    let mut fields = material.as_slice();
    let mut auth = mac(take(&mut fields, 32)?)?;
    auth.update(salt);
    auth.update(data);
    auth.update(&(salt.len() as u64).to_le_bytes());
    auth.verify_slice(tag)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEA1 authentication failed"))?;
    let aes_key = Zeroizing::new(read(&mut fields)?);
    aes::apply(&aes_key, read(fields)?, data);
    Ok(())
}

struct Archive<R> {
    input: io::Take<R>,
    main: Key,
    remaining: u64,
    segment_size: u32,
    cluster_size: u32,
    codec: u8,
    next_tag: [u8; 32],
    cluster_key: Key,
    cluster: u32,
    index: u32,
    headers: Vec<u8>,
    tags: Vec<u8>,
    ciphertext: Vec<u8>,
    output: io::Cursor<Vec<u8>>,
}

impl<R: Read> Archive<R> {
    fn new(input: R, size: u64, key: &Key) -> io::Result<Self> {
        check(size <= MAX_BYTES)?;
        let mut input = input.take(size);
        check(&read::<8>(&mut input)? == b"AEA1\x01\0\0\0")?;
        let auth_size = u32::from_le_bytes(read(&mut input)?);
        check(auth_size <= MAX_SEGMENT)?;
        let mut salt = vec![0; 32 + auth_size as usize];
        let (tag, auth) = salt.split_at_mut(32);
        input.read_exact(auth)?;
        let main = derive(
            key,
            &read::<32>(&mut input)?,
            b"AEA_AMK",
            &1u32.to_le_bytes(),
        )?;
        let root_tag = read::<32>(&mut input)?;
        let mut root = read::<48>(&mut input)?;
        input.read_exact(tag)?;
        let next_tag = read(&*tag)?;
        open(&main, b"AEA_RHEK", &[], &salt, &root_tag, &mut root)?;
        let mut fields = root.as_slice();
        let remaining = u64::from_le_bytes(read(&mut fields)?);
        check((1..=MAX_BYTES).contains(&remaining))?;
        check(u64::from_le_bytes(read(&mut fields)?) == size)?;
        let segment_size = number(&mut fields)?;
        let cluster_size = number(&mut fields)?;
        let [codec, checksum] = read(&mut fields)?;
        check((1..=MAX_SEGMENT).contains(&segment_size))?;
        check((1..=MAX_CLUSTER).contains(&cluster_size))?;
        check(remaining.div_ceil(u64::from(segment_size)) <= MAX_SEGMENTS)?;
        if !matches!(codec, b'-' | b'e' | b'z') || checksum != 2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported AEA1 compression or checksum",
            ));
        }
        Ok(Self {
            input,
            main,
            remaining,
            segment_size,
            cluster_size,
            codec,
            next_tag,
            cluster_key: Zeroizing::new([0; 32]),
            cluster: 0,
            index: cluster_size,
            headers: vec![0; 40 * cluster_size as usize],
            tags: vec![0; 32 + 32 * cluster_size as usize],
            ciphertext: Vec::new(),
            output: io::Cursor::new(Vec::new()),
        })
    }

    fn start_cluster(&mut self) -> io::Result<()> {
        self.input.read_exact(&mut self.headers)?;
        self.input.read_exact(&mut self.tags)?;
        self.cluster_key = derive(&self.main, &[], b"AEA_CK", &self.cluster.to_le_bytes())?;
        open(
            &self.cluster_key,
            b"AEA_CHEK",
            &[],
            &self.tags,
            &self.next_tag,
            &mut self.headers,
        )?;
        self.next_tag = read(self.tags.as_slice())?;
        self.cluster += 1;
        self.index = 0;
        let mut left = self.remaining;
        for bytes in self.headers.as_chunks::<40>().0 {
            let mut header = bytes.as_slice();
            let plain = u64::from(number(&mut header)?);
            let packed = number(&mut header)?;
            check(plain == left.min(u64::from(self.segment_size)))?;
            check((plain == 0) == (packed == 0) && packed <= self.segment_size)?;
            left -= plain;
        }
        Ok(())
    }

    fn segment(&mut self) -> io::Result<()> {
        if self.index == self.cluster_size {
            self.start_cluster()?;
        }
        let mut header = self
            .headers
            .as_chunks::<40>()
            .0
            .get(self.index as usize)
            .map(<[u8; 40]>::as_slice)
            .ok_or_else(invalid)?;
        let tag = self
            .tags
            .as_chunks::<32>()
            .0
            .get(self.index as usize + 1)
            .ok_or_else(invalid)?;
        let size = number(&mut header)? as usize;
        self.ciphertext.resize(number(&mut header)? as usize, 0);
        self.input.read_exact(&mut self.ciphertext)?;
        open(
            &self.cluster_key,
            b"AEA_SK",
            &self.index.to_le_bytes(),
            &[],
            tag,
            &mut self.ciphertext,
        )?;
        self.output.set_position(0);
        let plain = self.output.get_mut();
        plain.clear();
        if self.ciphertext.len() == size {
            std::mem::swap(plain, &mut self.ciphertext);
        } else {
            match self.codec {
                b'e' => lzfse::decode(&self.ciphertext, size, plain)?,
                b'z' => inflate(&self.ciphertext, size, plain)?,
                _ => return Err(invalid()),
            }
        }
        check(plain.len() == size && <[u8; 32]>::from(Sha256::digest(plain)) == header)?;
        self.remaining -= size as u64;
        self.index += 1;
        Ok(())
    }

    // The last cluster links to a MAC over all remaining padding bytes.
    fn finish(mut self) -> io::Result<()> {
        check(self.remaining == 0 && self.output.position() == self.output.get_ref().len() as u64)?;
        if self.input.limit() == 0 {
            return Ok(());
        }
        let key = derive::<32>(&self.main, &[], b"AEA_PAK", &[])?;
        let mut auth = mac(key.as_ref())?;
        let mut buf = [0; 16384];
        while self.input.limit() > 0 {
            let n = self.input.read(&mut buf)?;
            check(n > 0)?;
            auth.update(buf.get(..n).ok_or_else(invalid)?);
        }
        auth.verify_slice(&self.next_tag).map_err(|_| invalid())
    }
}

impl<R: Read> Read for Archive<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !buf.is_empty()
            && self.remaining > 0
            && self.output.position() == self.output.get_ref().len() as u64
        {
            self.segment()?;
        }
        self.output.read(buf)
    }
}

fn inflate(input: &[u8], size: usize, out: &mut Vec<u8>) -> io::Result<()> {
    let mut decoder = flate2::Decompress::new(true);
    out.resize(size + 1, 0);
    let status = decoder.decompress(input, out, flate2::FlushDecompress::Finish)?;
    check(
        status == flate2::Status::StreamEnd
            && decoder.total_in() == input.len() as u64
            && decoder.total_out() == size as u64,
    )?;
    out.truncate(size);
    Ok(())
}

pub(crate) fn extract(
    input: impl Read,
    size: u64,
    key: &[u8; 32],
    limit: u64,
    out: &mut impl Write,
    progress: &mut dyn FnMut(u64, u64),
) -> io::Result<()> {
    let mut archive = Archive::new(input, size, &Zeroizing::new(*key))?;
    let total = yaa::extract(&mut archive, limit, out, progress)?;
    archive.finish()?;
    progress(total, total);
    Ok(())
}
