//! Clean-room `.zsync` (`0.6.2`) control-file codec, RFC 1320 MD4 + `rsum06`
//! rolling checksum engine, seed scanner, and HTTP Range delta assembler.
//!
//! Layers `.zsync` delta transfers onto [`NativeRangeDownloader`] for `xtool`
//! upgrades while falling back cleanly to full resumable Range downloads on
//! missing/404/malformed control files or zero bandwidth savings, and always
//! enforces fail-closed SHA-256 + exact byte-size verification against the
//! minisign-signed manifest [`AssetSpec`](crate::manifest::AssetSpec).

use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::{Compress, Compression, Crc, FlushCompress, Status};
use sha1::{Digest as _, Sha1};
use tar::{Builder, EntryType, Header};

use crate::CoreError;
use crate::artifact_downloader::NativeRangeDownloader;
use crate::atomic::{ensure_dir, remove_file_best_effort, write_atomic};
use crate::downloader::{
    DOWNLOAD_BUFFER_BYTES, DownloadClient, retry_interrupted, sha256_file_streaming,
    write_all_bounded,
};
use crate::manifest::{ASSET_BYTES_MAX, is_allowed_download_url};

/// Supported `.zsync` control file format version.
pub const ZSYNC_FORMAT_VERSION: &str = "0.6.2";

/// Maximum `.zsync` control file size accepted in memory (16 MiB).
///
/// Even a 2 GiB target at 4 KiB blocks produces a ~10 MiB table (`512K * 20 B`);
/// capping at 16 MiB protects memory while accommodating full `xtool` images.
pub const ZSYNC_CONTROL_BYTES_MAX: u64 = 16 * 1024 * 1024;

/// Maximum target file length supported by `.zsync` (2 GiB, matching `ASSET_BYTES_MAX`).
pub const ZSYNC_FILE_BYTES_MAX: u64 = ASSET_BYTES_MAX;

/// Minimum power-of-two `.zsync` block size in bytes.
pub const ZSYNC_BLOCKSIZE_MIN: u32 = 512;

/// Maximum power-of-two `.zsync` block size in bytes.
pub const ZSYNC_BLOCKSIZE_MAX: u32 = 65_536;

/// Default `.zsync` block size in bytes (4 KiB).
pub const ZSYNC_DEFAULT_BLOCKSIZE: u32 = 4_096;

/// Hard cap on block entries accepted in a `.zsync` control file.
///
/// Matches 2 GiB / 512-byte minimum block size (`4_194_304` blocks).
pub const ZSYNC_BLOCKS_MAX: usize = 4_194_304;

/// Maximum header lines permitted before the blank-line table separator.
pub const ZSYNC_HEADER_LINES_MAX: usize = 64;

/// Maximum coalesced HTTP Range spans fetched in delta mode before falling back.
pub const ZSYNC_RANGES_MAX: usize = 4_096;

/// Minimum uncompressed bytes between rsyncable DEFLATE full-flush boundaries (4 KiB).
pub const RSYNCABLE_CHUNK_MIN_BYTES: usize = 4_096;

/// Maximum uncompressed bytes before forcing an rsyncable DEFLATE full-flush boundary (32 KiB).
pub const RSYNCABLE_CHUNK_MAX_BYTES: usize = 32_768;

/// Top-12-bit Gear hash mask yielding an average ~8 KiB rsyncable chunk cadence (`4 KiB + 4 KiB`).
const RSYNCABLE_TOP_MASK: u32 = 0xFFF0_0000;
const RSYNCABLE_OUT_BUF_BYTES: usize = 32_768;
const RSYNCABLE_FLUSH_ITERS_MAX: usize = 4_096;
const GZIP_DETERMINISTIC_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];

const MD4_DIGEST_LEN: usize = 16;
const SHA1_HEX_LEN: usize = 40;
const FILENAME_LEN_MAX: usize = 256;
const URL_LEN_MAX: usize = 2_048;

/// Inclusive byte span `[start, end_inclusive]` for HTTP Range delta fetching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// Zero-based inclusive start byte offset.
    pub start: u64,
    /// Zero-based inclusive end byte offset.
    pub end_inclusive: u64,
}

impl ByteRange {
    /// Exact byte length covered by this inclusive range.
    #[must_use]
    pub const fn len_bytes(self) -> u64 {
        self.end_inclusive
            .saturating_sub(self.start)
            .saturating_add(1)
    }
}

/// `.zsync` `Hash-Lengths` parameters (`<seq_matches>,<rsum_len>,<strong_len>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZsyncHashLengths {
    /// Number of rolling checksum bytes stored per block (`1..=4`).
    pub rsum_len: u8,
    /// Number of MD4 strong checksum bytes stored per block (`3..=16`).
    pub strong_len: u8,
    /// Required consecutive matching blocks (`1..=2`).
    pub seq_matches: u8,
}

impl Default for ZsyncHashLengths {
    fn default() -> Self {
        Self {
            rsum_len: 4,
            strong_len: 16,
            seq_matches: 1,
        }
    }
}

impl ZsyncHashLengths {
    /// Validates zsync 0.6.2 hash-length bounds (`rsum_len` 1..=4, `strong_len` 3..=16, `seq_matches` 1..=2).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] when any parameter is outside spec bounds.
    pub fn validate(self) -> Result<(), CoreError> {
        if !(1..=4).contains(&self.rsum_len) {
            return Err(zsync_err(format!(
                "invalid zsync rsum_len {} (expected 1..=4)",
                self.rsum_len
            )));
        }
        if !(3..=16).contains(&self.strong_len) {
            return Err(zsync_err(format!(
                "invalid zsync strong_len {} (expected 3..=16)",
                self.strong_len
            )));
        }
        if !(1..=2).contains(&self.seq_matches) {
            return Err(zsync_err(format!(
                "invalid zsync seq_matches {} (expected 1..=2)",
                self.seq_matches
            )));
        }
        Ok(())
    }

    const fn record_len(self) -> usize {
        self.rsum_len as usize + self.strong_len as usize
    }
}

/// One target block's rolling + strong digest entry from a `.zsync` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZsyncBlockHash {
    /// Masked 32-bit zsync rolling checksum (`rsum06`).
    pub rsum: u32,
    /// Truncated RFC 1320 MD4 strong digest (zero-padded beyond `strong_len`).
    pub strong: [u8; MD4_DIGEST_LEN],
}

/// Parsed `.zsync` (`0.6.2`) control file metadata and block-hash table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZsyncControl {
    /// Format version (`"0.6.2"`).
    pub version: String,
    /// Target basename advertised in `Filename:`.
    pub filename: String,
    /// Power-of-two block size in bytes (`512..=65536`).
    pub blocksize: u32,
    /// Exact target file length in bytes.
    pub length: u64,
    /// Truncated rolling/strong hash dimensions and sequential match requirement.
    pub hash_lengths: ZsyncHashLengths,
    /// Data URL (relative filename or absolute URL) advertised in `URL:`.
    pub url: String,
    /// Lowercase 40-hex SHA-1 digest of the target file.
    pub sha1: String,
    /// Block hashes covering `[0..ceil(length / blocksize)]`.
    pub blocks: Vec<ZsyncBlockHash>,
}

/// Options for generating a deterministic `.zsync` control file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZsyncBuildOptions {
    /// Value written into `Filename:` (defaults to input file name if `None`).
    pub filename: Option<String>,
    /// Value written into `URL:` (relative name or full HTTPS/loopback URL).
    pub url: String,
    /// Power-of-two block size (`512..=65536`).
    pub blocksize: u32,
    /// Hash-table dimensions (`rsum_len`, `strong_len`, `seq_matches`).
    pub hash_lengths: ZsyncHashLengths,
}

impl Default for ZsyncBuildOptions {
    fn default() -> Self {
        Self {
            filename: None,
            url: String::new(),
            blocksize: ZSYNC_DEFAULT_BLOCKSIZE,
            hash_lengths: ZsyncHashLengths::default(),
        }
    }
}

/// Output of scanning a local seed binary against a parsed [`ZsyncControl`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedMatchPlan {
    /// For each target block index, `Some(seed_byte_offset)` if matched locally.
    pub matched_blocks: Vec<Option<u64>>,
    /// Coalesced contiguous byte spans that must be fetched via HTTP Range.
    pub missing_ranges: Vec<ByteRange>,
    /// Count of matched target blocks.
    pub matched_block_count: usize,
    /// Exact target bytes satisfied locally from the seed file.
    pub matched_bytes: u64,
    /// Exact remaining target bytes required from HTTP Range requests.
    pub missing_bytes: u64,
}

/// Request parameters for attempting a `.zsync` delta transfer.
#[derive(Debug, Clone)]
pub struct ZsyncDownloadRequest<'a> {
    /// `.zsync` control file URL.
    pub zsync_url: &'a str,
    /// Canonical target asset URL (from the signed manifest).
    pub fallback_asset_url: &'a str,
    /// Existing active local `xtool` binary used as delta seed.
    pub seed_path: &'a Path,
    /// Destination `.part` file path in `CACHE/downloads`.
    pub part_path: &'a Path,
    /// Exact expected target byte length from signed manifest.
    pub expected_bytes: u64,
    /// Exact expected lowercase SHA-256 digest from signed manifest.
    pub expected_sha256: &'a str,
    /// Permit loopback HTTP URLs (offline tests only).
    pub allow_loopback_http: bool,
}

/// Result of attempting a `.zsync` delta transfer before falling back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZsyncAttemptOutcome {
    /// `.zsync` delta succeeded and passed fail-closed SHA-256 + byte verification.
    Completed {
        /// Verified `.part` path on disk.
        part_path: PathBuf,
        /// HTTP Range payload bytes transferred (excludes `.zsync` control metadata).
        bytes_transferred: u64,
        /// Final verified target file length in bytes.
        total_bytes: u64,
        /// Target bytes copied locally from the installed seed binary.
        matched_bytes: u64,
        /// Number of coalesced HTTP Range requests issued.
        ranges_fetched: usize,
    },
    /// `.zsync` was absent, malformed, unsupported, or yielded no savings; fall back cleanly.
    FallbackToFull {
        /// Human-readable reason for fallback.
        reason: String,
    },
}

/// Report returned by strict `.zsync` delta execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZsyncTransferReport {
    /// Verified `.part` path on disk.
    pub part_path: PathBuf,
    /// HTTP Range payload bytes transferred.
    pub bytes_transferred: u64,
    /// Final verified target file length in bytes.
    pub total_bytes: u64,
    /// Target bytes reused from the seed file.
    pub matched_bytes: u64,
    /// Number of coalesced HTTP Range requests issued.
    pub ranges_fetched: usize,
    /// Verified lowercase hex SHA-256 of the assembled `.part` file.
    pub sha256: String,
}

/// zsync `rsum06` 32-bit rolling checksum state (`(a << 16) | b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollingRsum {
    /// Byte sum modulo `65536`.
    pub a: u16,
    /// Weighted position sum modulo `65536`.
    pub b: u16,
}

impl RollingRsum {
    /// Computes the `rsum06` rolling checksum over `window` (`blocksize` bytes).
    #[must_use]
    pub fn compute(window: &[u8]) -> Self {
        let mut a: u16 = 0;
        let mut b: u16 = 0;
        for &byte in window {
            a = a.wrapping_add(u16::from(byte));
            b = b.wrapping_add(a);
        }
        Self { a, b }
    }

    /// Slides the `blocksize`-byte window forward by one byte (`old_out` leaves, `new_in` enters).
    pub fn roll(&mut self, old_out: u8, new_in: u8, blocksize_mod_u16: u16) {
        let old16 = u16::from(old_out);
        let new16 = u16::from(new_in);
        self.a = self.a.wrapping_sub(old16).wrapping_add(new16);
        self.b = self
            .b
            .wrapping_sub(blocksize_mod_u16.wrapping_mul(old16))
            .wrapping_add(self.a);
    }

    /// Packs `(a, b)` into the canonical 32-bit big-endian integer `(a << 16) | b`.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        ((self.a as u32) << 16) | (self.b as u32)
    }

    /// Returns the masked rolling checksum kept by `rsum_len` (`1..=4`) trailing bytes.
    #[must_use]
    pub const fn masked(self, rsum_len: u8) -> u32 {
        self.to_u32() & rsum_mask(rsum_len)
    }
}

const fn rsum_mask(rsum_len: u8) -> u32 {
    match rsum_len {
        1 => 0x0000_00ff,
        2 => 0x0000_ffff,
        3 => 0x00ff_ffff,
        _ => 0xffff_ffff,
    }
}

/// Computes the 16-byte RFC 1320 MD4 digest of `input` in pure safe Rust.
#[must_use]
pub fn md4_digest(input: &[u8]) -> [u8; MD4_DIGEST_LEN] {
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut block = [0u8; 64];
    let mut offset: usize = 0;
    while offset.saturating_add(64) <= input.len() {
        if let Some(chunk) = input.get(offset..offset.saturating_add(64)) {
            block.copy_from_slice(chunk);
            md4_compress(&mut state, &block);
        }
        offset = offset.saturating_add(64);
    }

    let rem = input.get(offset..).unwrap_or(&[]);
    let rem_len = rem.len();
    let mut tail = [0u8; 128];
    if let Some(dst) = tail.get_mut(..rem_len) {
        dst.copy_from_slice(rem);
    }
    if let Some(pad) = tail.get_mut(rem_len) {
        *pad = 0x80;
    }
    let total_blocks = if rem_len < 56 { 1 } else { 2 };
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let len_offset = total_blocks * 64 - 8;
    if let Some(len_slot) = tail.get_mut(len_offset..len_offset + 8) {
        len_slot.copy_from_slice(&bit_len.to_le_bytes());
    }
    for idx in 0..total_blocks {
        let start = idx * 64;
        if let Some(chunk) = tail.get(start..start + 64) {
            block.copy_from_slice(chunk);
            md4_compress(&mut state, &block);
        }
    }

    let mut out = [0u8; MD4_DIGEST_LEN];
    for (idx, word) in state.iter().enumerate() {
        if let Some(slot) = out.get_mut(idx * 4..idx * 4 + 4) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
    }
    out
}

fn md4_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut words = [0u32; 16];
    for (idx, word) in words.iter_mut().enumerate() {
        let off = idx * 4;
        let bytes = [
            *block.get(off).unwrap_or(&0),
            *block.get(off + 1).unwrap_or(&0),
            *block.get(off + 2).unwrap_or(&0),
            *block.get(off + 3).unwrap_or(&0),
        ];
        *word = u32::from_le_bytes(bytes);
    }
    let mut work = *state;
    md4_round1(&mut work, &words);
    md4_round2(&mut work, &words);
    md4_round3(&mut work, &words);
    for (dst, delta) in state.iter_mut().zip(work) {
        *dst = dst.wrapping_add(delta);
    }
}

fn md4_round1(state: &mut [u32; 4], words: &[u32; 16]) {
    const SHIFTS: [u32; 4] = [3, 7, 11, 19];
    for idx in 0..16usize {
        let block_word = words.get(idx).copied().unwrap_or(0);
        let shift = SHIFTS.get(idx % 4).copied().unwrap_or(3);
        md4_apply_step(state, idx % 4, md4_step_f, block_word, shift);
    }
}

fn md4_round2(state: &mut [u32; 4], words: &[u32; 16]) {
    const ORDER: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
    const SHIFTS: [u32; 4] = [3, 5, 9, 13];
    for (step_idx, &word_idx) in ORDER.iter().enumerate() {
        let block_word = words.get(word_idx).copied().unwrap_or(0);
        let shift = SHIFTS.get(step_idx % 4).copied().unwrap_or(3);
        md4_apply_step(state, step_idx % 4, md4_step_g, block_word, shift);
    }
}

fn md4_round3(state: &mut [u32; 4], words: &[u32; 16]) {
    const ORDER: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    const SHIFTS: [u32; 4] = [3, 9, 11, 15];
    for (step_idx, &word_idx) in ORDER.iter().enumerate() {
        let block_word = words.get(word_idx).copied().unwrap_or(0);
        let shift = SHIFTS.get(step_idx % 4).copied().unwrap_or(3);
        md4_apply_step(state, step_idx % 4, md4_step_h, block_word, shift);
    }
}

fn md4_apply_step(
    state: &mut [u32; 4],
    phase: usize,
    step_fn: fn(u32, u32, u32, u32, u32, u32) -> u32,
    block_word: u32,
    shift: u32,
) {
    let [reg0, reg1, reg2, reg3] = *state;
    match phase {
        0 => state[0] = step_fn(reg0, reg1, reg2, reg3, block_word, shift),
        1 => state[3] = step_fn(reg3, reg0, reg1, reg2, block_word, shift),
        2 => state[2] = step_fn(reg2, reg3, reg0, reg1, block_word, shift),
        _ => state[1] = step_fn(reg1, reg2, reg3, reg0, block_word, shift),
    }
}

const fn md4_step_f(acc: u32, r1: u32, r2: u32, r3: u32, block_word: u32, shift: u32) -> u32 {
    let nonlinear = (r1 & r2) | (!r1 & r3);
    acc.wrapping_add(nonlinear)
        .wrapping_add(block_word)
        .rotate_left(shift)
}

const fn md4_step_g(acc: u32, r1: u32, r2: u32, r3: u32, block_word: u32, shift: u32) -> u32 {
    let nonlinear = (r1 & r2) | (r1 & r3) | (r2 & r3);
    acc.wrapping_add(nonlinear)
        .wrapping_add(block_word)
        .wrapping_add(0x5a82_7999)
        .rotate_left(shift)
}

const fn md4_step_h(acc: u32, r1: u32, r2: u32, r3: u32, block_word: u32, shift: u32) -> u32 {
    let nonlinear = r1 ^ r2 ^ r3;
    acc.wrapping_add(nonlinear)
        .wrapping_add(block_word)
        .wrapping_add(0x6ed9_eba1)
        .rotate_left(shift)
}

/// Validates a `.zsync` power-of-two blocksize (`512..=65536`).
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] when `blocksize` is out of range or not a power of two.
pub fn validate_zsync_blocksize(blocksize: u32) -> Result<(), CoreError> {
    if !(ZSYNC_BLOCKSIZE_MIN..=ZSYNC_BLOCKSIZE_MAX).contains(&blocksize)
        || !blocksize.is_power_of_two()
    {
        return Err(zsync_err(format!(
            "invalid zsync blocksize {blocksize} (expected power of two in {ZSYNC_BLOCKSIZE_MIN}..={ZSYNC_BLOCKSIZE_MAX})"
        )));
    }
    Ok(())
}

/// Computes the expected block count (`ceil(length / blocksize)`), enforcing caps.
///
/// # Errors
///
/// Returns [`CoreError::DownloadFailed`] on invalid `blocksize`, oversized `length`,
/// or excessive block count.
pub fn expected_block_count(length: u64, blocksize: u32) -> Result<usize, CoreError> {
    validate_zsync_blocksize(blocksize)?;
    if length > ZSYNC_FILE_BYTES_MAX {
        return Err(zsync_err(format!(
            "zsync length {length} exceeds {ZSYNC_FILE_BYTES_MAX}-byte cap"
        )));
    }
    let blocks_u64 = if length == 0 {
        0
    } else {
        length.div_ceil(u64::from(blocksize))
    };
    let blocks = usize::try_from(blocks_u64)
        .map_err(|_| zsync_err(String::from("zsync block count overflows usize")))?;
    if blocks > ZSYNC_BLOCKS_MAX {
        return Err(zsync_err(format!(
            "zsync block count {blocks} exceeds {ZSYNC_BLOCKS_MAX}-block cap"
        )));
    }
    Ok(blocks)
}

/// Generates a deterministic [`ZsyncControl`] by streaming `input_path` in `blocksize` chunks.
///
/// # Errors
///
/// Returns [`CoreError::Io`] or [`CoreError::DownloadFailed`] on invalid options,
/// unsafe filenames/URLs, or file size above [`ZSYNC_FILE_BYTES_MAX`].
///
/// # Panics
///
/// Panics only if an internal SHA-1 hex-encoding length invariant is violated.
pub fn build_zsync_for_file(
    input_path: &Path,
    options: &ZsyncBuildOptions,
) -> Result<ZsyncControl, CoreError> {
    validate_zsync_blocksize(options.blocksize)?;
    options.hash_lengths.validate()?;
    let filename = match &options.filename {
        Some(explicit) => explicit.clone(),
        None => input_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| zsync_err(String::from("input file lacks valid UTF-8 basename")))?
            .to_owned(),
    };
    validate_control_filename(&filename)?;
    validate_control_url(&options.url)?;

    let mut file = File::open(input_path)
        .map_err(|err| CoreError::io("open input file for zsync", input_path, &err))?;
    let meta = file
        .metadata()
        .map_err(|err| CoreError::io("stat input file for zsync", input_path, &err))?;
    if !meta.is_file() {
        return Err(zsync_err(format!(
            "zsync input '{}' is not a regular file",
            input_path.display()
        )));
    }
    let file_len = meta.len();
    let expected_blocks = expected_block_count(file_len, options.blocksize)?;

    let mut sha1_hasher = Sha1::new();
    let block_usize = options.blocksize as usize;
    let mut block_buf = vec![0u8; block_usize];
    let mut blocks = Vec::with_capacity(expected_blocks);
    let mut total_bytes: u64 = 0;

    loop {
        let read_bytes = read_full_or_eof(&mut file, &mut block_buf)
            .map_err(|err| CoreError::io("read input file for zsync", input_path, &err))?;
        if read_bytes == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(read_bytes as u64);
        if total_bytes > ZSYNC_FILE_BYTES_MAX {
            return Err(zsync_err(format!(
                "input exceeds {ZSYNC_FILE_BYTES_MAX}-byte zsync cap"
            )));
        }
        let valid_slice = block_buf.get(..read_bytes).unwrap_or(&[]);
        sha1_hasher.update(valid_slice);
        if read_bytes < block_usize
            && let Some(pad) = block_buf.get_mut(read_bytes..block_usize)
        {
            pad.fill(0);
        }
        let rsum = RollingRsum::compute(&block_buf).masked(options.hash_lengths.rsum_len);
        let strong = md4_digest(&block_buf);
        blocks.push(ZsyncBlockHash { rsum, strong });
    }

    if total_bytes != file_len || blocks.len() != expected_blocks {
        return Err(zsync_err(String::from(
            "input file length changed while generating zsync control data",
        )));
    }

    let sha1_hex = encode_lower_hex(&sha1_hasher.finalize());
    assert_eq!(sha1_hex.len(), SHA1_HEX_LEN);
    Ok(ZsyncControl {
        version: String::from(ZSYNC_FORMAT_VERSION),
        filename,
        blocksize: options.blocksize,
        length: total_bytes,
        hash_lengths: options.hash_lengths,
        url: options.url.clone(),
        sha1: sha1_hex,
        blocks,
    })
}

/// Generates a `.zsync` control file and atomically writes it to `out_path`.
///
/// # Errors
///
/// Returns [`CoreError`] if hashing fails, options are invalid, or atomic write fails.
pub fn write_zsync_file(
    input_path: &Path,
    out_path: &Path,
    options: &ZsyncBuildOptions,
) -> Result<ZsyncControl, CoreError> {
    let control = build_zsync_for_file(input_path, options)?;
    let encoded = control.encode()?;
    write_atomic(out_path, &encoded)?;
    Ok(control)
}

impl ZsyncControl {
    /// Encodes this control structure into canonical `.zsync` (`0.6.2`) header + binary table bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] if metadata or block counts violate caps.
    ///
    /// # Panics
    ///
    /// Panics only if an internal encoding postcondition fails.
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        self.validate()?;
        let expected_blocks = expected_block_count(self.length, self.blocksize)?;
        if self.blocks.len() != expected_blocks {
            return Err(zsync_err(format!(
                "block count {} does not match expected {expected_blocks}",
                self.blocks.len()
            )));
        }

        let header = format!(
            "zsync: {}\nFilename: {}\nBlocksize: {}\nLength: {}\nHash-Lengths: {},{},{}\nURL: {}\nSHA-1: {}\n\n",
            self.version,
            self.filename,
            self.blocksize,
            self.length,
            self.hash_lengths.seq_matches,
            self.hash_lengths.rsum_len,
            self.hash_lengths.strong_len,
            self.url,
            self.sha1,
        );
        let rsum_len = self.hash_lengths.rsum_len as usize;
        let strong_len = self.hash_lengths.strong_len as usize;
        let table_bytes = self
            .blocks
            .len()
            .checked_mul(self.hash_lengths.record_len())
            .ok_or_else(|| zsync_err(String::from("zsync table byte count overflow")))?;
        let total_len = header
            .len()
            .checked_add(table_bytes)
            .ok_or_else(|| zsync_err(String::from("zsync control size overflow")))?;
        if (total_len as u64) > ZSYNC_CONTROL_BYTES_MAX {
            return Err(zsync_err(format!(
                "encoded zsync size {total_len} exceeds {ZSYNC_CONTROL_BYTES_MAX}-byte cap"
            )));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(header.as_bytes());
        for block in &self.blocks {
            let rsum_be = block.rsum.to_be_bytes();
            let rsum_slice = rsum_be.get(4 - rsum_len..4).unwrap_or(&[]);
            out.extend_from_slice(rsum_slice);
            let strong_slice = block.strong.get(..strong_len).unwrap_or(&[]);
            out.extend_from_slice(strong_slice);
        }
        assert_eq!(out.len(), total_len);
        Ok(out)
    }

    /// Parses and validates a `.zsync` (`0.6.2`) control payload with strict bounds.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] if headers are missing/malformed, values
    /// violate caps, or the binary block-hash table length mismatches.
    pub fn parse(bytes: &[u8]) -> Result<Self, CoreError> {
        if (bytes.len() as u64) > ZSYNC_CONTROL_BYTES_MAX {
            return Err(zsync_err(format!(
                "zsync control payload exceeds {ZSYNC_CONTROL_BYTES_MAX}-byte cap"
            )));
        }
        let (header_bytes, table_bytes) = split_zsync_header_and_table(bytes)?;
        let header_text = std::str::from_utf8(header_bytes)
            .map_err(|_| zsync_err(String::from("zsync header is not valid UTF-8")))?;
        let parsed = parse_header_fields(header_text)?;
        let expected_blocks = expected_block_count(parsed.length, parsed.blocksize)?;
        let record_len = parsed.hash_lengths.record_len();
        let expected_table_len = expected_blocks
            .checked_mul(record_len)
            .ok_or_else(|| zsync_err(String::from("zsync table length overflow")))?;
        if table_bytes.len() != expected_table_len {
            return Err(zsync_err(format!(
                "zsync block-hash table length mismatch: expected {expected_table_len}, got {}",
                table_bytes.len()
            )));
        }

        let rsum_len = parsed.hash_lengths.rsum_len as usize;
        let strong_len = parsed.hash_lengths.strong_len as usize;
        let mut blocks = Vec::with_capacity(expected_blocks);
        for idx in 0..expected_blocks {
            let start = idx * record_len;
            let rec = table_bytes
                .get(start..start + record_len)
                .ok_or_else(|| zsync_err(String::from("truncated zsync block table")))?;
            let rsum = decode_rsum_bytes(rec.get(..rsum_len).unwrap_or(&[]), rsum_len);
            let mut strong = [0u8; MD4_DIGEST_LEN];
            if let (Some(dst), Some(src)) = (
                strong.get_mut(..strong_len),
                rec.get(rsum_len..rsum_len + strong_len),
            ) {
                dst.copy_from_slice(src);
            }
            blocks.push(ZsyncBlockHash { rsum, strong });
        }

        let control = Self {
            version: parsed.version,
            filename: parsed.filename,
            blocksize: parsed.blocksize,
            length: parsed.length,
            hash_lengths: parsed.hash_lengths,
            url: parsed.url,
            sha1: parsed.sha1,
            blocks,
        };
        control.validate()?;
        Ok(control)
    }

    /// Validates all fields and invariants of this [`ZsyncControl`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DownloadFailed`] on any invalid header or mismatched block count.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != ZSYNC_FORMAT_VERSION {
            return Err(zsync_err(format!(
                "unsupported zsync version '{}' (expected '{ZSYNC_FORMAT_VERSION}')",
                self.version
            )));
        }
        validate_control_filename(&self.filename)?;
        validate_control_url(&self.url)?;
        if !is_valid_sha1_hex(&self.sha1) {
            return Err(zsync_err(String::from(
                "zsync SHA-1 header must be 40 lowercase hex characters",
            )));
        }
        let expected_blocks = expected_block_count(self.length, self.blocksize)?;
        self.hash_lengths.validate()?;
        if self.blocks.len() != expected_blocks {
            return Err(zsync_err(format!(
                "zsync block count {} does not match expected {expected_blocks}",
                self.blocks.len()
            )));
        }
        Ok(())
    }
}

struct ParsedHeaders {
    version: String,
    filename: String,
    blocksize: u32,
    length: u64,
    hash_lengths: ZsyncHashLengths,
    url: String,
    sha1: String,
}

fn split_zsync_header_and_table(bytes: &[u8]) -> Result<(&[u8], &[u8]), CoreError> {
    if let Some(pos) = find_subslice(bytes, b"\n\n") {
        let hdr = bytes.get(..pos).unwrap_or(&[]);
        let tbl = bytes.get(pos + 2..).unwrap_or(&[]);
        return Ok((hdr, tbl));
    }
    if let Some(pos) = find_subslice(bytes, b"\r\n\r\n") {
        let hdr = bytes.get(..pos).unwrap_or(&[]);
        let tbl = bytes.get(pos + 4..).unwrap_or(&[]);
        return Ok((hdr, tbl));
    }
    Err(zsync_err(String::from(
        "zsync file missing blank line separating header from hash table",
    )))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[derive(Default)]
struct HeaderAccum {
    version: Option<String>,
    filename: Option<String>,
    blocksize: Option<u32>,
    length: Option<u64>,
    hash_lengths: Option<ZsyncHashLengths>,
    url: Option<String>,
    sha1: Option<String>,
}

fn parse_header_fields(header_text: &str) -> Result<ParsedHeaders, CoreError> {
    let mut acc = HeaderAccum::default();
    let mut line_count: usize = 0;
    for raw_line in header_text.lines() {
        line_count = line_count.saturating_add(1);
        if line_count > ZSYNC_HEADER_LINES_MAX {
            return Err(zsync_err(format!(
                "zsync header exceeds {ZSYNC_HEADER_LINES_MAX}-line cap"
            )));
        }
        let line = raw_line.trim_end_matches('\r');
        let Some((key, raw_val)) = line.split_once(':') else {
            return Err(zsync_err(String::from("malformed zsync header line")));
        };
        apply_header_line(&mut acc, key.trim(), raw_val.trim())?;
    }

    Ok(ParsedHeaders {
        version: acc
            .version
            .ok_or_else(|| zsync_err(String::from("zsync missing 'zsync' header")))?,
        filename: acc
            .filename
            .ok_or_else(|| zsync_err(String::from("zsync missing 'Filename' header")))?,
        blocksize: acc
            .blocksize
            .ok_or_else(|| zsync_err(String::from("zsync missing 'Blocksize' header")))?,
        length: acc
            .length
            .ok_or_else(|| zsync_err(String::from("zsync missing 'Length' header")))?,
        hash_lengths: acc
            .hash_lengths
            .ok_or_else(|| zsync_err(String::from("zsync missing 'Hash-Lengths' header")))?,
        url: acc
            .url
            .ok_or_else(|| zsync_err(String::from("zsync missing 'URL' header")))?,
        sha1: acc
            .sha1
            .ok_or_else(|| zsync_err(String::from("zsync missing 'SHA-1' header")))?,
    })
}

fn apply_header_line(acc: &mut HeaderAccum, key: &str, value: &str) -> Result<(), CoreError> {
    match key {
        "zsync" => acc.version = Some(value.to_owned()),
        "Filename" => acc.filename = Some(value.to_owned()),
        "Blocksize" => {
            let parsed = value
                .parse::<u32>()
                .map_err(|_| zsync_err(format!("invalid zsync Blocksize '{value}'")))?;
            acc.blocksize = Some(parsed);
        }
        "Length" => {
            let parsed = value
                .parse::<u64>()
                .map_err(|_| zsync_err(format!("invalid zsync Length '{value}'")))?;
            acc.length = Some(parsed);
        }
        "Hash-Lengths" => {
            acc.hash_lengths = Some(parse_hash_lengths(value)?);
        }
        "URL" => acc.url = Some(value.to_owned()),
        "SHA-1" => acc.sha1 = Some(value.to_ascii_lowercase()),
        _ => {}
    }
    Ok(())
}

fn parse_hash_lengths(raw: &str) -> Result<ZsyncHashLengths, CoreError> {
    let mut parts = raw.split(',').map(str::trim);
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(zsync_err(format!("invalid Hash-Lengths '{raw}'")));
    };
    let seq_matches = a
        .parse::<u8>()
        .map_err(|_| zsync_err(format!("invalid seq_matches '{a}'")))?;
    let rsum_len = b
        .parse::<u8>()
        .map_err(|_| zsync_err(format!("invalid rsum_len '{b}'")))?;
    let strong_len = c
        .parse::<u8>()
        .map_err(|_| zsync_err(format!("invalid strong_len '{c}'")))?;
    let lengths = ZsyncHashLengths {
        rsum_len,
        strong_len,
        seq_matches,
    };
    lengths.validate()?;
    Ok(lengths)
}

fn decode_rsum_bytes(slice: &[u8], rsum_len: usize) -> u32 {
    let mut buf = [0u8; 4];
    if let (Some(dst), Some(src)) = (buf.get_mut(4 - rsum_len..4), slice.get(..rsum_len)) {
        dst.copy_from_slice(src);
    }
    u32::from_be_bytes(buf)
}

/// Scans `seed_path` against `control` to locate reusable blocks and missing byte ranges.
///
/// Streams `seed_path` through a bounded sliding window so multi-megabyte binaries
/// never allocate proportional to file size beyond the block-hash index.
///
/// # Errors
///
/// Returns [`CoreError::Io`] or [`CoreError::DownloadFailed`] on invalid control data
/// or read failures.
pub fn match_seed_blocks(
    control: &ZsyncControl,
    seed_path: &Path,
) -> Result<SeedMatchPlan, CoreError> {
    control.validate()?;
    let block_count = control.blocks.len();
    let mut matched = vec![None; block_count];
    if block_count == 0 {
        return Ok(SeedMatchPlan {
            matched_blocks: matched,
            missing_ranges: Vec::new(),
            matched_block_count: 0,
            matched_bytes: 0,
            missing_bytes: 0,
        });
    }

    let mut file = File::open(seed_path)
        .map_err(|err| CoreError::io("open zsync seed binary", seed_path, &err))?;
    let seed_len = file
        .metadata()
        .map_err(|err| CoreError::io("stat zsync seed binary", seed_path, &err))?
        .len();
    if seed_len > 0 {
        let index = build_rsum_lookup(control);
        scan_seed_stream(&mut file, seed_path, control, &index, &mut matched)?;
    }

    let missing_ranges = coalesce_missing_ranges(&matched, control.length, control.blocksize);
    let missing_bytes: u64 = missing_ranges.iter().map(|r| r.len_bytes()).sum();
    let matched_bytes = control.length.saturating_sub(missing_bytes);
    let matched_block_count = matched.iter().filter(|entry| entry.is_some()).count();

    Ok(SeedMatchPlan {
        matched_blocks: matched,
        missing_ranges,
        matched_block_count,
        matched_bytes,
        missing_bytes,
    })
}

fn build_rsum_lookup(control: &ZsyncControl) -> Vec<(u32, u32)> {
    let mask = rsum_mask(control.hash_lengths.rsum_len);
    let mut table = Vec::with_capacity(control.blocks.len());
    for (idx, block) in control.blocks.iter().enumerate() {
        if let Ok(block_idx) = u32::try_from(idx) {
            table.push((block.rsum & mask, block_idx));
        }
    }
    table.sort_unstable();
    table
}

fn lookup_rsum_candidates(table: &[(u32, u32)], key: u32) -> &[(u32, u32)] {
    let start = table.partition_point(|&(rsum, _)| rsum < key);
    let end = table.partition_point(|&(rsum, _)| rsum <= key);
    table.get(start..end).unwrap_or(&[])
}

fn scan_seed_stream(
    file: &mut File,
    seed_path: &Path,
    control: &ZsyncControl,
    index: &[(u32, u32)],
    matched: &mut [Option<u64>],
) -> Result<(), CoreError> {
    let block_usize = control.blocksize as usize;
    let buf_cap = DOWNLOAD_BUFFER_BYTES.max(block_usize.saturating_mul(2));
    let mut buf = Vec::with_capacity(buf_cap);
    let mut file_offset: u64 = 0;
    let mut cursor: usize = 0;
    let mut eof = false;
    let mut state = RollingScanState::new(control.blocksize);

    loop {
        if !eof && buf.len().saturating_sub(cursor) < block_usize.saturating_mul(2) {
            compact_and_refill(file, seed_path, &mut buf, &mut cursor, buf_cap, &mut eof)?;
            state.reset_rsum();
        }
        let avail = buf.len().saturating_sub(cursor);
        if avail < block_usize {
            if eof && avail > 0 {
                check_padded_eof_window(
                    buf.get(cursor..).unwrap_or(&[]),
                    file_offset,
                    control,
                    index,
                    matched,
                );
            }
            break;
        }
        let step = process_full_window(
            &buf,
            cursor,
            file_offset,
            control,
            index,
            matched,
            &mut state,
        );
        cursor = cursor.saturating_add(step);
        file_offset = file_offset.saturating_add(step as u64);
    }
    Ok(())
}

struct RollingScanState {
    blocksize: usize,
    blocksize_mod_u16: u16,
    current_rsum: Option<RollingRsum>,
}

impl RollingScanState {
    fn new(blocksize: u32) -> Self {
        let mod_u16 = u16::try_from(blocksize % 65_536).unwrap_or(0);
        Self {
            blocksize: blocksize as usize,
            blocksize_mod_u16: mod_u16,
            current_rsum: None,
        }
    }

    const fn reset_rsum(&mut self) {
        self.current_rsum = None;
    }
}

fn compact_and_refill(
    file: &mut impl Read,
    seed_path: &Path,
    buf: &mut Vec<u8>,
    cursor: &mut usize,
    buf_cap: usize,
    eof: &mut bool,
) -> Result<(), CoreError> {
    if *cursor > 0 {
        let remaining = buf.len().saturating_sub(*cursor);
        buf.copy_within(*cursor.., 0);
        buf.truncate(remaining);
        *cursor = 0;
    }
    while buf.len() < buf_cap {
        let want = buf_cap.saturating_sub(buf.len()).min(DOWNLOAD_BUFFER_BYTES);
        let old_len = buf.len();
        buf.resize(old_len.saturating_add(want), 0);
        let got = read_full_or_eof(file, buf.get_mut(old_len..).unwrap_or(&mut []))
            .map_err(|err| CoreError::io("read zsync seed binary", seed_path, &err))?;
        buf.truncate(old_len.saturating_add(got));
        if got < want {
            *eof = true;
            break;
        }
    }
    Ok(())
}

fn process_full_window(
    buf: &[u8],
    cursor: usize,
    file_offset: u64,
    control: &ZsyncControl,
    index: &[(u32, u32)],
    matched: &mut [Option<u64>],
    state: &mut RollingScanState,
) -> usize {
    let block_usize = state.blocksize;
    let window = buf.get(cursor..cursor + block_usize).unwrap_or(&[]);
    let rsum = match state.current_rsum {
        Some(existing) => existing,
        None => RollingRsum::compute(window),
    };
    let key = rsum.masked(control.hash_lengths.rsum_len);
    let candidates = lookup_rsum_candidates(index, key);

    if !candidates.is_empty()
        && candidates
            .iter()
            .any(|&(_, idx_u32)| matched.get(idx_u32 as usize).is_some_and(Option::is_none))
        && apply_window_candidate_matches(buf, cursor, file_offset, control, candidates, matched)
    {
        state.reset_rsum();
        return block_usize;
    }

    if let (Some(&old_byte), Some(&new_byte)) = (buf.get(cursor), buf.get(cursor + block_usize)) {
        let mut next = rsum;
        next.roll(old_byte, new_byte, state.blocksize_mod_u16);
        state.current_rsum = Some(next);
    } else {
        state.reset_rsum();
    }
    1
}

fn apply_window_candidate_matches(
    buf: &[u8],
    cursor: usize,
    file_offset: u64,
    control: &ZsyncControl,
    candidates: &[(u32, u32)],
    matched: &mut [Option<u64>],
) -> bool {
    let block_usize = control.blocksize as usize;
    let Some(window) = buf.get(cursor..cursor.saturating_add(block_usize)) else {
        return false;
    };
    let digest = md4_digest(window);
    let strong_len = control.hash_lengths.strong_len as usize;
    let Some(digest_prefix) = digest.get(..strong_len) else {
        return false;
    };

    let mut matched_any = false;
    for &(_, idx_u32) in candidates {
        let idx = idx_u32 as usize;
        if matched.get(idx).is_none_or(Option::is_some) {
            continue;
        }
        let Some(target) = control.blocks.get(idx) else {
            continue;
        };
        if target.strong.get(..strong_len) != Some(digest_prefix) {
            continue;
        }
        let confirmed = control.hash_lengths.seq_matches == 1
            || control.blocks.len() <= 1
            || seq_match_second_confirmed(buf, cursor, control, idx, matched);
        if confirmed && let Some(slot) = matched.get_mut(idx) {
            *slot = Some(file_offset);
            matched_any = true;
        }
    }
    matched_any
}

fn seq_match_second_confirmed(
    buf: &[u8],
    cursor: usize,
    control: &ZsyncControl,
    idx: usize,
    matched: &[Option<u64>],
) -> bool {
    if idx > 0 && matched.get(idx - 1).is_some_and(Option::is_some) {
        return true;
    }
    let next_idx = idx.saturating_add(1);
    let Some(next_target) = control.blocks.get(next_idx) else {
        return false;
    };
    let bsize = control.blocksize as usize;
    let next_start = cursor.saturating_add(bsize);
    let Some(avail_slice) = buf.get(next_start..) else {
        return false;
    };
    if avail_slice.len() < bsize && next_idx.saturating_add(1) < control.blocks.len() {
        return false;
    }
    let mut padded = vec![0u8; bsize];
    let copy_len = avail_slice.len().min(bsize);
    if let (Some(dst), Some(src)) = (padded.get_mut(..copy_len), avail_slice.get(..copy_len)) {
        dst.copy_from_slice(src);
    }
    let strong_len = control.hash_lengths.strong_len as usize;
    let next_digest = md4_digest(&padded);
    next_digest.get(..strong_len) == next_target.strong.get(..strong_len)
}

fn check_padded_eof_window(
    tail: &[u8],
    file_offset: u64,
    control: &ZsyncControl,
    index: &[(u32, u32)],
    matched: &mut [Option<u64>],
) {
    let block_usize = control.blocksize as usize;
    if tail.is_empty() || tail.len() >= block_usize {
        return;
    }
    let mut padded = vec![0u8; block_usize];
    if let Some(dst) = padded.get_mut(..tail.len()) {
        dst.copy_from_slice(tail);
    }
    let rsum = RollingRsum::compute(&padded).masked(control.hash_lengths.rsum_len);
    let candidates = lookup_rsum_candidates(index, rsum);
    if candidates.is_empty() {
        return;
    }
    let digest = md4_digest(&padded);
    let strong_len = control.hash_lengths.strong_len as usize;
    let Some(digest_prefix) = digest.get(..strong_len) else {
        return;
    };
    let block_u64 = u64::from(control.blocksize);
    let tail_len_u64 = tail.len() as u64;
    for &(_, idx_u32) in candidates {
        let idx = idx_u32 as usize;
        let target_offset = (idx as u64).saturating_mul(block_u64);
        let target_block_len = block_u64.min(control.length.saturating_sub(target_offset));
        if target_block_len == 0 || target_block_len > tail_len_u64 {
            continue;
        }
        if let Some(target) = control.blocks.get(idx)
            && target.strong.get(..strong_len) == Some(digest_prefix)
            && (control.hash_lengths.seq_matches == 1
                || control.blocks.len() <= 1
                || (idx > 0 && matched.get(idx - 1).is_some_and(Option::is_some)))
            && let Some(slot) = matched.get_mut(idx)
            && slot.is_none()
        {
            *slot = Some(file_offset);
        }
    }
}

/// Coalesces missing blocks (`matched[i].is_none()`) into contiguous inclusive [`ByteRange`] spans.
///
/// # Panics
///
/// Panics only if an internal range ordering invariant is violated.
#[must_use]
pub fn coalesce_missing_ranges(
    matched: &[Option<u64>],
    total_len: u64,
    blocksize: u32,
) -> Vec<ByteRange> {
    if total_len == 0 || blocksize == 0 || matched.is_empty() {
        return Vec::new();
    }
    let block_u64 = u64::from(blocksize);
    let mut ranges: Vec<ByteRange> = Vec::new();

    for (idx, hit) in matched.iter().enumerate() {
        if hit.is_some() {
            continue;
        }
        let start = (idx as u64).saturating_mul(block_u64);
        if start >= total_len {
            break;
        }
        let end_inclusive = start
            .saturating_add(block_u64)
            .min(total_len)
            .saturating_sub(1);
        if let Some(last) = ranges.last_mut()
            && last.end_inclusive.saturating_add(1) == start
        {
            last.end_inclusive = end_inclusive;
        } else {
            ranges.push(ByteRange {
                start,
                end_inclusive,
            });
        }
    }

    for pair in ranges.windows(2) {
        if let (Some(left), Some(right)) = (pair.first(), pair.get(1)) {
            assert!(left.end_inclusive < right.start);
        }
    }
    ranges
}

/// Attempts `.zsync` delta download, falling back gracefully on 404/malformed/no-savings.
///
/// Enforces fail-closed SHA-256 and exact byte-count verification against `req.expected_sha256`
/// and `req.expected_bytes` before returning [`ZsyncAttemptOutcome::Completed`].
///
/// # Errors
///
/// Returns [`CoreError`] only on unrecoverable local filesystem errors; remote `.zsync`
/// errors or verification failures clean up `.part` and return [`ZsyncAttemptOutcome::FallbackToFull`].
pub fn try_zsync_delta_download(
    client: &DownloadClient,
    range_downloader: &NativeRangeDownloader,
    req: &ZsyncDownloadRequest<'_>,
) -> Result<ZsyncAttemptOutcome, CoreError> {
    if !is_allowed_download_url(req.zsync_url, req.allow_loopback_http) {
        return Ok(ZsyncAttemptOutcome::FallbackToFull {
            reason: String::from("zsync URL failed download URL allowlist"),
        });
    }
    let control_bytes = match client.fetch_bytes_bounded(req.zsync_url, ZSYNC_CONTROL_BYTES_MAX) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Ok(ZsyncAttemptOutcome::FallbackToFull {
                reason: format!("failed to fetch zsync control file: {err}"),
            });
        }
    };
    let control = match ZsyncControl::parse(&control_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            return Ok(ZsyncAttemptOutcome::FallbackToFull {
                reason: format!("malformed zsync control file: {err}"),
            });
        }
    };
    if control.length != req.expected_bytes {
        return Ok(ZsyncAttemptOutcome::FallbackToFull {
            reason: format!(
                "zsync Length ({}) disagrees with signed manifest bytes ({})",
                control.length, req.expected_bytes
            ),
        });
    }

    match execute_zsync_assembly(range_downloader, &control, req) {
        Ok(report) => Ok(ZsyncAttemptOutcome::Completed {
            part_path: report.part_path,
            bytes_transferred: report.bytes_transferred,
            total_bytes: report.total_bytes,
            matched_bytes: report.matched_bytes,
            ranges_fetched: report.ranges_fetched,
        }),
        Err(ZsyncAssemblyOutcome::NoSavings(reason) | ZsyncAssemblyOutcome::RetryFull(reason)) => {
            remove_file_best_effort(req.part_path);
            Ok(ZsyncAttemptOutcome::FallbackToFull { reason })
        }
        Err(ZsyncAssemblyOutcome::Io(err)) => {
            remove_file_best_effort(req.part_path);
            Err(err)
        }
    }
}

/// Strictly executes a `.zsync` delta assembly from a parsed [`ZsyncControl`],
/// failing closed on byte-count or SHA-256 mismatch.
///
/// # Errors
///
/// Returns [`CoreError::ChecksumMismatch`], [`CoreError::ByteCountMismatch`],
/// [`CoreError::DownloadFailed`], or [`CoreError::Io`] on any error without hiding verification failures.
pub fn assemble_zsync_strict(
    range_downloader: &NativeRangeDownloader,
    control: &ZsyncControl,
    req: &ZsyncDownloadRequest<'_>,
) -> Result<ZsyncTransferReport, CoreError> {
    control.validate()?;
    if control.length != req.expected_bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: req.expected_bytes,
            actual: control.length,
        });
    }
    let data_url = resolve_zsync_data_url(control, req.zsync_url, req.fallback_asset_url)
        .ok_or_else(|| zsync_err(String::from("zsync URL failed origin safety check")))?;
    let plan = match_seed_blocks(control, req.seed_path)?;
    if plan.missing_ranges.len() > ZSYNC_RANGES_MAX {
        return Err(zsync_err(format!(
            "zsync missing range count {} exceeds {ZSYNC_RANGES_MAX} cap",
            plan.missing_ranges.len()
        )));
    }
    if let Some(parent) = req.part_path.parent() {
        ensure_dir(parent)?;
    }

    let res = assemble_and_verify_part(range_downloader, control, &plan, &data_url, req);
    if res.is_err() {
        remove_file_best_effort(req.part_path);
    }
    res
}

enum ZsyncAssemblyOutcome {
    NoSavings(String),
    RetryFull(String),
    Io(CoreError),
}

fn execute_zsync_assembly(
    range_downloader: &NativeRangeDownloader,
    control: &ZsyncControl,
    req: &ZsyncDownloadRequest<'_>,
) -> Result<ZsyncTransferReport, ZsyncAssemblyOutcome> {
    let Some(data_url) = resolve_zsync_data_url(control, req.zsync_url, req.fallback_asset_url)
    else {
        return Err(ZsyncAssemblyOutcome::RetryFull(String::from(
            "zsync data URL failed origin safety check",
        )));
    };
    let plan = match_seed_blocks(control, req.seed_path).map_err(ZsyncAssemblyOutcome::Io)?;
    if plan.matched_bytes == 0 || plan.missing_bytes >= req.expected_bytes {
        return Err(ZsyncAssemblyOutcome::NoSavings(String::from(
            "seed binary shares no reusable blocks with target",
        )));
    }
    if plan.missing_ranges.len() > ZSYNC_RANGES_MAX {
        return Err(ZsyncAssemblyOutcome::NoSavings(format!(
            "zsync requires {} fragmented Range requests (cap {ZSYNC_RANGES_MAX})",
            plan.missing_ranges.len()
        )));
    }
    if let Some(parent) = req.part_path.parent() {
        ensure_dir(parent).map_err(ZsyncAssemblyOutcome::Io)?;
    }

    assemble_and_verify_part(range_downloader, control, &plan, &data_url, req).map_err(|err| {
        match err {
            CoreError::Io { .. } => ZsyncAssemblyOutcome::Io(err),
            other => ZsyncAssemblyOutcome::RetryFull(other.to_string()),
        }
    })
}

fn assemble_and_verify_part(
    range_downloader: &NativeRangeDownloader,
    control: &ZsyncControl,
    plan: &SeedMatchPlan,
    data_url: &str,
    req: &ZsyncDownloadRequest<'_>,
) -> Result<ZsyncTransferReport, CoreError> {
    write_matched_seed_blocks(
        req.seed_path,
        req.part_path,
        control.length,
        control.blocksize,
        &plan.matched_blocks,
    )?;
    let bytes_transferred = if plan.missing_ranges.is_empty() {
        0
    } else {
        range_downloader.fetch_ranges_into_file(
            data_url,
            req.part_path,
            &plan.missing_ranges,
            crate::artifact_downloader::RangeFetchOptions {
                expected_total_bytes: req.expected_bytes,
                allow_loopback_http: req.allow_loopback_http,
                allow_non_apple_https: true,
                retries_max: 3,
            },
        )?
    };

    let (actual_sha256, actual_bytes) = sha256_file_streaming(req.part_path)?;
    if actual_bytes != req.expected_bytes {
        return Err(CoreError::ByteCountMismatch {
            expected: req.expected_bytes,
            actual: actual_bytes,
        });
    }
    if actual_sha256 != req.expected_sha256 {
        return Err(CoreError::ChecksumMismatch {
            expected: req.expected_sha256.to_owned(),
            actual: actual_sha256,
        });
    }
    Ok(ZsyncTransferReport {
        part_path: req.part_path.to_path_buf(),
        bytes_transferred,
        total_bytes: actual_bytes,
        matched_bytes: plan.matched_bytes,
        ranges_fetched: plan.missing_ranges.len(),
        sha256: actual_sha256,
    })
}

fn write_matched_seed_blocks(
    seed_path: &Path,
    part_path: &Path,
    total_len: u64,
    blocksize: u32,
    matched_blocks: &[Option<u64>],
) -> Result<(), CoreError> {
    let mut seed =
        File::open(seed_path).map_err(|err| CoreError::io("open seed file", seed_path, &err))?;
    let mut part = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(part_path)
        .map_err(|err| CoreError::io("create zsync .part file", part_path, &err))?;
    part.set_len(total_len)
        .map_err(|err| CoreError::io("preallocate zsync .part file", part_path, &err))?;

    let block_u64 = u64::from(blocksize);
    let mut buf = vec![0u8; blocksize as usize];
    for (idx, seed_offset_opt) in matched_blocks.iter().enumerate() {
        let Some(seed_offset) = seed_offset_opt else {
            continue;
        };
        let target_offset = (idx as u64).saturating_mul(block_u64);
        if target_offset >= total_len {
            break;
        }
        let copy_len_u64 = block_u64.min(total_len.saturating_sub(target_offset));
        let copy_len = usize::try_from(copy_len_u64).unwrap_or(blocksize as usize);
        seed.seek(SeekFrom::Start(*seed_offset))
            .map_err(|err| CoreError::io("seek seed offset", seed_path, &err))?;
        let slice = buf.get_mut(..copy_len).unwrap_or(&mut []);
        read_matched_block(&mut seed, slice)
            .map_err(|err| CoreError::io("read matched seed block", seed_path, &err))?;
        part.seek(SeekFrom::Start(target_offset))
            .map_err(|err| CoreError::io("seek .part offset", part_path, &err))?;
        write_all_bounded(&mut part, slice)
            .map_err(|err| CoreError::io("write matched block to .part", part_path, &err))?;
    }
    part.sync_all()
        .map_err(|err| CoreError::io("sync seeded .part file", part_path, &err))?;
    Ok(())
}

fn resolve_zsync_data_url(
    control: &ZsyncControl,
    zsync_url: &str,
    fallback_asset_url: &str,
) -> Option<String> {
    let raw = control.url.trim();
    if raw.is_empty() {
        return None;
    }
    let resolved = if raw.contains("://") {
        raw.to_owned()
    } else if raw.starts_with('/') {
        let origin = url_origin(zsync_url)?;
        format!("{origin}{raw}")
    } else {
        let (base_prefix, _) = zsync_url
            .split(['?', '#'])
            .next()
            .unwrap_or(zsync_url)
            .rsplit_once('/')?;
        format!("{base_prefix}/{raw}")
    };

    // Enforce exact scheme+authority match with the minisign-signed fallback asset URL.
    let asset_origin = url_origin(fallback_asset_url)?;
    let resolved_origin = url_origin(&resolved)?;
    if asset_origin.cmp_ignore_ascii(resolved_origin) != Ordering::Equal {
        return None;
    }
    Some(resolved)
}

trait CmpIgnoreAscii {
    fn cmp_ignore_ascii(&self, other: &Self) -> Ordering;
}

impl CmpIgnoreAscii for str {
    fn cmp_ignore_ascii(&self, other: &Self) -> Ordering {
        self.to_ascii_lowercase().cmp(&other.to_ascii_lowercase())
    }
}

fn url_origin(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    url.get(
        ..scheme
            .len()
            .saturating_add(3)
            .saturating_add(authority.len()),
    )
}

fn read_matched_block(file: &mut impl Read, buf: &mut [u8]) -> io::Result<()> {
    if read_full_or_eof(file, buf)? != buf.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn read_full_or_eof(file: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let remaining = buf.get_mut(filled..).unwrap_or(&mut []);
        let read_count = retry_interrupted(|| file.read(remaining))?;
        if read_count == 0 {
            break;
        }
        filled = filled.saturating_add(read_count);
    }
    Ok(filled)
}

fn validate_control_filename(filename: &str) -> Result<(), CoreError> {
    if filename.is_empty()
        || filename.len() > FILENAME_LEN_MAX
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\0')
    {
        return Err(zsync_err(format!("unsafe zsync Filename '{filename}'")));
    }
    Ok(())
}

fn validate_control_url(url: &str) -> Result<(), CoreError> {
    if url.is_empty()
        || url.len() > URL_LEN_MAX
        || url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || url.contains("..")
    {
        return Err(zsync_err(String::from("invalid zsync URL header")));
    }
    Ok(())
}

fn is_valid_sha1_hex(digest: &str) -> bool {
    digest.len() == SHA1_HEX_LEN
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        if let Some(&hi) = HEX.get(usize::from(byte >> 4)) {
            out.push(hi);
        }
        if let Some(&lo) = HEX.get(usize::from(byte & 0x0f)) {
            out.push(lo);
        }
    }
    out
}

fn zsync_err(message: String) -> CoreError {
    CoreError::DownloadFailed {
        url: String::from(".zsync"),
        message,
    }
}

/// Ensures `path` is not a symlink before reading as a local zsync seed.
#[must_use]
pub fn is_safe_seed_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

/// Deterministic single-member RFC 1952 gzip encoder with content-defined
/// DEFLATE full-flush boundaries (`FlushCompress::Full`) for high `.zsync` block reuse.
///
/// Produces standard single-member `.gz` streams readable by `flate2::read::GzDecoder`,
/// `tar -xzf`, and `gunzip` while re-synchronizing compressed bytes within ~8 KiB after
/// edits or insertions.
pub struct RsyncableGzipWriter<W: Write> {
    inner: W,
    compress: Compress,
    crc: Crc,
    out_buf: Vec<u8>,
    chunk_len: usize,
    rolling_hash: u32,
    header_written: bool,
}

impl<W: Write> std::fmt::Debug for RsyncableGzipWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsyncableGzipWriter")
            .field("chunk_len", &self.chunk_len)
            .field("header_written", &self.header_written)
            .finish_non_exhaustive()
    }
}

impl<W: Write> RsyncableGzipWriter<W> {
    /// Creates a deterministic rsyncable gzip writer wrapping `inner`.
    #[must_use]
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            compress: Compress::new(Compression::default(), false),
            crc: Crc::new(),
            out_buf: vec![0u8; RSYNCABLE_OUT_BUF_BYTES],
            chunk_len: 0,
            rolling_hash: 0,
            header_written: false,
        }
    }

    /// Finishes the DEFLATE stream, writes the RFC 1952 CRC32/ISIZE trailer, and returns `inner`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if writing the final compressed bytes or trailer fails.
    pub fn finish(mut self) -> io::Result<W> {
        self.ensure_header()?;
        self.drain_flush(FlushCompress::Finish)?;
        self.inner.write_all(&self.crc.sum().to_le_bytes())?;
        self.inner.write_all(&self.crc.amount().to_le_bytes())?;
        self.inner.flush()?;
        Ok(self.inner)
    }

    fn ensure_header(&mut self) -> io::Result<()> {
        if !self.header_written {
            self.inner.write_all(&GZIP_DETERMINISTIC_HEADER)?;
            self.header_written = true;
        }
        Ok(())
    }

    fn compress_slice(&mut self, slice: &[u8]) -> io::Result<()> {
        if slice.is_empty() {
            return Ok(());
        }
        self.crc.update(slice);
        let mut offset = 0usize;
        for _ in 0..RSYNCABLE_FLUSH_ITERS_MAX {
            let input = slice.get(offset..).unwrap_or(&[]);
            if input.is_empty() {
                return Ok(());
            }
            let before_in = self.compress.total_in();
            let before_out = self.compress.total_out();
            let status = self
                .compress
                .compress(input, &mut self.out_buf, FlushCompress::None)
                .map_err(|err| io::Error::other(format!("rsyncable deflate failed: {err}")))?;
            let consumed = usize::try_from(self.compress.total_in().saturating_sub(before_in))
                .unwrap_or(input.len());
            let produced =
                usize::try_from(self.compress.total_out().saturating_sub(before_out)).unwrap_or(0);
            if produced > 0 {
                let out_slice = self.out_buf.get(..produced).unwrap_or(&[]);
                self.inner.write_all(out_slice)?;
            }
            offset = offset.saturating_add(consumed);
            if consumed == 0 && produced == 0 && status != Status::Ok {
                return Err(io::Error::other("rsyncable deflate stalled"));
            }
        }
        Err(io::Error::other("rsyncable deflate exceeded iteration cap"))
    }

    fn drain_flush(&mut self, flush: FlushCompress) -> io::Result<()> {
        for _ in 0..RSYNCABLE_FLUSH_ITERS_MAX {
            let before_out = self.compress.total_out();
            let status = self
                .compress
                .compress(&[], &mut self.out_buf, flush)
                .map_err(|err| io::Error::other(format!("rsyncable flush failed: {err}")))?;
            let produced =
                usize::try_from(self.compress.total_out().saturating_sub(before_out)).unwrap_or(0);
            if produced > 0 {
                let out_slice = self.out_buf.get(..produced).unwrap_or(&[]);
                self.inner.write_all(out_slice)?;
            }
            match (flush, status) {
                (FlushCompress::Finish, Status::StreamEnd) => return Ok(()),
                (FlushCompress::Full, Status::Ok | Status::BufError)
                    if produced < self.out_buf.len() =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        Err(io::Error::other("rsyncable flush exceeded iteration cap"))
    }
}

impl<W: Write> Write for RsyncableGzipWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.ensure_header()?;
        let mut start = 0usize;
        for (idx, &byte) in buf.iter().enumerate() {
            self.rolling_hash = (self.rolling_hash << 1).wrapping_add(gear_mix(byte));
            self.chunk_len = self.chunk_len.saturating_add(1);
            let hit_boundary = self.chunk_len >= RSYNCABLE_CHUNK_MAX_BYTES
                || (self.chunk_len >= RSYNCABLE_CHUNK_MIN_BYTES
                    && (self.rolling_hash & RSYNCABLE_TOP_MASK) == 0);
            if hit_boundary {
                let end = idx.saturating_add(1);
                self.compress_slice(buf.get(start..end).unwrap_or(&[]))?;
                self.drain_flush(FlushCompress::Full)?;
                self.chunk_len = 0;
                self.rolling_hash = 0;
                start = end;
            }
        }
        if start < buf.len() {
            self.compress_slice(buf.get(start..).unwrap_or(&[]))?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

const fn gear_mix(byte: u8) -> u32 {
    let x = (byte as u32).wrapping_add(1).wrapping_mul(0x9e37_79b1);
    let y = (x ^ (x >> 16)).wrapping_mul(0x85eb_ca6b);
    let z = (y ^ (y >> 13)).wrapping_mul(0xc2b2_ae35);
    z ^ (z >> 16)
}

/// Packages a single regular binary at `bin_path` into a deterministic rsyncable `.tar.gz`
/// archive containing only `entry_path` (mode `0o755`, mtime `0`, uid `0`, gid `0`).
///
/// Shared by the release packager (`tools/xtoolbox-release`) and the self-upgrade seed
/// reconstructor (`installer.rs`) so producer and consumer generate byte-identical gzip
/// chunks and achieve high `.zsync` rolling-delta reuse across small binary updates.
///
/// # Errors
///
/// Returns [`CoreError::Io`] or [`CoreError::DownloadFailed`] if `bin_path` is not a
/// regular file, changes length mid-read, exceeds `max_binary_bytes`, or writing fails.
pub fn write_deterministic_rsyncable_tar_gz(
    bin_path: &Path,
    entry_path: &str,
    out_file: File,
    out_path: &Path,
    max_binary_bytes: u64,
) -> Result<u64, CoreError> {
    let meta = fs::symlink_metadata(bin_path)
        .map_err(|err| CoreError::io("stat binary for rsyncable tarball", bin_path, &err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(zsync_err(format!(
            "tarball input '{}' must be a regular non-symlink file",
            bin_path.display()
        )));
    }
    let binary_bytes = meta.len();
    if binary_bytes == 0 || binary_bytes > max_binary_bytes {
        return Err(zsync_err(format!(
            "tarball input size ({binary_bytes} bytes) must be in 1..={max_binary_bytes}"
        )));
    }

    let src = File::open(bin_path)
        .map_err(|err| CoreError::io("open binary for rsyncable tarball", bin_path, &err))?;
    let mut limited_src = src.take(binary_bytes);
    let gz = RsyncableGzipWriter::new(out_file);
    let mut builder = Builder::new(gz);

    let mut header = Header::new_ustar();
    header.set_entry_type(EntryType::Regular);
    header.set_size(binary_bytes);
    header.set_mode(0o755);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();

    builder
        .append_data(&mut header, entry_path, &mut limited_src)
        .map_err(|err| CoreError::io("append rsyncable tar entry", out_path, &err))?;
    if limited_src.limit() != 0 {
        return Err(zsync_err(String::from(
            "input binary truncated while packaging rsyncable tarball",
        )));
    }
    builder
        .finish()
        .map_err(|err| CoreError::io("finish rsyncable tar", out_path, &err))?;
    let gz = builder
        .into_inner()
        .map_err(|err| CoreError::io("unwrap rsyncable gzip writer", out_path, &err))?;
    let file = gz
        .finish()
        .map_err(|err| CoreError::io("finish rsyncable gzip", out_path, &err))?;
    file.sync_all()
        .map_err(|err| CoreError::io("sync rsyncable tarball", out_path, &err))?;
    Ok(binary_bytes)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
    use std::thread;
    use std::time::Duration;

    use sha2::Sha256;
    use tempfile::TempDir;

    use super::*;
    use crate::downloader::{DownloadConfig, EINTR_RETRIES_MAX, InterruptedReader};

    #[test]
    fn interrupted_block_reads_keep_short_final_block_and_report_eof() {
        let mut reader = InterruptedReader::new(b"ab", EINTR_RETRIES_MAX);
        let mut buf = [0; 3];
        assert_eq!(read_full_or_eof(&mut reader, &mut buf).unwrap(), 2);
        assert_eq!(buf, *b"ab\0");
    }

    #[test]
    fn interrupted_block_reads_stop_at_limit() {
        let mut reader = InterruptedReader::new(b"ab", EINTR_RETRIES_MAX + 1);
        let err = read_full_or_eof(&mut reader, &mut [0; 2]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(reader.calls, EINTR_RETRIES_MAX + 1);
    }

    #[test]
    fn interrupted_seed_refill_preserves_unconsumed_bytes() {
        let mut reader = InterruptedReader::new(b"cd", EINTR_RETRIES_MAX);
        let mut buf = b"ab".to_vec();
        let mut cursor = 1;
        let mut eof = false;
        compact_and_refill(
            &mut reader,
            Path::new("seed"),
            &mut buf,
            &mut cursor,
            4,
            &mut eof,
        )
        .unwrap();
        assert_eq!(buf, b"bcd");
        assert_eq!(cursor, 0);
        assert!(eof);
    }

    #[test]
    fn truncated_matched_seed_block_is_rejected() {
        let dir = TempDir::new().unwrap();
        let seed = dir.path().join("seed");
        let part = dir.path().join("asset.part");
        fs::write(&seed, b"ab").unwrap();
        let result = write_matched_seed_blocks(&seed, &part, 3, 3, &[Some(0)]);
        assert!(matches!(
            result,
            Err(CoreError::Io {
                operation: "read matched seed block",
                ..
            })
        ));
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        encode_lower_hex(&Sha256::digest(bytes))
    }

    #[test]
    fn rfc1320_md4_official_test_vectors_pass() {
        let cases: [(&[u8], &str); 7] = [
            (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
            (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
            (b"message digest", "d9130a8164549fe818874806e1c7014b"),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                "d79e1c308aa5bbcdeea8ed63df412da9",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "043f8582f241db351ce627e153e7f0e4",
            ),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "e33b4ddc9c38f2199c3e7b164fcc0536",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(encode_lower_hex(&md4_digest(input)), expected);
        }
    }

    #[test]
    fn rolling_rsum_matches_recomputed_windows_after_arbitrary_slides() {
        let data: Vec<u8> = (0..2_500u32)
            .map(|i| u8::try_from((i * 37 + 11) % 251).unwrap())
            .collect();
        let blocksize = 512usize;
        let mod_u16 = u16::try_from(blocksize % 65_536).unwrap();
        let mut rolling = RollingRsum::compute(&data[..blocksize]);
        for start in 1..(data.len() - blocksize) {
            rolling.roll(data[start - 1], data[start + blocksize - 1], mod_u16);
            let direct = RollingRsum::compute(&data[start..start + blocksize]);
            assert_eq!(rolling, direct, "mismatch at offset {start}");
        }
    }

    #[test]
    fn control_roundtrip_and_negative_space_rejections() {
        let dir = TempDir::new().unwrap();
        let payload: Vec<u8> = (0..1_234u32)
            .map(|i| u8::try_from(i % 199).unwrap())
            .collect();
        let asset_path = dir.path().join("xtool.AppImage");
        fs::write(&asset_path, &payload).unwrap();

        let ctrl = build_zsync_for_file(
            &asset_path,
            &ZsyncBuildOptions {
                filename: None,
                url: String::from("xtool.AppImage"),
                blocksize: 512,
                hash_lengths: ZsyncHashLengths::default(),
            },
        )
        .unwrap();
        let encoded = ctrl.encode().unwrap();
        let decoded = ZsyncControl::parse(&encoded).unwrap();
        assert_eq!(decoded, ctrl);
        assert_eq!(decoded.blocks.len(), 3);

        let truncated = &encoded[..encoded.len() - 1];
        assert!(ZsyncControl::parse(truncated).is_err());

        let bad_ver = String::from_utf8_lossy(&encoded[..80]).replace("0.6.2", "0.5.0");
        let mut bad_ver_bytes = bad_ver.into_bytes();
        bad_ver_bytes.extend_from_slice(&encoded[80..]);
        assert!(ZsyncControl::parse(&bad_ver_bytes).is_err());

        let mut bad_name = ctrl;
        bad_name.filename = String::from("../evil");
        assert!(bad_name.encode().is_err());
        assert!(validate_zsync_blocksize(1000).is_err());
    }

    #[test]
    fn seed_scanner_detects_shifted_blocks_and_coalesces_missing_ranges() {
        let dir = TempDir::new().unwrap();
        let mut target = vec![0u8; 4_096 + 300];
        for (i, b) in target.iter_mut().enumerate() {
            let mixed = (i.wrapping_mul(17)) ^ (i >> 5) ^ (i.wrapping_mul(31).wrapping_add(13));
            *b = u8::try_from(mixed & 0xff).unwrap();
        }
        let mut seed = vec![0xaa; 17];
        seed.extend_from_slice(&target);
        for b in &mut seed[17 + 3_072..17 + 3_584] {
            *b = 0x55;
        }
        for b in &mut target[1_024..2_048] {
            *b ^= 0xff;
        }

        let target_path = dir.path().join("target.bin");
        let seed_path = dir.path().join("seed.bin");
        fs::write(&target_path, &target).unwrap();
        fs::write(&seed_path, &seed).unwrap();

        let ctrl = build_zsync_for_file(
            &target_path,
            &ZsyncBuildOptions {
                filename: Some(String::from("target.bin")),
                url: String::from("target.bin"),
                blocksize: 512,
                hash_lengths: ZsyncHashLengths::default(),
            },
        )
        .unwrap();
        let plan = match_seed_blocks(&ctrl, &seed_path).unwrap();
        assert_eq!(plan.missing_ranges.len(), 2);
        assert_eq!(
            plan.missing_ranges[0],
            ByteRange {
                start: 1_024,
                end_inclusive: 2_047,
            }
        );
        assert_eq!(
            plan.missing_ranges[1],
            ByteRange {
                start: 3_072,
                end_inclusive: 3_583,
            }
        );
        assert_eq!(plan.missing_bytes, 1_536);
        assert!(plan.matched_bytes > 2_500);
    }

    struct RangeServerStats {
        bytes_sent: AtomicU64,
        range_requests: AtomicUsize,
        full_requests: AtomicUsize,
    }

    fn spawn_zsync_test_server(
        routes: Vec<(String, Vec<u8>)>,
        support_ranges: bool,
        stop: Arc<AtomicBool>,
    ) -> (String, Arc<RangeServerStats>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(RangeServerStats {
            bytes_sent: AtomicU64::new(0),
            range_requests: AtomicUsize::new(0),
            full_requests: AtomicUsize::new(0),
        });
        let stats_ref = Arc::clone(&stats);

        let handle = thread::spawn(move || {
            while !stop.load(AtomicOrdering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(conn) => conn,
                    Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                if let Err(_err) = stream.set_nonblocking(false) {}
                serve_one_zsync_request(&mut stream, &routes, support_ranges, &stats_ref);
            }
        });
        (format!("http://{addr}"), stats, handle)
    }

    fn serve_one_zsync_request(
        stream: &mut std::net::TcpStream,
        routes: &[(String, Vec<u8>)],
        support_ranges: bool,
        stats: &RangeServerStats,
    ) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).is_err() {
            return;
        }
        let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
        let range_hdr = read_range_from_headers(&mut reader);
        let Some((_, body)) = routes.iter().find(|(p, _)| *p == path) else {
            if let Err(_err) = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ) {}
            return;
        };
        if support_ranges && let Some((start, end)) = range_hdr {
            let clamped_end = end.min(body.len().saturating_sub(1));
            let slice = &body[start..=clamped_end];
            stats.range_requests.fetch_add(1, AtomicOrdering::SeqCst);
            stats
                .bytes_sent
                .fetch_add(slice.len() as u64, AtomicOrdering::SeqCst);
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{clamped_end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len(),
                slice.len()
            );
            if let Err(_err) = stream
                .write_all(hdr.as_bytes())
                .and_then(|()| stream.write_all(slice))
            {}
            return;
        }
        stats.full_requests.fetch_add(1, AtomicOrdering::SeqCst);
        stats
            .bytes_sent
            .fetch_add(body.len() as u64, AtomicOrdering::SeqCst);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        if let Err(_err) = stream
            .write_all(hdr.as_bytes())
            .and_then(|()| stream.write_all(body))
        {}
    }

    fn read_range_from_headers(
        reader: &mut BufReader<std::net::TcpStream>,
    ) -> Option<(usize, usize)> {
        let mut range_hdr = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                break;
            }
            if let Some(rest) = line.to_ascii_lowercase().strip_prefix("range: bytes=")
                && let Some((s, e)) = rest.trim().split_once('-')
                && let (Ok(start), Ok(end)) = (s.parse::<usize>(), e.parse::<usize>())
            {
                range_hdr = Some((start, end));
            }
        }
        range_hdr
    }

    fn test_download_client() -> DownloadClient {
        DownloadClient::new(DownloadConfig {
            allow_loopback_http: true,
            retries_max: 2,
            retry_backoff_ms: 1,
            ..DownloadConfig::default()
        })
    }

    #[test]
    fn loopback_delta_download_fetches_only_missing_ranges_and_verifies_sha256() {
        let dir = TempDir::new().unwrap();
        let seed_bytes: Vec<u8> = (0..16_384u32)
            .map(|i| u8::try_from((i * 29 + 3) % 251).unwrap())
            .collect();
        let mut new_bytes = seed_bytes.clone();
        for b in &mut new_bytes[8_192..9_216] {
            *b ^= 0x5a;
        }
        let seed_path = dir.path().join("xtool-old.AppImage");
        let new_path = dir.path().join("xtool-new.AppImage");
        fs::write(&seed_path, &seed_bytes).unwrap();
        fs::write(&new_path, &new_bytes).unwrap();

        let ctrl = build_zsync_for_file(
            &new_path,
            &ZsyncBuildOptions {
                filename: Some(String::from("xtool-new.AppImage")),
                url: String::from("xtool-new.AppImage"),
                blocksize: 1024,
                hash_lengths: ZsyncHashLengths::default(),
            },
        )
        .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (base_url, stats, handle) = spawn_zsync_test_server(
            vec![
                (
                    String::from("/xtool.AppImage.zsync"),
                    ctrl.encode().unwrap(),
                ),
                (String::from("/xtool-new.AppImage"), new_bytes.clone()),
            ],
            true,
            Arc::clone(&stop),
        );

        let part_path = dir.path().join("xtool.part");
        let outcome = try_zsync_delta_download(
            &test_download_client(),
            &NativeRangeDownloader::new(5),
            &ZsyncDownloadRequest {
                zsync_url: &format!("{base_url}/xtool.AppImage.zsync"),
                fallback_asset_url: &format!("{base_url}/xtool-new.AppImage"),
                seed_path: &seed_path,
                part_path: &part_path,
                expected_bytes: new_bytes.len() as u64,
                expected_sha256: &sha256_hex(&new_bytes),
                allow_loopback_http: true,
            },
        )
        .unwrap();
        stop.store(true, AtomicOrdering::SeqCst);
        handle.join().unwrap();

        assert!(matches!(
            outcome,
            ZsyncAttemptOutcome::Completed {
                bytes_transferred: 1_024,
                total_bytes: 16_384,
                matched_bytes: 15_360,
                ranges_fetched: 1,
                ..
            }
        ));
        assert_eq!(stats.range_requests.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(fs::read(&part_path).unwrap(), new_bytes);
    }

    fn run_fallback_probe(
        client: &DownloadClient,
        range_dl: &NativeRangeDownloader,
        urls: (&str, &str),
        paths: (&Path, &Path),
        expected_bytes: u64,
        expected_sha256: &str,
    ) -> ZsyncAttemptOutcome {
        try_zsync_delta_download(
            client,
            range_dl,
            &ZsyncDownloadRequest {
                zsync_url: urls.0,
                fallback_asset_url: urls.1,
                seed_path: paths.0,
                part_path: paths.1,
                expected_bytes,
                expected_sha256,
                allow_loopback_http: true,
            },
        )
        .unwrap()
    }

    #[test]
    fn zsync_falls_back_gracefully_on_404_malformed_no_savings_and_tamper() {
        let dir = TempDir::new().unwrap();
        let seed_path = dir.path().join("seed.bin");
        let new_path = dir.path().join("new.bin");
        let new_bytes = vec![0x22u8; 4_096];
        fs::write(&seed_path, vec![0x11u8; 4_096]).unwrap();
        fs::write(&new_path, &new_bytes).unwrap();
        let ctrl = build_zsync_for_file(
            &new_path,
            &ZsyncBuildOptions {
                filename: Some(String::from("new.bin")),
                url: String::from("new.bin"),
                blocksize: 1024,
                hash_lengths: ZsyncHashLengths::default(),
            },
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let (base_url, _stats, handle) = spawn_zsync_test_server(
            vec![
                (String::from("/bad.zsync"), b"not-zsync".to_vec()),
                (String::from("/nosave.zsync"), ctrl.encode().unwrap()),
                (String::from("/new.bin"), new_bytes.clone()),
            ],
            true,
            Arc::clone(&stop),
        );
        let client = test_download_client();
        let range_dl = NativeRangeDownloader::new(5);
        let part_path = dir.path().join("out.part");
        let expected_sha = sha256_hex(&new_bytes);
        let fallback_url = format!("{base_url}/new.bin");

        for zpath in ["/missing.zsync", "/bad.zsync", "/nosave.zsync"] {
            let outcome = run_fallback_probe(
                &client,
                &range_dl,
                (&format!("{base_url}{zpath}"), &fallback_url),
                (&seed_path, &part_path),
                new_bytes.len() as u64,
                &expected_sha,
            );
            assert!(matches!(
                outcome,
                ZsyncAttemptOutcome::FallbackToFull { .. }
            ));
            assert!(!part_path.exists());
        }

        let bad_strict = assemble_zsync_strict(
            &range_dl,
            &ctrl,
            &ZsyncDownloadRequest {
                zsync_url: &format!("{base_url}/nosave.zsync"),
                fallback_asset_url: &fallback_url,
                seed_path: &seed_path,
                part_path: &part_path,
                expected_bytes: new_bytes.len() as u64,
                expected_sha256: &"0".repeat(64),
                allow_loopback_http: true,
            },
        );
        stop.store(true, AtomicOrdering::SeqCst);
        handle.join().unwrap();
        assert!(matches!(
            bad_strict,
            Err(CoreError::ChecksumMismatch { .. })
        ));
        assert!(!part_path.exists());
    }

    fn duplicate_block_fixtures() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let bsize = 512usize;
        let block_a: Vec<u8> = (0..bsize)
            .map(|i| u8::try_from((i * 19 + 5) % 251).unwrap())
            .collect();
        let block_b: Vec<u8> = (0..bsize)
            .map(|i| u8::try_from((i * 43 + 17) % 251).unwrap())
            .collect();
        let block_new: Vec<u8> = vec![0x7e; bsize];
        (block_a, block_b, block_new)
    }

    fn build_test_control(
        path: &Path,
        name: &str,
        blocksize: u32,
        hash_lengths: ZsyncHashLengths,
    ) -> ZsyncControl {
        build_zsync_for_file(
            path,
            &ZsyncBuildOptions {
                filename: Some(name.to_owned()),
                url: name.to_owned(),
                blocksize,
                hash_lengths,
            },
        )
        .unwrap()
    }

    #[test]
    fn repeated_identical_target_blocks_all_match_single_seed_block() {
        let dir = TempDir::new().unwrap();
        let (block_a, block_b, block_new) = duplicate_block_fixtures();
        // Target repeats block_a at indices 0, 2, 4, 5; seed only has block_a once.
        let target: Vec<u8> = [
            &block_a[..],
            &block_new,
            &block_a,
            &block_b,
            &block_a,
            &block_a,
        ]
        .concat();
        let seed: Vec<u8> = [&block_a[..], &block_b].concat();
        let target_path = dir.path().join("target-dup.bin");
        let seed_path = dir.path().join("seed-dup.bin");
        fs::write(&target_path, &target).unwrap();
        fs::write(&seed_path, &seed).unwrap();

        let ctrl = build_test_control(
            &target_path,
            "target-dup.bin",
            512,
            ZsyncHashLengths::default(),
        );
        let plan = match_seed_blocks(&ctrl, &seed_path).unwrap();
        assert_eq!(plan.matched_block_count, 5);
        assert_eq!(
            plan.matched_blocks,
            vec![Some(0), None, Some(0), Some(512), Some(0), Some(0)]
        );
        assert_eq!(
            plan.missing_ranges,
            vec![ByteRange {
                start: 512,
                end_inclusive: 1_023
            }]
        );

        let stop = Arc::new(AtomicBool::new(false));
        let (base_url, stats, handle) = spawn_zsync_test_server(
            vec![
                (String::from("/dup.zsync"), ctrl.encode().unwrap()),
                (String::from("/target-dup.bin"), target.clone()),
            ],
            true,
            Arc::clone(&stop),
        );
        let part_path = dir.path().join("dup.part");
        let z_url = format!("{base_url}/dup.zsync");
        let asset_url = format!("{base_url}/target-dup.bin");
        let outcome = run_fallback_probe(
            &test_download_client(),
            &NativeRangeDownloader::new(5),
            (&z_url, &asset_url),
            (&seed_path, &part_path),
            target.len() as u64,
            &sha256_hex(&target),
        );
        stop.store(true, AtomicOrdering::SeqCst);
        handle.join().unwrap();

        assert!(matches!(
            outcome,
            ZsyncAttemptOutcome::Completed {
                bytes_transferred: 512,
                matched_bytes: 2_560,
                ..
            }
        ));
        assert_eq!(stats.range_requests.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(fs::read(&part_path).unwrap(), target);
    }

    #[test]
    fn repeated_identical_target_blocks_match_with_seq_matches_two() {
        let dir = TempDir::new().unwrap();
        let (block_a, block_b, block_new) = duplicate_block_fixtures();
        let seed: Vec<u8> = [&block_a[..], &block_b].concat();
        let target_seq2: Vec<u8> =
            [&block_a[..], &block_b, &block_new, &block_a, &block_b].concat();
        let seed_path = dir.path().join("seed-seq2.bin");
        let target_path = dir.path().join("target-seq2.bin");
        fs::write(&seed_path, &seed).unwrap();
        fs::write(&target_path, &target_seq2).unwrap();

        let ctrl_seq2 = build_zsync_for_file(
            &target_path,
            &ZsyncBuildOptions {
                filename: Some(String::from("target-seq2.bin")),
                url: String::from("target-seq2.bin"),
                blocksize: 512,
                hash_lengths: ZsyncHashLengths {
                    rsum_len: 4,
                    strong_len: 16,
                    seq_matches: 2,
                },
            },
        )
        .unwrap();
        let plan_seq2 = match_seed_blocks(&ctrl_seq2, &seed_path).unwrap();
        assert_eq!(plan_seq2.matched_block_count, 4);
        assert_eq!(
            plan_seq2.matched_blocks,
            vec![Some(0), Some(512), None, Some(0), Some(512)]
        );
    }

    #[test]
    fn rsyncable_tar_gz_achieves_over_50_percent_real_block_reuse_after_edit() {
        let dir = TempDir::new().unwrap();
        // Deterministic pseudo-binary payload (256 KiB, mixed compressible & high-entropy data).
        let mut bin_v1 = vec![0u8; 256 * 1024];
        let mut state: u32 = 0x1357_9bdf;
        for (idx, byte) in bin_v1.iter_mut().enumerate() {
            if idx % 16 < 4 {
                *byte = u8::try_from((idx / 16) % 251).unwrap();
            } else {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = u8::try_from((state >> 24) & 0xff).unwrap();
            }
        }
        let header_v1 = b"#!/bin/sh\necho 'xtoolbox 1.0.0'\n";
        bin_v1[..header_v1.len()].copy_from_slice(header_v1);

        // Simulate a small release update: version edit + 128-byte shift near the start.
        let mut bin_v2 = Vec::with_capacity(bin_v1.len() + 128);
        let header_v2 = b"#!/bin/sh\necho 'xtoolbox 1.0.1'\n";
        bin_v2.extend_from_slice(header_v2);
        bin_v2.extend_from_slice(&[0x42u8; 128]);
        bin_v2.extend_from_slice(&bin_v1[header_v1.len()..]);

        let bin_v1_path = dir.path().join("xtoolbox-v1");
        let bin_v2_path = dir.path().join("xtoolbox-v2");
        let tar_v1_path = dir.path().join("xtoolbox-v1.tar.gz");
        let tar_v2_path = dir.path().join("xtoolbox-v2.tar.gz");
        fs::write(&bin_v1_path, &bin_v1).unwrap();
        fs::write(&bin_v2_path, &bin_v2).unwrap();

        write_deterministic_rsyncable_tar_gz(
            &bin_v1_path,
            "bin/xtoolbox",
            File::create(&tar_v1_path).unwrap(),
            &tar_v1_path,
            ZSYNC_FILE_BYTES_MAX,
        )
        .unwrap();
        write_deterministic_rsyncable_tar_gz(
            &bin_v2_path,
            "bin/xtoolbox",
            File::create(&tar_v2_path).unwrap(),
            &tar_v2_path,
            ZSYNC_FILE_BYTES_MAX,
        )
        .unwrap();

        // Standard single-member GzDecoder extraction via archive::extract_tar_gz_safe must succeed.
        let extract_dir = dir.path().join("extracted");
        crate::archive::extract_tar_gz_safe(&tar_v2_path, &extract_dir).unwrap();
        assert_eq!(fs::read(extract_dir.join("bin/xtoolbox")).unwrap(), bin_v2);

        // Real zsync delta scan of v1 .tar.gz against v2 .tar.gz.zsync must exceed 50% reuse.
        let ctrl = build_zsync_for_file(
            &tar_v2_path,
            &ZsyncBuildOptions {
                filename: Some(String::from("xtoolbox-v2.tar.gz")),
                url: String::from("xtoolbox-v2.tar.gz"),
                blocksize: ZSYNC_DEFAULT_BLOCKSIZE,
                hash_lengths: ZsyncHashLengths::default(),
            },
        )
        .unwrap();
        let plan = match_seed_blocks(&ctrl, &tar_v1_path).unwrap();
        assert!(
            plan.matched_bytes.saturating_mul(100) > ctrl.length.saturating_mul(50),
            "expected >50% real compressed block reuse, got {}/{} bytes",
            plan.matched_bytes,
            ctrl.length
        );
        assert!(
            plan.missing_bytes < ctrl.length / 2,
            "expected <50% missing bytes, got {}/{}",
            plan.missing_bytes,
            ctrl.length
        );
    }
}
