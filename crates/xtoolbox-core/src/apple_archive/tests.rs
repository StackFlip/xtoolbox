//! Independent synthetic vectors using Python cryptography, zlib, liblzma and
//! Apple's reference LZFSE encoder. The test key is 32 zero bytes. Each file
//! has a synthetic UDIF trailer and three bytes of recovery data after DAT.

use super::*;

const RAW: &[u8] = include_bytes!("fixtures/raw.bin");
const NESTED: &[u8] = include_bytes!("fixtures/nested.bin");

fn unpack(data: &[u8], key: &[u8; 32], limit: u64) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    extract(
        data,
        data.len() as u64,
        key,
        limit,
        &mut output,
        &mut |_, _| {},
    )?;
    Ok(output)
}

#[test]
fn independent_vectors_stream_across_clusters_and_codecs() {
    let mut trailer = vec![0; 512];
    trailer[..12].copy_from_slice(b"koly\0\0\0\x04\0\0\x02\0");
    for vector in [RAW, include_bytes!("fixtures/lzvn.bin")] {
        assert_eq!(unpack(vector, &[0; 32], 512).unwrap(), trailer);
    }
    let mut full = b"abc123".repeat(5000);
    full.extend(trailer);
    for vector in [
        include_bytes!("fixtures/fse.bin").as_slice(),
        include_bytes!("fixtures/zlib.bin"),
        include_bytes!("fixtures/v1.bin"),
        NESTED,
    ] {
        assert_eq!(unpack(vector, &[0; 32], 30512).unwrap(), full);
    }
}

#[test]
fn rejects_corruption_at_each_layer() {
    for offset in [0, 4, 44, 76, 156, 236, 268, 332, RAW.len() - 1] {
        let mut bad = RAW.to_vec();
        bad[offset] ^= 1;
        assert!(unpack(&bad, &[0; 32], 512).is_err(), "{offset}");
    }
    assert!(unpack(RAW, &[1; 32], 512).is_err());
    assert_eq!(
        unpack(include_bytes!("fixtures/unsupported.bin"), &[0; 32], 512)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    assert!(unpack(RAW, &[0; 32], 511).is_err());
    assert!(unpack(include_bytes!("fixtures/checksum.bin"), &[0; 32], 512).is_err());
    for end in 0..RAW.len() {
        let mut out = Vec::new();
        assert!(
            extract(
                &RAW[..end],
                RAW.len() as u64,
                &[0; 32],
                512,
                &mut out,
                &mut |_, _| {}
            )
            .is_err()
        );
    }
}

fn entry(path: &str, kind: u8) -> Vec<u8> {
    let mut header = b"AA01\0\0TYP1".to_vec();
    header.push(kind);
    header.extend(b"PATP");
    header.extend(u16::try_from(path.len()).unwrap().to_le_bytes());
    header.extend(path.as_bytes());
    header.extend(b"DATA\x01\0");
    let size = u16::try_from(header.len()).unwrap();
    header[4..6].copy_from_slice(&size.to_le_bytes());
    header.push(42);
    header
}

#[test]
fn rejects_unsafe_ambiguous_and_missing_dmg() {
    let good = entry("AssetData/Restore/runtime.DMG", b'F');
    for bad in [
        entry("../evil.dmg", b'F'),
        entry("/evil.dmg", b'F'),
        entry("bad\\evil.dmg", b'F'),
        entry("a.dmg", b'L'),
        entry("readme", b'F'),
        good.repeat(2),
        [good.clone(), entry("../bad", b'F')].concat(),
    ] {
        assert!(yaa::extract(bad.as_slice(), 512, &mut Vec::new(), &mut |_, _| {}).is_err());
    }
    assert!(yaa::extract(good.as_slice(), 1, &mut Vec::new(), &mut |_, _| {}).is_ok());
}

#[test]
fn raw_lzfse_and_malformed_blocks() {
    let raw = b"bvx-\x03\0\0\0abcbvx$";
    let mut out = Vec::new();
    lzfse::decode(raw, 3, &mut out).unwrap();
    assert_eq!(out, b"abc");
    for len in 0..raw.len() {
        assert!(lzfse::decode(&raw[..len], 3, &mut Vec::new()).is_err());
    }
    assert!(lzfse::decode(b"bvx1", 1, &mut Vec::new()).is_err());
    assert!(lzfse::decode(b"bvx2", 1, &mut Vec::new()).is_err());
}

#[test]
fn aes_256_ctr_matches_nist_sp_800_38a_f5_5() {
    let key = [
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77,
        0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14,
        0xdf, 0xf4,
    ];
    let iv = [
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
        0xff,
    ];
    let mut data = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51,
    ];
    aes::apply(&key, iv, &mut data);
    assert_eq!(
        data,
        [
            0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3,
            0xd2, 0x28, 0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90,
            0xca, 0xca, 0xf5, 0xc5,
        ]
    );
}

#[test]
fn nested_records_share_the_entry_budget_and_split_headers() {
    let file = entry("runtime.dmg", b'F');
    let mut packed = b"pbzx".to_vec();
    packed.extend(3u64.to_be_bytes());
    for chunk in file.chunks(3) {
        let size = (chunk.len() as u64).to_be_bytes();
        packed.extend(size);
        packed.extend(size);
        packed.extend(chunk);
    }
    let mut envelope = b"AA01\x16\0TYP1MYOP1EDATA".to_vec();
    envelope.extend(u16::try_from(packed.len()).unwrap().to_le_bytes());
    envelope.extend(packed);
    let mut output = Vec::new();
    yaa::extract(envelope.as_slice(), 1, &mut output, &mut |_, _| {}).unwrap();
    assert_eq!(output, [42]);
    let mut uncompressed = envelope[..20].to_vec();
    uncompressed.extend(u16::try_from(file.len()).unwrap().to_le_bytes());
    uncompressed.extend(&file);
    assert!(yaa::extract(uncompressed.as_slice(), 1, &mut Vec::new(), &mut |_, _| {}).is_ok());
    envelope.extend(file);
    assert!(yaa::extract(envelope.as_slice(), 1, &mut Vec::new(), &mut |_, _| {}).is_err());
    let mut many = entry("readme", b'F').repeat(65_536);
    many.extend(entry("end.dmg", b'F'));
    assert!(yaa::extract(many.as_slice(), 1, &mut Vec::new(), &mut |_, _| {}).is_err());
}

#[test]
fn extraction_counts_only_dmg_bytes_and_finishes_after_authentication() {
    for corrupt in [false, true] {
        let mut data = NESTED.to_vec();
        if corrupt {
            *data.last_mut().unwrap() ^= 1;
        }
        let mut events = Vec::new();
        let result = extract(
            data.as_slice(),
            data.len() as u64,
            &[0; 32],
            MAX_BYTES,
            &mut io::sink(),
            &mut |done, total| events.push((done, total)),
        );
        assert_eq!(result.is_err(), corrupt);
        assert_eq!(events.first(), Some(&(0, 30512)));
        assert!((3..=101).contains(&events.len()));
        assert!(
            events
                .iter()
                .all(|&(done, total)| done <= total && total == 30512)
        );
        assert!(events.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(events.last() == Some(&(30512, 30512)), !corrupt);
    }
}
