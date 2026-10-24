use bald_input_scan::scan_member_retained;
use bald_input_storage::LinkStorage;
use bald_input_types::LazySym;
use std::{hint::black_box, time::Instant};

fn fixture(tables: usize, length: usize, comdat: usize, count: usize) -> Vec<u8> {
    let mut payloads = Vec::new();
    for table in 0..tables {
        let mut payload = Vec::new();
        for i in 0..count {
            let mut name = format!("S{i:07x}").into_bytes();
            name.resize(length, b'x');
            payload.extend_from_slice(&name);
            payload.push(0);
            payload.resize(payload.len() + comdat, b'K');
            payload.push(0);
            payload.push(((i + table) % 5) as u8);
            payload.extend_from_slice(&[0; 13]);
        }
        payloads.push(payload);
    }
    let mut names = b"\0.shstrtab\0".to_vec();
    let offsets: Vec<_> = (0..tables)
        .map(|i| {
            let offset = names.len() as u32;
            names.extend_from_slice(format!(".gnu.lto_.symtab.{i}\0").as_bytes());
            offset
        })
        .collect();
    let shnum = 2 + tables;
    let mut bytes = vec![0; 64 + shnum * 64];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    for (i, (name, kind, payload)) in std::iter::once((1, 3u32, names))
        .chain(
            offsets
                .into_iter()
                .zip(payloads)
                .map(|(name, payload)| (name, 1, payload)),
        )
        .enumerate()
    {
        let at = 64 + (i + 1) * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        let offset = bytes.len() as u64;
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&payload);
    }
    bytes
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("1-256-64-4096");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(10);
    let f: Vec<usize> = case.split('-').map(|n| n.parse().unwrap()).collect();
    let bytes = fixture(f[0], f[1], f[2], f[3]);
    let storage = LinkStorage::new();
    let run = || {
        let scan = scan_member_retained(&storage, "gcc.o", black_box(&bytes)).unwrap();
        black_box((scan.symbols, scan.metadata));
    };
    let scan = scan_member_retained(&storage, "gcc.o", &bytes).unwrap();
    assert!(scan.summary_known);
    assert_eq!(scan.is_lto, f[0] != 0);
    let count = scan.symbols.len();
    let mut fingerprint = 0u64;
    for (symbol, meta) in scan.symbols.iter().zip(scan.metadata) {
        let (kind, name) = match symbol {
            LazySym::StrongDef(name) => (0, name),
            LazySym::Def(name) => (1, name),
            LazySym::StrongUndef(name) => (2, name),
            LazySym::WeakUndef(name) => (3, name),
            LazySym::Common(name) => (4, name),
        };
        fingerprint = fingerprint.wrapping_mul(31).wrapping_add(kind);
        for &b in *name {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(b as u64);
        }
        fingerprint = fingerprint.wrapping_add(u64::from(meta.flags));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        run();
        black_box(());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{},\"count\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        bytes.len()
    );
}
