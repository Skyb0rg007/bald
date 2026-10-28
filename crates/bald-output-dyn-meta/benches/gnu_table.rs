//! GNU hash emission: fixture construction and independent byte checks are untimed.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::Sym;
use bald_elf_hash::{GNU_HASH_SHIFT2, GnuHashShape};
use bald_elf_types::Arch;
use bald_input_types::DynamicSymbolId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::DynamicSymbolHash;
use bald_output_dyn_meta::{HashLayout, write_hash_tables};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("64-cached-4096");
    let parts: Vec<_> = case.split('-').collect();
    let word: usize = parts[0].parse::<usize>().unwrap() / 8;
    let cached = parts[1] == "cached";
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let mut names: Vec<Vec<u8>> = if let Ok(count) = parts[2].parse::<usize>() {
        (0..count)
            .map(|i| format!("exported_symbol_{i:08x}").into_bytes())
            .collect()
    } else {
        let bytes = std::fs::read(format!(
            "target/component-gnu-table-2026-10-24/{}.bin",
            parts[2]
        ))
        .unwrap();
        let mut rest = bytes.as_slice();
        let mut names = Vec::new();
        while !rest.is_empty() {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            names.push(rest[4..4 + len].to_vec());
            rest = &rest[4 + len..];
        }
        names
    };
    let hash = |name: &[u8]| {
        name.iter().fold(5381u32, |h, &b| {
            h.wrapping_mul(33).wrapping_add(u32::from(b))
        })
    };
    let shape = GnuHashShape::new(names.len() as u32, (word * 8) as u32);
    names.sort_by_key(|name| hash(name) % shape.nbucket);
    let mut dynstr = vec![0];
    let mut symbols = vec![Sym {
        st_name: 0,
        st_info: 0,
        st_other: 0,
        st_shndx: 0,
        st_value: 0,
        st_size: 0,
    }];
    let mut hashes = Vec::new();
    for name in &names {
        let offset = dynstr.len() as u32;
        dynstr.extend_from_slice(name);
        dynstr.push(0);
        symbols.push(Sym {
            st_name: offset,
            st_info: 0,
            st_other: 0,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
        });
        hashes.push(DynamicSymbolHash::from((0, hash(name))));
    }
    let size = shape.table_size(names.len() as u32, word as u64) as usize;
    let sections = [OutputSection {
        mbind_node: 0,
        name: Box::default(),
        flags: 0,
        sh_type: 0,
        align: 1,
        size: size as u64,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_command: None,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }];
    let layout = HashLayout {
        arch: if word == 4 { Arch::X86 } else { Arch::X86_64 },
        outsecs: &sections,
        dynstr: &dynstr,
        dynsym_hashes: if cached { &hashes } else { &[] },
        hash_sec: None,
        gnu_hash_sec: Some(OutputSectionId::from_u32(0)),
        gnu_hash_symoffset: DynamicSymbolId::from_u32(1),
        gnu_hash_nexports: names.len() as u32,
    };
    // Independently assemble the loader-visible header, bloom, buckets and chains.
    let mut expected = vec![0u8; size];
    let store = |out: &mut [u8], at: usize, value: u32| {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes())
    };
    for (i, value) in [shape.nbucket, 1, shape.mask_words, GNU_HASH_SHIFT2]
        .into_iter()
        .enumerate()
    {
        store(&mut expected, i * 4, value);
    }
    let buckets = 16 + word * shape.mask_words as usize;
    let chains = buckets + 4 * shape.nbucket as usize;
    let mut bloom = vec![0u64; shape.mask_words as usize];
    for (i, h) in hashes.iter().map(|h| h.gnu).enumerate() {
        let bucket = h % shape.nbucket;
        if i == 0 || hashes[i - 1].gnu % shape.nbucket != bucket {
            store(&mut expected, buckets + 4 * bucket as usize, i as u32 + 1);
        }
        let bits = word as u32 * 8;
        bloom[(h / bits) as usize % shape.mask_words as usize] |=
            (1u64 << (h % bits)) | (1u64 << ((h >> GNU_HASH_SHIFT2) % bits));
        let last = i + 1 == hashes.len() || hashes[i + 1].gnu % shape.nbucket != bucket;
        store(&mut expected, chains + i * 4, (h & !1) | u32::from(last));
    }
    for (i, value) in bloom.into_iter().enumerate() {
        expected[16 + i * word..16 + (i + 1) * word].copy_from_slice(&value.to_le_bytes()[..word]);
    }
    let mut out = vec![0xa5; size];
    write_hash_tables(&mut out, layout, &symbols).unwrap();
    assert_eq!(out, expected);
    let fingerprint = out
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        write_hash_tables(black_box(&mut out), black_box(layout), black_box(&symbols)).unwrap();
        black_box(&out);
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"symbols\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        names.len()
    );
}
