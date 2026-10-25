//! Complete section-key construction; object parsing and fingerprinting are untimed.
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_COMDAT_SELECT_ANY;
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::keys::section_keys;
use bald_pe_write_types::InputSectionId;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = &args[1];
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let mut data = vec![0u8; 20 + count * 40];
    data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[2..4].copy_from_slice(&(count as u16).to_le_bytes());
    for i in 0..count {
        data[20 + i * 40..26 + i * 40].copy_from_slice(b".rdata");
    }
    let object = CoffObject::parse("keys.obj", &data).unwrap();
    let roles: Vec<_> = (0..count)
        .map(|i| {
            let leader = Some(Comdat::Leader {
                key: b"entry",
                selection: IMAGE_COMDAT_SELECT_ANY,
            });
            match shape {
                "plain" => None,
                "leaders" => leader,
                "star" if i != 0 => Some(Comdat::Associative {
                    parent: InputSectionId::from_usize_unchecked(0),
                }),
                "chain" if i != 0 => Some(Comdat::Associative {
                    parent: InputSectionId::from_usize_unchecked(i - 1),
                }),
                "forward" if i + 1 < count => Some(Comdat::Associative {
                    parent: InputSectionId::from_usize_unchecked(i + 1),
                }),
                "self" => Some(Comdat::Associative {
                    parent: InputSectionId::from_usize_unchecked(i),
                }),
                "cycle" => Some(Comdat::Associative {
                    parent: InputSectionId::from_usize_unchecked((i + 1) % count),
                }),
                _ => leader,
            }
        })
        .collect();
    let expected = section_keys(&object, &roles);
    let bytes: usize = expected.iter().map(Vec::len).sum();
    let fingerprint = expected
        .iter()
        .flat_map(|key| key.iter().copied().chain([255]))
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(expected);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(section_keys(black_box(&object), black_box(&roles)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"keys\":{count},\"bytes\":{bytes},\"fingerprint\":{fingerprint},\"ns\":{}}}",
        start.elapsed().as_nanos()
    );
}
