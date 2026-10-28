use bald_dynamic::SharedObject;
use bald_elf_abi::{Ehdr, Phdr};
use bald_input_storage::LinkStorage;
use bytemuck::Zeroable;

fn image(payload: &[u8], duplicate_segment: bool) -> Vec<u8> {
    let mut header = Ehdr::zeroed();
    header.e_ident[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    header.e_type = 3;
    header.e_machine = 183;
    header.e_version = 1;
    header.e_ehsize = 64;
    header.e_phoff = 64;
    header.e_phentsize = 56;
    header.e_phnum = if duplicate_segment { 2 } else { 1 };
    let mut segment = Phdr::zeroed();
    segment.p_type = 0x6474_e553;
    segment.p_offset = 176;
    segment.p_filesz = payload.len() as u64;
    segment.p_memsz = segment.p_filesz;
    segment.p_align = 8;
    let mut out = bytemuck::bytes_of(&header).to_vec();
    out.extend_from_slice(bytemuck::bytes_of(&segment));
    if duplicate_segment {
        out.extend_from_slice(bytemuck::bytes_of(&segment));
    }
    out.resize(176, 0);
    out.extend(payload);
    out
}
fn note(short: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [4u32, if short { 16 } else { 24 }, 5] {
        out.extend(value.to_le_bytes());
    }
    out.extend(b"GNU\0");
    for value in [0xc000_0001u32, if short { 8 } else { 16 }] {
        out.extend(value.to_le_bytes());
    }
    out.extend(1u64.to_le_bytes());
    if !short {
        out.extend(7u64.to_le_bytes());
    }
    out
}
#[test]
fn aarch64_dso_loader_properties_are_checked_without_section_headers() {
    let storage = LinkStorage::new();
    let good = image(&note(false), false);
    SharedObject::parse(&storage, "valid.so".into(), "valid.so", &good, false).unwrap();
    for bad in [image(&note(true), false), image(&note(false), true)] {
        let error = SharedObject::parse(&storage, "bad.so".into(), "bad.so", &bad, true)
            .err()
            .unwrap();
        assert!(
            error.to_string().to_ascii_lowercase().contains("pauth"),
            "{error}"
        );
    }
    let mut outside = good.clone();
    outside[64 + 8..64 + 16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(
        SharedObject::parse(&storage, "outside.so".into(), "outside.so", &outside, true).is_err()
    );
    let mut truncated = good;
    truncated.pop();
    assert!(
        SharedObject::parse(&storage, "short.so".into(), "short.so", &truncated, false).is_err()
    );
}
