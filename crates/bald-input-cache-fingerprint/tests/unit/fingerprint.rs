use super::*;
use bald_input_fingerprint::{FileSpan, RelaRecords, SecFp, fingerprint};

fn minimal_elf64(shentsize: u16) -> Vec<u8> {
    let mut data = vec![0; 64 + 2 * 64 + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[16..18].copy_from_slice(&(1u16).to_le_bytes());
    data[18..20].copy_from_slice(&(62u16).to_le_bytes());
    data[0x28..0x30].copy_from_slice(&(64u64).to_le_bytes());
    data[0x3a..0x3c].copy_from_slice(&shentsize.to_le_bytes());
    data[0x3c..0x3e].copy_from_slice(&(2u16).to_le_bytes());
    data[0x3e..0x40].copy_from_slice(&(1u16).to_le_bytes());
    let shstr = 64 + 64;
    data[shstr + 4..shstr + 8].copy_from_slice(&3u32.to_le_bytes());
    data[shstr + 24..shstr + 32].copy_from_slice(&(192u64).to_le_bytes());
    data[shstr + 32..shstr + 40].copy_from_slice(&(1u64).to_le_bytes());
    data
}

#[test]
fn accepts_fixed_width_elf64_section_headers() {
    assert!(fingerprint(&minimal_elf64(64)).is_some());
}

#[test]
fn rejects_wrong_elf64_section_header_size() {
    assert!(fingerprint(&minimal_elf64(32)).is_none());
}

#[test]
fn patch_blob_header_round_trips_typed_fields() {
    let header = PatchBlobHeader {
        section_count: 7,
        job_count: 3,
        shdr_hash: 11,
        strtab_hash: 13,
        incremental: true,
        has_dynsym: true,
        arch: Arch::Aarch64,
        symtab_idx: Some(SectionId::from_u32(2)),
        symbol_size_count: 17,
        symtab_slot_count: 19,
        out_symtab_off: 23,
        dynsym_slot_count: 29,
        masked_symtab_hash: 31,
        eh_struct_hash: 37,
        eh_shndx: Some(SectionId::from_u32(5)),
        fde_count: 41,
        out_dynsym_off: 43,
        aggregate_hash: 47,
        branch_hash: 53,
    };
    let bytes = header.encode();
    assert_eq!(bytes.len(), PATCH_BLOB_HEADER_LEN);
    assert_eq!(PatchBlobHeader::decode(&bytes), Some(header));

    let mut corrupt = bytes;
    corrupt[25] = 0;
    assert_eq!(PatchBlobHeader::decode(&corrupt), None);
}

#[test]
fn patch_blob_decoder_rejects_overflowing_table_counts() {
    let mut blob = vec![0u8; 80];
    blob[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_patch_blob(&blob).is_none());
}

#[test]
fn patch_blob_plan_couples_validation_size_and_encoding() {
    let make = |arch| Fingerprint {
        size_relocations: false,
        branch_hash: 59,
        aggregate_hash: 53,
        arch,
        shdr_hash: 11,
        strtab_hash: 13,
        masked_symtab_hash: 17,
        symtab_idx: Some(SectionId::from_u32(1)),
        sym_sizes: vec![19],
        eh: None,
        secs: vec![SecFp {
            sechash: 23,
            winhash: 29,
            eligible: true,
            pad: false,
            body: FileSpan { offset: 0, len: 3 },
            rela: Some(RelaRecords::File(FileSpan { offset: 1, len: 3 })),
            alloc: true,
            relocated: true,
            check: SectionCheck::Hashed,
        }],
        rela_target: vec![None],
    };
    let (fingerprint, riscv) = (make(Arch::X86_64), make(Arch::Riscv64));
    let data = [0, 1, 2, 3, 4];
    let jobs = [SectionCopyRecord::new(SectionId::from_u32(0), 31, 37)];
    let symtab_slots = [SymbolSlot::new(
        SymbolId::from_u32(0),
        SymbolTableId::from_u32(1),
    )];
    let input = PatchBlobInputs {
        fingerprint: &fingerprint,
        jobs: &jobs,
        deletions: &[],
        symtab_slots: &symtab_slots,
        dynsym_slots: &[],
        fde_slots: &[],
        incremental: true,
        data: &data,
        has_dynsym: false,
        symtab_off: 41,
        dynsym_off: 0,
    };
    let plan = PatchBlobPlan::new(input).unwrap();
    let mut short = vec![0; plan.encoded_len() - 1];
    assert!(plan.encode_into(&mut short).is_none());
    let mut exact = vec![0; plan.encoded_len()];
    plan.encode_into(&mut exact).unwrap();
    let decoded = decode_patch_blob(&exact).unwrap();
    assert_eq!(decoded.shdr_hash, fingerprint.shdr_hash);
    // A corrupt job naming a section the object lacks is no cache.
    let job = plan.layout.jobs;
    let mut corrupt = exact.clone();
    corrupt[job..job + 4].copy_from_slice(&1u32.to_le_bytes());
    assert!(decode_patch_blob(&corrupt).is_none());
    assert_eq!(
        decoded
            .relocation_snapshot(SectionId::from_u32(0))
            .unwrap()
            .bytes,
        &data[1..4]
    );

    let out_of_bounds = PatchBlobInputs {
        data: &data[..2],
        ..input
    };
    assert!(PatchBlobPlan::new(out_of_bounds).is_none());

    // riscv64 blobs carry the section's relaxation deletions.
    let section = SectionId::from_u32(0);
    let deletions = [(4, 4), (9, 2)].map(|(at, n)| SectionDeletion::new(section, at, n));
    let plan = PatchBlobPlan::new(PatchBlobInputs {
        fingerprint: &riscv,
        deletions: &deletions,
        ..input
    })
    .unwrap();
    let mut blob = vec![0; plan.encoded_len()];
    plan.encode_into(&mut blob).unwrap();
    let decoded = decode_patch_blob(&blob).unwrap();
    assert_eq!(decoded.deletions[&section], [(4, 4), (9, 2)]);
    assert_eq!(
        decoded.relocation_snapshot(section).unwrap().bytes,
        &data[1..4]
    );
}
