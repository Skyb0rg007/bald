use super::*;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_fingerprint::{FileSpan, RelaRecords, SecFp};

#[test]
fn patch_blob_header_round_trips_typed_fields() {
    let header = PatchBlobHeader {
        section_count: 7,
        job_count: 3,
        shdr_hash: 11,
        strtab_hash: 13,
        incremental: true,
        has_window_proofs: false,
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
        tls_shape: 61,
        notes: 71,
    };
    let bytes = header.encode();
    assert_eq!(bytes.len(), PATCH_BLOB_HEADER_LEN);
    assert_eq!(PatchBlobHeader::decode(&bytes), Some(header));
    let flagged = PatchBlobHeader { has_window_proofs: true, ..header };
    assert_eq!(PatchBlobHeader::decode(&flagged.encode()), Some(flagged));
    let mut unknown_mode = bytes;
    unknown_mode[24] |= 0x80;
    assert_eq!(PatchBlobHeader::decode(&unknown_mode), None);

    let mut corrupt = bytes;
    corrupt[25] = 0;
    assert_eq!(PatchBlobHeader::decode(&corrupt), None);
}

#[test]
fn patch_blob_decoder_rejects_overflowing_table_counts() {
    let mut blob = vec![0u8; 80];
    Le::put_at::<u32>(&mut blob, 0, u32::MAX);
    assert!(decode_patch_blob(&blob).is_none());
}

#[test]
fn patch_blob_plan_couples_validation_size_and_encoding() {
    let make = |arch| Fingerprint {
        size_relocations: false,
        branch_hash: 59,
        aggregate_hash: 53,
        tls_shape: 67,
        notes: 73,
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
            executable: false,
            body: FileSpan { offset: 0, len: 3 },
            rela: Some(RelaRecords::File(FileSpan { offset: 1, len: 3 })),
            alloc: true,
            relocated: true,
            check: SectionCheck::Hashed,
        }],
        patch_windows: None,
        window_proofs: Vec::new(),
        rela_target: vec![None],
    };
    let (fingerprint, riscv) = (make(Arch::X86_64), make(Arch::Riscv64));
    let data = [0, 1, 2, 3, 4];
    let jobs = [SectionCopyRecord::new(SectionId::from_u32(0), 31, 37)];
    let symtab_slots = [SymbolSlot::new(SymbolId::from_u32(0), SymbolTableId::from_u32(1))];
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
    Le::put_at(&mut corrupt, job, 1u32);
    assert!(decode_patch_blob(&corrupt).is_none());
    assert_eq!(decoded.relocation_snapshot(SectionId::from_u32(0)).unwrap().bytes, &data[1..4]);

    let out_of_bounds = PatchBlobInputs { data: &data[..2], ..input };
    assert!(PatchBlobPlan::new(out_of_bounds).is_none());

    // riscv64 blobs carry the section's relaxation deletions.
    let section = SectionId::from_u32(0);
    let deletions = [(4, 4), (9, 2)].map(|(at, n)| SectionDeletion::new(section, at, n));
    let plan = PatchBlobPlan::new(PatchBlobInputs { fingerprint: &riscv, deletions: &deletions, ..input }).unwrap();
    let mut blob = vec![0; plan.encoded_len()];
    plan.encode_into(&mut blob).unwrap();
    let decoded = decode_patch_blob(&blob).unwrap();
    assert_eq!(decoded.deletions[&section], [(4, 4), (9, 2)]);
    assert_eq!(decoded.relocation_snapshot(section).unwrap().bytes, &data[1..4]);

    // A section that is not loaded (debug information) keeps no records:
    // no patch reads them, and they are most of a debug build's cache.
    let mut unloaded = make(Arch::X86_64);
    unloaded.secs[0].alloc = false;
    let plan = PatchBlobPlan::new(PatchBlobInputs { fingerprint: &unloaded, ..input }).unwrap();
    assert!(plan.encoded_len() < exact.len());
    let mut blob = vec![0; plan.encoded_len()];
    plan.encode_into(&mut blob).unwrap();
    assert!(decode_patch_blob(&blob).unwrap().relocation_snapshot(section).unwrap().bytes.is_empty());
}
