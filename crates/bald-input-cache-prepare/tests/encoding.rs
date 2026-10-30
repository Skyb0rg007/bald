use bald_input_cache_fingerprint::{PatchBlobInputs, PatchBlobPlan};
use bald_input_cache_prepare::{OutputGeometry, Prepared, fresh};
use bald_input_cache_state::Record;
use bald_input_cache_types::{SectionCopyRecord, SymbolSlot};
use bald_input_fingerprint::fingerprint_for_cache;
use bald_input_types::{DynamicSymbolId, SymbolId, SymbolTableId};
use std::process::Command;

fn object(relocations: usize, sized: bool) -> Vec<u8> {
    let directory = tempfile::tempdir().unwrap();
    let size = if sized { ".quad entry@SIZE\n" } else { "" };
    std::fs::write(
        directory.path().join("input.s"),
        format!(
            ".text\n.globl entry\nentry: .cfi_startproc\nret\n.cfi_endproc\n.data\n.rept {relocations}\n.quad entry\n.endr\n{size}.fill 4096,1,42\n.section .note.GNU-stack,\"\",@progbits\n"
        ),
    )
    .unwrap();
    let output = Command::new("clang")
        .current_dir(directory.path())
        .args([
            "-target",
            "x86_64-linux-gnu",
            "-c",
            "input.s",
            "-o",
            "input.o",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(directory.path().join("input.o")).unwrap()
}

fn record(data: &[u8]) -> Record<'_> {
    Record {
        path: "input.o",
        size: data.len() as u64,
        mtime_ns: 1,
        stamp: 2,
        nsyms: 0,
        first_global: 0,
        strtab_len: 0,
        symtab_hash: 0,
        meta: &[],
        sig: &[],
        seclens: &[],
        gcpre: None,
        mergescan: Vec::new(),
        data,
        jobs: Vec::new(),
        opaque: Box::default(),
        deletions: Vec::new(),
        sym_slots: Vec::new(),
        fde_slots: Vec::new(),
        dynsym_slots: Vec::new(),
    }
}

#[test]
fn direct_encoding_matches_the_existing_wire_bytes_and_bounds_memory() {
    for relocations in [0, 513] {
        let data = object(relocations, false);
        let mut record = record(&data);
        let input = fingerprint_for_cache(&data, true, &|_| false, &[]).unwrap();
        let (section, body) = input
            .secs
            .iter()
            .enumerate()
            .find(|(_, section)| section.eligible && section.body.len >= 4096)
            .unwrap();
        record.jobs.push(SectionCopyRecord::new(
            bald_input_types::SectionId::from_usize_unchecked(section),
            0x1000,
            body.body.len as u64,
        ));
        record.sym_slots.push(SymbolSlot::new(
            SymbolId::from_u32(1),
            SymbolTableId::from_u32(9),
        ));
        for incremental in [false, true] {
            for has_dynsym in [false, true] {
                record.dynsym_slots = if has_dynsym {
                    vec![SymbolSlot::new(
                        SymbolId::from_u32(1),
                        DynamicSymbolId::from_u32(4),
                    )]
                } else {
                    Vec::new()
                };
                let geometry = OutputGeometry {
                    incremental,
                    has_dynsym,
                    symtab_off: 123,
                    dynsym_off: 456,
                };
                let fingerprint = fingerprint_for_cache(
                    &data,
                    incremental,
                    &|i| record.jobs.iter().any(|job| job.section.index() == i),
                    &[],
                )
                .unwrap();
                let plan = PatchBlobPlan::new(PatchBlobInputs {
                    fingerprint: &fingerprint,
                    jobs: &record.jobs,
                    deletions: &record.deletions,
                    symtab_slots: &record.sym_slots,
                    dynsym_slots: &record.dynsym_slots,
                    fde_slots: &record.fde_slots,
                    incremental,
                    data: &data,
                    has_dynsym,
                    symtab_off: geometry.symtab_off,
                    dynsym_off: geometry.dynsym_off,
                })
                .unwrap();
                let mut expected = vec![0; plan.encoded_len()];
                plan.encode_into(&mut expected).unwrap();
                for immutable in [false, true] {
                    let (prepared, sized) = fresh(&record, &data, geometry, immutable).unwrap();
                    let prepared = prepared.unwrap();
                    assert!(!sized);
                    assert_eq!(
                        matches!(prepared, Prepared::Deferred { .. }),
                        immutable && incremental && relocations == 513
                    );
                    let mut actual = vec![0; prepared.encoded_len()];
                    prepared
                        .encode_into(&record, geometry, &mut actual)
                        .unwrap();
                    assert_eq!(actual, expected);
                    assert!(
                        prepared
                            .encode_into(&record, geometry, &mut actual[..1])
                            .is_none()
                    );
                }
            }
        }
    }
}

#[test]
fn borrowed_inputs_encode_eagerly_and_keep_symbol_size_dependencies() {
    let data = object(513, true);
    let record = record(&data);
    let geometry = OutputGeometry {
        incremental: true,
        has_dynsym: false,
        symtab_off: 123,
        dynsym_off: 0,
    };
    for immutable in [false, true] {
        let (prepared, sized) = fresh(&record, &data, geometry, immutable).unwrap();
        assert!(sized);
        assert_eq!(
            matches!(prepared.unwrap(), Prepared::Deferred { .. }),
            immutable
        );
    }
    let (prepared, sized) = fresh(&record, b"not an ELF object", geometry, true).unwrap();
    assert!(prepared.is_none());
    assert!(sized);
}
