use bald_elf_types::{
    Arch, R_AARCH64_ABS64, R_AARCH64_CALL26, R_AARCH64_JUMP26, R_AARCH64_TLSGD_ADR_PAGE21,
};
use bald_input_patch_relocs::{PatchReloc, Section, prepare, prepare_with_body};
fn section() -> Section {
    Section {
        arch: Arch::Aarch64,
        index: 3,
        blob_offset: 80,
        old_size: 32,
        size: 36,
        capacity: 96,
        unchanged_windows: true,
        alloc: true,
    }
}
fn record(offset: u64, rtype: u32) -> Vec<u8> {
    [
        offset.to_le_bytes(),
        ((1u64 << 32) | u64::from(rtype)).to_le_bytes(),
        0u64.to_le_bytes(),
    ]
    .concat()
}
#[test]
fn fixed_code_windows_require_unchanged_bytes_records_coordinates_and_old_body_bounds() {
    let old = record(4, R_AARCH64_CALL26);
    let plan = prepare(section(), &old, &old).unwrap();
    assert!(plan.route_changes.is_empty());
    // Allocated relocations cover the relaxation neighbourhood, not only
    // the four-byte branch. Restore the complete unchanged 0..20 window.
    assert_eq!(plan.transplants.len(), 3);
    for (t, offset, width) in [
        (&plan.transplants[0], 0, 8),
        (&plan.transplants[1], 8, 8),
        (&plan.transplants[2], 16, 4),
    ] {
        assert_eq!((t.old_offset, t.new_offset), (offset, offset));
        assert!(matches!(t.reloc, PatchReloc::Fixed(w) if w == width));
    }
    let mut changed = section();
    changed.unchanged_windows = false;
    assert!(prepare(changed, &old, &old).is_none());
    assert!(prepare(section(), &old, &record(8, R_AARCH64_CALL26)).is_none());
    let mut info = old.clone();
    info[12] = 2;
    assert!(prepare(section(), &old, &info).is_none());
    let mut short = section();
    short.old_size = 6;
    assert!(prepare(short, &old, &old).is_none());
    assert!(prepare(section(), &old[..23], &old[..23]).is_none());
    let mut arch = section();
    arch.arch = Arch::Riscv64;
    assert!(prepare(arch, &old, &old).is_none());
}
#[test]
fn existing_scalar_transplants_do_not_need_or_consume_the_fixed_window_route() {
    let mut shape = section();
    shape.unchanged_windows = false;
    let old = record(0, R_AARCH64_ABS64);
    let new = record(8, R_AARCH64_ABS64);
    let plan = prepare(shape, &old, &new).unwrap();
    assert!(
        matches!(&plan.transplants[..], [t] if t.old_offset == 0 && t.new_offset == 8 && matches!(t.reloc, PatchReloc::Abs(8)))
    );
}

#[test]
fn clipped_branch_fields_require_fixed_records_opcodes_and_logical_bounds() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be] {
        for (rtype, opcode, call) in [
            (R_AARCH64_CALL26, 0x9400_0000u32, true),
            (R_AARCH64_JUMP26, 0x1400_0000, false),
        ] {
            let shape = || {
                let mut s = section();
                s.arch = arch;
                s.old_size = 12;
                s.size = 16;
                s.unchanged_windows = false;
                s
            };
            let rela = record(8, rtype);
            let mut body = vec![0; 16];
            body[8..12].copy_from_slice(&opcode.to_le_bytes());
            let plan = prepare_with_body(shape(), &rela, &rela, &body).unwrap();
            assert!(
                matches!(&plan.transplants[..], [t] if t.old_offset == 8 && t.new_offset == 8 && matches!(t.reloc, PatchReloc::Branch26(c) if c == call))
            );
            assert!(prepare_with_body(shape(), &rela, &record(4, rtype), &body).is_none());
            let mut different = rela.clone();
            different[16] = 4;
            assert!(prepare_with_body(shape(), &rela, &different, &body).is_none());
            assert!(prepare_with_body(shape(), &rela, &rela, &body[..11]).is_none());
            for wrong in [0xd503201f, opcode ^ 0x80000000] {
                body[8..12].copy_from_slice(&wrong.to_le_bytes());
                assert!(prepare_with_body(shape(), &rela, &rela, &body).is_none());
            }
            body[8..12].copy_from_slice(&opcode.to_le_bytes());
            let mut short = shape();
            short.old_size = 11;
            assert!(prepare_with_body(short, &rela, &rela, &body).is_none());
            let mut debug = shape();
            debug.alloc = false;
            assert!(prepare_with_body(debug, &rela, &rela, &body).is_none());
            let tls = [rela.clone(), record(0, R_AARCH64_TLSGD_ADR_PAGE21)].concat();
            assert!(prepare_with_body(shape(), &tls, &tls, &body).is_none());
            let overlap = [rela.clone(), rela.clone()].concat();
            assert!(prepare_with_body(shape(), &overlap, &overlap, &body).is_none());
        }
    }
}

#[test]
fn generated_old_and_new_overlap_matrix_rejects_ambiguity_before_publication() {
    for old_second in 0..17u64 {
        for new_second in 0..17u64 {
            for reversed in [false, true] {
                let mut old = [
                    record(0, R_AARCH64_ABS64),
                    record(old_second, R_AARCH64_ABS64),
                ];
                let mut new = [
                    record(8, R_AARCH64_ABS64),
                    record(new_second, R_AARCH64_ABS64),
                ];
                if reversed {
                    old.reverse();
                    new.reverse();
                }
                let old = old.concat();
                let new = new.concat();
                let mut shape = section();
                shape.unchanged_windows = false;
                let got = prepare(shape, &old, &new);
                let expected = old_second >= 8 && (new_second == 0 || new_second >= 16);
                assert_eq!(
                    got.is_some(),
                    expected,
                    "old={old_second} new={new_second} reversed={reversed}"
                );
            }
        }
    }
}

#[test]
fn unsupported_scalar_projection_targets_decline_before_forming_a_plan() {
    use bald_elf_types::{R_386_32, R_ARM_ABS32, R_RISCV_32};
    for (arch, kind) in [
        (Arch::X86, R_386_32),
        (Arch::Arm, R_ARM_ABS32),
        (Arch::ArmBe, R_ARM_ABS32),
        (Arch::Riscv32, R_RISCV_32),
        (Arch::Aarch64Be, R_AARCH64_ABS64),
    ] {
        let mut shape = section();
        shape.arch = arch;
        shape.unchanged_windows = false;
        assert!(prepare(shape, &record(0, kind), &record(8, kind)).is_none());
    }
}
