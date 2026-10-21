use bald_elf_types::{Arch, R_AARCH64_ABS64, R_AARCH64_CALL26};
use bald_input_patch_relocs::{PatchReloc, Section, prepare};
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
