use bald_elf_replace_reloc::{Context, Target, apply, needs_got};
use bald_elf_types::{R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_REX_GOTPCRELX};

#[test]
fn absolute_symbols_do_not_gain_a_load_base_or_a_pc_relative_got_load() {
    let context = Context {
        lld: false,
        tls_end: None,
        pie: true,
        relax: true,
        lld: false,
    };
    let target = Target {
        address: 0x1234,
        absolute: true,
        relaxable: true,
        ..Target::default()
    };
    let mut field = [0u8; 8];
    assert_eq!(
        apply(
            &mut field,
            0x4000,
            false,
            (R_X86_64_64, 0, 16),
            &target,
            &context
        ),
        Ok(None)
    );
    assert_eq!(u64::from_le_bytes(field), 0x1244);
    let load = [0x48, 0x8b, 0x05, 0, 0, 0, 0];
    assert!(needs_got(
        R_X86_64_REX_GOTPCRELX,
        &load,
        3,
        -4,
        &target,
        true,
        &context
    ));
}

#[test]
fn noncanonical_import_addresses_cannot_use_a_patch_private_call_stub() {
    let context = Context {
        lld: false,
        tls_end: None,
        pie: false,
        relax: true,
        lld: false,
    };
    let target = Target {
        address: 0x1234,
        import: Some(3),
        ..Target::default()
    };
    for kind in [R_X86_64_32, R_X86_64_32S] {
        assert!(apply(&mut [0; 4], 0x4000, false, (kind, 0, 0), &target, &context).is_err());
    }
}
