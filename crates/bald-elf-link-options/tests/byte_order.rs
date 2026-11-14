use bald_args_elf::LinkArgs;
use bald_dynamic::SharedObject;
use bald_elf_link_options::{LinkOptionsInputs, build};
use bald_elf_types::{Arch, EM_AARCH64, EM_SPARCV9};

#[repr(align(8))]
struct Header([u8; 64]);

fn target(lld: bool, machine: u16, big: bool, emulation: Option<Arch>, order: Option<bool>) -> anyhow::Result<Arch> {
    let mut header = Header([0; 64]);
    header.0[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    header.0[16..18].copy_from_slice(&bald_elf_types::ET_DYN.to_le_bytes());
    header.0[18..20].copy_from_slice(&machine.to_le_bytes());
    header.0[20..24].copy_from_slice(&1u32.to_le_bytes());
    header.0[52..54].copy_from_slice(&64u16.to_le_bytes());
    let storage = Default::default();
    let mut library = SharedObject::parse(&storage, "input.so".into(), "input.so", &header.0, false).unwrap();
    library.big_endian = big;
    let libraries = [library];
    let std::ops::ControlFlow::Continue(mut parsed) = bald_args::parse(["input.so"].into_iter()).unwrap() else {
        panic!("expected arguments");
    };
    parsed.elf.linking.ld_lld = lld;
    parsed.elf.optimization.emulation = emulation;
    parsed.elf.optimization.big_endian = order;
    let args = LinkArgs { common: &parsed.common, elf: &parsed.elf };
    build(LinkOptionsInputs {
        diagnostics: &Default::default(),
        early_defined: None,
        tuning: Default::default(),
        args: &args,
        files: &[],
        dsos: &libraries,
        needed: &Default::default(),
        file_indices: &[],
        dso_indices: &[0],
        excluded_lto_symbols: &Default::default(),
        has_lto: false,
        rpath: None,
        merge_strings_checked: false,
    })
    .map(|options| options.target.arch)
}

#[test]
fn fixed_endian_byte_order_policy_applies_to_explicit_emulations_too() {
    for lld in [false, true] {
        for emulation in [None, Some(Arch::Sparc64)] {
            for order in [None, Some(false), Some(true)] {
                assert_eq!(target(lld, EM_SPARCV9, true, emulation, order).unwrap(), Arch::Sparc64);
            }
        }
    }
}

#[test]
fn ignored_byte_order_does_not_override_machine_or_biendian_target_identity() {
    for lld in [false, true] {
        for order in [None, Some(false), Some(true)] {
            assert!(target(lld, EM_SPARCV9, true, Some(Arch::X86_64), order).is_err());
        }
        assert!(target(lld, EM_AARCH64, true, Some(Arch::Aarch64), None).is_err());
    }
    assert!(target(false, EM_AARCH64, true, Some(Arch::Aarch64Be), Some(false)).is_err());
    assert!(target(false, EM_AARCH64, false, Some(Arch::Aarch64), Some(true)).is_err());
}
