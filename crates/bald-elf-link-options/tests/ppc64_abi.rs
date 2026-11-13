use bald_args_elf::LinkArgs;
use bald_dynamic::SharedObject;
use bald_elf_link_options::{LinkOptionsInputs, build};
use bald_elf_types::Arch;

#[repr(align(8))]
struct Header([u8; 64]);

fn options(lld: bool, big_endian: bool, abi: u32) -> anyhow::Result<(Arch, u32)> {
    // Only normalized DSO target metadata participates in this selection.
    let mut header = Header([0; 64]);
    header.0[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    header.0[16..18].copy_from_slice(&bald_elf_types::ET_DYN.to_le_bytes());
    header.0[18..20].copy_from_slice(&bald_elf_types::EM_PPC64.to_le_bytes());
    header.0[20..24].copy_from_slice(&1u32.to_le_bytes());
    header.0[48..52].copy_from_slice(&abi.to_le_bytes());
    header.0[52..54].copy_from_slice(&64u16.to_le_bytes());
    let storage = Default::default();
    let mut library = SharedObject::parse(&storage, "abi.so".into(), "abi.so", &header.0, false).unwrap();
    library.big_endian = big_endian;
    let libraries = [library];
    let std::ops::ControlFlow::Continue(mut parsed) = bald_args::parse(["abi.so"].into_iter()).unwrap() else {
        panic!("expected link arguments")
    };
    parsed.elf.linking.ld_lld = lld;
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
    .map(|options| (options.target.arch, options.target.e_flags))
}

#[test]
fn lld_library_flags_do_not_override_the_elfv2_output_abi() {
    for big in [false, true] {
        let expected = if big { Arch::Ppc64Be } else { Arch::Ppc64 };
        for abi in [0, 1, 2] {
            assert_eq!(options(true, big, abi).unwrap(), (expected, 2));
        }
    }
}

#[test]
fn gnu_preserves_neutral_and_explicit_abi_flags() {
    for big in [false, true] {
        for abi in [0, 1, 2] {
            let expected = if !big {
                Arch::Ppc64
            } else if abi == 2 {
                Arch::Ppc64Be
            } else {
                Arch::Ppc64V1
            };
            assert_eq!(options(false, big, abi).unwrap(), (expected, abi));
        }
    }
}
