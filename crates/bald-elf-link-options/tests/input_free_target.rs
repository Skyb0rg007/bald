use bald_args_elf::LinkArgs;
use bald_elf_link_options::{LinkOptionsInputs, build};
use bald_elf_types::Arch;

fn target(lld: bool, formats: &[&str], emulation: Option<Arch>) -> anyhow::Result<Arch> {
    let std::ops::ControlFlow::Continue(mut parsed) = bald_args::parse(["empty.a"].into_iter()).unwrap() else {
        panic!("expected link arguments")
    };
    parsed.elf.linking.ld_lld = lld;
    parsed.elf.script.script_targets = formats.iter().map(|name| (*name).to_owned()).collect();
    parsed.elf.optimization.emulation = emulation;
    let args = LinkArgs { common: &parsed.common, elf: &parsed.elf };
    build(LinkOptionsInputs {
        diagnostics: &Default::default(),
        early_defined: None,
        tuning: Default::default(),
        args: &args,
        files: &[],
        dsos: &[],
        needed: &Default::default(),
        file_indices: &[],
        dso_indices: &[],
        excluded_lto_symbols: &Default::default(),
        has_lto: false,
        rpath: None,
        merge_strings_checked: false,
    })
    .map(|options| options.target.arch)
}

#[test]
fn lld_input_free_links_use_a_machine_specific_output_format() {
    for (format, expected) in [
        ("elf64-x86-64", Arch::X86_64),
        ("elf32-i386", Arch::X86),
        ("elf64-littleaarch64", Arch::Aarch64),
        ("elf64-bigaarch64", Arch::Aarch64Be),
        ("elf32-littleriscv", Arch::Riscv32),
        ("elf64-powerpcle", Arch::Ppc64),
        ("elf64-powerpc", Arch::Ppc64Be),
    ] {
        assert_eq!(target(true, &[format], None).unwrap(), expected, "{format}");
    }
}

#[test]
fn missing_or_machine_neutral_formats_do_not_guess_a_lld_target() {
    for formats in [
        &[][..],
        &["elf64-little"][..],
        &["unknown"][..],
        &["unknown", "elf64-x86-64"][..],
        &["elf64-little", "elf64-x86-64"][..],
    ] {
        assert!(target(true, formats, None).unwrap_err().to_string().contains("target emulation unknown"));
    }
    assert_eq!(target(true, &[], Some(Arch::Aarch64)).unwrap(), Arch::Aarch64);
    assert!(target(true, &["elf64-x86-64"], Some(Arch::Aarch64)).is_err());
}

#[test]
fn gnu_input_free_links_keep_the_default_machine() {
    assert_eq!(target(false, &[], None).unwrap(), Arch::X86_64);
    assert!(target(false, &["elf64-littleaarch64"], None).is_err());
}
