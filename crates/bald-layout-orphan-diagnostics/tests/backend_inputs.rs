use bald_address_domains::{FileOffset, Lma};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::OrphanHandling;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::OutputSection;
use bald_layout_orphan_diagnostics::{Options, report};
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_script_sections::Sections;

fn options(arch: Arch, pic: bool) -> Options {
    Options {
        arch,
        pic,
        lld: false,
        symbol_tables: false,
        section_headers: true,
        handling: OrphanHandling::Warn,
        relocatable: false,
    }
}

fn empty_backend_names(arch: Arch, pic: bool) -> Vec<String> {
    let diagnostics = Diagnostics::default();
    diagnostics.retain_warnings();
    report(&diagnostics, &Sections::default(), &[], &[], options(arch, pic)).unwrap();
    diagnostics
        .take_retained_warnings()
        .iter()
        .map(|warning| warning.split('`').nth(1).unwrap().split('\'').next().unwrap().to_owned())
        .collect()
}

#[test]
fn empty_s390_and_ppc64_inputs_match_gnu_244_static_and_dynamic_links() {
    assert!(empty_backend_names(Arch::S390x, false).is_empty());
    assert_eq!(empty_backend_names(Arch::S390x, true), [".got", ".got.plt", ".rela.got"]);
    for arch in [Arch::Ppc64, Arch::Ppc64V1, Arch::Ppc64Be] {
        assert_eq!(empty_backend_names(arch, false), [".iplt", ".rela.iplt"]);
        assert_eq!(empty_backend_names(arch, true), [".got", ".iplt", ".rela.got", ".rela.iplt"]);
    }
}

#[test]
fn x86_unconditional_inputs_and_arm_ifunc_inputs_remain_reported() {
    assert_eq!(
        empty_backend_names(Arch::X86_64, false),
        [".got", ".got.plt", ".igot.plt", ".iplt", ".rela.got", ".rela.iplt"]
    );
    assert_eq!(empty_backend_names(Arch::X86_64, true), [".got", ".got.plt", ".plt.got", ".rela.got"]);
    assert_eq!(
        empty_backend_names(Arch::X86, false),
        [".got", ".got.plt", ".igot.plt", ".iplt", ".rel.got", ".rel.iplt"]
    );
    for arch in [Arch::Arm, Arch::ArmBe] {
        for pic in [false, true] {
            assert_eq!(empty_backend_names(arch, pic), [".igot.plt", ".iplt", ".rel.iplt"]);
        }
    }
    for arch in [Arch::Aarch64, Arch::Aarch64Be, Arch::Riscv64, Arch::Riscv32, Arch::Riscv64Be, Arch::Riscv32Be] {
        assert!(empty_backend_names(arch, false).is_empty());
        assert_eq!(empty_backend_names(arch, true), [".got", ".got.plt", ".rela.got"]);
    }
}

#[test]
fn demand_created_got_inputs_still_trigger_the_error_policy() {
    let mut section = OutputSection {
        name: b".got".as_slice().into(),
        flags: SHF_ALLOC | SHF_WRITE,
        sh_type: SHT_PROGBITS,
        script_command: None,
        align: 8,
        size: 8,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        mbind_node: 0,
        inputs: HostedInputs::NONE,
        script_name_primary: true,
        backend_metadata: BackendMetadata::generated(8, false),
        script_input_policy: ScriptInputPolicy::NONE,
    };
    for arch in [Arch::Ppc32, Arch::S390x, Arch::Ppc64, Arch::Ppc64V1, Arch::Ppc64Be, Arch::Arm, Arch::ArmBe] {
        let diagnostics = Diagnostics::default();
        diagnostics.retain_warnings();
        report(&diagnostics, &Sections::default(), std::slice::from_ref(&section), &[false], options(arch, false))
            .unwrap();
        assert!(diagnostics.take_retained_warnings().iter().any(|warning| warning.contains("`.got'")));
        let mut opts = options(arch, false);
        opts.handling = OrphanHandling::Error;
        assert!(report(&diagnostics, &Sections::default(), std::slice::from_ref(&section), &[false], opts).is_err());
    }
    // Target policy only omits phantom backend inputs. An actual input with
    // either name must still obey --orphan-handling=error on PPC32.
    for name in [b".got.plt".as_slice(), b".igot.plt"] {
        section.name = name.into();
        let mut opts = options(Arch::Ppc32, false);
        opts.handling = OrphanHandling::Error;
        assert!(
            report(&Diagnostics::default(), &Sections::default(), std::slice::from_ref(&section), &[true], opts)
                .is_err()
        );
    }
}

#[test]
fn ppc32_static_and_pic_backend_inputs_match_gnu_244() {
    assert!(empty_backend_names(Arch::Ppc32, false).is_empty());
    assert_eq!(empty_backend_names(Arch::Ppc32, true), [".got", ".iplt", ".rela.got", ".rela.iplt"]);
}
