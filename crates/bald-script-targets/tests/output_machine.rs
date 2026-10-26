use bald_elf_types::Arch;
use bald_script_targets::output_machine;

#[test]
fn only_selected_generic_gnu_format_omits_machine_identity() {
    for arch in [Arch::X86, Arch::X86_64, Arch::ArmBe, Arch::S390x] {
        assert_eq!(output_machine(None, None, arch, false), arch.e_machine());
        for generic in ["elf32-little", "elf32-big", "elf64-little", "elf64-big"] {
            assert_eq!(output_machine(Some(generic), None, arch, false), 0);
            assert_eq!(
                output_machine(Some(generic), None, arch, true),
                arch.e_machine()
            );
        }
        let formats = Some("elf64-little,elf64-big,elf64-x86-64");
        assert_eq!(output_machine(formats, None, arch, false), 0);
        assert_eq!(output_machine(formats, Some(true), arch, false), 0);
        assert_eq!(
            output_machine(formats, Some(false), arch, false),
            arch.e_machine()
        );
    }
}
