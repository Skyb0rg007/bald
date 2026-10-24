use bald_elf_abi::Shdr;
use bald_layout_bin_names::{DebugOutput, is_placed};

#[test]
fn selective_stripping_retains_modern_unit_dependencies_and_supplementary_identity() {
    let section = Shdr {
        sh_name: 0,
        sh_type: 1,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 1,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    };
    for suffix in ["line_str", "loclists", "rnglists", "sup"] {
        for prefix in [".debug_", ".zdebug_"] {
            let name = format!("{prefix}{suffix}");
            assert!(is_placed(
                &section,
                name.as_bytes(),
                DebugOutput::StripNonGdb
            ));
            assert!(!is_placed(&section, name.as_bytes(), DebugOutput::Strip));
        }
    }
    assert!(!is_placed(
        &section,
        b".debug_aranges",
        DebugOutput::StripNonGdb
    ));
}
