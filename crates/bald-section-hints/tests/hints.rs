use bald_elf_abi::Shdr;
use bald_elf_types::{
    EM_ARM, EM_X86_64, SHF_ALLOC, SHF_COMPRESSED, SHF_EXCLUDE, SHF_LINK_ORDER, SHF_MERGE, SHF_TLS, SHT_NOBITS,
    SHT_NOTE, SHT_PROGBITS,
};
use bald_input_policy::warnings::Sections;
use bald_layout_bin_names::{DebugOutput, SectionDisposition, section_disposition_in};
use bald_section_hints::{Hinted, NAMES, hint};

fn header(sh_type: u32, sh_flags: u64) -> Shdr {
    Shdr { sh_type, sh_flags, ..bytemuck::Zeroable::zeroed() }
}

#[test]
fn stable_codes_roundtrip_all_output_names_and_match_debug_placement() {
    // The low byte is a stable one-based output-name code, independent of flags.
    let names: &[&[u8]] = &[
        b".text",
        b".rodata",
        b".data",
        b".bss",
        b".data.rel.ro",
        b".tdata",
        b".tbss",
        b".gcc_except_table",
        b".ltext",
        b".lrodata",
        b".ldata",
        b".lbss",
        b".bss.rel.ro",
        b".debug_info",
        b".debug_abbrev",
        b".debug_line",
        b".debug_ranges",
        b".debug_aranges",
        b".debug_addr",
        b".debug_rnglists",
        b".debug_loclists",
        b".debug_loc",
        b".debug_frame",
        b".debug_str_offsets",
        b".debug_types",
        b".debug_macro",
        b".debug_names",
        b".debug_gnu_pubnames",
        b".debug_gnu_pubtypes",
        b".debug_pubnames",
        b".debug_pubtypes",
        b".debug_cu_index",
        b".debug_tu_index",
    ];
    assert_eq!(NAMES, names);
    for (index, &name) in names.iter().enumerate() {
        for sh_type in [SHT_PROGBITS, SHT_NOBITS] {
            for flags in [0, SHF_ALLOC, SHF_TLS, SHF_ALLOC | SHF_TLS] {
                let shdr = header(sh_type, flags);
                let code = hint(&shdr, name, EM_X86_64, "input.o", false);
                let expected = (index as u32 + 1)
                    | if flags & SHF_ALLOC != 0 { 1 << 31 } else { 0 }
                    | if flags & SHF_TLS != 0 { 1 << 30 } else { 0 };
                assert_eq!(code, expected, "{name:?}, {sh_type}, {flags}");
                let decoded = Hinted::of(code).unwrap();
                assert_eq!(decoded.output, name);
                assert_eq!(decoded.alloc, flags & SHF_ALLOC != 0);
                assert_eq!(decoded.tls, flags & SHF_TLS);
                for debug in [
                    DebugOutput::Keep,
                    DebugOutput::OmitGnuPubnames,
                    DebugOutput::StripNonGdb,
                    DebugOutput::Strip,
                    DebugOutput::StripLld,
                ] {
                    assert_eq!(
                        decoded.placed(debug),
                        matches!(
                            section_disposition_in(&shdr, name, debug, Sections::Absent),
                            SectionDisposition::Placed
                        ),
                        "{name:?}, {sh_type}, {flags}, {debug:?}",
                    );
                }
            }
        }
    }
    assert!(Hinted::of(0).is_none());
    assert!(Hinted::of(34).is_none());
}

#[test]
fn prefixes_follow_output_naming_and_keep_text_policy() {
    let allocated = header(SHT_PROGBITS, SHF_ALLOC);
    for (name, keep, code, output) in [
        (b".text.function".as_slice(), false, 1, b".text".as_slice()),
        (b".text.hot.function", false, 1, b".text"),
        (b".text.function", true, 1, b".text"),
        (b".ltext.hot.function", false, 9, b".ltext"),
        (b".data.rel.ro.local", false, 5, b".data.rel.ro"),
        (b".bss.rel.ro.local", false, 13, b".bss.rel.ro"),
    ] {
        let encoded = hint(&allocated, name, EM_X86_64, "input.o", keep);
        assert_eq!(encoded, (1 << 31) | code, "{name:?}");
        assert_eq!(Hinted::of(encoded).unwrap().output, output);
        // Non-allocated inputs keep their own names instead of taking these aliases.
        assert_eq!(hint(&header(SHT_PROGBITS, 0), name, EM_X86_64, "input.o", keep), 0);
    }
    for name in [b".text.hot.function".as_slice(), b".ltext.hot.function"] {
        assert_eq!(hint(&allocated, name, EM_X86_64, "input.o", true), 0);
    }
}

#[test]
fn unusual_sections_and_unknown_byte_names_require_full_classification() {
    let allocated = header(SHT_PROGBITS, SHF_ALLOC);
    for name in [
        b"".as_slice(),
        b".textual",
        b".debug_info.extra",
        b".debug_info\0",
        b".DEBUG_INFO",
        b".text\xff",
        b".zdebug_info",
        b".sdata",
        b".gnu.linkonce.t.function",
        b".eh_frame",
        b".eh_frame.function",
        b".init_array",
    ] {
        assert_eq!(hint(&allocated, name, EM_X86_64, "input.o", false), 0, "{name:?}");
    }
    for &name in NAMES {
        assert_eq!(hint(&allocated, name, EM_ARM, "input.o", false), 0);
        assert_eq!(hint(&header(SHT_NOTE, SHF_ALLOC), name, EM_X86_64, "input.o", false), 0);
        for excluded in [SHF_MERGE, SHF_LINK_ORDER, SHF_EXCLUDE, SHF_COMPRESSED] {
            assert_eq!(hint(&header(SHT_PROGBITS, SHF_ALLOC | excluded), name, EM_X86_64, "input.o", false), 0);
        }
    }
}
