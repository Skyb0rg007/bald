mod support {
    pub mod parsed;
}

use support::parsed::parsed;

#[test]
fn gnu_strtoul_options_share_radix_sign_and_end_rules() {
    for (value, expected) in [("010", 8), ("0x10", 16), ("8junk", 8), (" 4", 4), ("+3", 3), ("garbage", 0)] {
        for flags in [vec!["--spare-dynamic-tags", value, "a.o"], vec![]] {
            let joined = format!("--spare-dynamic-tags={value}");
            let flags = if flags.is_empty() { vec![joined.as_str(), "a.o"] } else { flags };
            assert_eq!(parsed("ld.bfd", &flags).unwrap().elf.linking.spare_dynamic_tags, Some(expected));
        }
    }
    for value in ["0220", "+0x90", " 0x90"] {
        let flag = format!("call-nop=prefix-{value}");
        assert_eq!(parsed("ld.bfd", &["-z", &flag, "a.o"]).unwrap().elf.linking.z_flags.call_nop.byte, 0x90);
    }
    assert!(parsed("ld.bfd", &["-z", "call-nop=prefix-144junk", "a.o"]).is_err());
    for value in ["+0x2000", " 0x2000"] {
        let flag = format!("max-page-size={value}");
        assert_eq!(parsed("ld.bfd", &["-z", &flag, "a.o"]).unwrap().elf.layout.max_page_size, Some(8192));
    }
    assert!(parsed("ld.bfd", &["-z", "stack-size=0x8000000000000000", "a.o"]).is_err());
    assert!(parsed("ld.lld", &["-z", "stack-size=0x8000000000000000", "a.o"]).is_ok());
}

#[test]
fn llvm_unsigned_and_signed_domains_remain_distinct() {
    for flag in ["max-page-size=0b10000000000000", "stack-size=0b100", "dead-reloc-in-nonalloc=*=0b11"] {
        assert!(parsed("ld.lld", &["-z", flag, "a.o"]).is_ok(), "{flag}");
    }
    assert_eq!(
        parsed("ld.lld", &["--image-base=0b1000000000000000000000", "a.o"]).unwrap().common.image_base,
        Some(0x200000)
    );
    for flag in ["--error-limit=0x5", "--error-limit=+5", "--threads=+2"] {
        assert!(parsed("ld.lld", &[flag, "a.o"]).is_err(), "{flag}");
    }
    assert!(parsed("ld.lld", &["--error-limit=-5", "a.o"]).is_ok());
    assert_eq!(parsed("ld.lld", &["--threads", "2", "a.o"]).unwrap().common.threads, Some(2));
    assert!(parsed("ld.lld", &["--threads=0x2", "a.o"]).is_err());
    assert!(parsed("ld.lld", &["--threads=0x2", "--thinlto-jobs=1", "a.o"]).is_ok());
    assert!(parsed("ld.lld", &["-O", "+2", "a.o"]).is_err());
    assert!(parsed("ld.bfd", &["-Ofoo", "a.o"]).is_ok());
    assert!(parsed("ld.bfd", &["-O", "0x1", "a.o"]).is_ok());
}

#[test]
fn llvm_shuffle_arity_and_lto_levels_follow_llvm() {
    for value in ["*=0b1", "*=-2"] {
        assert!(parsed("ld.lld", &["--shuffle-sections", value, "a.o"]).is_ok());
    }
    for value in ["a=b=1", "*=+1", "=1", "*"] {
        assert!(parsed("ld.lld", &["--shuffle-sections", value, "a.o"]).is_err(), "{value}");
    }
    assert!(parsed("ld.lld", &["--lto-O02", "a.o"]).is_ok());
    assert!(parsed("ld.lld", &["--lto-O=2", "a.o"]).is_err());
    assert!(parsed("ld.lld", &["--call-graph-profile-sort", "a.o"]).is_err());
    let args = parsed("ld.lld", &["--print-gc-sections=discarded.txt", "a.o"]).unwrap();
    assert_eq!(args.elf.linking.print_gc_sections_file.as_deref(), Some(std::path::Path::new("discarded.txt")));
}

#[test]
fn pe_numbers_share_parse_numbers_and_resource_id_grammar() {
    let args = parsed(
        "lld-link",
        &[
            "/align:0x2000,invalid",
            "/filealign:0x400,7",
            "/stack:0x100000,",
            "/heap:0x200000,",
            "/manifest:embed,id=010",
            "a.obj",
        ],
    )
    .unwrap();
    assert_eq!((args.pe.section_alignment, args.pe.file_alignment), (8192, 1024));
    assert_eq!(args.pe.stack_reserve, 0x100000);
    assert_eq!(args.pe.heap_reserve, 0x200000);
    assert_eq!(args.pe.manifest_id, Some(8));
    assert_eq!(parsed("lld-link", &["/manifest:embed,id=0x2", "a.obj"]).unwrap().pe.manifest_id, Some(2));
    assert_eq!(parsed("lld-link", &["/threads:0x2", "a.obj"]).unwrap().common.threads, Some(2));
    assert!(parsed("lld-link", &["/errorlimit:-5", "a.obj"]).is_ok());
    for flag in ["/errorlimit:+5", "/errorlimit:0x5", "/stack:0O20000", "/functionpadmin:0O4"] {
        assert!(parsed("lld-link", &[flag, "a.obj"]).is_err(), "{flag}");
    }
}

#[test]
fn frontend_value_domains_are_checked_before_linking() {
    for program in ["ld.bfd", "ld.lld"] {
        assert!(parsed(program, &["--demangle=gnu", "a.o"]).is_err());
        assert!(parsed(program, &["--demangle=gnu-v3", "a.o"]).is_ok());
    }
    for flag in ["--oformat=ihex", "--oformat=srec", "--orphan-handling=discard", "--compress-debug-sections=zlib-gabi"]
    {
        assert!(parsed("ld.lld", &[flag, "a.o"]).is_err(), "{flag}");
        assert!(parsed("ld.bfd", &[flag, "a.o"]).is_ok(), "{flag}");
    }
    assert!(parsed("ld.lld", &["-b", "elf64-x86-64", "a.o"]).is_err());
    assert!(parsed("ld.lld", &["-b", "elf", "a.o"]).is_ok());
    assert!(parsed("ld.bfd", &["--defsym=x=$10", "a.o"]).is_ok());
}
