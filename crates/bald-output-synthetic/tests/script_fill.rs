use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::{Arch, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::ScriptWrite;
use bald_output_synthetic::{VeneerLayout, write_auxiliary, write_auxiliary_remapped};

fn section(nobits: bool) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: b".out".as_slice().into(),
        flags: 0,
        sh_type: if nobits { SHT_NOBITS } else { SHT_PROGBITS },
        align: 1,
        size: 0,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(5),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_command: None,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}
fn oracle(out: &mut [u8], sections: &[OutputSection], writes: &[ScriptWrite]) {
    for write in writes {
        let section = &sections[write.out_sec.index()];
        if section.is_nobits() || write.pattern.is_empty() {
            continue;
        }
        let start = (section.offset + write.offset).get() as usize;
        let end = start + write.len as usize;
        if end > out.len() {
            continue;
        }
        for (i, byte) in out[start..end].iter_mut().enumerate() {
            *byte = write.pattern[i % write.pattern.len()];
        }
    }
}
#[test]
fn repeated_patterns_match_modulo_across_copy_boundaries() {
    let widths: Vec<_> = (0..=65).chain([127, 128, 129, 255, 256, 257]).collect();
    let lengths: Vec<_> = (0..=129).chain([255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4097]).collect();
    for arch in [Arch::X86_64, Arch::X86, Arch::Ppc32, Arch::Ppc64Be] {
        for &width in &widths {
            for &length in &lengths {
                let writes = [ScriptWrite {
                    out_sec: OutputSectionId::from_u32(0),
                    offset: 3,
                    len: length as u64,
                    pattern: (0..width).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect(),
                }];
                let sections = [section(false)];
                let mut actual = vec![0xa5; length + 15];
                let mut expected = actual.clone();
                oracle(&mut expected, &sections, &writes);
                write_auxiliary(&mut actual, arch, &sections, &[], &writes).unwrap();
                assert_eq!(actual, expected, "{arch:?}, width={width}, length={length}");
            }
        }
    }
}
#[test]
fn overlapping_skipped_and_truncated_writes_keep_exact_byte_order() {
    let sections = [section(false), section(true)];
    let make = |section, offset, len, pattern: &[u8]| ScriptWrite {
        out_sec: OutputSectionId::from_u32(section),
        offset,
        len,
        pattern: pattern.to_vec(),
    };
    let writes = [
        make(0, 3, 11, &[0xde, 0xad, 0xbe]),
        make(0, 5, 2, &[1, 2, 3, 4]),
        make(0, 6, 0, &[0xff]),
        make(0, 0, 40, &[]),
        make(1, 0, 20, &[0]),
        make(0, 20, 100, &[0]),
        make(0, 100, 0, &[0]),
    ];
    let mut actual = vec![0xa5; 32];
    let mut expected = actual.clone();
    oracle(&mut expected, &sections, &writes);
    write_auxiliary(&mut actual, Arch::X86_64, &sections, &[], &writes).unwrap();
    assert_eq!(actual, expected);
    assert_eq!(&actual[8..19], &[0xde, 0xad, 1, 2, 0xad, 0xbe, 0xde, 0xad, 0xbe, 0xde, 0xad]);
    assert!(actual[..8].iter().chain(&actual[19..]).all(|&b| b == 0xa5));
}

#[test]
fn script_patterns_skip_exact_stub_extents_without_restarting_the_phase() {
    use bald_aarch64_errata_types::{Patch, PatchKind};
    use bald_elf_arm::branch::ThunkStyle;
    use bald_layout_records::Veneer;
    let mut code = section(false);
    code.addr = 0x1000;
    code.size = 144;
    code.flags = bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_EXECINSTR;
    let sections = [code];
    for (arch, style, target) in [
        (Arch::Aarch64, ThunkStyle::Interworking, 0x2000),
        (Arch::Aarch64Be, ThunkStyle::Interworking, 0x2_0000_0000),
        (Arch::Arm, ThunkStyle::PreV7, 0x2001),
        (Arch::ArmBe, ThunkStyle::Interworking, 0x2001),
        (Arch::Ppc32, ThunkStyle::Interworking, 0x2000),
        (Arch::Ppc64, ThunkStyle::Interworking, 0x2000),
        (Arch::Ppc64Be, ThunkStyle::Interworking, 0x2001),
        (Arch::Ppc64V1, ThunkStyle::Interworking, 0x2000),
    ] {
        // Deliberately unordered, with overlapping veneer reservations and
        // a separate patch: both the union and the intervening gap matter.
        let veneers = [Veneer::new(0x1044, target), Veneer::new(0x1010, target), Veneer::new(0x1040, target)];
        let patches = [Patch { site: 0x1000, stub: 0x1070, adr: false, kind: PatchKind::V4bx, section: 0 }];
        let layout = VeneerLayout {
            aarch64_absolute: false,
            pic: false,
            ppc64_toc: 0x8000,
            ppc64_save_restore: None,
            ppc64_power10_stubs: true,
            outsecs: &sections,
            veneers: &veneers,
            patches: &patches,
            arch,
            arm_thunks: style,
        };
        for width in [1, 3, 4, 7, 33] {
            for (offset, len) in [(0, 144), (17, 100), (32, 5), (56, 40), (113, 15)] {
                let writes = [ScriptWrite {
                    out_sec: OutputSectionId::from_u32(0),
                    offset,
                    len,
                    pattern: (0..width).map(|i| i * 7 + 1).collect(),
                }];
                let original: Vec<_> = (0..160).map(|i| i as u8 ^ 0xa5).collect();
                let mut actual = original.clone();
                let mut expected = original.clone();
                oracle(&mut expected, &sections, &writes);
                let ranges = veneers
                    .iter()
                    .map(|veneer| (veneer.address, layout.veneer_len(veneer)))
                    .chain(patches.iter().map(|patch| (patch.stub, layout.patch_len(patch))));
                for (address, length) in ranges {
                    let start = (sections[0].offset + (address - sections[0].addr)).get() as usize;
                    let end = start + length as usize;
                    expected[start..end].copy_from_slice(&original[start..end]);
                }
                write_auxiliary_remapped(&mut actual, arch, &sections, &[], &writes, None, Some(layout)).unwrap();
                assert_eq!(actual, expected, "{arch:?} width={width} offset={offset} len={len}");
            }
        }
    }
}
