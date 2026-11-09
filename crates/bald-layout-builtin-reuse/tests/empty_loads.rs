use bald_address_domains::{FileOffset, Lma};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::Magic;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_builtin_segments::{BuiltinLayout, headers_apart, layout_reusing};
use bald_layout_control::LayoutControl;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Segment, ehdr_size, phdr_size};
use bald_layout_segments::{build_load_segments, mapped_load_count, omit_empty_loads};

fn section(name: &[u8], flags: u64, kind: u32, size: u64) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags: SHF_ALLOC | flags,
        sh_type: kind,
        size,
        align: 16,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        script_command: None,
        entsize: 0,
        mbind_node: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}
fn place(
    sections: &mut [OutputSection],
    arch: Arch,
    page: u64,
    magic: Magic,
    relro: bool,
    starts: &[(String, u64)],
) -> (Vec<Segment>, u64, u64) {
    let policy = LayoutControl::default();
    let order: Vec<_> = (0..sections.len()).map(OutputSectionId::from_usize_unchecked).collect();
    let (mut segments, _) = build_load_segments(
        &Diagnostics::default(),
        sections,
        &order,
        (magic, arch, false),
        true,
        page,
        starts,
        (false, false, false),
        (false, None, true, 0x400000),
    );
    let fixed = 1 + u64::from(sections.iter().any(|s| s.flags & SHF_TLS != 0));
    let header_size =
        ehdr_size(arch) + (mapped_load_count(&segments, sections, &order, true) as u64 + fixed) * phdr_size(arch);
    let apart = magic == Magic::Normal
        && policy.headers_off_code(arch)
        && headers_apart(&segments, sections, &order, (starts, &policy, true, true), 0x400000, (page, header_size));
    let phnum = mapped_load_count(&segments, sections, &order, magic == Magic::Normal && !apart) as u64
        + fixed
        + u64::from(apart);
    let headers = ehdr_size(arch) + phnum * phdr_size(arch);
    let (mut base, mut address, mut file) = (0x400000, 0x400000 + headers, headers);
    layout_reusing(
        BuiltinLayout {
            outsecs: sections,
            order: &order,
            segments: &mut segments,
            section_start: starts,
            control: &policy,
            arch,
            magic,
            now: false,
            got_plt_header: arch.got_plt_reserved() * arch.word_size(),
            script_addresses: None,
            scriptless: true,
            base: &mut base,
            page,
            bss_word: arch.word_size(),
            relro_enabled: relro,
            headerless: false,
            separate: policy.builtin_separate_code(arch, false),
            headers_apart: apart,
            ld_relro: false,
            gnu_insert: None,
            vaddr: &mut address,
            off: &mut file,
            relro_start: &mut None,
            relro_end: &mut 0,
        },
        None,
    )
    .unwrap();
    let anchors: Vec<_> = sections.iter().map(|s| (s.addr, s.lma, s.offset)).collect();
    omit_empty_loads(&mut segments, sections, &order, &mut file, headers);
    assert_eq!(anchors, sections.iter().map(|s| (s.addr, s.lma, s.offset)).collect::<Vec<_>>());
    assert!(segments.iter().all(|s| s.memsz != 0));
    assert_eq!(phnum, segments.len() as u64 + fixed);
    (segments, file, headers)
}
#[test]
fn nmagic_bss_keeps_its_page_and_memory_span_without_file_backing_the_gap() {
    for arch in [Arch::X86_64, Arch::X86, Arch::Aarch64, Arch::Arm, Arch::Ppc64, Arch::Riscv64, Arch::S390x] {
        for page in [4096, 65536] {
            for relro in [false, true] {
                let mut sections = [
                    section(b".text", SHF_EXECINSTR, SHT_PROGBITS, 16),
                    section(b".bss", SHF_WRITE, SHT_NOBITS, 0x4000),
                ];
                let (segments, _, _) =
                    place(&mut sections, arch, page, Magic::NMagic, relro, &[(".text".into(), 0x100000)]);
                assert_eq!(segments.len(), 1);
                assert_eq!(sections[0].addr, 0x100000);
                assert_eq!(sections[1].addr, 0x100010 + page);
                assert_eq!((segments[0].filesz, segments[0].memsz), (16, page + 16 + 0x4000));
            }
        }
    }
}
#[test]
fn initialized_data_and_relro_keep_their_file_bytes_before_bss() {
    for relro in [false, true] {
        let mut sections = [
            section(b".text", SHF_EXECINSTR, SHT_PROGBITS, 16),
            section(b".data.rel.ro", SHF_WRITE, SHT_PROGBITS, 16),
            section(b".bss", SHF_WRITE, SHT_NOBITS, 0x4000),
        ];
        let (segments, file, _) = place(&mut sections, Arch::X86_64, 4096, Magic::NMagic, relro, &[]);
        assert_eq!(segments.len(), 1);
        let data_end = sections[1].offset.get() + sections[1].size;
        assert_eq!(file, data_end);
        assert_eq!(segments[0].offset + segments[0].filesz, data_end);
        assert!(sections[2].addr >= sections[1].addr + sections[1].size);
        assert!(segments[0].memsz > segments[0].filesz);
    }
}
#[test]
fn empty_writable_groups_and_tls_nobits_keep_cursors_but_own_no_load() {
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Arm, Arch::X86, Arch::Ppc64, Arch::Riscv64, Arch::S390x] {
        for tbss in [false, true] {
            let mut sections = [
                section(b".text", SHF_EXECINSTR, SHT_PROGBITS, 16),
                section(b".rodata", 0, SHT_PROGBITS, 8),
                section(b".data", SHF_WRITE, SHT_PROGBITS, 0),
                section(
                    if tbss { b".tbss" } else { b".bss" },
                    SHF_WRITE | if tbss { SHF_TLS } else { 0 },
                    SHT_NOBITS,
                    if tbss { 32 } else { 0 },
                ),
            ];
            let (segments, file, _) = place(&mut sections, arch, 4096, Magic::Normal, false, &[]);
            assert!(segments.iter().all(|s| s.flags & 2 == 0));
            assert!(sections[2].addr != 0 && sections[3].addr != 0);
            assert_eq!(file, sections[1].offset.get() + sections[1].size);
        }
    }
}
#[test]
fn nmagic_tbss_does_not_enlarge_ordinary_memory_and_later_data_overlays_it() {
    for with_data in [false, true] {
        let mut sections = vec![
            section(b".text", SHF_EXECINSTR, SHT_PROGBITS, 16),
            section(b".tbss", SHF_WRITE | SHF_TLS, SHT_NOBITS, 32),
        ];
        if with_data {
            sections.push(section(b".data", SHF_WRITE, SHT_PROGBITS, 16));
        }
        let (segments, _, _) = place(&mut sections, Arch::X86_64, 4096, Magic::NMagic, true, &[]);
        if with_data {
            assert_eq!(sections[1].addr, sections[2].addr);
        } else {
            assert_eq!(segments[0].offset + segments[0].filesz, sections[0].offset.get() + sections[0].size);
            assert_eq!(segments[0].vaddr + segments[0].memsz, sections[0].addr + sections[0].size);
        }
    }
}
#[test]
fn riscv_readonly_small_data_between_empty_writable_groups_keeps_its_mapping() {
    for page in [4096, 65536] {
        let mut sections = [
            section(b".text", SHF_EXECINSTR, SHT_PROGBITS, 16),
            section(b".data", SHF_WRITE, SHT_PROGBITS, 0),
            section(b".sdata", 0, SHT_PROGBITS, 8),
            section(b".bss", SHF_WRITE, SHT_NOBITS, 0),
        ];
        let (segments, file, _) = place(&mut sections, Arch::Riscv64, page, Magic::Normal, false, &[]);
        assert!(segments.iter().all(|segment| segment.flags & 2 == 0));
        assert!(segments.iter().any(|segment| {
            segment.vaddr <= sections[2].addr && sections[2].addr + sections[2].size <= segment.vaddr + segment.memsz
        }));
        assert!(sections[1].addr != 0 && sections[3].addr != 0);
        assert_eq!(file, sections[2].offset.get() + sections[2].size);
    }
}
