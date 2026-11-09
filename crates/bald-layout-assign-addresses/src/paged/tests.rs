use super::Headers;
use bald_address_domains::{FileOffset, Lma};
use bald_args_elf::Magic;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_builtin_segments::BuiltinLayout;
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{ehdr_size, phdr_size};
fn section(name: &[u8], size: u64, code: bool) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags: SHF_ALLOC | if code { SHF_EXECINSTR } else { 0 },
        size,
        addr: 0,
        sh_type: SHT_PROGBITS,
        align: 4,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        script_command: None,
        entsize: 0,
        rank: 0,
        script_name_primary: true,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}
#[test]
fn empty_header_carrier_converges_after_low_orphan_takes_headers() {
    for arch in [Arch::X86, Arch::X86_64] {
        for text_size in [0, 4] {
            for first in [0x10000, 0x10003, 0x10000000] {
                for separate in [SeparateCode::Loadable, SeparateCode::Code, SeparateCode::Off] {
                    let mut outputs = vec![
                        section(b".text", text_size, true),
                        section(b".f0", 4, true),
                        section(b".f1", 4, true),
                        section(b".f2", 4, true),
                        section(b".eh_frame", 64, false),
                        section(b".bss", 3, false),
                    ];
                    let bss = outputs.last_mut().unwrap();
                    bss.sh_type = SHT_NOBITS;
                    bss.flags |= SHF_WRITE;
                    bss.align = 1;
                    let order: Vec<_> = (0..outputs.len()).map(OutputSectionId::from_usize_unchecked).collect();
                    let starts: Vec<_> = (0..3).map(|i| (format!(".f{i}"), first + i * 0x10000)).collect();
                    let control = LayoutControl { separate_code: Some(separate), ..Default::default() };
                    let (mut segments, _) = bald_layout_segments::build_load_segments(
                        &Default::default(),
                        &outputs,
                        &order,
                        (Magic::Normal, arch, false),
                        true,
                        4096,
                        &starts,
                        (false, false, false),
                        (false, None, true, arch.default_image_base()),
                    );
                    let initial_base = if arch == Arch::X86 { 0x8048000 } else { 0x400000 };
                    let bytes = ehdr_size(arch) + (segments.len() as u64 + 2) * phdr_size(arch);
                    let apart = bald_layout_builtin_segments::headers_apart(
                        &segments,
                        &outputs,
                        &order,
                        (&starts, &control, true, true),
                        initial_base,
                        (4096, bytes),
                    ) && control.headers_off_code(arch);
                    let loads = bald_layout_segments::mapped_load_count(&segments, &outputs, &order, !apart);
                    let initial_count = loads as u64 + 2 + u64::from(apart);
                    let mut headers = ehdr_size(arch) + initial_count * phdr_size(arch);
                    let recount = (!apart).then(|| Headers::new(&segments, &outputs, &order, arch, headers)).flatten();
                    let mut count = initial_count;
                    let mut converged = false;
                    for _ in 0..3 {
                        let mut base = initial_base;
                        let mut vaddr = base + headers;
                        let mut off = headers;
                        bald_layout_builtin_segments::layout_reusing(
                            BuiltinLayout {
                                outsecs: &mut outputs,
                                order: &order,
                                segments: &mut segments,
                                section_start: &starts,
                                control: &control,
                                arch,
                                magic: Magic::Normal,
                                now: false,
                                got_plt_header: 0,
                                script_addresses: None,
                                scriptless: true,
                                gnu_insert: None,
                                base: &mut base,
                                page: 4096,
                                bss_word: arch.word_size(),
                                relro_enabled: false,
                                headerless: false,
                                separate,
                                headers_apart: apart,
                                ld_relro: false,
                                vaddr: &mut vaddr,
                                off: &mut off,
                                relro_start: &mut None,
                                relro_end: &mut 0,
                            },
                            None,
                        )
                        .unwrap();
                        bald_layout_segments::omit_empty_loads(&mut segments, &outputs, &order, &mut off, headers);
                        let (settled_count, settled_headers) =
                            recount.as_ref().map_or((count, headers), |r| r.settled(segments.len()));
                        count = settled_count;
                        if headers == settled_headers {
                            converged = true;
                            break;
                        }
                        headers = settled_headers;
                        segments = recount.as_ref().unwrap().restart(&mut outputs);
                    }
                    assert!(converged);
                    assert_eq!(count, segments.len() as u64 + 2);
                    assert_eq!(headers, ehdr_size(arch) + count * phdr_size(arch));
                    assert!(segments.iter().any(|s| s.offset == 0 && s.filesz >= headers));
                    assert_eq!(
                        outputs[1..4].iter().map(|s| s.addr).collect::<Vec<_>>(),
                        (0..3).map(|i| first + i * 0x10000).collect::<Vec<_>>()
                    );
                    assert_eq!(count, initial_count - u64::from(text_size == 0 && first < initial_base && !apart));
                }
            }
        }
    }
}
