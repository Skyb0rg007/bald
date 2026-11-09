use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS};
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::InputSectionId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::{EhFrames, Frag, FragKind};
use bald_layout_types::PltSections;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_plt_unwind_types::Hints;

const CIE: [u8; 24] = [20, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0];

fn object(cie: &[u8]) -> Vec<u8> {
    let names = b"\0.eh_frame\0.shstrtab\0";
    let mut bytes = vec![0; 256];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&2u16.to_le_bytes());
    for (index, name, kind, offset, size) in [(1, 1u32, 1u32, 256, cie.len()), (2, 11, 3, 256 + cie.len(), names.len())]
    {
        let at = 64 + index * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
    }
    bytes.extend_from_slice(cie);
    bytes.extend_from_slice(names);
    bytes
}

fn section(name: &[u8], addr: u64, size: u64) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags: SHF_ALLOC | SHF_EXECINSTR,
        sh_type: SHT_PROGBITS,
        script_command: None,
        align: 16,
        size,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(0),
        rank: 0,
        mbind_node: 0,
        inputs: HostedInputs::NONE,
        script_name_primary: true,
        backend_metadata: BackendMetadata::NONE,
        script_input_policy: ScriptInputPolicy::NONE,
    }
}
fn plt() -> PltSections {
    PltSections {
        lazy: None,
        code: OutputSectionId::from_u32(0),
        got: OutputSectionId::from_u32(0),
        relocations: OutputSectionId::from_u32(0),
        header_size: 16,
        entry_size: 16,
        ibt: false,
        header_ibt: false,
        pac: false,
        retpoline: false,
        thumb: false,
        tlsdesc: false,
    }
}
fn frames() -> EhFrames {
    EhFrames {
        input: bald_eh_frame_policy::Input::Gnu,
        size: 52,
        fde_count: 1,
        frags: std::sync::Arc::new(vec![Frag {
            section: InputSectionId::from_usize_unchecked(0, 1),
            in_off: 0,
            len: 24,
            out_off: 0,
            kind: FragKind::Cie { relative_at: 0 },
        }]),
        ..Default::default()
    }
}

#[test]
fn compact_near_reuses_the_actual_standard_cie_and_baseline_program() {
    let bytes = object(&CIE);
    let storage = LinkStorage::new();
    let file = parse_object(&storage, "near.o", &bytes).unwrap();
    let sections = [section(b".plt", 0x1000, 32)];
    let mut eh = frames();
    bald_plt_unwind::attach(&mut eh, plt(), &sections, (Arch::X86_64, &[file], Hints::NONE)).unwrap();
    let plan = eh.generated.as_ref().unwrap();
    assert_eq!((eh.size, plan.offset, plan.fde_offset(), plan.len), (88, 48, 48, 36));
    assert_eq!(
        &plan.bytes[17..36],
        &[0x0e, 16, 0x46, 0x0e, 24, 0x4a, 0x0f, 11, 0x77, 8, 0x80, 0, 0x3f, 0x1a, 0x3b, 0x2a, 0x33, 0x24, 0x22]
    );
    assert_eq!(plan.hints(0x2000, 0x1000), Hints::NONE);
    let output = section(b".eh_frame", 0x2000, eh.size);
    let mut image = vec![0; eh.size as usize];
    let mut rows = Vec::new();
    bald_plt_unwind::write(&mut image, &eh, &output, &sections, &mut rows).unwrap();
    assert_eq!(rows, [(0x1000, 0x2030)]);
    assert_eq!(u32::from_le_bytes(image[52..56].try_into().unwrap()), 52);
    assert_eq!(i32::from_le_bytes(image[56..60].try_into().unwrap()) as i64, -0x1038);
}

#[test]
fn far_or_large_ranges_promote_once_without_reusing_a_narrow_cie() {
    let bytes = object(&CIE);
    let storage = LinkStorage::new();
    let file = parse_object(&storage, "far.o", &bytes).unwrap();
    for (pc, span, eh_addr) in [(0x1000, 32, 0x9000_0000), (0x1000, 0x8000_0000, 0x2000)] {
        let sections = [section(b".plt", pc, span)];
        let mut eh = frames();
        bald_plt_unwind::attach(&mut eh, plt(), &sections, (Arch::X86_64, &[file], Hints::NONE)).unwrap();
        let hints = eh.generated.as_ref().unwrap().hints(eh_addr, pc);
        assert!(hints.wide);
        let mut wide = frames();
        bald_plt_unwind::attach(&mut wide, plt(), &sections, (Arch::X86_64, &[file], hints)).unwrap();
        let plan = wide.generated.as_ref().unwrap();
        assert!(plan.wide);
        assert_eq!(plan.fde, 24);
        assert_eq!(plan.bytes[16], 0x1c);
        assert!(plan.hints(0x2000, 0x1000).wide);
        let output = section(b".eh_frame", eh_addr, wide.size);
        let mut image = vec![0; wide.size as usize];
        let mut rows = Vec::new();
        bald_plt_unwind::write(&mut image, &wide, &output, &sections, &mut rows).unwrap();
        let at = (plan.offset as usize) + plan.pc_offset();
        assert_eq!(u64::from_le_bytes(image[at..at + 8].try_into().unwrap()), pc.wrapping_sub(eh_addr + at as u64));
        assert_eq!(u64::from_le_bytes(image[at + 8..at + 16].try_into().unwrap()), span);
    }
}

#[test]
fn biased_plt_keeps_the_correct_expression_even_if_later_layout_aligns_it() {
    let bytes = object(&CIE);
    let storage = LinkStorage::new();
    let file = parse_object(&storage, "bias.o", &bytes).unwrap();
    let sections = [section(b".plt", 0x1001, 32)];
    let mut eh = frames();
    bald_plt_unwind::attach(&mut eh, plt(), &sections, (Arch::X86_64, &[file], Hints::NONE)).unwrap();
    let hints = eh.generated.as_ref().unwrap().hints(0x2000, 0x1001);
    assert!(hints.bias);
    assert!(!hints.wide);
    let mut biased = frames();
    bald_plt_unwind::attach(&mut biased, plt(), &sections, (Arch::X86_64, &[file], hints)).unwrap();
    let plan = biased.generated.as_ref().unwrap();
    assert_eq!(biased.size, 92);
    assert!(plan.hints(0x2000, 0x1000).bias);
    let output = section(b".eh_frame", 0x2000, biased.size);
    let mut image = vec![0; biased.size as usize];
    let mut rows = Vec::new();
    bald_plt_unwind::write(&mut image, &biased, &output, &sections, &mut rows).unwrap();
    assert_eq!(image[plan.offset as usize + usize::from(plan.bias.unwrap().index)], 0x3f);
}

#[test]
fn split_ibt_covers_both_bound_and_lazy_streams() {
    let sections = [section(b".plt.sec", 0x1000, 32), section(b".plt", 0x1100, 48)];
    let mut eh = EhFrames { input: bald_eh_frame_policy::Input::Gnu, size: 4, ..Default::default() };
    let split = PltSections { lazy: Some(OutputSectionId::from_u32(1)), header_size: 0, ibt: true, ..plt() };
    bald_plt_unwind::attach(&mut eh, split, &sections, (Arch::X86_64, &[], Hints::NONE)).unwrap();
    assert_eq!(eh.fde_count, 2);
    let bound = eh.generated.as_ref().unwrap();
    let lazy = bound.next.as_ref().unwrap();
    assert_eq!((bound.section.index(), bound.span), (0, 32));
    assert_eq!((lazy.section.index(), lazy.span), (1, 48));
    assert!(lazy.next.is_none());
    // Bound stubs use the CIE's unchanged stack; the resolver program tracks its push.
    assert!(bound.bytes[bound.pc_offset() + 9..usize::from(bound.len)].iter().all(|b| *b == 0));
    assert_eq!(lazy.mask, 15);
    let frame = section(b".eh_frame", 0x2000, eh.size);
    let mut image = vec![0; eh.size as usize];
    let mut rows = Vec::new();
    bald_plt_unwind::write(&mut image, &eh, &frame, &sections, &mut rows).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.iter().map(|row| row.0).collect::<Vec<_>>(), [0x1000, 0x1100]);
}

#[test]
fn ppc64_glink_tracks_the_saved_link_register_in_both_byte_orders() {
    for arch in [Arch::Ppc64, Arch::Ppc64Be] {
        let sections = [section(b".glink", 0x1000, 128)];
        let mut eh = EhFrames { input: bald_eh_frame_policy::Input::Gnu, size: 4, ..Default::default() };
        let glink = PltSections { header_size: 64, ..plt() };
        bald_plt_unwind::attach(&mut eh, glink, &sections, (arch, &[], Hints::NONE)).unwrap();
        let plan = eh.generated.as_ref().unwrap();
        assert_eq!((eh.fde_count, plan.span), (1, 64));
        assert_eq!(plan.bytes[14], 65); // PPC64 LR is DWARF register 65.
        assert_eq!(&plan.bytes[17..20], &[0x0c, 1, 0]); // CFA remains r1.
        let program = plan.pc_offset() + 9;
        assert_eq!(&plan.bytes[program..program + 7], &[0x43, 0x09, 65, 0, 0x43, 0x06, 65]);
        let frame = section(b".eh_frame", 0x2000, eh.size);
        let mut image = vec![0; eh.size as usize];
        let mut rows = Vec::new();
        bald_plt_unwind::write(&mut image, &eh, &frame, &sections, &mut rows).unwrap();
        let read = |at: usize| {
            let bytes = image[at..at + 4].try_into().unwrap();
            if arch.big_endian() { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
        };
        assert_eq!(read(0), 16);
        assert_eq!(read(28) as i32 as i64, -0x101c);
        assert_eq!(read(32), 64);
        assert_eq!(rows, [(0x1000, 0x2014)]);
    }
}

#[test]
fn ppc64_elfv1_glink_saves_lr_in_r12_at_its_own_resolver_offset() {
    let sections = [section(b".glink", 0x1000, 128)];
    let mut eh = EhFrames { input: bald_eh_frame_policy::Input::Gnu, size: 4, ..Default::default() };
    bald_plt_unwind::attach(
        &mut eh,
        PltSections { header_size: 80, ..plt() },
        &sections,
        (Arch::Ppc64V1, &[], Hints::NONE),
    )
    .unwrap();
    let plan = eh.generated.as_ref().unwrap();
    let at = plan.pc_offset() + 9;
    assert_eq!(&plan.bytes[at..at + 7], &[0x45, 0x09, 65, 12, 0x43, 0x06, 65]);
}

#[test]
fn ppc32_glink_fdes_cover_each_self_locating_stub_and_share_one_cie() {
    let sections = [section(b".glink", 0x1000, 64 + 2 * 36)];
    let mut eh = EhFrames { input: bald_eh_frame_policy::Input::Gnu, size: 4, ..Default::default() };
    bald_plt_unwind::attach(
        &mut eh,
        PltSections { header_size: 64, entry_size: 36, ..plt() },
        &sections,
        (Arch::Ppc32, &[], Hints::NONE),
    )
    .unwrap();
    assert_eq!(eh.fde_count, 3);
    let mut plan = eh.generated.as_deref();
    let mut starts = Vec::new();
    let mut cies = 0;
    while let Some(record) = plan {
        starts.push((record.code_offset, record.span));
        cies += usize::from(record.fde != 0);
        assert_eq!(record.cie, 0);
        let at = record.pc_offset() + 9;
        assert_eq!(&record.bytes[at..at + 7], &[0x41, 0x09, 65, 0, 0x43, 0x06, 65]);
        plan = record.next.as_deref();
    }
    assert_eq!(starts, [(100, 36), (64, 36), (0, 64)]);
    assert_eq!(cies, 1);
    let frame = section(b".eh_frame", 0x2000, eh.size);
    let mut image = vec![0; eh.size as usize];
    let mut rows = Vec::new();
    bald_plt_unwind::write(&mut image, &eh, &frame, &sections, &mut rows).unwrap();
    assert_eq!(rows.iter().map(|row| row.0).collect::<Vec<_>>(), [0x1064, 0x1040, 0x1000]);
}

#[test]
fn ppc64_local_notoc_cfi_saves_lr_at_four_and_restores_at_sixteen() {
    for arch in [Arch::Ppc64, Arch::Ppc64Be] {
        let mut eh = EhFrames { input: bald_eh_frame_policy::Input::Gnu, size: 4, ..Default::default() };
        bald_plt_unwind::ppc64_stubs::append(
            &mut eh,
            bald_plt_unwind::ppc64_stubs::Stub {
                section: OutputSectionId::from_u32(0),
                offset: 32,
                size: 48,
                saved: Some(4),
                restored: Some(16),
            },
            arch.big_endian(),
            Hints::NONE,
        )
        .unwrap();
        let record = eh.generated.as_deref().unwrap();
        let at = record.pc_offset() + 9;
        assert_eq!(&record.bytes[at..at + 7], &[0x41, 0x09, 65, 0, 0x43, 0x06, 65]);
        assert_eq!((record.code_offset, record.span), (32, 48));
        let sections = [section(b".text", 0x1000, 128)];
        let frame = section(b".eh_frame", 0x2000, eh.size);
        let mut image = vec![0; eh.size as usize];
        let mut rows = Vec::new();
        bald_plt_unwind::write(&mut image, &eh, &frame, &sections, &mut rows).unwrap();
        assert_eq!(rows, [(0x1020, 0x2018)]);
    }
}

#[test]
fn ppc64_shared_address_tail_enters_with_the_original_lr_in_r0() {
    let mut eh = EhFrames { input: bald_eh_frame_policy::Input::Gnu, size: 4, ..Default::default() };
    bald_plt_unwind::ppc64_stubs::append(
        &mut eh,
        bald_plt_unwind::ppc64_stubs::Stub {
            section: OutputSectionId::from_u32(0),
            offset: 64,
            size: 32,
            saved: Some(0),
            restored: Some(8),
        },
        false,
        Hints::NONE,
    )
    .unwrap();
    let record = eh.generated.as_deref().unwrap();
    let at = record.pc_offset() + 9;
    assert_eq!(&record.bytes[at..at + 6], &[0x09, 65, 0, 0x42, 0x06, 65]);
}

#[test]
fn ppc64_inventory_reserves_constant_fde_sizes_for_every_lr_program() {
    for wide in [false, true] {
        for big in [false, true] {
            let section = OutputSectionId::from_u32(0);
            let mut eh = EhFrames { input: bald_eh_frame_policy::Input::Gnu, size: 4, ..Default::default() };
            bald_plt_unwind::ppc64_stubs::reserve(
                &mut eh,
                &[(section, 0x1003), (section, 0x2000), (section, 0x3002)],
                false,
                big,
                Hints { wide, bias: false },
            )
            .unwrap();
            let fde_size = if wide { 32 } else { 24 };
            assert_eq!((eh.size, eh.fde_count), (4 + 24 + 3 * fde_size, 3));
            let mut record = eh.generated.as_deref();
            while let Some(plan) = record {
                assert_eq!(u64::from(plan.len - plan.fde), fde_size);
                record = plan.next.as_deref();
            }
        }
    }
}
