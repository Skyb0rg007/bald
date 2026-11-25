use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{LldSegments, Paging, Segment, SegmentRules};
use bald_layout_script_segments::{SegmentPolicy, layout};

const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;

fn output(name: &[u8], addr: u64, size: u64, flags: u64, nobits: bool) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.to_vec().into_boxed_slice(),
        flags,
        sh_type: if nobits { 8 } else { 1 },
        script_command: None,
        align: if size == 8 { 8 } else { 1 },
        size,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

fn lld_layout(outputs: &mut [OutputSection], paging: Paging) -> Vec<Segment> {
    let order: Vec<_> = (0..outputs.len()).map(|i| OutputSectionId::from_u32(i as u32)).collect();
    let mut script = bald_script_sections::Sections::default();
    script.lld = true;
    layout(
        outputs,
        &order,
        0xb0,
        0x1000,
        SegmentPolicy {
            anchors: &[],
            header_reserve: (0, 0),
            physical: &[],
            headerless: false,
            page: 4096,
            rules: SegmentRules { separate_code: true, lld: LldSegments::when(true, true, None), paging },
            load_headers: false,
            script: &script,
            regions: &[],
            assigned_regions: &[],
            relro_padding: None,
            kept_empty: None,
        },
    )
    .unwrap()
    .segments
}

/// Under `-N` ld.lld 23 (`createPhdrs`/`computeFlags`) makes every output
/// section's segment flags RWX, so no section, empty or not, starts a new
/// PT_LOAD for a permission change.
#[test]
fn lld_omagic_empty_sections_do_not_split_the_load() {
    let mut outputs = vec![
        output(b".text", 0x1000, 1, SHF_ALLOC | SHF_EXECINSTR, false),
        output(b".a", 0x1001, 1, SHF_ALLOC | SHF_EXECINSTR, false),
        output(b".bss", 0x1002, 0x10, SHF_ALLOC | SHF_WRITE, true),
        output(b".b", 0x1018, 8, SHF_ALLOC | SHF_WRITE, false),
        output(b".data", 0x1020, 0, SHF_ALLOC | SHF_WRITE, false),
        output(b".c", 0x1020, 1, SHF_ALLOC, false),
    ];
    let loads = lld_layout(&mut outputs, Paging::OMagic);
    let summary: Vec<_> = loads.iter().map(|s| (s.vaddr, s.memsz)).collect();
    assert_eq!(summary, [(0x1000, 0x21)], "{summary:#x?}");
}

/// ld.lld 23 (`createPhdrs`) adds every output section that survives
/// `removeUnusedSections`/`adjustOutputSections`, including a zero-size one,
/// to the current PT_LOAD (or opens one on a flag change). The PT_LOAD's
/// `firstSec` gives p_vaddr, p_offset and the LMA offset, so an empty first
/// member moves the segment start down to its address.
#[test]
fn lld_kept_empty_sections_are_load_members() {
    let mut outputs = vec![
        output(b".text", 0x1000, 1, SHF_ALLOC | SHF_EXECINSTR, false),
        output(b".a", 0x1001, 1, SHF_ALLOC | SHF_EXECINSTR, false),
        output(b".data", 0x1002, 0, SHF_ALLOC | SHF_WRITE, false),
        output(b".b", 0x1008, 8, SHF_ALLOC | SHF_WRITE, true),
    ];
    let loads = lld_layout(&mut outputs, Paging::Demand);
    let summary: Vec<_> = loads.iter().filter(|s| s.offset != 0).map(|s| (s.vaddr, s.memsz)).collect();
    assert_eq!(summary, [(0x1000, 2), (0x1002, 0xe)], "{summary:#x?}");
}
