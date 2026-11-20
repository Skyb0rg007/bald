use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_veneer_moves::Moves;
use bald_veneer_pads::Pads;

fn section(addr: u64, size: u64, sh_type: u32) -> OutputSection {
    OutputSection {
        name: b".x".as_slice().into(),
        flags: SHF_ALLOC | SHF_EXECINSTR,
        sh_type,
        script_command: None,
        align: 16,
        size,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(addr),
        rank: 0,
        mbind_node: 0,
        inputs: HostedInputs::NONE,
        script_name_primary: true,
        backend_metadata: BackendMetadata::generated(16, false),
        script_input_policy: ScriptInputPolicy::NONE,
    }
}

const TEXT: OutputSectionId = OutputSectionId::from_usize_unchecked(0);
const PLT: OutputSectionId = OutputSectionId::from_usize_unchecked(1);

#[test]
fn inputs_move_by_the_islands_before_them_and_later_outputs_by_their_address() {
    // `.text` gets a 32-byte island at 0x1000 and a 64-byte one at 0x3000.
    let planned = [(0x1000, 0x4000), (0x5000, 0x100)];
    let now = [section(0x1000, 0x4000 + 96, SHT_PROGBITS), section(0x5060, 0x100, SHT_PROGBITS)];
    let pads = Pads::default();
    let islands = [(TEXT, vec![(0x1000, 32), (0x3000, 64)])];
    let moves = Moves::new(&planned, &now, islands.into_iter(), &pads).unwrap();
    assert_eq!(moves.site(TEXT, 0x1800), Some(0x1800));
    // An island at an input's offset goes before that input.
    assert_eq!(moves.site(TEXT, 0x2000), Some(0x2000 + 32));
    assert_eq!(moves.site(TEXT, 0x4000), Some(0x4000 + 96));
    assert_eq!(moves.target(0x2004), Some(0x2004 + 32));
    assert_eq!(moves.target(0x5010), Some(0x5070));
    // Past every output, or where one ends and the next starts, nothing is
    // known: routing resolves those branches again.
    assert_eq!(moves.target(0x9000), None);
}

#[test]
fn an_output_that_grew_otherwise_or_a_shared_boundary_is_not_mapped() {
    let planned = [(0x1000, 0x1000), (0x2000, 0x100)];
    // `.text` did not grow, but its neighbour did by bytes no island explains.
    let now = [section(0x1000, 0x1000, SHT_PROGBITS), section(0x2000, 0x180, SHT_PROGBITS)];
    let pads = Pads::default();
    let moves = Moves::new(&planned, &now, std::iter::empty(), &pads).unwrap();
    assert_eq!(moves.site(TEXT, 0x1100), Some(0x1100));
    assert_eq!(moves.site(PLT, 0x2010), None);
    assert_eq!(moves.target(0x2010), None);
    // 0x2000 ends `.text` as well as starting the next output.
    assert_eq!(moves.target(0x2000), None);
}

#[test]
fn only_overlapping_contents_refuse_the_map() {
    let planned = [(0x1000, 0x1000), (0x1800, 0x100)];
    let pads = Pads::default();
    let bss = [section(0x1000, 0x1000, SHT_PROGBITS), section(0x1800, 0x100, SHT_NOBITS)];
    assert!(Moves::new(&planned, &bss, std::iter::empty(), &pads).is_some());
    let data = [section(0x1000, 0x1000, SHT_PROGBITS), section(0x1800, 0x100, SHT_PROGBITS)];
    assert!(Moves::new(&planned, &data, std::iter::empty(), &pads).is_none());
}
