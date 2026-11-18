use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};
use bald_layout_placement::{LldSegments, Paging, SegmentRules};
use bald_layout_script_regions::insert_dot;
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::OutSecs;
use bald_script_sections::{Command, OutputSection, Sections};
use bald_script_symbol_types::snapshots::LoadTracking;

fn replay_dot(previous: (&[u8], u64), next: (&[u8], u64), rosegment: bool, relro: bool) -> u64 {
    let mut script = Sections::from_parsed(
        vec![Command::Output(Box::new(OutputSection {
            name: ".unused".into(),
            overwrite_orphan: true,
            ..Default::default()
        }))],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    script.lld = true;
    script.default_precedes = true;
    let script = bald_script_inserts::overwrite_reflow(&script, || true).unwrap();
    let mut outputs = OutSecs::default();
    let first = outputs.get_sec_for(previous.0, previous.1, SHT_PROGBITS, true);
    let second = outputs.get_sec_for(next.0, next.1, SHT_PROGBITS, true);
    // Binning also publishes contributor guarantees such as ARM pure-code.
    outputs.secs[first].flags = previous.1;
    outputs.secs[second].flags = next.1;
    outputs.secs[first].size = 4;
    outputs.secs[second].size = 4;
    let mut loads = LoadTracking::new(0, true);
    loads.record(first.index(), None, &outputs.secs[first]);
    let inputs = PassInputs {
        reserved_loads: 0,
        empty_retention: Default::default(),
        reuse: None,
        layout: ScriptLayoutInputs {
            by_command: &[],
            early_defined: None,
            sections: &script,
            order: &[first, second],
            script_dots: &[],
            object_symbols: &Default::default(),
            provided_symbols: &Default::default(),
            base: 0x200000,
            page: 4096,
            segments: SegmentRules {
                separate_code: false,
                lld: LldSegments::when(true, rosegment, relro.then_some(false)),
                paging: Paging::Demand,
            },
            headerless: false,
            load_headers: true,
            always_made: &[],
        },
        plans: &[],
        anchors: &[],
        dots: &Default::default(),
        previous_sections: &Default::default(),
        previous_relro_len: None,
        previous_symbols: None,
        headers_size: 64,
        assign_addresses: false,
        relocatable: false,
        lld: true,
        injected_tails: &[],
        linker_made: &[],
    };
    insert_dot(&inputs, &loads, (&outputs.secs, second.index()), None, 0x760).unwrap()
}

#[test]
fn insert_replay_uses_load_permission_boundaries() {
    let ro = SHF_ALLOC;
    let rx = SHF_ALLOC | SHF_EXECINSTR;
    let rw = SHF_ALLOC | SHF_WRITE;
    let xo = rx | 0x2000_0000;
    for (previous, next, rosegment, expected) in [
        (ro, rx, false, 0x760),
        (rx, ro, false, 0x760),
        (ro, rx, true, 0x1760),
        (rx, ro, true, 0x1760),
        (rx, rw, false, 0x1760),
        (rw, rx, false, 0x1760),
        (rx, xo, false, 0x1760),
        (xo, rx, false, 0x1760),
        (ro, ro, false, 0x760),
    ] {
        assert_eq!(
            replay_dot((b".previous", previous), (b".next", next), rosegment, false),
            expected,
            "previous={previous:#x} next={next:#x} rosegment={rosegment}"
        );
    }
}

#[test]
fn insert_replay_keeps_relro_boundaries_with_equal_permissions() {
    let rw = SHF_ALLOC | SHF_WRITE;
    assert_eq!(replay_dot((b".got", rw), (b".data", rw), false, false), 0x760);
    assert_eq!(replay_dot((b".got", rw), (b".data", rw), false, true), 0x1760);
}
