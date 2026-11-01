use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_empty::EmptySections;
use bald_layout_script_output::{data_writes, write_relocatable_bytes};
use bald_layout_script_state::{ObjSym, ScriptSymbols};
use bald_layout_script_types::ScriptDataSite;
use bald_script_decls::MemoryRegion;
use bald_script_expr::{Assign, AssignId, DataCommandId, Expr};
use bald_script_sections::{Command, DataCommand, SecCommand, Sections};
use rustc_hash::FxHashMap;

fn fixture(lld: bool) -> (Sections, Vec<OutputSection>, Vec<ScriptDataSite>) {
    let expressions = [
        Expr::Origin("R".into()),
        Expr::Length("R".into()),
        Expr::Origin("S".into()),
        Expr::Length("S".into()),
        if lld {
            Expr::Align(None, Box::new(Expr::Num(1)))
        } else {
            Expr::Dot
        },
    ];
    let declaration = bald_script_sections::OutputSection {
        name: ".data".into(),
        body: expressions
            .into_iter()
            .enumerate()
            .map(|(id, expr)| {
                SecCommand::Data(DataCommand {
                    id: DataCommandId::from_u32(id as u32),
                    size: 8,
                    expr,
                })
            })
            .collect(),
        ..Default::default()
    };
    let raw = Command::Assign(Assign {
        wrapped_name: None,
        id: AssignId::from_u32(0),
        name: "raw".into(),
        expr: Expr::Dot,
        overlay_boundary: false,
        provide: false,
        hidden: false,
    });
    let regions = vec![
        MemoryRegion {
            name: "R".into(),
            origin: Expr::Align(None, Box::new(Expr::Num(4096))),
            length: Expr::Align(None, Box::new(Expr::Num(16))),
            attributes: None,
            command_index: 1,
        },
        MemoryRegion {
            name: "S".into(),
            origin: Expr::Sym("raw".into()),
            length: Expr::Sym("object".into()),
            attributes: None,
            command_index: 1,
        },
    ];
    let mut script = Sections::from_parsed(
        vec![raw, Command::Output(Box::new(declaration))],
        vec![],
        vec![],
        regions,
        vec![],
        vec![],
    );
    script.lld = lld;
    let output = OutputSection {
        mbind_node: 0,
        name: b".data".to_vec().into_boxed_slice(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 40,
        entsize: 0,
        addr: 0x700007,
        lma: Lma::new(0x800000),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    };
    let sites = (0..5)
        .map(|id| {
            ScriptDataSite::new(
                DataCommandId::from_u32(id),
                OutputSectionId::from_u32(0),
                u64::from(id) * 8,
                8,
            )
        })
        .collect();
    (script, vec![output], sites)
}

#[test]
fn final_data_uses_one_captured_memory_cursor_and_keeps_site_dot() {
    for lld in [false, true] {
        let (script, outputs, sites) = fixture(lld);
        let values = FxHashMap::from_iter([(b"raw".to_vec(), 0x401031)]);
        let objects = FxHashMap::from_iter([
            (b"raw".to_vec(), ObjSym::Abs(0x999)),
            (b"object".to_vec(), ObjSym::Abs(0x80)),
        ]);
        let symbols = ScriptSymbols {
            values: &values,
            sections: &Default::default(),
        };
        let empty = EmptySections {
            memory_cursor: Some(0x509123),
            ..Default::default()
        };
        let writes = data_writes(
            &script,
            &outputs,
            symbols,
            &objects,
            &sites,
            (4096, 64, &empty),
        )
        .unwrap();
        let actual: Vec<_> = writes
            .iter()
            .map(|write| u64::from_le_bytes(write.pattern.as_slice().try_into().unwrap()))
            .collect();
        assert_eq!(
            actual,
            if lld {
                vec![0x50a000, 0x509130, 0x401031, 0x80, 0x700027]
            } else {
                // GNU retains its existing early MEMORY/object-absolute phase.
                vec![0, u64::MAX, 0x999, 0x80, 0x700027]
            }
        );
    }
}

#[test]
fn partial_data_keeps_raw_cursor_and_prefix_symbols_after_output_addresses_are_zeroed() {
    let (script, mut outputs, sites) = fixture(true);
    outputs[0].addr = 0;
    let values = FxHashMap::from_iter([(b"raw".to_vec(), 0x401031)]);
    let objects = FxHashMap::from_iter([
        (b"raw".to_vec(), ObjSym::Abs(0x999)),
        (b"object".to_vec(), ObjSym::Abs(0x80)),
    ]);
    let symbols = ScriptSymbols {
        values: &values,
        sections: &Default::default(),
    };
    let mut bytes = [0; 40];
    write_relocatable_bytes(
        &script,
        &outputs,
        (Some(symbols), &objects),
        (&sites, &[]),
        &[0],
        (4096, false, 0x509123),
        &mut bytes,
    )
    .unwrap();
    let actual: Vec<_> = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect();
    assert_eq!(actual, [0x50a000, 0x509130, 0x401031, 0x80, 0x20]);
}
