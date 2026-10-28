use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_output::write_relocatable_bytes;
use bald_layout_script_state::ScriptSymbols;
use bald_layout_script_types::ScriptDataSite;
use bald_script_env::SectionRef;
use bald_script_expr::{DataCommandId, Expr, eval::SymbolSection};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, DataCommand, SecCommand, Sections};
use rustc_hash::FxHashMap;

#[test]
fn partial_data_projects_typed_symbols_after_raw_memory_fields_are_evaluated() {
    let symbol = |name: &str| Expr::Sym(name.into());
    let minus_one = Expr::Bin(
        BinOp::Sub,
        Box::new(symbol("begin")),
        Box::new(Expr::Num(1)),
    );
    let expressions = [
        symbol("end"),
        symbol("prefix"),
        symbol("huge"),
        Expr::Addr(".query".into()),
        Expr::LoadAddr(".query".into()),
        minus_one.clone(),
        Expr::Bin(BinOp::Add, Box::new(minus_one), Box::new(Expr::Num(1))),
    ];
    let mut sc = Sections::from_parsed(
        vec![Command::Output(Box::new(
            bald_script_sections::OutputSection {
                name: ".query".into(),
                body: expressions
                    .into_iter()
                    .enumerate()
                    .map(|(index, expr)| {
                        SecCommand::Data(DataCommand {
                            id: DataCommandId::from_u32(index as u32),
                            size: 8,
                            expr,
                        })
                    })
                    .collect(),
                ..Default::default()
            },
        ))],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    sc.lld = true;
    let outputs = [OutputSection {
        mbind_node: 0,
        name: b".query".to_vec().into_boxed_slice(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 56,
        entsize: 0,
        addr: 0x401000,
        lma: Lma::new(0x700000),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }];
    let values = FxHashMap::from_iter([
        (b"end".to_vec(), 0x300123),
        (b"begin".to_vec(), 0x401000),
        (b"prefix".to_vec(), 0),
        (b"huge".to_vec(), 0x100000001),
    ]);
    let kinds = FxHashMap::from_iter([
        (
            b"end".to_vec(),
            SymbolSection::BodyDot(SectionRef::Output(0)),
        ),
        (
            b"begin".to_vec(),
            SymbolSection::BodyDot(SectionRef::Output(0)),
        ),
        (
            b"prefix".to_vec(),
            SymbolSection::DotIn(SectionRef::Output(0)),
        ),
        (b"huge".to_vec(), SymbolSection::Absolute),
    ]);
    let sites: Vec<_> = (0..7)
        .map(|index| {
            ScriptDataSite::new(
                DataCommandId::from_u32(index),
                OutputSectionId::from_u32(0),
                u64::from(index) * 8,
                8,
            )
        })
        .collect();
    let mut bytes = [0; 56];
    write_relocatable_bytes(
        &sc,
        &outputs,
        (
            Some(ScriptSymbols {
                values: &values,
                sections: &kinds,
            }),
            &Default::default(),
        ),
        (&sites, &[]),
        &[0],
        (4096, false, 0x300123),
        &mut bytes,
    )
    .unwrap();
    let actual: Vec<_> = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| u64::from_le_bytes(*b))
        .collect();
    assert_eq!(
        actual,
        [0xffff_ffff_ffef_f123, 0, 0x100000001, 0, 0, 56, 57]
    );
}
