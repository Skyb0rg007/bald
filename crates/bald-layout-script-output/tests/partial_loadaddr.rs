use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_empty::EmptySections;
use bald_layout_script_output::{data_writes, write_relocatable_bytes};
use bald_layout_script_state::ScriptSymbols;
use bald_layout_script_types::ScriptDataSite;
use bald_script_expr::{DataCommandId, Expr};
use bald_script_sections::{Command, DataCommand, SecCommand, Sections};

#[test]
fn partial_data_loadaddr_observes_zeroed_lld_sections_but_gnu_and_final_use_lma() {
    let command = DataCommandId::from_u32(0);
    let declaration = bald_script_sections::OutputSection {
        name: ".data".into(),
        body: vec![SecCommand::Data(DataCommand {
            id: command,
            size: 8,
            expr: Expr::LoadAddr(".data".into()),
        })],
        ..Default::default()
    };
    let output = OutputSection {
        mbind_node: 0,
        name: b".data".to_vec().into_boxed_slice(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 8,
        entsize: 0,
        addr: 0x500000,
        lma: Lma::new(0x800000),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    };
    let outputs = [output];
    let sites = [ScriptDataSite::new(
        command,
        OutputSectionId::from_u32(0),
        0,
        8,
    )];
    let symbols = ScriptSymbols {
        values: &Default::default(),
        sections: &Default::default(),
    };
    for lld in [false, true] {
        let mut sc = Sections::from_parsed(
            vec![Command::Output(Box::new(declaration.clone()))],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        sc.lld = lld;
        let final_writes = data_writes(
            &sc,
            &outputs,
            symbols,
            &Default::default(),
            &sites,
            (4096, 64, &EmptySections::default()),
        )
        .unwrap();
        assert_eq!(final_writes[0].pattern, 0x800000_u64.to_le_bytes());
        let mut bytes = [0; 8];
        write_relocatable_bytes(
            &sc,
            &outputs,
            (Some(symbols), &Default::default()),
            (&sites, &[]),
            &[0],
            (4096, false, 0),
            &mut bytes,
        )
        .unwrap();
        assert_eq!(u64::from_le_bytes(bytes), if lld { 0 } else { 0x800000 });
    }
}
