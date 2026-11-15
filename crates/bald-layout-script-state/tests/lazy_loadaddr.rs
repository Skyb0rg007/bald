use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::LayoutEnv;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_script_env::{Env, SectionRef};
use bald_script_expr::Expr;
use bald_script_sections::{Command, Sections};
use std::cell::Cell;

fn output(name: &str, address: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.as_bytes().into(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 1,
        entsize: 0,
        addr: address,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: BackendMetadata::NONE,
        script_input_policy: ScriptInputPolicy::NONE,
    }
}

#[test]
fn gnu_loadaddr_reevaluates_at_in_the_callers_scope_without_changing_real_lma() {
    let align = || Expr::Align(None, Box::new(Expr::Num(0x100)));
    let add = |a, b| Expr::Bin(bald_script_operators::BinOp::Add, Box::new(a), Box::new(b));
    for (at, absolute, relative) in [
        (Expr::Num(0), Some(0), Some(0)),
        (Expr::Num(0x80000), Some(0x80000), Some(0x80000)),
        (Expr::Dot, Some(0x1404), Some(0x1404)),
        (align(), Some(0x1500), Some(0x1500)),
        (add(Expr::Dot, align()), Some(0x2904), Some(0xfc)),
        (Expr::LoadAddr(".other".into()), Some(0x1500), Some(0x1500)),
        (Expr::LoadAddr(".text".into()), None, None),
        (
            Expr::Cond(Box::new(Expr::Num(0)), Box::new(Expr::LoadAddr(".text".into())), Box::new(Expr::Num(7))),
            Some(7),
            Some(7),
        ),
    ] {
        let text = Command::Output(Box::new(bald_script_sections::OutputSection {
            name: ".text".into(),
            at: Some(at),
            ..Default::default()
        }));
        let other = Command::Output(Box::new(bald_script_sections::OutputSection {
            name: ".other".into(),
            at: Some(align()),
            ..Default::default()
        }));
        for lld in [false, true] {
            let mut script =
                Sections::from_parsed(vec![text.clone(), other.clone()], vec![], vec![], vec![], vec![], vec![]);
            script.lld = lld;
            let outputs = [output(".text", 0x10000), output(".data", 0x1404), output(".other", 0x20000)];
            let env = LayoutEnv {
                relocatable: false,
                sc: &script,
                assignment: None,
                defined_at: None,
                dot: 0x1404,
                dot_section: None,
                syms: &Default::default(),
                sym_sections: &Default::default(),
                previous: None,
                asserts: None,
                body: &Default::default(),
                outsecs: &outputs,
                placed: &[true, true, true],
                regions: &[],
                prev: &Default::default(),
                objsyms: &Default::default(),
                relro_end: &Cell::new(None),
                dataseg: &Cell::new(None),
                headers_used: &Cell::new(false),
                prev_relro_len: None,
                headers_size: 0,
                page: 4096,
                empty: &EmptySections::default(),
            };
            assert_eq!(env.section_lma(b".text", None), if lld { Some(0) } else { absolute });
            assert_eq!(env.section_lma(b".text", Some(&SectionRef::Output(1))), if lld { Some(0) } else { relative });
            // Failed recursive reads release the guard for the next independent query.
            assert_eq!(env.section_lma(b".other", None), Some(if lld { 0 } else { 0x1500 }));
            assert_eq!(outputs[0].lma.get(), 0);
        }
    }
}
