use bald_script_expr::Expr;
use bald_script_sections::{Command, OutputSection, Sections};

fn output(name: &str, at: Expr) -> Command {
    Command::Output(Box::new(OutputSection { name: name.into(), at: Some(at), ..Default::default() }))
}

#[test]
fn at_effect_proofs_are_transitive_and_command_edits_reset_cloned_proofs() {
    let mut script = Sections::from_parsed(
        vec![
            output(".a", Expr::LoadAddr(".b".into())),
            output(".b", Expr::SizeOfHeaders),
            output(".pure", Expr::Num(0x80000)),
        ],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    assert!(script.loadaddr_has_effects(b".a"));
    assert!(script.loadaddr_is_stable(b".a"));
    assert!(script.loadaddr_has_effects(b".b"));
    assert!(!script.loadaddr_has_effects(b".pure"));
    let original = script.clone();
    script.edit_commands(|commands| commands[1] = output(".b", Expr::Num(1)));
    assert!(!script.loadaddr_has_effects(b".a"));
    assert!(!script.loadaddr_has_effects(b".b"));
    assert!(original.loadaddr_has_effects(b".a"));
    script.edit_commands(|commands| commands[1] = output(".b", Expr::Assert(Box::new(Expr::Num(1)), "ok".into())));
    assert!(script.loadaddr_has_effects(b".a"));
    script.edit_commands(|commands| {
        commands[1] = output(".b", Expr::DataSegmentAlign(Box::new(Expr::Num(4096)), Box::new(Expr::Num(4096))))
    });
    assert!(!script.loadaddr_is_stable(b".a"));
}
