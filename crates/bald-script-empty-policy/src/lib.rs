//! Expression uses that retain an otherwise empty LLD output description.
use bald_script_expr::Expr;
use bald_script_sections::{Command, Sections};
use rustc_hash::FxHashSet;

#[derive(Default)]
pub struct Retention(
    std::cell::OnceCell<Vec<bool>>,
    std::cell::OnceCell<Vec<bool>>,
);
impl Retention {
    pub fn address_referenced(&self, script: &Sections, command: usize) -> bool {
        self.1
            .get_or_init(|| {
                let names: FxHashSet<_> = script.refs(section_refs).into_iter().collect();
                script
                    .commands()
                    .iter()
                    .map(|c| matches!(c, Command::Output(o) if names.contains(o.name.as_bytes())))
                    .collect()
            })
            .get(command)
            .copied()
            .unwrap_or(false)
    }

    pub fn keeps(&self, script: &Sections, command: usize) -> bool {
        self.0
            .get_or_init(|| retained(script))
            .get(command)
            .copied()
            .unwrap_or(false)
    }
}
fn retained(script: &Sections) -> Vec<bool> {
    let names: FxHashSet<_> = script.refs(section_refs).into_iter().collect();
    script
        .commands()
        .iter()
        .map(|command| {
            let Command::Output(output) = command else {
                return false;
            };
            names.contains(output.name.as_bytes())
                || output
                    .addr
                    .iter()
                    .chain(&output.at)
                    .chain(&output.align)
                    .any(|expr| expr.any(&|e| matches!(e, Expr::Sym(_))))
        })
        .collect()
}

// Conditional aliases mostly contain scalar leaves. Avoid constructing the
// generic child-iterator stack for them; uncommon operators use the shared walk.
#[expect(clippy::wildcard_enum_match_arm)]
fn section_refs<'a>(expression: &'a Expr, names: &mut Vec<&'a [u8]>) {
    match expression {
        Expr::Num(_) | Expr::Sym(_) => {}
        Expr::Addr(name) | Expr::LoadAddr(name) => names.push(name),
        Expr::Cond(condition, yes, no) => {
            section_refs(condition, names);
            section_refs(yes, names);
            section_refs(no, names);
        }
        _ => expression.section_address_refs(names),
    }
}

#[cfg(test)]
mod tests {
    use super::Retention;
    use bald_script_expr::Expr;
    use bald_script_sections::{Command, OutputSection, Sections};

    fn script(expression: Expr) -> Sections {
        let mut commands: Vec<_> = [".condition", ".yes", ".no", ".unreferenced"]
            .into_iter()
            .map(|name| {
                Command::Output(Box::new(OutputSection {
                    name: name.into(),
                    ..Default::default()
                }))
            })
            .collect();
        commands.push(Command::Assert(expression, "retention observation".into()));
        Sections::from_parsed(commands, vec![], vec![], vec![], vec![], vec![])
    }

    #[test]
    fn unselected_conditional_addresses_still_retain_empty_outputs() {
        let script = script(Expr::Cond(
            Box::new(Expr::Addr(".condition".into())),
            Box::new(Expr::Addr(".yes".into())),
            Box::new(Expr::LoadAddr(".no".into())),
        ));
        let retention = Retention::default();
        assert_eq!(
            (0..4)
                .map(|command| retention.keeps(&script, command))
                .collect::<Vec<_>>(),
            [true, true, true, false]
        );
    }

    #[test]
    fn nested_operators_keep_the_shared_section_reference_semantics() {
        let script = script(Expr::Align(
            None,
            Box::new(Expr::Cond(
                Box::new(Expr::Sym("flag".into())),
                Box::new(Expr::Addr(".yes".into())),
                Box::new(Expr::LoadAddr(".no".into())),
            )),
        ));
        let retention = Retention::default();
        assert_eq!(
            (0..4)
                .map(|command| retention.keeps(&script, command))
                .collect::<Vec<_>>(),
            [false, true, true, false]
        );
    }

    #[test]
    fn scalar_aliases_do_not_retain_unrelated_empty_outputs() {
        let script = script(Expr::Cond(
            Box::new(Expr::Sym("flag".into())),
            Box::new(Expr::Num(1)),
            Box::new(Expr::Sym("function".into())),
        ));
        let retention = Retention::default();
        assert!((0..4).all(|command| !retention.keeps(&script, command)));
    }
}
