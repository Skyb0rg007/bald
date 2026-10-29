//! Expression uses that retain an otherwise empty LLD output description.
use bald_script_expr::Expr;
use bald_script_sections::{Command, Sections};
use rustc_hash::FxHashSet;

#[derive(Default)]
pub struct Retention(std::cell::OnceCell<Vec<bool>>);
impl Retention {
    pub fn keeps(&self, script: &Sections, command: usize) -> bool {
        self.0
            .get_or_init(|| retained(script))
            .get(command)
            .copied()
            .unwrap_or(false)
    }
}
fn retained(script: &Sections) -> Vec<bool> {
    let names: FxHashSet<_> = script
        .refs(|expr, names| {
            section_refs(expr, names);
        })
        .into_iter()
        .collect();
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
                    .any(|expr| {
                        expr.any(&|e| matches!(e, Expr::Sym(_) | Expr::Addr(_) | Expr::LoadAddr(_)))
                    })
        })
        .collect()
}
fn section_refs<'a>(expression: &'a Expr, out: &mut Vec<&'a [u8]>) {
    // `any` also visits nested operators and flat expression chains.
    let names = std::cell::RefCell::new(out);
    expression.any(&|expr| {
        if let Expr::Addr(name) | Expr::LoadAddr(name) = expr {
            names.borrow_mut().push(name);
        }
        false
    });
}
