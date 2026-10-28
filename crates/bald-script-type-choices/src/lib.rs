//! Value-preserving expression choices, observed at the real assignment site.
use bald_script_env::Env;
use bald_script_expr::{AssignId, Expr};
use bald_script_name::Name;
use rustc_hash::FxHashMap;

pub type Choices = FxHashMap<AssignId, Option<Name>>;

#[expect(clippy::wildcard_enum_match_arm)]
pub fn needed(expr: &Expr) -> bool {
    match expr {
        Expr::Cond(..) | Expr::SegmentStart(..) => true,
        Expr::Absolute(inner) | Expr::Align(Some(inner), _) => needed(inner),
        _ => false,
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
pub fn source<'a>(expr: &'a Expr, env: &dyn Env) -> bald_error::Result<Option<&'a Name>> {
    Ok(match expr {
        Expr::Sym(name) => Some(name),
        Expr::Absolute(inner) | Expr::Align(Some(inner), _) => source(inner, env)?,
        Expr::Cond(condition, yes, no) => source(
            if bald_script_expr::eval(condition, env)? == 0 {
                no
            } else {
                yes
            },
            env,
        )?,
        Expr::SegmentStart(name, default) if env.segment_start(name).is_none() => {
            source(default, env)?
        }
        _ => None,
    })
}

/// Re-scan only when a real layout-dependent choice changes a symbol's type.
/// Dynamic binding and IFUNC slots must use the same type as symbol publication.
pub fn settle<'link, T>(
    script: Option<&bald_script_sections::Sections>,
    resolution: &mut bald_resolve_types::Resolution<'link>,
    mut affects_scan: impl FnMut(
        &mut bald_resolve_types::Resolution<'link>,
        &mut Vec<bald_resolve_types::ScriptSymbol>,
    ) -> bool,
    mut compute: impl FnMut(&mut bald_resolve_types::Resolution<'link>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    if script.is_none_or(|script| {
        !script.lld || !script.effective_assignments().any(|a| needed(&a.expr))
    }) {
        return compute(resolution);
    }
    for _ in 0..8 {
        let mut before = resolution.script_symbols.clone();
        let output = compute(resolution)?;
        if before == resolution.script_symbols || !affects_scan(resolution, &mut before) {
            return Ok(output);
        }
        drop(output);
    }
    Err(bald_error::invalid_invocation(
        "linker script symbol types do not settle",
    ))
}
