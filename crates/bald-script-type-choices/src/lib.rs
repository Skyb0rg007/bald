//! Value-preserving expression choices, observed at the real assignment site.
pub mod native;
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

/// An input NOTYPE label cannot acquire a type from its final address. Keep
/// such ordinary choices out of the late metadata pass entirely. Script names
/// remain conservative: their assignment history can still change their type.
pub fn prime(
    script: &bald_script_sections::Sections,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
) -> bool {
    if !script.lld {
        return false;
    }
    script
        .type_observations
        .get_or_init(|| {
            let mut observations = rustc_hash::FxHashSet::default();
            let mut names = FxHashMap::default();
            for assign in script.effective_assignments() {
                if needed(&assign.expr)
                    && potential(&assign.expr, script, files, resolution, &mut names)
                {
                    observations.insert(assign.id);
                }
            }
            (!observations.is_empty()).then(|| Box::new(observations))
        })
        .is_some()
}

#[expect(clippy::wildcard_enum_match_arm)]
fn potential<'e>(
    expression: &'e Expr,
    script: &bald_script_sections::Sections,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    names: &mut FxHashMap<&'e [u8], bool>,
) -> bool {
    use bald_resolve_types::Definition;
    match expression {
        Expr::Sym(name) => *names.entry(name.as_bytes()).or_insert_with(|| {
            resolution
                .lookup(name.as_bytes())
                .is_some_and(|global| match global.def {
                    Definition::Section(origin) => {
                        files[origin.file.index()].symbols[origin.sym.index()].sym_type()
                            != bald_elf_types::STT_NOTYPE
                    }
                    Definition::Absolute { sym_type, .. }
                    | Definition::Dynamic { sym_type, .. } => {
                        sym_type != bald_elf_types::STT_NOTYPE
                    }
                    Definition::LinkerDefined | Definition::Common { .. } => true,
                    Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::DiscardedCommon { .. } => false,
                })
        }),
        Expr::Cond(_, yes, no) => {
            potential(yes, script, files, resolution, names)
                || potential(no, script, files, resolution, names)
        }
        Expr::SegmentStart(name, fallback) => {
            script.overrides().segment(name).is_none()
                && potential(fallback, script, files, resolution, names)
        }
        Expr::Absolute(inner) | Expr::Align(Some(inner), _) => {
            potential(inner, script, files, resolution, names)
        }
        _ => false,
    }
}

pub fn observes(script: &bald_script_sections::Sections, id: AssignId, expression: &Expr) -> bool {
    match script.type_observations.get() {
        Some(observations) => observations
            .as_deref()
            .is_some_and(|observations| observations.contains(&id)),
        None => needed(expression),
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
    files: &[bald_input_types::FileRef<'_>],
    mut affects_scan: impl FnMut(
        &mut bald_resolve_types::Resolution<'link>,
        &mut Vec<bald_resolve_types::ScriptSymbol>,
    ) -> bool,
    mut compute: impl FnMut(&mut bald_resolve_types::Resolution<'link>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    if script.is_none_or(|script| !prime(script, files, resolution)) {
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
