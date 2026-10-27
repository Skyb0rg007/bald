//! Expand explicit pattern roots against complete archive/IR summaries.
/// `--undefined-glob=<pattern>`: every symbol an archive member DEFINES that
/// matches becomes a `-u` name, which is what forces the member in and keeps
/// the symbol afterwards.
///
/// The patterns are expanded against the member summaries before extraction
/// rather than threaded into the fixpoint, because the fixpoint deliberately
/// works in hashes: it has no names to match against, and giving it some
/// would cost every link that never asked.
pub fn expand<'link>(
    undefined: &[bald_script_name::Name],
    undefined_globs: &[String],
    lazy_symbols: impl Iterator<Item = &'link [bald_input_types::LazySym<'link>]>,
) -> Vec<bald_script_name::Name> {
    let mut out = undefined.to_vec();
    if undefined_globs.is_empty() {
        return out;
    }
    let patterns: Vec<bald_symbol_pattern::Pattern> = undefined_globs
        .iter()
        .map(|p| bald_symbol_pattern::Pattern::parse(p))
        .collect();
    let mut seen: rustc_hash::FxHashSet<&[u8]> = Default::default();
    for syms in lazy_symbols {
        for sym in syms {
            let name = match sym {
                bald_input_types::LazySym::Def(n)
                | bald_input_types::LazySym::StrongDef(n)
                | bald_input_types::LazySym::Common(n) => *n,
                bald_input_types::LazySym::StrongUndef(_)
                | bald_input_types::LazySym::WeakUndef(_) => continue,
            };
            if patterns.iter().any(|p| p.matches(name)) && seen.insert(name) {
                out.push(name.into());
            }
        }
    }
    out
}
