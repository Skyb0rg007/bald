//! Which symbols a script assigns outside SECTIONS keep their value when
//! the image moves.
//!
//! In position-independent output a pointer to such a symbol needs a
//! RELATIVE relocation exactly when the symbol's value depends on where the
//! image is: `x = dv;` and `x = dv + 8;` do, `x = 0x5000;`, `x = dv - dv;`
//! and `x = SIZEOF(.data);` do not. Relocation scanning has to know which
//! before any address exists, so each expression is evaluated twice here,
//! with every address standing in at two bases a fixed distance apart: a
//! value that does not change between them is fixed. (GNU ld marks
//! `x = dv + 8;` absolute in the symbol table too, as bald does, but then
//! leaves a pointer to it unrelocated, which is wrong once the image is
//! loaded anywhere but its link-time address; lld relocates it.)
//! `--defsym name=expr` is such an assignment.

use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use bald_script_expr::{Env, Expr};
use bald_script_sections::{Command, Sections};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::RefCell;

/// Where the stand-in addresses start, and every size: nonzero, so a
/// division by a size does not fail where the real evaluation would not.
const PROBE: u64 = 0x10_0000;
/// How far the second evaluation moves every address.
const SHIFT: u64 = 0x1_0000_0000;

/// The globals a script's top-level assignments give a value that does not
/// move with the image, ascending.
pub fn absolute_assignments(
    script: &Sections,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
) -> Vec<bald_input_types::GlobalId> {
    // The last assignment to a name is the one that counts.
    let mut assigned: FxHashMap<&str, &Expr> = FxHashMap::default();
    for command in &script.commands {
        if let Command::Assign(assign) = command
            && !assign.is_dot()
        {
            assigned.insert(&assign.name, &assign.expr);
        }
    }
    let rejected = if resolution.rejected_symbols.is_empty() {
        rustc_hash::FxHashSet::default()
    } else {
        bald_script_rejected::extend_absolute(script, resolution, &mut assigned)
    };
    let probe = |base| Probe {
        script,
        files,
        resolution,
        assigned: &assigned,
        base,
        values: RefCell::default(),
    };
    let (low, high) = (probe(PROBE), probe(PROBE + SHIFT));
    let mut absolute: Vec<_> = (assigned.keys())
        .filter(|name| {
            !rejected.contains(**name)
                || matches!(
                    bald_script_expr::eval::eval_in_section(
                        assigned[*name],
                        &low,
                        Some(&bald_script_expr::SectionRef::Undefined)
                    ),
                    Ok((_, bald_script_expr::eval::SymbolSection::Absolute))
                )
        })
        .filter(|name| low.value(name).is_some_and(|v| Some(v) == high.value(name)))
        .filter_map(|name| resolution.lookup_idx(name.as_bytes()))
        .filter(|g| matches!(resolution.globals[g.index()].def, Definition::LinkerDefined))
        .collect();
    if !absolute.is_empty() && !resolution.linker_aliases.is_empty() {
        let mut fixed: FxHashSet<_> = absolute.iter().copied().collect();
        // Resolution records targets before their dependent aliases. Keep
        // that linear order so even a long chain inherits fixedness without
        // another expression walk or recursion.
        for &(alias, target) in &resolution.linker_aliases {
            // An implicit script may assign the alias itself. Its evaluated
            // assignment takes precedence, just as it does during layout.
            if !std::str::from_utf8(alias).is_ok_and(|name| assigned.contains_key(name))
                && resolution
                    .lookup_idx(target)
                    .is_some_and(|id| fixed.contains(&id))
                && let Some(id) = resolution.lookup_idx(alias)
                && fixed.insert(id)
            {
                absolute.push(id);
            }
        }
    }
    absolute.sort_unstable();
    absolute
}

/// The link with every address at `base`.
struct Probe<'a, 'link> {
    script: &'a Sections,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    assigned: &'a FxHashMap<&'a str, &'a Expr>,
    base: u64,
    /// Each assigned name's value, None while it is being worked out or
    /// when it has none (a cycle, or an error the real evaluation reports):
    /// such a name counts as moving, as every script symbol did before.
    values: RefCell<FxHashMap<String, Option<u64>>>,
}

impl Probe<'_, '_> {
    fn value(&self, name: &str) -> Option<u64> {
        if let Some(&known) = self.values.borrow().get(name) {
            return known;
        }
        self.values.borrow_mut().insert(name.to_string(), None);
        let value = bald_script_expr::eval(self.assigned[name], self).ok();
        self.values.borrow_mut().insert(name.to_string(), value);
        value
    }
}

impl Env for Probe<'_, '_> {
    fn dot(&self) -> u64 {
        self.base
    }
    fn symbol(&self, name: &str) -> Option<u64> {
        if self.assigned.contains_key(name) {
            return self.value(name);
        }
        match self.resolution.lookup(name.as_bytes())?.def {
            Definition::Section(r) => {
                let symbol = &self.files[r.file.index()].symbols[r.sym.index()];
                Some(match symbol.is_abs() {
                    true => symbol.st_value,
                    false => self.base,
                })
            }
            Definition::Absolute(value) => Some(value),
            Definition::DiscardedCommon { .. } => Some(0),
            Definition::WeakUndef | Definition::DeferredUndef => None,
            _ => Some(self.base),
        }
    }
    fn sane_expr(&self) -> bool {
        self.script.sane_expr()
    }
    fn section(&self, _: &str) -> Option<(u64, u64)> {
        Some((self.base, PROBE))
    }
    // A region's origin and a segment's start are addresses in the image,
    // so they move with it: `__executable_start =
    // SEGMENT_START("text-segment", 0)` needs its RELATIVE in a PIE.
    fn region(&self, _: &str) -> Option<(u64, u64)> {
        Some((self.base, PROBE))
    }
    fn segment_start(&self, _: &str) -> Option<u64> {
        Some(self.base)
    }
    fn headers_size(&self) -> u64 {
        PROBE
    }
    fn max_page_size(&self) -> u64 {
        PROBE
    }
    fn common_page_size(&self) -> u64 {
        PROBE
    }
}
