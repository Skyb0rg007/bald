//! Settle each claimed IR symbol against the rest of the link and answer the
//! plugin's resolution query.
//!
//! IR and native definitions compete under ELF's rules, as in GNU ld and lld:
//! a strong definition beats a common one, which beats a weak one. Two strong
//! definitions are a multiple-definition error; two commons merge (the larger
//! wins, which the ordinary resolver settles when the IR one is compiled).
//! Among equal weak definitions the first in input order wins, counting each
//! IR file at its own place on the command line.

use anyhow::{Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};
use std::ffi::c_int;

use bald_input_types::LazySym;
use bald_lto_abi::{
    LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF, LDPR_PREEMPTED_IR,
    LDPR_PREEMPTED_REG, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_RESOLVED_DYN,
    LDPR_RESOLVED_EXEC, LDPR_RESOLVED_IR, LDPR_UNDEF, PluginSym,
};

const RANK_WEAK: u8 = 1;
const RANK_COMMON: u8 = 2;
const RANK_STRONG: u8 = 3;

fn ir_rank(symbol: &PluginSym) -> Option<u8> {
    match symbol.kind {
        LDPK_DEF => Some(RANK_STRONG),
        LDPK_COMMON => Some(RANK_COMMON),
        LDPK_WEAKDEF => Some(RANK_WEAK),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct NativeDefinition<'a> {
    rank: u8,
    file: &'a str,
    /// The input's place in link order.
    position: usize,
}

/// What the link's native inputs say about each name.
#[derive(Default)]
pub struct NativeSymbols<'a> {
    /// The strongest definition per name; the first one among equals.
    definitions: FxHashMap<&'a [u8], NativeDefinition<'a>>,
    pub dynamic: FxHashSet<&'a [u8]>,
    pub references: FxHashSet<&'a [u8]>,
}

impl<'a> NativeSymbols<'a> {
    /// Record one global of a native input. A member of an archive that is
    /// not known to load contributes no definition: ordinary archive
    /// semantics never pull a member to override a definition, so its copy
    /// can neither preempt IR nor duplicate it.
    pub fn record(&mut self, symbol: LazySym<'a>, file: &'a str, position: usize, loaded: bool) {
        let (name, rank) = match symbol {
            LazySym::StrongDef(name) => (name, RANK_STRONG),
            LazySym::Common(name) => (name, RANK_COMMON),
            LazySym::Def(name) => (name, RANK_WEAK),
            LazySym::StrongUndef(name) => {
                self.references.insert(name);
                return;
            }
            LazySym::WeakUndef(_) => return,
        };
        if !loaded {
            return;
        }
        self.definitions
            .entry(name)
            .and_modify(|current| {
                if rank > current.rank {
                    *current = NativeDefinition {
                        rank,
                        file,
                        position,
                    };
                }
            })
            .or_insert(NativeDefinition {
                rank,
                file,
                position,
            });
    }
}

/// One file the plugin claimed.
pub struct ClaimedFile<'a> {
    pub handle: usize,
    pub name: &'a str,
    /// The input's place in link order, on the same scale as native inputs.
    pub position: usize,
    pub symbols: Vec<PluginSym>,
}

#[derive(Clone, Copy)]
pub struct ResolutionOptions<'a> {
    pub exports_all: bool,
    /// A relocatable link keeps every prevailing IR definition visible.
    pub preserve_all: bool,
    pub allow_multiple_definitions: bool,
    pub demangle: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
}

/// Where a name's prevailing definition comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Winner {
    /// A native object's definition; IR copies are preempted.
    Native,
    /// The IR definition at (claim, symbol).
    Ir(usize, usize),
}

/// Each defined name's winner, and where the earliest native definition an
/// IR one beat on input order alone sits.
struct Settled {
    winners: FxHashMap<Vec<u8>, Winner>,
    first_outranked_native: Option<usize>,
}

/// Pick each defined name's winner, reporting strong duplicates.
fn settle(
    claimed: &[ClaimedFile<'_>],
    native: &NativeSymbols<'_>,
    options: ResolutionOptions<'_>,
) -> Result<Settled> {
    let symbol_name = |name: &[u8]| -> String {
        bald_args_diagnostics::symbol_name(name, options.demangle).into_owned()
    };
    let mut errors = Vec::new();
    // The strongest IR definition per name, the first one among equals.
    let mut best: FxHashMap<&[u8], (usize, usize)> = Default::default();
    for (claim, file) in claimed.iter().enumerate() {
        for (index, symbol) in file.symbols.iter().enumerate() {
            let Some(rank) = ir_rank(symbol) else {
                continue;
            };
            let Some(&(current_claim, current_index)) = best.get(symbol.name.as_slice()) else {
                best.insert(&symbol.name, (claim, index));
                continue;
            };
            let current = &claimed[current_claim].symbols[current_index];
            let current_rank = ir_rank(current).unwrap_or(0);
            if rank > current_rank {
                best.insert(&symbol.name, (claim, index));
            } else if rank == RANK_STRONG
                && current_rank == RANK_STRONG
                && !symbol.has_comdat
                && !current.has_comdat
                && !options.allow_multiple_definitions
            {
                errors.push(format!(
                    "duplicate symbol: {} defined in both {} and {}",
                    symbol_name(&symbol.name),
                    claimed[current_claim].name,
                    file.name
                ));
            }
        }
    }
    let mut winners = FxHashMap::default();
    let mut first_outranked_native: Option<usize> = None;
    for (name, (claim, index)) in best {
        let symbol = &claimed[claim].symbols[index];
        let rank = ir_rank(symbol).unwrap_or(0);
        let native_wins = native.definitions.get(name).is_some_and(|definition| {
            if definition.rank == RANK_STRONG
                && rank == RANK_STRONG
                && !symbol.has_comdat
                && !options.allow_multiple_definitions
            {
                errors.push(format!(
                    "duplicate symbol: {} defined in both {} and {}",
                    symbol_name(name),
                    claimed[claim].name,
                    definition.file
                ));
            }
            // Equal ranks go to the earlier input, as in GNU ld and lld;
            // equal commons go to the IR so that its size takes part in the
            // merge.
            if definition.rank != rank || rank == RANK_COMMON {
                return definition.rank > rank;
            }
            let native_first = definition.position < claimed[claim].position;
            if !native_first {
                first_outranked_native = Some(
                    first_outranked_native
                        .map_or(definition.position, |first| first.min(definition.position)),
                );
            }
            native_first
        });
        let winner = if native_wins {
            Winner::Native
        } else {
            Winner::Ir(claim, index)
        };
        winners.insert(name.to_vec(), winner);
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n"));
    }
    Ok(Settled {
        winners,
        first_outranked_native,
    })
}

/// The plugin's answers, and where its objects must join the link.
#[derive(Debug)]
pub struct Resolutions {
    /// The LDPR_* answer for every claimed symbol, by plugin handle.
    pub values: Vec<(usize, Vec<c_int>)>,
    /// The position of the first native input holding a definition that an
    /// equal IR one beat by coming earlier. The ordinary resolver keeps the
    /// first of equal definitions, so the compiled objects must precede it;
    /// otherwise they can follow every input.
    pub first_outranked_native: Option<usize>,
}

/// Answer the plugin's resolution query for every claimed symbol.
pub fn build_resolutions(
    claimed: &[ClaimedFile<'_>],
    native: &NativeSymbols<'_>,
    options: ResolutionOptions<'_>,
) -> Result<Resolutions> {
    let Settled {
        winners,
        first_outranked_native,
    } = settle(claimed, native, options)?;
    let values = claimed
        .iter()
        .enumerate()
        .map(|(claim, file)| {
            let values = file
                .symbols
                .iter()
                .enumerate()
                .map(|(index, symbol)| resolve_one(symbol, claim, index, &winners, native, options))
                .collect();
            (file.handle, values)
        })
        .collect();
    Ok(Resolutions {
        values,
        first_outranked_native,
    })
}

fn resolve_one(
    symbol: &PluginSym,
    claim: usize,
    index: usize,
    winners: &FxHashMap<Vec<u8>, Winner>,
    native: &NativeSymbols<'_>,
    options: ResolutionOptions<'_>,
) -> c_int {
    let name = symbol.name.as_slice();
    let winner = winners.get(name).copied();
    match symbol.kind {
        LDPK_UNDEF | LDPK_WEAKUNDEF => match winner {
            Some(Winner::Native) => LDPR_RESOLVED_EXEC,
            Some(Winner::Ir(..)) => LDPR_RESOLVED_IR,
            None if native.definitions.contains_key(name) => LDPR_RESOLVED_EXEC,
            None if native.dynamic.contains(name) => LDPR_RESOLVED_DYN,
            None => LDPR_UNDEF,
        },
        LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON => match winner {
            Some(Winner::Native) => LDPR_PREEMPTED_REG,
            Some(Winner::Ir(winning_claim, winning_index))
                if (winning_claim, winning_index) == (claim, index) =>
            {
                // Native references, a losing native copy (which must not
                // outlive an internalized winner) and partial links need the
                // original symbol. Dynamic roots apply only to symbols the
                // output can export.
                let exportable = !matches!(symbol.visibility, 1 | 2)
                    && options
                        .version_script
                        .is_none_or(|script| script.classify(name).is_some());
                if options.preserve_all
                    || native.references.contains(name)
                    || native.definitions.contains_key(name)
                    || (exportable
                        && (options.exports_all
                            || native.dynamic.contains(name)
                            || options
                                .dynamic_list
                                .is_some_and(|list| list.matches(name, false))))
                {
                    LDPR_PREVAILING_DEF
                } else {
                    LDPR_PREVAILING_DEF_IRONLY
                }
            }
            _ => LDPR_PREEMPTED_IR,
        },
        _ => LDPR_UNDEF,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbol(name: &str, kind: u8) -> PluginSym {
        PluginSym {
            name: name.as_bytes().to_vec(),
            kind,
            visibility: 0,
            size: 0,
            has_comdat: false,
        }
    }

    fn options() -> ResolutionOptions<'static> {
        ResolutionOptions {
            exports_all: false,
            preserve_all: false,
            allow_multiple_definitions: false,
            demangle: false,
            version_script: None,
            dynamic_list: None,
        }
    }

    fn resolve(kind: u8, native: Option<LazySym<'static>>) -> Result<c_int> {
        let claimed = [ClaimedFile {
            handle: 0,
            name: "ir.o",
            position: 1,
            symbols: vec![symbol("x", kind)],
        }];
        let mut symbols = NativeSymbols::default();
        if let Some(native) = native {
            symbols.record(native, "native.o", 0, true);
        }
        Ok(build_resolutions(&claimed, &symbols, options())?.values[0].1[0])
    }

    #[test]
    fn undefined_ir_symbol_reports_dynamic_resolution() {
        let claimed = [ClaimedFile {
            handle: 0,
            name: "ir.o",
            position: 1,
            symbols: vec![symbol("from_dso", LDPK_UNDEF)],
        }];
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"from_dso");
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_RESOLVED_DYN]);
    }

    #[test]
    fn stronger_ir_definitions_beat_weaker_native_ones() {
        let weak = Some(LazySym::Def(b"x"));
        let common = Some(LazySym::Common(b"x"));
        let strong = Some(LazySym::StrongDef(b"x"));
        assert_eq!(resolve(LDPK_DEF, None).unwrap(), LDPR_PREVAILING_DEF_IRONLY);
        assert_eq!(resolve(LDPK_DEF, weak).unwrap(), LDPR_PREVAILING_DEF);
        assert_eq!(resolve(LDPK_DEF, common).unwrap(), LDPR_PREVAILING_DEF);
        assert_eq!(resolve(LDPK_COMMON, weak).unwrap(), LDPR_PREVAILING_DEF);
        assert_eq!(resolve(LDPK_COMMON, common).unwrap(), LDPR_PREVAILING_DEF);
        assert_eq!(resolve(LDPK_COMMON, strong).unwrap(), LDPR_PREEMPTED_REG);
        assert_eq!(resolve(LDPK_WEAKDEF, weak).unwrap(), LDPR_PREEMPTED_REG);
        assert_eq!(resolve(LDPK_WEAKDEF, common).unwrap(), LDPR_PREEMPTED_REG);
        assert_eq!(resolve(LDPK_WEAKDEF, strong).unwrap(), LDPR_PREEMPTED_REG);
    }

    #[test]
    fn unloaded_archive_definitions_do_not_preempt_ir() {
        let claimed = [ClaimedFile {
            handle: 0,
            name: "ir.o",
            position: 1,
            symbols: vec![symbol("x", LDPK_DEF)],
        }];
        let mut native = NativeSymbols::default();
        native.record(LazySym::StrongDef(b"x"), "lib.a(x.o)", 0, false);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    }

    #[test]
    fn strong_duplicates_are_multiple_definitions() {
        let error = resolve(LDPK_DEF, Some(LazySym::StrongDef(b"x"))).unwrap_err();
        assert_eq!(
            error.to_string(),
            "duplicate symbol: x defined in both ir.o and native.o"
        );
        let claimed = [
            ClaimedFile {
                handle: 0,
                name: "a.o",
                position: 0,
                symbols: vec![symbol("x", LDPK_DEF)],
            },
            ClaimedFile {
                handle: 1,
                name: "b.o",
                position: 1,
                symbols: vec![symbol("x", LDPK_DEF)],
            },
        ];
        let native = NativeSymbols::default();
        let error = build_resolutions(&claimed, &native, options()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "duplicate symbol: x defined in both a.o and b.o"
        );
        let allowed = ResolutionOptions {
            allow_multiple_definitions: true,
            ..options()
        };
        let resolutions = build_resolutions(&claimed, &native, allowed).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
        assert_eq!(resolutions.values[1].1, [LDPR_PREEMPTED_IR]);
    }

    #[test]
    fn equal_weak_definitions_go_to_the_earlier_input() {
        let claimed = [ClaimedFile {
            handle: 0,
            name: "ir.o",
            position: 1,
            symbols: vec![symbol("x", LDPK_WEAKDEF)],
        }];
        let mut native = NativeSymbols::default();
        native.record(LazySym::Def(b"x"), "before.o", 0, true);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREEMPTED_REG]);
        assert_eq!(resolutions.first_outranked_native, None);

        let mut native = NativeSymbols::default();
        native.record(LazySym::Def(b"x"), "after.o", 2, true);
        native.record(LazySym::Def(b"x"), "later.o", 3, true);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREVAILING_DEF]);
        assert_eq!(resolutions.first_outranked_native, Some(2));
    }
}
