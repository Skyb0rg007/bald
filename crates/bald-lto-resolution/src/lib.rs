//! Settle each claimed IR symbol against the rest of the link and answer the plugin's resolution query. Strong beats
//! common, then weak; equal weak definitions preserve command-line order, including each IR input's position.
use anyhow::{Result, bail};
use bald_elf_types::{STB_GNU_UNIQUE, STB_WEAK};
use bald_input_types::{LazySym, ObjectFile};
use bald_lto_abi::{
    IrFacts, LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF, LDPR_PREEMPTED_IR, LDPR_PREEMPTED_REG,
    LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP, LDPR_RESOLVED_DYN,
    LDPR_RESOLVED_EXEC, LDPR_RESOLVED_IR, LDPR_UNDEF, PluginSym,
};
use bald_lto_comdat::{Place, Selection};
use bald_resolve_types::merge_visibility;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::hash_map::Entry;
use std::ffi::c_int;
const RANK_WEAK: u8 = 1;
const RANK_COMMON: u8 = 2;
const RANK_STRONG: u8 = 3;
/// GNU's default-version definition also owns the plain linker name.
fn lookup_name(name: &[u8], lld: bool) -> &[u8] {
    if !lld
        && name.contains(&b'@')
        && let Some(at) = name.windows(2).position(|pair| pair == b"@@")
    {
        &name[..at]
    } else {
        name
    }
}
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
    position: Place,
    unique: bool,
}
pub type WeakRescan<'a> = FxHashMap<&'a [u8], (&'a str, u32)>;
/// What the link's native inputs say about each name.
#[derive(Default)]
pub struct NativeSymbols<'a> {
    /// The strongest definition per name; the first one among equals.
    definitions: FxHashMap<&'a [u8], NativeDefinition<'a>>,
    unique_history: FxHashMap<&'a [u8], Vec<NativeDefinition<'a>>>,
    pub lld: bool,
    comdats: FxHashSet<(u64, u32)>,
    pub dynamic: FxHashSet<&'a [u8]>,
    pub dynamic_commons: FxHashSet<&'a [u8]>,
    pub nondefault_visibility: FxHashSet<&'a [u8]>,
    pub references: FxHashSet<&'a [u8]>,
    pub weak_references: Option<Box<FxHashSet<&'a [u8]>>>,
    /// GNU weak references from native archive inputs loaded before codegen.
    pub rescan_weak: Option<Box<WeakRescan<'a>>>,
    /// Names the linker defines over any input's definition (GNU ld and ld.lld's
    /// `--defsym` and script assignments): they preempt IR.
    pub redefined: FxHashSet<&'a [u8]>,
    absolute: FxHashSet<&'a [u8]>,
}
impl<'a> NativeSymbols<'a> {
    /// Names present in the regular/shared linker symbol table before codegen.
    pub fn symbol_names(&self) -> impl Iterator<Item = &[u8]> {
        self.references
            .iter()
            .chain(self.definitions.keys())
            .chain(self.redefined.iter())
            .chain(self.dynamic.iter())
            .copied()
    }
    /// GNU rescans only names still undefined after its original native inputs.
    /// Limit the barrier to existing IR undefined names, with no input rescan.
    pub fn settled_ir_references(&self, names: impl Iterator<Item = &'a [u8]>) -> Option<Box<IrFacts>> {
        let mut facts: Option<Box<IrFacts>> = None;
        for name in names {
            if self.definitions.get(name).is_some_and(|definition| definition.rank != RANK_COMMON) {
                facts.get_or_insert_with(Default::default).definitions.push((name.to_vec(), 0));
            } else if self.dynamic.contains(name) {
                facts.get_or_insert_with(Default::default).shared_definitions.push(name.to_vec());
            }
        }
        facts
    }
    /// Unselected archive members cannot preempt or duplicate IR.
    pub fn record(&mut self, symbol: LazySym<'a>, file: &'a str, position: Place, loaded: bool) {
        self.record_binding(symbol, file, position, loaded, false);
    }
    /// Whether loaded native inputs already settled this name before codegen.
    pub fn defines(&self, name: &[u8], keep_commons: bool) -> bool {
        self.definitions.get(name).is_some_and(|definition| keep_commons || definition.rank != RANK_COMMON)
    }
    pub fn record_object(
        &mut self,
        object: &'a ObjectFile<'a>,
        position: Place,
        preserve: &mut impl FnMut(&[u8]) -> bool,
    ) -> Result<()> {
        let mut discarded: Option<Vec<bool>> = None;
        for group in object.comdat_groups.iter().filter(|group| group.comdat) {
            if self.comdats.insert((group.confirm, group.sig_len)) {
                continue;
            }
            let mask = discarded.get_or_insert_with(|| vec![false; object.sections.len()]);
            for section in group.members {
                let Some(lost) = mask.get_mut(section.index()) else {
                    bail!("{}: group member section index out of range", object.name);
                };
                *lost = true;
            }
        }
        self.record_symbols(object, position, discarded.as_deref(), preserve);
        Ok(())
    }
    pub fn record_object_selected(
        &mut self,
        object: &'a ObjectFile<'a>,
        position: Place,
        discarded: Option<&[bool]>,
        preserve: &mut impl FnMut(&[u8]) -> bool,
    ) -> Result<()> {
        anyhow::ensure!(
            discarded.is_none_or(|mask| mask.len() == object.sections.len()),
            "LTO COMDAT mask has the wrong extent"
        );
        self.record_symbols(object, position, discarded, preserve);
        Ok(())
    }
    fn record_symbols(
        &mut self,
        object: &'a ObjectFile<'a>,
        position: Place,
        discarded: Option<&[bool]>,
        preserve: &mut impl FnMut(&[u8]) -> bool,
    ) {
        for (index, symbol) in object.symbols.iter().enumerate().skip(object.first_global) {
            let name = object.sym_name(symbol);
            if discarded.is_some_and(|mask| object.sym_real_section(index).is_some_and(|section| mask[section.index()]))
            {
                // A discarded native group cannot preempt a surviving IR
                // definition. Preserve references without reviving its definition.
                if preserve(name) {
                    self.references.insert(name);
                }
                continue;
            }
            if symbol.st_other & 3 != 0 && self.dynamic_commons.contains(name) {
                self.nondefault_visibility.insert(name);
            }
            if symbol.is_abs() {
                self.absolute.insert(name);
            }
            let summary = if symbol.is_undef() {
                if symbol.binding() == STB_WEAK {
                    if !self.lld && (object.origin.extraction_order() != 0 || object.origin.archive_name_len() != 0) {
                        self.rescan_weak
                            .get_or_insert_with(Default::default)
                            .entry(name)
                            .or_insert((object.name, object.origin.rank()));
                    }
                    LazySym::WeakUndef(name)
                } else {
                    LazySym::StrongUndef(name)
                }
            } else if symbol.is_common() {
                LazySym::Common(name)
            } else if symbol.binding() == STB_WEAK {
                LazySym::Def(name)
            } else {
                LazySym::StrongDef(name)
            };
            self.record_binding(summary, object.name, position, true, self.lld && symbol.binding() == STB_GNU_UNIQUE);
            // A default version defines the plain name too, even when that name is localized by an export policy.
            // Decide preemption before the plugin can internalize a losing weak IR definition.
            if object.versioned_globals
                && !symbol.is_undef()
                && let Some(at) = name.windows(2).position(|pair| pair == b"@@")
            {
                let plain = &name[..at];
                let alias = if symbol.is_common() {
                    LazySym::Common(plain)
                } else if symbol.binding() == STB_WEAK {
                    LazySym::Def(plain)
                } else {
                    LazySym::StrongDef(plain)
                };
                self.record_binding(alias, object.name, position, true, self.lld && symbol.binding() == STB_GNU_UNIQUE);
            }
        }
    }
    fn record_binding(&mut self, symbol: LazySym<'a>, file: &'a str, position: Place, loaded: bool, unique: bool) {
        let (name, rank) = match symbol {
            LazySym::StrongDef(name) => (name, RANK_STRONG),
            LazySym::Common(name) => (name, RANK_COMMON),
            LazySym::Def(name) => (name, RANK_WEAK),
            // A weak reference binds to a definition that exists, so the IR
            // copy must survive codegen as much as for a strong one.
            LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => {
                self.references.insert(name);
                if self.lld && matches!(symbol, LazySym::WeakUndef(_)) {
                    self.weak_references.get_or_insert_with(Default::default).insert(name);
                }
                return;
            }
        };
        if !loaded {
            return;
        }
        let rank = if unique { RANK_WEAK } else { rank };
        let incoming = NativeDefinition { rank, file, position, unique };
        match self.definitions.entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(incoming);
            }
            Entry::Occupied(mut slot) => {
                let current = slot.get_mut();
                if unique || current.unique || !self.unique_history.is_empty() {
                    if let Some(history) = self.unique_history.get_mut(name) {
                        history.push(incoming);
                    } else if unique || current.unique {
                        self.unique_history.insert(name, vec![*current, incoming]);
                    }
                }
                if rank > current.rank || (rank == current.rank && position.before(current.position)) {
                    *current = incoming;
                }
            }
        }
    }
}
/// One file the plugin claimed.
pub struct ClaimedFile<'a> {
    pub handle: usize,
    /// Claimed while probing COMMON, without publishing archive definitions.
    pub probed: bool,
    pub plugin: usize,
    pub name: &'a str,
    /// The input's place in link order, on the same scale as native inputs.
    pub position: Place,
    pub symbols: Vec<PluginSym>,
    /// A member of an `--exclude-libs` archive: none of its definitions is
    /// exported, so only native references keep them.
    pub excluded: bool,
}
#[derive(Clone, Copy)]
pub struct ResolutionOptions<'a> {
    pub exports_all: bool,
    /// A relocatable link preserves definitions for later native links; GNU
    /// still lets the plugin omit discardable IR-only copies.
    pub preserve_all: bool,
    pub allow_multiple_definitions: bool,
    pub duplicate_warnings: Option<&'a bald_args_diagnostics::Diagnostics>,
    pub lld: bool,
    pub comdats: Option<&'a Selection>,
    pub demangle: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
}
/// Where a name's prevailing definition comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Winner {
    /// A native object's definition; IR copies are preempted.
    Native,
    Dynamic,
    /// The IR definition at (claim, symbol).
    Ir(usize, usize),
}
/// Pick each defined name's winner, reporting strong duplicates.
fn settle(
    claimed: &[ClaimedFile<'_>],
    native: &NativeSymbols<'_>,
    options: ResolutionOptions<'_>,
) -> Result<FxHashMap<Vec<u8>, Winner>> {
    let symbol_name = |name: &[u8]| -> String {
        bald_args_diagnostics::symbol_name(name, options.demangle, options.lld).into_owned()
    };
    let mut errors = Vec::new();
    // The strongest IR definition per name, the first one among equals.
    let first = |claim: usize, other: usize| claimed[claim].position.before(claimed[other].position);
    let mut best: FxHashMap<&[u8], (usize, usize)> = Default::default();
    let mut nondefault = FxHashSet::default();
    let mut unique_ir: FxHashMap<&[u8], Vec<(usize, usize)>> = Default::default();
    for (claim, file) in claimed.iter().enumerate() {
        for (index, symbol) in file.symbols.iter().enumerate() {
            if !native.dynamic_commons.is_empty()
                && !file.probed
                && symbol.visibility != 0
                && native.dynamic_commons.contains(lookup_name(&symbol.name, options.lld))
            {
                nondefault.insert(lookup_name(&symbol.name, options.lld));
            }
            if options.comdats.is_some_and(|groups| groups.ir_lost(claim, index)) {
                continue;
            }
            let Some(rank) = ir_rank(symbol) else {
                continue;
            };
            let name = lookup_name(&symbol.name, options.lld);
            let Some(&(current_claim, current_index)) = best.get(name) else {
                best.insert(name, (claim, index));
                continue;
            };
            if let Some(history) = unique_ir.get_mut(name) {
                history.push((claim, index));
            } else if native.unique_history.contains_key(name) || native.definitions.get(name).is_some_and(|d| d.unique)
            {
                unique_ir.insert(name, vec![(current_claim, current_index), (claim, index)]);
            }
            let current = &claimed[current_claim].symbols[current_index];
            let current_rank = ir_rank(current).unwrap_or(0);
            // GNU's COMMON probe only shows a member to the plugin: any loaded IR definition prevails.
            if file.probed != claimed[current_claim].probed {
                if !file.probed {
                    best.insert(name, (claim, index));
                }
                continue;
            }
            if rank > current_rank || rank == RANK_COMMON && current_rank == RANK_COMMON && symbol.size > current.size {
                best.insert(name, (claim, index));
            } else if rank == RANK_STRONG && current_rank == RANK_STRONG && !options.allow_multiple_definitions {
                bald_args_diagnostics::report_duplicate(
                    options.duplicate_warnings,
                    &mut errors,
                    format!(
                        "duplicate symbol: {} defined in both {} and {}",
                        symbol_name(&symbol.name),
                        claimed[current_claim].name,
                        file.name
                    ),
                    options.lld,
                );
            } else if rank == current_rank
                && (rank != RANK_COMMON || symbol.size == current.size)
                && first(claim, current_claim)
            {
                best.insert(name, (claim, index));
            }
        }
    }
    let mut winners = FxHashMap::default();
    for (name, (claim, index)) in best {
        if native.redefined.contains(name) {
            winners.insert(name.to_vec(), Winner::Native);
            continue;
        }
        let definition = native.definitions.get(name);
        let history = native
            .unique_history
            .get(name)
            .map(Vec::as_slice)
            .or_else(|| definition.filter(|d| d.unique && unique_ir.contains_key(name)).map(std::slice::from_ref));
        if let Some(history) = history {
            winners.insert(
                name.to_vec(),
                settle_unique(
                    name,
                    history,
                    unique_ir.get(name).map_or(std::slice::from_ref(&(claim, index)), Vec::as_slice),
                    claimed,
                    options,
                )?,
            );
            continue;
        }
        let symbol = &claimed[claim].symbols[index];
        let rank = ir_rank(symbol).unwrap_or(0);
        let native_wins = definition.is_some_and(|definition| {
            if claimed[claim].probed {
                return true;
            }
            if (definition.rank == RANK_STRONG || definition.unique)
                && rank == RANK_STRONG
                && !options.allow_multiple_definitions
            {
                bald_args_diagnostics::report_duplicate(
                    options.duplicate_warnings,
                    &mut errors,
                    format!(
                        "duplicate symbol: {} defined in both {} and {}",
                        symbol_name(name),
                        claimed[claim].name,
                        definition.file
                    ),
                    options.lld,
                );
            }
            // Equal ranks go to the earlier input, as in GNU ld and lld; equal commons go to the IR so that its size
            // takes part in the merge.
            if definition.unique && rank == RANK_COMMON {
                return true;
            }
            if definition.rank != rank || rank == RANK_COMMON {
                return definition.rank > rank;
            }
            definition.position.before(claimed[claim].position)
        });
        let winner = if native_wins {
            Winner::Native
        } else if !options.lld
            && rank == RANK_COMMON
            && !nondefault.contains(name)
            && !native.nondefault_visibility.contains(name)
            && native.dynamic_commons.contains(name)
        {
            Winner::Dynamic
        } else {
            Winner::Ir(claim, index)
        };
        winners.insert(name.to_vec(), winner);
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n"));
    }
    Ok(winners)
}
fn settle_unique(
    name: &[u8],
    native: &[NativeDefinition<'_>],
    ir: &[(usize, usize)],
    claimed: &[ClaimedFile<'_>],
    options: ResolutionOptions<'_>,
) -> Result<Winner> {
    let event = |(claim, index): (usize, usize)| {
        let file = &claimed[claim];
        let symbol = &file.symbols[index];
        (
            NativeDefinition {
                rank: ir_rank(symbol).expect("IR definition"),
                file: file.name,
                position: file.position,
                unique: false,
            },
            Winner::Ir(claim, index),
        )
    };
    let mut history = Vec::with_capacity(native.len() + ir.len());
    history.extend(native.iter().map(|&definition| (definition, Winner::Native)));
    history.extend(ir.iter().copied().map(event));
    history.sort_by_key(|(definition, _)| definition.position.index);
    settle_unique_history(name, history.into_iter(), options)
}
fn settle_unique_history<'a>(
    name: &[u8],
    mut history: impl Iterator<Item = (NativeDefinition<'a>, Winner)>,
    options: ResolutionOptions<'_>,
) -> Result<Winner> {
    let mut selected = history.next().expect("UNIQUE history");
    let mut losing_unique = None;
    for incoming in history {
        let (previous, _) = selected;
        let (current, _) = incoming;
        if current.rank == RANK_COMMON && previous.unique {
            continue;
        }
        let collision = (current.rank == RANK_STRONG
            && (previous.rank == RANK_STRONG || previous.unique || losing_unique.is_some()))
            || (current.unique
                && (previous.rank == RANK_STRONG
                    || previous.unique
                    || (previous.rank == RANK_COMMON && losing_unique.is_some())));
        if collision && !options.allow_multiple_definitions {
            let message = format!(
                "duplicate symbol: {} defined in both {} and {}",
                bald_args_diagnostics::symbol_name(name, options.demangle, options.lld),
                losing_unique.unwrap_or(previous.file),
                current.file
            );
            if let Some(diagnostics) = options.duplicate_warnings {
                if options.lld {
                    diagnostics.warn(format_args!("{message}"));
                } else {
                    diagnostics.recovered_error(format_args!("{message}"));
                }
            } else {
                bail!("{message}");
            }
        }
        if collision
            && (options.allow_multiple_definitions || options.duplicate_warnings.is_some())
            && current.rank <= previous.rank
            && !(current.unique && previous.rank == RANK_COMMON)
        {
            continue;
        }
        if current.rank > previous.rank
            || (current.unique && previous.rank == RANK_COMMON)
            || (current.rank == RANK_WEAK && previous.rank == RANK_WEAK && current.position.before(previous.position))
        {
            selected = incoming;
        } else if current.unique && previous.rank == RANK_WEAK && losing_unique.is_none() {
            losing_unique = Some(current.file);
        }
    }
    Ok(selected.1)
}
/// The plugin's answers.
#[derive(Debug)]
pub struct Resolutions {
    /// The LDPR_* answer for every claimed symbol, by plugin handle.
    pub values: Vec<(usize, Vec<c_int>)>,
    pub visibility: FxHashMap<Vec<u8>, u8>,
    pub plugin_definitions: Vec<Vec<u8>>,
    pub common_definitions: Vec<Vec<u8>>,
}
/// Answer the plugin's resolution query for every claimed symbol.
pub fn build_resolutions(
    claimed: &[ClaimedFile<'_>],
    native: &NativeSymbols<'_>,
    options: ResolutionOptions<'_>,
) -> Result<Resolutions> {
    let winners = settle(claimed, native, options)?;
    let mut visibility = FxHashMap::default();
    for (claim, file) in claimed.iter().enumerate() {
        for (index, symbol) in file.symbols.iter().enumerate() {
            if !options.lld
                && (options.allow_multiple_definitions || options.duplicate_warnings.is_some())
                && symbol.kind == LDPK_DEF
                && winners.get(lookup_name(&symbol.name, options.lld)) != Some(&Winner::Ir(claim, index))
                && !options.comdats.is_some_and(|groups| groups.ir_lost(claim, index))
            {
                continue;
            }
            if symbol.visibility != 0 {
                let current = visibility.entry(symbol.name.clone()).or_insert(0);
                *current = merge_visibility(*current, symbol.visibility);
            }
        }
    }
    let values = claimed
        .iter()
        .enumerate()
        .map(|(claim, file)| {
            let values = file
                .symbols
                .iter()
                .enumerate()
                .map(|(index, symbol)| {
                    let at = (claim, index, file.excluded);
                    resolve_one(symbol, at, claimed, &winners, native, options, &visibility)
                })
                .collect();
            (file.handle, values)
        })
        .collect();
    // Reuse settlement's owned keys instead of cloning every winning name again.
    let mut common_definitions = Vec::new();
    let plugin_definitions = if options.lld {
        Vec::new()
    } else {
        let mut definitions = Vec::with_capacity(winners.len());
        for (name, winner) in winners {
            if let Winner::Ir(claim, index) = winner {
                let symbol = &claimed[claim].symbols[index];
                let original = &symbol.name;
                if symbol.kind == LDPK_COMMON {
                    common_definitions.push(original.clone());
                }
                // Default-version lookup keys omit @@VERSION; retain the raw identity.
                definitions.push(if original.len() == name.len() { name } else { original.clone() });
            }
        }
        definitions
    };
    Ok(Resolutions { values, visibility, plugin_definitions, common_definitions })
}
/// `at` is the symbol's (claim, index), and whether its file is excluded.
fn resolve_one(
    symbol: &PluginSym,
    (claim, index, excluded): (usize, usize, bool),
    claimed: &[ClaimedFile<'_>],
    winners: &FxHashMap<Vec<u8>, Winner>,
    native: &NativeSymbols<'_>,
    options: ResolutionOptions<'_>,
    visibility: &FxHashMap<Vec<u8>, u8>,
) -> c_int {
    if matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON)
        && options.comdats.is_some_and(|groups| groups.ir_lost(claim, index))
    {
        return LDPR_PREEMPTED_REG;
    }
    let name = symbol.name.as_slice();
    let lookup = lookup_name(name, options.lld);
    let winner = winners.get(lookup).copied();
    if options.lld
        && matches!(symbol.kind, LDPK_UNDEF | LDPK_WEAKUNDEF)
        && (native.redefined.contains(name) || native.absolute.contains(name))
    {
        return LDPR_UNDEF;
    }
    match symbol.kind {
        LDPK_UNDEF | LDPK_WEAKUNDEF => match winner {
            Some(Winner::Native) => LDPR_RESOLVED_EXEC,
            Some(Winner::Dynamic) => LDPR_RESOLVED_DYN,
            None if native.redefined.contains(lookup) => LDPR_RESOLVED_EXEC,
            Some(Winner::Ir(owner, _)) if claimed[owner].plugin != claimed[claim].plugin => LDPR_RESOLVED_EXEC,
            Some(Winner::Ir(..)) => LDPR_RESOLVED_IR,
            None if native.definitions.contains_key(lookup) => LDPR_RESOLVED_EXEC,
            None if native.dynamic.contains(lookup) => LDPR_RESOLVED_DYN,
            None => LDPR_UNDEF,
        },
        LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON => match winner {
            Some(Winner::Native) => LDPR_PREEMPTED_REG,
            Some(Winner::Dynamic) => LDPR_RESOLVED_DYN,
            Some(Winner::Ir(winning_claim, winning_index)) if (winning_claim, winning_index) == (claim, index) => {
                // Native references, a losing native copy (which must not outlive an internalized winner) and partial
                // links need the original symbol. Dynamic roots apply only to symbols the output can export. LLD lets a
                // matching version-script global override --exclude-libs. GNU keeps the archive localized.
                let explicit_export = excluded
                    && !name.contains(&b'@')
                    && options.version_script.is_some_and(|script| script.overrides_archive_exclusion(name));
                let exportable = (!excluded || explicit_export)
                    && !matches!(visibility.get(name).copied().unwrap_or(symbol.visibility), 1 | 2)
                    && options.version_script.is_none_or(|script| script.classify(name).is_some());
                if options.preserve_all && options.lld
                    || native.references.contains(lookup)
                    || native.definitions.contains_key(lookup)
                    // LLD treats an explicit export as visible to regular
                    // objects, even for omittable linkonce_odr definitions.
                    || (options.lld
                        && exportable
                        && (native.dynamic.contains(lookup)
                            || options.dynamic_list.is_some_and(|list| list.matches(name, symbol.kind == LDPK_COMMON))))
                {
                    LDPR_PREVAILING_DEF
                } else if !options.lld && options.preserve_all
                    || exportable
                        && (native.dynamic.contains(name)
                            || options.exports_all
                            || (!options.lld
                                && options
                                    .dynamic_list
                                    .is_some_and(|list| list.matches(name, symbol.kind == LDPK_COMMON))))
                {
                    LDPR_PREVAILING_DEF_IRONLY_EXP
                } else {
                    LDPR_PREVAILING_DEF_IRONLY
                }
            }
            Some(Winner::Ir(owner, _)) if claimed[owner].plugin != claimed[claim].plugin => LDPR_PREEMPTED_REG,
            _ => LDPR_PREEMPTED_IR,
        },
        _ => LDPR_UNDEF,
    }
}

/// The names claimed IR references strongly, once each, and those of them no claimed file defines. References codegen
/// adds later, such as library calls, are not among them.
pub type References<'a> = (Vec<&'a [u8]>, Vec<&'a [u8]>, Option<Box<IrFacts>>);
pub fn strong_references<'a>(claimed: &'a [ClaimedFile<'_>], lld: bool) -> References<'a> {
    let mut original = lld.then(Box::<IrFacts>::default);
    let symbols = || claimed.iter().flat_map(|file| &file.symbols);
    let defined: FxHashSet<&[u8]> = (symbols())
        .inspect(|symbol| {
            if let Some(original) = &mut original {
                match symbol.kind {
                    LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON => {
                        original.definitions.push((symbol.name.clone(), symbol.visibility))
                    }
                    LDPK_WEAKUNDEF => original.weak_undefined.push(symbol.name.clone()),
                    _ => {}
                }
            }
        })
        .filter(|symbol| [LDPK_DEF, LDPK_WEAKDEF, LDPK_COMMON].contains(&symbol.kind))
        .map(|symbol| lookup_name(&symbol.name, lld))
        .collect();
    let mut seen = FxHashSet::default();
    let references: Vec<&[u8]> = (symbols())
        .filter(|symbol| symbol.kind == LDPK_UNDEF && seen.insert(symbol.name.as_slice()))
        .map(|symbol| symbol.name.as_slice())
        .collect();
    if let Some(original) = &mut original {
        original.weak_undefined.retain(|name| !seen.contains(name.as_slice()));
    }
    let undefined = (references.iter().copied()).filter(|name| !defined.contains(lookup_name(name, lld))).collect();
    (references, undefined, original)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbol(name: &str, kind: u8) -> PluginSym {
        PluginSym { name: name.as_bytes().to_vec(), kind, visibility: 0, size: 0, has_comdat: false }
    }

    fn options() -> ResolutionOptions<'static> {
        ResolutionOptions {
            exports_all: false,
            preserve_all: false,
            allow_multiple_definitions: false,
            duplicate_warnings: None,
            lld: false,
            comdats: None,
            demangle: false,
            version_script: None,
            dynamic_list: None,
        }
    }

    fn resolve(kind: u8, native: Option<LazySym<'static>>) -> Result<c_int> {
        let claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "ir.o",
            position: Place::at(1),
            symbols: vec![symbol("x", kind)],
            excluded: false,
        }];
        let mut symbols = NativeSymbols::default();
        if let Some(native) = native {
            symbols.record(native, "native.o", Place::at(0), true);
        }
        Ok(build_resolutions(&claimed, &symbols, options())?.values[0].1[0])
    }

    #[test]
    fn unique_history_preserves_ir_order_common_and_linker_overrides() {
        let mut claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "ir.o",
            position: Place::at(1),
            symbols: vec![symbol("x", LDPK_DEF)],
            excluded: false,
        }];
        let mut native = NativeSymbols { lld: true, ..NativeSymbols::default() };
        native.record_binding(LazySym::StrongDef(b"x"), "unique.o", Place::at(0), true, true);
        native.record(LazySym::StrongDef(b"x"), "tail.o", Place::at(2), true);
        let opts = ResolutionOptions { lld: true, allow_multiple_definitions: true, ..options() };
        assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF]);
        assert!(
            build_resolutions(
                &claimed,
                &native,
                ResolutionOptions { allow_multiple_definitions: false, duplicate_warnings: None, ..opts }
            )
            .is_err()
        );
        native.redefined.insert(b"x");
        assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREEMPTED_REG]);
        native.redefined.clear();
        claimed[0].symbols[0].kind = LDPK_COMMON;
        // The native tail is strong; remove it to isolate UNIQUE/IR-COMMON.
        let mut native = NativeSymbols { lld: true, ..NativeSymbols::default() };
        native.record_binding(LazySym::StrongDef(b"x"), "unique.o", Place::at(0), true, true);
        assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREEMPTED_REG]);
    }

    #[test]
    fn one_native_unique_still_observes_two_ir_arrivals() {
        let claimed = [
            ClaimedFile {
                handle: 0,
                probed: false,
                plugin: 0,
                name: "weak-ir.o",
                position: Place::at(0),
                symbols: vec![symbol("x", LDPK_WEAKDEF)],
                excluded: false,
            },
            ClaimedFile {
                handle: 1,
                probed: false,
                plugin: 0,
                name: "common-ir.o",
                position: Place::at(2),
                symbols: vec![symbol("x", LDPK_COMMON)],
                excluded: false,
            },
        ];
        let mut native = NativeSymbols { lld: true, ..NativeSymbols::default() };
        native.record_binding(LazySym::StrongDef(b"x"), "unique.o", Place::at(1), true, true);
        let opts = ResolutionOptions { lld: true, ..options() };
        let result = build_resolutions(&claimed, &native, opts).unwrap();
        assert_eq!(result.values[0].1, [LDPR_PREEMPTED_IR]);
        assert_eq!(result.values[1].1, [LDPR_PREVAILING_DEF]);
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
    fn native_weak_references_keep_ir_definitions() {
        let claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "ir.o",
            position: Place::at(1),
            symbols: vec![symbol("x", LDPK_DEF)],
            excluded: false,
        }];
        let mut native = NativeSymbols::default();
        native.record(LazySym::WeakUndef(b"x"), "native.o", Place::at(0), true);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREVAILING_DEF]);
    }

    #[test]
    fn unloaded_archive_definitions_do_not_preempt_ir() {
        let claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "ir.o",
            position: Place::at(1),
            symbols: vec![symbol("x", LDPK_DEF)],
            excluded: false,
        }];
        let mut native = NativeSymbols::default();
        native.record(LazySym::StrongDef(b"x"), "lib.a(x.o)", Place::at(0), false);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    }

    #[test]
    fn strong_duplicates_are_multiple_definitions() {
        let error = resolve(LDPK_DEF, Some(LazySym::StrongDef(b"x"))).unwrap_err();
        assert_eq!(error.to_string(), "duplicate symbol: x defined in both ir.o and native.o");
        let claimed = [
            ClaimedFile {
                handle: 0,
                probed: false,
                plugin: 0,
                name: "a.o",
                position: Place::at(0),
                symbols: vec![symbol("x", LDPK_DEF)],
                excluded: false,
            },
            ClaimedFile {
                handle: 1,
                probed: false,
                plugin: 0,
                name: "b.o",
                position: Place::at(1),
                symbols: vec![symbol("x", LDPK_DEF)],
                excluded: false,
            },
        ];
        let native = NativeSymbols::default();
        let error = build_resolutions(&claimed, &native, options()).unwrap_err();
        assert_eq!(error.to_string(), "duplicate symbol: x defined in both a.o and b.o");
        let allowed = ResolutionOptions { allow_multiple_definitions: true, ..options() };
        let resolutions = build_resolutions(&claimed, &native, allowed).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
        assert_eq!(resolutions.values[1].1, [LDPR_PREEMPTED_IR]);
    }

    #[test]
    fn equal_weak_definitions_go_to_the_earlier_input() {
        let claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "ir.o",
            position: Place::at(1),
            symbols: vec![symbol("x", LDPK_WEAKDEF)],
            excluded: false,
        }];
        let mut native = NativeSymbols::default();
        native.record(LazySym::Def(b"x"), "before.o", Place::at(0), true);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREEMPTED_REG]);

        let mut native = NativeSymbols::default();
        native.record(LazySym::Def(b"x"), "after.o", Place::at(2), true);
        native.record(LazySym::Def(b"x"), "later.o", Place::at(3), true);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREVAILING_DEF]);
    }

    #[test]
    fn equal_archive_definitions_go_to_the_first_extracted_member() {
        let member = |index, extracted| Place { index, extracted };
        let claimed = [
            ClaimedFile {
                handle: 0,
                probed: false,
                plugin: 0,
                name: "lib.a(f0.o)",
                position: member(1, 2),
                symbols: vec![symbol("x", LDPK_WEAKDEF)],
                excluded: false,
            },
            ClaimedFile {
                handle: 1,
                probed: false,
                plugin: 0,
                name: "lib.a(f1.o)",
                position: member(2, 1),
                symbols: vec![symbol("x", LDPK_WEAKDEF)],
                excluded: false,
            },
        ];
        let resolutions = build_resolutions(&claimed, &NativeSymbols::default(), options());
        let values = resolutions.unwrap().values;
        assert_eq!(values[0].1, [LDPR_PREEMPTED_IR]);
        assert_eq!(values[1].1, [LDPR_PREVAILING_DEF_IRONLY]);

        let mut native = NativeSymbols::default();
        native.record(LazySym::Def(b"x"), "lib.a(n.o)", member(0, 3), true);
        let values = build_resolutions(&claimed[..1], &native, options()).unwrap().values;
        assert_eq!(values[0].1, [LDPR_PREVAILING_DEF]);
        native.record(LazySym::Def(b"x"), "lib.a(m.o)", member(3, 1), true);
        let values = build_resolutions(&claimed[..1], &native, options()).unwrap().values;
        assert_eq!(values[0].1, [LDPR_PREEMPTED_REG]);
    }

    #[test]
    fn linker_redefined_names_preempt_ir() {
        let claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "ir.o",
            position: Place::at(0),
            symbols: vec![symbol("x", LDPK_DEF), symbol("y", LDPK_UNDEF)],
            excluded: false,
        }];
        let mut native = NativeSymbols::default();
        native.redefined.extend([&b"x"[..], b"y"]);
        let resolutions = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(resolutions.values[0].1, [LDPR_PREEMPTED_REG, LDPR_RESOLVED_EXEC]);
    }

    #[test]
    fn lld_explicit_exports_require_regular_visibility_but_default_exports_do_not() {
        let mut claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "ir.o",
            position: Place::at(0),
            symbols: vec![symbol("x", LDPK_WEAKDEF)],
            excluded: false,
        }];
        let native = NativeSymbols::default();
        let mut list = bald_version_script::DynamicList::default();
        list.add_str("x");
        for lld in [false, true] {
            let opts = ResolutionOptions { lld, exports_all: true, ..options() };
            let default = build_resolutions(&claimed, &native, opts).unwrap();
            assert_eq!(default.values[0].1, [LDPR_PREVAILING_DEF_IRONLY_EXP]);
            let explicit =
                build_resolutions(&claimed, &native, ResolutionOptions { dynamic_list: Some(&list), ..opts }).unwrap();
            assert_eq!(explicit.values[0].1, [if lld { LDPR_PREVAILING_DEF } else { LDPR_PREVAILING_DEF_IRONLY_EXP }]);
        }
        claimed[0].excluded = true;
        let opts = ResolutionOptions { lld: true, dynamic_list: Some(&list), ..options() };
        assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
        claimed[0].excluded = false;
        claimed[0].symbols[0].visibility = 2;
        assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    }

    #[test]
    fn excluded_archive_definitions_are_not_exported() {
        let mut claimed = [ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "lib.a(x.o)",
            position: Place::at(0),
            symbols: vec![symbol("x", LDPK_DEF)],
            excluded: true,
        }];
        let exports_all = ResolutionOptions { exports_all: true, ..options() };
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"x");
        let values = build_resolutions(&claimed, &native, exports_all).unwrap().values;
        assert_eq!(values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
        native.references.insert(b"x");
        let values = build_resolutions(&claimed, &native, exports_all).unwrap().values;
        assert_eq!(values[0].1, [LDPR_PREVAILING_DEF]);
        native.references.clear();
        claimed[0].excluded = false;
        let values = build_resolutions(&claimed, &native, exports_all).unwrap().values;
        assert_eq!(values[0].1, [LDPR_PREVAILING_DEF_IRONLY_EXP]);
    }
}
