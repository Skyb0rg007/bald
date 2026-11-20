//! Script expression roots and section-relative alias edges follow the frontend.
use bald_input_types::{FileRef, InputSectionId};
use bald_resolve_types::{Definition, Resolution};
use bald_script_env::{BaseEnv, SectionRef, SymbolOrigin};
use bald_script_expr::{Expr, eval::SymbolSection};
use bald_script_name::Name;
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::RefCell;
pub mod cli;
mod conditional;

/// LLD roots values of active script definitions, while GNU follows actual
/// relocations to section-relative aliases rather than rooting every RHS.
pub fn roots(
    undefined: &[Name],
    script: Option<&Sections>,
    aliases: &[(String, String)],
    resolution: &Resolution<'_>,
    lld: bool,
) -> Option<Vec<Name>> {
    if !lld {
        return None;
    }
    let mut references = Vec::new();
    if let Some(script) = script {
        for declaration in script.phdrs() {
            for e in declaration.at.iter().chain(&declaration.flags) {
                e.value_refs(&mut references);
            }
        }
        for region in script.regions() {
            region.origin.value_refs(&mut references);
            region.length.value_refs(&mut references);
        }
        for command in script.commands() {
            match command {
                Command::Assign(a) => assignment_refs(a, resolution, &mut references),
                Command::Assert(e, _) => e.value_refs(&mut references),
                Command::Output(output) => {
                    for e in output.addr.iter().chain(&output.align).chain(&output.subalign).chain(&output.at) {
                        e.value_refs(&mut references);
                    }
                    for command in &output.body {
                        match command {
                            SecCommand::Assign(a) => assignment_refs(a, resolution, &mut references),
                            SecCommand::Data(d) => d.expr.value_refs(&mut references),
                            SecCommand::Input(_) | SecCommand::Fill(_) => {}
                        }
                    }
                }
                Command::Discard(_) => {}
            }
        }
    }
    references.extend(aliases.iter().map(|(_, target)| target.as_bytes()));
    if references.is_empty() {
        None
    } else {
        Some(undefined.iter().cloned().chain(references.into_iter().map(Into::into)).collect())
    }
}

fn assignment_refs<'a>(a: &'a bald_script_expr::Assign, resolution: &Resolution<'_>, out: &mut Vec<&'a [u8]>) {
    if !a.provide || resolution.active_provide(a.name.as_bytes()) {
        a.expr.value_refs(out);
    }
}

type Value = Option<(u64, SymbolSection)>;
struct AliasEnv<'a, 'link> {
    assignments: FxHashMap<&'a [u8], &'a Expr>,
    resolution: &'a Resolution<'link>,
    files: &'a [FileRef<'link>],
    memo: RefCell<FxHashMap<Vec<u8>, Value>>,
}
impl AliasEnv<'_, '_> {
    fn alias(&self, name: &[u8]) -> Value {
        if let Some(value) = self.memo.borrow().get(name) {
            return value.clone();
        }
        let expr = *self.assignments.get(name)?;
        // A pending entry also bounds cycles between aliases.
        self.memo.borrow_mut().insert(name.to_vec(), None);
        let value = bald_script_expr::eval::eval_in_section(expr, self, None).ok();
        self.memo.borrow_mut().insert(name.to_vec(), value.clone());
        value
    }
}
impl BaseEnv for AliasEnv<'_, '_> {
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        match self.resolution.lookup(name)?.def {
            Definition::Section(symbol) => Some(self.files[symbol.file.index()].symbols[symbol.sym.index()].st_value),
            Definition::Absolute { value, .. } => Some(value),
            Definition::LinkerDefined => self.alias(name).map(|(value, _)| value),
            Definition::Common { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => None,
        }
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        let global = self.resolution.lookup(name)?;
        match global.def {
            Definition::Section(symbol)
                if self.files[symbol.file.index()].sym_real_section(symbol.sym.index()).is_some() =>
            {
                Some(global.name().into())
            }
            Definition::LinkerDefined => match self.alias(name)?.1 {
                SymbolSection::Section(owner)
                | SymbolSection::Input(owner)
                | SymbolSection::BodyDot(owner)
                | SymbolSection::DotIn(owner) => Some(owner),
                SymbolSection::Absolute | SymbolSection::Dot => None,
            },
            Definition::Section(_)
            | Definition::Absolute { .. }
            | Definition::Common { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => None,
        }
    }
    fn symbol_provenance(&self, name: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        let input = self.resolution.lookup(name).is_some_and(|global| {
            matches!(global.def, Definition::Section(_))
                || matches!(global.def, Definition::LinkerDefined)
                    && self.alias(name).is_some_and(|(_, section)| matches!(section, SymbolSection::Input(_)))
        });
        (self.symbol_section(name), if input { SymbolOrigin::Input } else { SymbolOrigin::Ordinary })
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((0, 0))
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
}

/// GNU's script aliases are GC edges only when their typed result belongs
/// to an input section. ABSOLUTE aliases never turn an entry into a root.
pub fn edges(
    script: Option<&Sections>,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
) -> FxHashMap<Vec<u8>, InputSectionId> {
    let Some(script) = script.filter(|script| !script.lld) else {
        return FxHashMap::default();
    };
    let assignments = script
        .effective_assignments()
        .filter(|a| resolution.lookup(&a.name).is_some_and(|g| matches!(g.def, Definition::LinkerDefined)))
        .map(|a| (a.name.as_bytes(), &a.expr))
        .collect();
    let env = AliasEnv { assignments, resolution, files, memo: RefCell::default() };
    env.assignments
        .keys()
        .filter_map(|&name| {
            let (_, SymbolSection::Section(SectionRef::Name(owner)) | SymbolSection::Input(SectionRef::Name(owner))) =
                env.alias(name)?
            else {
                return None;
            };
            let Definition::Section(symbol) = resolution.lookup(&owner)?.def else {
                return None;
            };
            let section = files[symbol.file.index()].sym_real_section(symbol.sym.index())?;
            Some((name.to_vec(), InputSectionId::new(symbol.file, section)))
        })
        .collect()
}

/// GNU still publishes a --defsym alias after its unreferenced target is
/// collected: its script value becomes the absolute zero, unlike the target.
pub fn discarded_alias_values(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    lld: bool,
) {
    if lld {
        return;
    }
    for &index in &resolution.defsym_aliases {
        let global = &mut resolution.globals[index.index()];
        if let Definition::Section(reference) = global.def
            && let Some(section) = files[reference.file.index()].sym_real_section(reference.sym.index())
            && discarded[reference.file.index()].as_ref().is_some_and(|bits| bits[section.index()])
        {
            global.def = Definition::Absolute { value: 0, size: 0, sym_type: 0, version_name: false };
        }
    }
}

#[derive(Default)]
pub struct ScriptReads<'a> {
    /// Read wherever the script stands: an assignment, a data command, an address.
    pub always: Vec<&'a [u8]>,
    /// Read by a `PROVIDE(name = ...)`, which only counts once that
    /// `PROVIDE` is itself taken up.
    pub provides: Vec<(&'a [u8], Vec<&'a [u8]>)>,
    source_always: usize,
    refinable: bool,
}

/// The names a script's expressions read, apart by whether a `PROVIDE`'s
/// expression reads them. `DEFINED()` is not a read.
pub fn script_reads(sections: &Sections) -> ScriptReads<'_> {
    collect_reads(sections, None)
}

/// Refine only definitely absent input names, preserving caller-added roots.
/// The caller must exclude names a later linker phase could still define.
pub fn without_absent<'a>(
    sections: &'a Sections,
    before: &ScriptReads<'a>,
    absent: &dyn Fn(&[u8]) -> bool,
) -> Option<ScriptReads<'a>> {
    if sections.lld || before.provides.is_empty() || !before.refinable {
        return None;
    }
    let changed = std::cell::Cell::new(false);
    let observe = |name: &[u8]| {
        let absent = absent(name);
        changed.set(changed.get() || absent);
        absent
    };
    let mut reads = collect_reads(sections, Some(&observe));
    if !changed.get() {
        return None;
    }
    reads.always.extend_from_slice(before.always.get(before.source_always..)?);
    Some(reads)
}

fn collect_reads<'a>(sections: &'a Sections, absent: Option<&dyn Fn(&[u8]) -> bool>) -> ScriptReads<'a> {
    fn assignment<'a>(
        lld: bool,
        a: &'a bald_script_expr::Assign,
        reads: &mut ScriptReads<'a>,
        provided: &mut FxHashSet<&'a [u8]>,
        selected: &Option<conditional::Reads<'a, '_>>,
    ) {
        if a.provide && !a.is_dot() {
            // GNU takes the first PROVIDE of a demanded name. Later
            // alternatives never evaluate their operands or create demand.
            if !lld && !provided.insert(a.name.as_bytes()) {
                return;
            }
            let mut read = Vec::new();
            conditional::collect(&a.expr, lld, selected, &mut read);
            reads.provides.push((a.name.as_bytes(), read));
        } else {
            conditional::collect(&a.expr, lld, selected, &mut reads.always);
        }
    }
    let mut reads = ScriptReads::default();
    let mut selected = conditional::Reads::new(sections, absent);
    let mut provided = FxHashSet::default();
    // LLD evaluates PHDR AT after script symbols exist; FLAGS is an earlier
    // parser-time expression and must not activate otherwise-unused PROVIDEs.
    for declaration in sections.phdrs() {
        if let Some(expression) = &declaration.at {
            conditional::collect(expression, sections.lld, &selected, &mut reads.always);
        }
    }
    for command in sections.commands().iter() {
        match command {
            Command::Assign(a) => {
                assignment(sections.lld, a, &mut reads, &mut provided, &selected);
                if let Some(selected) = &mut selected {
                    selected.observe(a);
                }
            }
            Command::Assert(e, _) => conditional::collect(e, sections.lld, &selected, &mut reads.always),
            Command::Output(os) => {
                let exprs = [&os.addr, &os.align, &os.subalign, &os.at];
                for e in exprs.into_iter().flatten() {
                    conditional::collect(e, sections.lld, &selected, &mut reads.always);
                }
                for c in &os.body {
                    match c {
                        SecCommand::Assign(a) => {
                            assignment(sections.lld, a, &mut reads, &mut provided, &selected);
                            // Conditional and reordered descriptions may never
                            // contribute this definition to GNU's script walk.
                            if let Some(selected) = &mut selected
                                && os.only_if_write.is_none()
                                && !os.overwrite
                                && !os.ordering_fragment
                                && os.overlay.is_none()
                                && !os.class_reference
                                && !os.special
                            {
                                selected.observe(a);
                            }
                        }
                        SecCommand::Data(d) => {
                            conditional::collect(&d.expr, sections.lld, &selected, &mut reads.always)
                        }
                        SecCommand::Input(_) | SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(_) => {}
        }
    }
    reads.refinable = selected.as_ref().is_some_and(|selected| selected.unknown_defined.get());
    reads.source_always = reads.always.len();
    reads
}
