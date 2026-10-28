//! Shared linker-script layout state and expression environment.
use anyhow::Result;
use bald_elf_types::SHN_ABS;
use bald_input_types::{FileRef, GlobalId, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Placement, Segment};
use bald_layout_script_types::{
    LinkerMade, MemoryRegionUsage, ReplayOut, ScriptDataSite, ScriptDot, ScriptSecPlan, ScriptWrite,
};
use bald_resolve_types::{Definition, Resolution};
use bald_script_env::{BaseEnv, SectionRef};
use bald_script_expr::AssignId;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;
use bald_script_symbol_types::snapshots::{Region, SectionSnapshot};
use rustc_hash::FxHashMap;
/// GNU empty sections leave dot unchanged; ADDR/ALIGNOF retain their measured positions.
#[derive(Default)]
pub struct EmptySections {
    pub next_section: Option<usize>,
    /// Final raw traversal cursor, distinct from a data command's own address.
    pub memory_cursor: Option<u64>,
    /// Always-made backend sections and their alignments, listed or absent.
    pub made: &'static [(&'static [u8], u64)],
    /// Unemitted listed sections by name: measured (address, alignment).
    pub listed: FxHashMap<Vec<u8>, (u64, u64)>,
    pub load_addresses: FxHashMap<Vec<u8>, u64>,
}
impl EmptySections {
    pub fn new(made: &'static [(&'static [u8], u64)]) -> Self {
        Self {
            made,
            ..Self::default()
        }
    }
    /// The always-made backend sections for the target.
    pub fn made(arch: bald_elf_types::Arch) -> &'static [(&'static [u8], u64)] {
        bald_script_symbol_types::snapshots::made_sections(arch)
    }
    fn made_align(&self, name: &[u8]) -> Option<u64> {
        let made = self.made.iter().find(|(made, _)| *made == name);
        made.map(|&(_, align)| align)
    }
}
pub struct LayoutEnv<'a> {
    /// LLD partial LOADADDR observes the walk VMA, ignoring AT/AT> clauses.
    pub relocatable: bool,
    pub assignment: Option<&'a [u8]>,
    pub sc: &'a Sections,
    pub dot: u64,
    pub dot_section: Option<usize>,
    pub syms: &'a FxHashMap<Vec<u8>, u64>,
    /// The section each of `syms` is relative to, as ld assigned it.
    pub sym_sections: &'a FxHashMap<Vec<u8>, SymbolSection>,
    /// Previous-pass values for names read above their assignments.
    pub previous: Option<ScriptSymbols<'a>>,
    /// Deferred ASSERT failures during convergence; None once addresses are final.
    pub asserts: Option<&'a std::cell::RefCell<Vec<Vec<u8>>>>,
    /// Earlier assignments in this section body, consulted before `syms`.
    pub body: &'a FxHashMap<Vec<u8>, (u64, SymbolSection)>,
    pub outsecs: &'a [OutputSection],
    pub placed: &'a [bool],
    pub regions: &'a [Region],
    /// Previous-pass addresses for forward references such as LOADADDR(.data).
    pub prev: &'a FxHashMap<Vec<u8>, SectionSnapshot>,
    /// Script-read input/linker values retain (output section, offset) across passes.
    pub objsyms: &'a FxHashMap<Vec<u8>, ObjSym>,
    /// RELRO end, data segment start, and preceding-pass RELRO length.
    pub relro_end: &'a std::cell::Cell<Option<(u64, u64, u64)>>,
    pub dataseg: &'a std::cell::Cell<Option<(u64, u64)>>,
    pub prev_relro_len: Option<bald_script_relro_types::RelroAdjustment>,
    pub headers_size: u64,
    pub page: u64,
    pub empty: &'a EmptySections,
}
/// The symbols a script assigned: their values, and each one's section.
#[derive(Clone, Copy)]
pub struct ScriptSymbols<'a> {
    pub values: &'a FxHashMap<Vec<u8>, u64>,
    pub sections: &'a FxHashMap<Vec<u8>, SymbolSection>,
}
/// A symbol defined by the link, as the script sees it.
#[derive(Clone, Copy)]
pub enum ObjSym {
    /// Absolute value.
    Abs(u64),
    Undefined(u64),
    /// Backend storage at an offset in a linker-created output section.
    Output(OutputSectionId, u64),
    /// A name the linker defines at the image's bounds (`_end`, `__start_SEC`).
    Bound(bald_layout_script_bounds::Bound),
    /// Allocated COMMON, whose block can move during script replay.
    Common {
        sec: OutputSectionId,
        off: u64,
        val: u64,
    },
    /// `outsecs[sec].addr + off`, refreshed from input placement each pass.
    Sec {
        sec: OutputSectionId,
        off: u64,
        input: InputSectionId,
        val: u64,
    },
    /// Defined by a DSO, without an available numeric script value.
    DefinedOnly,
}
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<ObjSym>() == 32);
impl ObjSym {
    fn value(&self, outsecs: &[OutputSection]) -> Option<u64> {
        Some(match *self {
            ObjSym::DefinedOnly => return None,
            ObjSym::Abs(v) | ObjSym::Undefined(v) => v,
            ObjSym::Bound(bound) => bound.value(outsecs),
            ObjSym::Sec { sec, off, .. }
            | ObjSym::Common { sec, off, .. }
            | ObjSym::Output(sec, off) => outsecs[sec].addr.wrapping_add(off),
        })
    }
}
/// Script-read COMMON values use allocated offsets, relative during replay.
pub fn add_common_symbols(
    sc: Option<&Sections>,
    resolution: &Resolution,
    section: Option<OutputSectionId>,
    offsets: &[(GlobalId, u64)],
    symbols: &mut FxHashMap<Vec<u8>, ObjSym>,
) {
    let (Some(sc), Some(sec)) = (sc, section) else {
        return;
    };
    // Build the offset index only when an expression actually reads a COMMON.
    let referenced: Vec<_> = sc
        .symbol_refs()
        .into_iter()
        .filter_map(|name| {
            let id = resolution.lookup_idx(name)?;
            matches!(
                resolution.globals[id.index()].def,
                Definition::Common { .. }
            )
            .then_some((name, id))
        })
        .collect();
    if referenced.is_empty() {
        return;
    }
    let offsets: FxHashMap<_, _> = offsets.iter().copied().collect();
    for (name, id) in referenced {
        if let Some(&val) = offsets.get(&id) {
            symbols.insert(name.to_vec(), ObjSym::Common { sec, off: val, val });
        }
    }
}
/// Keep COMMON expression values in step with the preceding replay pass.
pub fn refresh_common_symbols(
    symbols: &mut FxHashMap<Vec<u8>, ObjSym>,
    block: Option<(OutputSectionId, u64)>,
) {
    let Some((section, base)) = block else {
        return;
    };
    for symbol in symbols.values_mut() {
        if let ObjSym::Common { sec, off, val } = symbol
            && *sec == section
        {
            *off = base + *val;
        }
    }
}
/// Refresh offsets only for script-read section-relative symbols.
pub fn refresh_objsyms(objsyms: &mut FxHashMap<Vec<u8>, ObjSym>, placements: &[&mut [Placement]]) {
    for sym in objsyms.values_mut() {
        if let ObjSym::Sec {
            sec,
            off,
            input,
            val,
        } = sym
            && let Some(p) = placements
                .get(input.file().index())
                .and_then(|file| file.get(input.section().index()))
            && p.out_sec.output_section() == Some(*sec)
        {
            *off = p.offset + *val;
        }
    }
}
/// Resolve a layout pass's MEMORY dependencies.
pub fn layout_regions(inputs: &ScriptLayoutInputs<'_>) -> Result<Vec<Region>> {
    evaluate_memory_regions(inputs.sections, inputs.page, inputs.object_symbols)
}
/// Evaluate constant script and command-line symbols as MEMORY dependencies.
pub fn evaluate_memory_regions(
    sections: &Sections,
    page: u64,
    symbols: &FxHashMap<Vec<u8>, ObjSym>,
) -> Result<Vec<Region>> {
    let values = bald_script_memory::evaluate_defined(
        sections,
        page,
        &|name| match symbols.get(name) {
            Some(ObjSym::Abs(value)) => Some(*value),
            _ => None,
        },
        &|name| {
            symbols
                .get(name)
                .is_some_and(|symbol| !matches!(symbol, ObjSym::Undefined(_)))
        },
    )?;
    Ok(sections
        .regions()
        .iter()
        .zip(values)
        .map(|(region, (origin, length))| Region {
            name: region.name.clone(),
            origin,
            length,
            cursor: origin,
        })
        .collect())
}
impl LayoutEnv<'_> {
    fn region_field(&self, name: &[u8], origin: bool) -> Option<u64> {
        if !self.sc.lld || self.empty.memory_cursor.is_some() {
            return self
                .region(name)
                .map(|(start, length)| if origin { start } else { length });
        }
        bald_script_memory::field_at(
            self.sc,
            self.page,
            self.dot,
            name,
            origin,
            &|name| {
                self.body.get(name).map(|&(value, _)| value).or_else(|| {
                    bald_script_symbol_types::offsets::Lookup {
                        current: self.syms,
                        previous: self.previous.map(|symbols| symbols.values),
                        assignment: self.assignment,
                    }
                    .value(name, || match self.objsyms.get(name) {
                        Some(ObjSym::Abs(value)) => Some(*value),
                        _ => None,
                    })
                })
            },
            &|name| {
                self.body.contains_key(name)
                    || self.syms.contains_key(name)
                    || self
                        .objsyms
                        .get(name)
                        .is_some_and(|symbol| !matches!(symbol, ObjSym::Undefined(_)))
            },
        )
        .ok()
        .flatten()
    }
    fn placed_section(&self, name: &[u8]) -> Option<&OutputSection> {
        self.outsecs
            .iter()
            .zip(self.placed)
            .find(|(o, p)| **p && o.script_name_primary && o.name.as_ref() == name)
            .map(|(o, _)| o)
    }
}
impl BaseEnv for LayoutEnv<'_> {
    fn lld(&self) -> bool {
        self.sc.lld
    }
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        let (relro, data) = (self.relro_end.get(), self.dataseg.get());
        Some(Box::new(move || {
            self.relro_end.set(relro);
            self.dataseg.set(data);
        }))
    }
    fn dot(&self) -> u64 {
        self.dot
    }
    fn dot_section(&self) -> Option<bald_script_env::SectionRef> {
        self.dot_section
            .map(|i| bald_script_env::SectionRef::Output(i as u32))
    }
    fn segment_start(&self, name: &str) -> Option<u64> {
        self.sc.overrides().segment(name)
    }
    fn defers(&self, name: &[u8]) -> bool {
        // Forward reads defer during convergence; names still missing after settling fail.
        self.asserts.is_some() && self.sc.symbols().iter().any(|(n, _, _)| *n == name)
    }
    fn note_assert(&self, msg: &[u8]) -> bool {
        match self.asserts {
            Some(seen) => {
                seen.borrow_mut().push(msg.to_vec());
                false
            }
            None => true,
        }
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        let section = self.dot_section();
        let offset = self.relocatable
            && self.sc.lld
            && section.as_ref().is_some_and(|owner| {
                bald_script_symbol_types::offsets::unplaced(owner, self.outsecs, self.placed)
            });
        (section, offset)
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        // A script assignment outranks an object's definition, as in ld.
        if let Some((v, _)) = self.body.get(name) {
            return Some(*v);
        }
        bald_script_symbol_types::offsets::Lookup {
            current: self.syms,
            previous: self.previous.map(|symbols| symbols.values),
            assignment: self.assignment,
        }
        .value(name, || {
            self.objsyms
                .get(name)
                .and_then(|symbol| symbol.value(self.outsecs))
        })
    }
    fn defined(&self, name: &[u8]) -> bool {
        self.body.contains_key(name)
            || self.syms.contains_key(name)
            || self.objsyms.contains_key(name)
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        self.symbol_provenance(name).0
    }
    fn symbol_from_dot(&self, name: &[u8]) -> bool {
        self.symbol_provenance(name).1 != bald_script_env::SymbolOrigin::Ordinary
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn symbol_provenance(
        &self,
        name: &[u8],
    ) -> (Option<SectionRef>, bald_script_env::SymbolOrigin) {
        use bald_script_env::SymbolOrigin;
        let relative = |section: &SymbolSection| match section {
            SymbolSection::Section(name) => (Some(name.clone()), SymbolOrigin::Ordinary),
            SymbolSection::BodyDot(name) => (Some(name.clone()), SymbolOrigin::Dot),
            SymbolSection::DotIn(name) if self.relocatable && self.sc.lld => {
                (Some(name.clone()), SymbolOrigin::Offset)
            }
            _ => (None, SymbolOrigin::Ordinary),
        };
        if let Some((_, section)) = self.body.get(name) {
            return relative(section);
        }
        if self.syms.contains_key(name) {
            return self
                .sym_sections
                .get(name)
                .map_or((None, SymbolOrigin::Ordinary), relative);
        }
        if self.assignment != Some(name)
            && let Some(section) = self.previous.and_then(|p| p.sections.get(name))
        {
            return relative(section);
        }
        if let Some(object) = self.objsyms.get(name) {
            let section = match object {
                ObjSym::Abs(_) | ObjSym::DefinedOnly => None,
                ObjSym::Bound(bound) => bound
                    .section(self.outsecs)
                    .map(|sec| SectionRef::Output(sec.index() as u32)),
                ObjSym::Undefined(_) => Some(SectionRef::Undefined),
                ObjSym::Sec { sec, .. } | ObjSym::Common { sec, .. } | ObjSym::Output(sec, _) => {
                    Some(SectionRef::Output(sec.index() as u32))
                }
            };
            return (section, SymbolOrigin::Ordinary);
        }
        self.previous
            .and_then(|p| p.sections.get(name))
            .map_or((None, SymbolOrigin::Ordinary), relative)
    }
    fn sane_expr(&self) -> bool {
        self.sc.sane_expr()
    }
    fn relro_enabled(&self) -> bool {
        !self.sc.z.norelro || self.sc.lld // lld's DATA_SEGMENT_RELRO_END ignores -z norelro
    }
    fn section_identity(&self, name: &[u8]) -> bald_script_env::SectionRef {
        self.outsecs
            .iter()
            .position(|output| output.script_name_primary && output.name.as_ref() == name)
            .map_or_else(
                || name.into(),
                |index| bald_script_env::SectionRef::Output(index as u32),
            )
    }
    fn section_ref(&self, section: &bald_script_env::SectionRef) -> Option<(u64, u64)> {
        match section {
            bald_script_env::SectionRef::Undefined => Some((0, 0)),
            bald_script_env::SectionRef::Name(name) => self
                .empty
                .listed
                .get(name.as_bytes())
                .map(|&(address, _)| (address, 0))
                .or_else(|| self.section(name)),
            bald_script_env::SectionRef::Output(index) => {
                self.outsecs.get(*index as usize).map(|output| {
                    if output.size != 0 {
                        return (output.addr, output.size);
                    }
                    match self.empty.made_align(&output.name) {
                        Some(align) => (output.addr.next_multiple_of(align), 0),
                        _ => (output.addr, output.size),
                    }
                })
            }
        }
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.placed_section(name)
            .map(|o| match self.empty.made_align(name) {
                Some(align) if o.size == 0 => (o.addr.next_multiple_of(align), 0),
                _ => (o.addr, o.size),
            })
            .or_else(|| self.empty.listed.get(name).map(|&(a, _)| (a, 0)))
            .or_else(|| {
                self.prev
                    .get(name)
                    .map(|section| (section.address, section.size))
            })
            // First-pass forward reference: section_exists checked the name; measure next pass.
            .or(Some((0, 0)))
    }
    fn section_exists(&self, name: &[u8]) -> bool {
        // `ALIGNOF(NEXT_SECTION)` names whatever section comes next.
        self.prev.contains_key(name)
            || self
                .outsecs
                .iter()
                .any(|o| o.name.as_ref() == name)
            || self.sc.names().any(|n| n == name)
            // Always-made backend sections exist even when no optional section was retained.
            || self.empty.made_align(name).is_some()
    }
    fn section_lma(&self, name: &[u8]) -> Option<u64> {
        if self.relocatable && self.sc.lld {
            return self.section(name).map(|(address, _)| address);
        }
        self.placed_section(name)
            .map(|o| {
                if self.relocatable && self.sc.default_precedes && o.script_index().is_none() {
                    0
                } else {
                    o.lma.get()
                }
            })
            .or_else(|| self.empty.load_addresses.get(name).copied())
            .or_else(|| self.prev.get(name).map(|section| section.load_address))
            .or(Some(0))
    }
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix_end: u64) {
        self.relro_end.set(Some((raw, rounded, prefix_end)));
    }
    fn note_data_segment(&self, addr: u64, max_page: u64) {
        self.dataseg.set(Some((addr, max_page)));
    }
    fn data_segment_page_size(&self) -> u64 {
        self.dataseg.get().map_or(self.page, |(_, max)| max)
    }
    fn relro_adjustment(&self) -> Option<bald_script_relro_types::RelroAdjustment> {
        self.prev_relro_len
    }
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        self.region_field(name, true)
    }
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        self.region_field(name, false)
    }
    fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
        let name = self.sc.region_of(name);
        self.regions
            .iter()
            .find(|r| r.name == name)
            .map(|r| (r.origin, r.length))
            .or_else(|| {
                bald_script_decls::undeclared_region(name, self.sc.lld, &self.sc.lazy_warnings)
            })
    }
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        if name == b"NEXT_SECTION" && !self.sc.lld {
            return self
                .empty
                .next_section
                .map(|index| self.outsecs[index].align);
        }
        let made = self.empty.made_align(name);
        self.outsecs
            .iter()
            .find(|o| o.name.as_ref() == name)
            .map(|o| match made {
                Some(align) if o.size == 0 => align.max(o.align),
                _ => o.align,
            })
            .or_else(|| self.empty.listed.get(name).map(|&(_, a)| a))
            .or(made)
            // Listed but not reached yet: the next pass has it.
            .or_else(|| self.sc.names().any(|n| n == name).then_some(1))
    }
    fn headers_size(&self) -> u64 {
        self.headers_size
    }
    fn max_page_size(&self) -> u64 {
        self.page
    }
    fn common_page_size(&self) -> u64 {
        self.sc.common_page_size()
    }
}
/// Script and symbol inputs shared by replacing and INSERT layout walks.
#[derive(Clone, Copy)]
pub struct ScriptLayoutInputs<'a> {
    pub early_defined: Option<&'a Vec<bald_script_early::Defined>>,
    pub sections: &'a Sections,
    pub order: &'a [OutputSectionId],
    pub script_dots: &'a [ScriptDot],
    pub object_symbols: &'a FxHashMap<Vec<u8>, ObjSym>,
    // Unused PROVIDEs are not evaluated, allowing PROVIDE(a = missing).
    pub provided_symbols: &'a rustc_hash::FxHashSet<bald_script_expr::AssignId>,
    pub base: u64,
    pub page: u64,
    /// Where LOAD segments end: `-z separate-code`, and lld's permission rule.
    pub segments: bald_layout_placement::SegmentRules,
    /// Raw output does not allocate NOLOAD storage, including MEMORY cursors.
    pub headerless: bool,
    /// Interpreter/PT_PHDR or SIZEOF_HEADERS requests loaded headers when they fit.
    pub load_headers: bool,
    /// [`EmptySections::made`] for the target.
    pub always_made: &'static [(&'static [u8], u64)],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelroBounds {
    pub start: u64,
    pub content_end: u64,
    pub prefix_end: u64,
    pub region_end: u64,
    /// The largest alignment of a section in the region.
    pub align: u64,
}
/// Everything one iteration of the linker-script layout walk decided.
pub struct PassResult {
    pub address_diagnostics: Vec<(bool, String)>,
    pub segments: Vec<Segment>,
    pub file_offset: u64,
    pub image_end: u64,
    pub symbols: FxHashMap<Vec<u8>, u64>,
    pub symbol_sections: FxHashMap<Vec<u8>, SymbolSection>,
    pub relro: Option<RelroBounds>,
    /// What replaying the script's section bodies produced this pass.
    pub replayed: Replayed,
    pub regions: Vec<MemoryRegionUsage>,
    /// False ASSERTs; only the settled pass decides (e.g. kernel SRSO alias checks).
    pub assertion_failures: Vec<Vec<u8>>,
}
/// The bytes and marks a pass's replay of the script's sections produced.
#[derive(Default)]
pub struct Replayed {
    pub empty: EmptySections,
    pub dots: Vec<ScriptDot>,
    pub data: Vec<ScriptDataSite>,
    pub fills: Vec<ScriptWrite>,
    pub bases: bald_layout_script_types::BlockBases,
}
impl Replayed {
    /// Replay results retain (input, host, offset); notes/EH honor pattern positions, slots require zero.
    pub fn collect(
        replay: Vec<ReplayOut>,
        outsecs: &[OutputSection],
        commons_base: Option<(OutputSectionId, u64)>,
        absorbed: &[(OutputSectionId, usize, u64)],
        linker_made: &[LinkerMade],
    ) -> Result<Self> {
        let mut combined = Self::default();
        combined.bases.commons = commons_base;
        for &(id, within, offset) in absorbed {
            if id.index() != within {
                continue;
            }
            let size = linker_made
                .iter()
                .find(|m| m.id == Some(id))
                .map_or(0, |m| m.size);
            if size != 0 && size < outsecs[within].size {
                let contents = (id, offset, offset + size);
                combined.bases.linker_contents.push(contents);
            }
            if offset == 0 {
                continue;
            }
            let name = &outsecs[within].name;
            if **name != *b".eh_frame" && !bald_layout_script_types::metadata_name(name) {
                return Err(bald_error::unsupported(format!(
                    "linker script: {}: the linker's own {0} contents must come first in it, \
                     before any input section or data",
                    String::from_utf8_lossy(name)
                )));
            }
            if **name == *b".eh_frame" {
                combined.bases.eh_frame = offset;
            }
        }
        for mut section in replay {
            combined.dots.append(&mut section.dots);
            combined.data.append(&mut section.data);
            combined.bases.merged.append(&mut section.merged);
            for fill in section.fills {
                if !outsecs[fill.out_sec].is_nobits() {
                    combined.fills.push(fill);
                }
            }
        }
        Ok(combined)
    }
}
/// A script command or output section in walk order.
#[derive(Clone, Copy)]
pub enum Event {
    /// Run command i: assignment, assertion, or an output that placed nothing.
    Command(usize),
    /// Place output section `si`; `cmd` is `None` for an orphan.
    Section(usize, Option<usize>),
}
pub struct PassInputs<'a> {
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub layout: ScriptLayoutInputs<'a>,
    pub plans: &'a [ScriptSecPlan],
    /// Orphan predecessor command (see order_keys); -1 means before the script.
    pub anchors: &'a [i64],
    pub dots: &'a FxHashMap<AssignId, u64>,
    pub previous_sections: &'a FxHashMap<Vec<u8>, SectionSnapshot>,
    pub previous_relro_len: Option<bald_script_relro_types::RelroAdjustment>,
    /// Previous symbols supply forward-reference values, as in ld.
    pub previous_symbols: Option<ScriptSymbols<'a>>,
    pub headers_size: u64,
    pub assign_addresses: bool,
    /// ET_REL layout: backend header-address policy applies and no segments emit.
    pub relocatable: bool,
    pub lld: bool,
    /// Per-section linker-added tails (e.g. thunk groups), invisible to body replay.
    pub injected_tails: &'a [u64],
    /// The linker-made sections' sizes before the walk (see `LinkerMade`).
    pub linker_made: &'a [LinkerMade],
}
/// Validate page size and section/command identities in anchors, order and plans.
pub fn validate(
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
    inputs: &PassInputs<'_>,
) -> Result<()> {
    if !inputs.layout.page.is_power_of_two() {
        return Err(bald_error::internal(format!(
            "internal error: script layout page size {} is not a power of two",
            inputs.layout.page
        )));
    }
    if !inputs.anchors.is_empty() && inputs.anchors.len() != outsecs.len() {
        return Err(bald_error::internal(format!(
            "internal error: script layout has {} output sections but {} anchors",
            outsecs.len(),
            inputs.anchors.len()
        )));
    }
    let command_count = inputs.layout.sections.commands().len();
    for (section, &anchor) in inputs.anchors.iter().enumerate() {
        if anchor < -1 || usize::try_from(anchor).is_ok_and(|anchor| anchor >= command_count) {
            return Err(bald_error::internal(format!(
                "internal error: script anchor for output section {section} names command {anchor}, but only {command_count} exist"
            )));
        }
    }
    let mut ordered = vec![false; outsecs.len()];
    for output in inputs.layout.order {
        let section = output.index();
        let slot = ordered.get_mut(section).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: script order names missing output section {section}"
            ))
        })?;
        if std::mem::replace(slot, true) {
            return Err(bald_error::internal(format!(
                "internal error: output section {section} occurs twice in script order"
            )));
        }
    }
    let mut planned = rustc_hash::FxHashSet::default();
    for plan in inputs.plans {
        let output = plan.out_sec.index();
        if output >= outsecs.len() {
            return Err(bald_error::internal(format!(
                "internal error: script plan names missing output section {output}"
            )));
        }
        if !planned.insert(plan.out_sec) {
            return Err(bald_error::internal(format!(
                "internal error: output section {output} has multiple script replay plans"
            )));
        }
        for item in &plan.items {
            let bald_layout_script_types::ScriptItem::Input { section, .. } = item else {
                continue;
            };
            let file = section.file().index();
            let section_index = section.section().index();
            if placements
                .get(file)
                .is_none_or(|file| section_index >= file.len())
            {
                return Err(bald_error::internal(format!(
                    "internal error: script plan names missing input section {file}:{section_index}"
                )));
            }
        }
    }
    for dot in inputs.layout.script_dots {
        let section = dot.section.index();
        if section >= outsecs.len() {
            return Err(bald_error::internal(format!(
                "internal error: script symbol site names missing output section {section}"
            )));
        }
    }
    Ok(())
}
#[expect(clippy::wildcard_enum_match_arm)]
pub fn object_symbols(
    sc: Option<&Sections>,
    resolution: &Resolution,
    files: &[FileRef],
    placements: &[&mut [Placement]],
) -> FxHashMap<Vec<u8>, ObjSym> {
    let Some(sc) = sc else {
        return FxHashMap::default();
    };
    sc.symbol_refs()
        .into_iter()
        .filter_map(|name| {
            let g = resolution.lookup(name)?;
            let definition = resolution
                .lookup_idx(name)
                .and_then(|id| {
                    resolution
                        .original_script_defs
                        .get(&id)
                        .copied()
                        .or_else(|| {
                            resolution
                                .rejected_symbols
                                .get(&id)
                                .and_then(|original| original.original)
                        })
                })
                .unwrap_or(g.def);
            let value = match definition {
                Definition::Absolute { value, .. } => ObjSym::Abs(value),
                Definition::DiscardedCommon { .. } => ObjSym::Abs(0),
                Definition::Common { .. } => ObjSym::Abs(0),
                Definition::Section(reference) => {
                    let object = &files[reference.file.index()];
                    let symbol = object.symbols.get(reference.sym.index())?;
                    if symbol.st_shndx == SHN_ABS {
                        ObjSym::Abs(symbol.st_value)
                    } else {
                        let section = object.sym_real_section(reference.sym.index())?;
                        let placement = placements[reference.file.index()].get(section.index())?;
                        let Some(sec) = placement.out_sec.output_section() else {
                            return matches!(g.def, Definition::LinkerDefined)
                                .then(|| (name.to_vec(), ObjSym::Undefined(symbol.st_value)));
                        };
                        ObjSym::Sec {
                            sec,
                            off: placement.offset + symbol.st_value,
                            input: InputSectionId::new(reference.file, section),
                            val: symbol.st_value,
                        }
                    }
                }
                _ => return None,
            };
            Some((name.to_vec(), value))
        })
        .collect()
}
pub fn region_index(sections: &Sections, regions: &[Region], name: &[u8]) -> Result<usize> {
    let resolved = sections.region_of(name);
    regions
        .iter()
        .position(|region| region.name == resolved)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "linker script: no memory region `{}`",
                String::from_utf8_lossy(name)
            )
        })
}
/// Explicit >, or AT> supplying VMA without an address/>; excludes attribute picks.
pub fn declared_region(
    sections: &Sections,
    regions: &[Region],
    output: &bald_script_sections::OutputSection,
) -> Result<Option<usize>> {
    let load = output
        .lma_region
        .as_deref()
        .filter(|_| output.addr.is_none());
    let name = output.region.as_deref().or(load);
    name.map(|name| region_index(sections, regions, name))
        .transpose()
}
/// Backend symbols follow their storage while a script's addresses converge.
#[cold]
pub fn add_backend_symbols(
    resolution: &Resolution<'_>,
    got_base: Option<OutputSectionId>,
    dynamic: Option<OutputSectionId>,
    symbols: &mut FxHashMap<Vec<u8>, ObjSym>,
) {
    for (name, section) in [
        (b"_GLOBAL_OFFSET_TABLE_".as_slice(), got_base),
        (b"_DYNAMIC".as_slice(), dynamic),
    ] {
        if let Some(section) = section
            && resolution
                .lookup(name)
                .is_none_or(|global| matches!(global.def, Definition::LinkerDefined))
        {
            symbols.insert(name.to_vec(), ObjSym::Output(section, 0));
        }
    }
}
impl PassInputs<'_> {
    #[inline]
    pub fn resumes_counter(&self, index: usize, outputs: &[OutputSection]) -> bool {
        outputs[index].flags & bald_elf_types::SHF_ALLOC == 0
            && !outputs[index].allocated_script_inputs()
    }
    #[inline]
    pub fn unused_provide(&self, assignment: &bald_script_expr::Assign) -> bool {
        assignment.provide
            && !bald_script_early::provide_used(
                self.layout.early_defined,
                assignment.id,
                self.layout.provided_symbols.contains(&assignment.id),
            )
    }
    pub fn stripped_reference(
        &self,
        section: &SymbolSection,
        outsecs: &[OutputSection],
    ) -> Option<usize> {
        let reference = match section {
            SymbolSection::Section(reference)
            | SymbolSection::BodyDot(reference)
            | SymbolSection::DotIn(reference) => reference,
            SymbolSection::Absolute | SymbolSection::Dot => return None,
        };
        let index = match reference {
            bald_script_env::SectionRef::Output(index) => Some(*index as usize),
            bald_script_env::SectionRef::Name(name) => outsecs.iter().position(|output| {
                output.script_name_primary && output.name.as_ref() == name.as_bytes()
            }),
            bald_script_env::SectionRef::Undefined => None,
        };
        index.filter(|&index| self.stripped_empty_section(index, &outsecs[index]))
    }
    pub fn update_output_size(
        &self,
        plan: &ScriptSecPlan,
        outsecs: &mut [OutputSection],
        replay: &ReplayOut,
        tail: u64,
    ) {
        bald_layout_script_types::update_output(
            plan,
            outsecs,
            replay.size + tail,
            self.linker_made,
            (self.relocatable, self.lld),
            self.layout.sections,
            replay.synthetic_padding,
        );
    }
    pub fn empty_backend_orphan(&self, output: &OutputSection) -> bool {
        !self.lld
            && output.size == 0
            && output.backend_metadata.produced()
            && output.script_index().is_none()
            && self
                .layout
                .always_made
                .iter()
                .any(|&(name, _)| name == output.name.as_ref())
    }
    pub fn restore_empty_cursor(
        &self,
        section: usize,
        output: &OutputSection,
        unused: impl Fn(AssignId) -> bool,
    ) -> bool {
        self.stripped_empty_section(section, output)
            && self
                .plans
                .iter()
                .find(|plan| plan.out_sec.index() == section)
                .is_none_or(|plan| {
                    plan.items
                        .iter()
                        .all(|item| item.input_like() || matches!(item, bald_layout_script_types::ScriptItem::Symbol { id } if unused(*id)))
                        || plan
                            .items
                            .iter()
                            .all(|item| item.assignment_only_or_absent(self.linker_made))
                })
    }
    pub fn empty_predecessor(
        &self,
        section: usize,
        outsecs: &[OutputSection],
        previous: Option<usize>,
    ) -> Option<usize> {
        use bald_elf_types::{SHF_EXECINSTR, SHF_WRITE};
        let flags = outsecs[section].flags & (SHF_WRITE | SHF_EXECINSTR);
        previous.filter(|&index| outsecs[index].flags & (SHF_WRITE | SHF_EXECINSTR) == flags)
    }
    pub fn stripped_output(&self, section: usize, output: &OutputSection) -> bool {
        if self.relocatable
            || self.lld
                && output.size == 0
                && bald_layout_script_types::output_description(self.layout.sections, output)
                    .is_some_and(|description| description.overlay_lead)
        {
            return false;
        }
        self.stripped_empty_section(section, output)
            || output.size == 0
                && bald_layout_script_types::output_description(self.layout.sections, output)
                    .is_none_or(|description| {
                        description
                            .body
                            .iter()
                            .all(|c| matches!(c, bald_script_sections::SecCommand::Input(spec) if !spec.keep))
                    })
    }
    /// Empty inputs lose their headers unless KEEP (or, as in LLD, any input) retains them.
    pub fn stripped_empty_section(&self, section: usize, output: &OutputSection) -> bool {
        if self.relocatable || output.size != 0 || self.lld && output.inputs.any() {
            return false;
        }
        let Some(plan) = self
            .plans
            .iter()
            .find(|plan| plan.out_sec.index() == section)
        else {
            // An orphan: ld drops it, empty, without moving `.` for its alignment.
            let made = |input: &LinkerMade| input.id.is_some_and(|id| id.index() == section);
            return self.assign_addresses && !self.linker_made.iter().any(made);
        };
        if plan.kept_inputs() {
            return false;
        }
        let Some(description) =
            bald_layout_script_types::output_description(self.layout.sections, output)
        else {
            return false;
        };
        if self.lld && description.overlay_lead {
            return false;
        }
        if description.body.iter().any(
            |item| matches!(item, bald_script_sections::SecCommand::Assign(a) if a.is_dot_marker() || self.lld && !a.provide),
        ) {
            return false;
        }
        !self.linker_made.iter().any(|input| {
            let Some(bald_script_sections::Place::Into { rank, .. }) = self.layout.sections.place(self.layout.sections.linker_file(), input.name, input.flags) else { return false; };
            description.body.iter().any(|command| matches!(command, bald_script_sections::SecCommand::Input(spec) if spec.keep && spec.rank == rank))
        })
    }
}
impl PassInputs<'_> {
    pub fn gnu_relro_adjusted(&self) -> bool {
        !self.lld
            && matches!(
                self.previous_relro_len,
                Some(bald_script_relro_types::RelroAdjustment::Start(..))
            )
    }
}
