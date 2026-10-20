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
use bald_script_expr::eval::SymbolSection;
use bald_script_expr::{AssignId, Env};
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
/// One output section's addresses from the previous convergence pass.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionSnapshot {
    address: u64,
    load_address: u64,
    size: u64,
}
impl SectionSnapshot {
    pub const fn new(address: u64, load_address: u64, size: u64) -> Self {
        Self {
            address,
            load_address,
            size,
        }
    }
}
const _: [(); 24] = [(); std::mem::size_of::<SectionSnapshot>()];
/// What a script measures of sections that hold nothing. GNU ld drops an
/// empty output section without moving `.`, but `ADDR` and `ALIGNOF` still
/// read the address and alignment it would have had.
#[derive(Default)]
pub struct EmptySections {
    pub next_section: Option<usize>,
    /// The sections GNU ld's backend makes in every link of the target, with
    /// their alignment: they exist to measure whether or not the script
    /// lists them, and a listed empty one is aligned as they are.
    pub made: &'static [(&'static [u8], u64)],
    /// Listed sections with no output section of their own, by name:
    /// (address, alignment) where the walk passed them.
    pub listed: FxHashMap<Vec<u8>, (u64, u64)>,
}
impl EmptySections {
    /// The always-made sections of `arch` (GNU ld 2.42's x86 backends).
    pub fn made(arch: bald_elf_types::Arch) -> &'static [(&'static [u8], u64)] {
        match arch {
            bald_elf_types::Arch::X86_64 => &[
                (b".got", 8),
                (b".got.plt", 8),
                (b".igot.plt", 8),
                (b".iplt", 1),
                (b".rela.dyn", 8),
            ],
            bald_elf_types::Arch::X86 => &[
                (b".got", 4),
                (b".got.plt", 4),
                (b".igot.plt", 4),
                (b".iplt", 1),
                (b".rel.dyn", 4),
            ],
            _ => &[],
        }
    }
    fn made_align(&self, name: &str) -> Option<u64> {
        let made = self.made.iter().find(|(made, _)| *made == name.as_bytes());
        made.map(|&(_, align)| align)
    }
}
pub struct LayoutEnv<'a> {
    pub sc: &'a Sections,
    pub dot: u64,
    pub syms: &'a FxHashMap<Vec<u8>, u64>,
    /// The section each of `syms` is relative to, as ld assigned it.
    pub sym_sections: &'a FxHashMap<Vec<u8>, SymbolSection>,
    /// What the previous pass assigned: the value of a name read above the
    /// assignment that defines it, which ld has from its earlier phases.
    pub previous: Option<ScriptSymbols<'a>>,
    /// Where a false ASSERT goes while the walk is still iterating: the
    /// verdict belongs to the pass that settles, not to a guess. `None`
    /// where the addresses are already final, and a false ASSERT is the
    /// error it reads as.
    pub asserts: Option<&'a std::cell::RefCell<Vec<String>>>,
    /// Symbols assigned earlier in the SAME section body, which are not in
    /// `syms` yet: the body is walked in order, and `. = __start_init_stack
    /// + THREAD_SIZE` in the kernel's `.data` reads one two statements
    ///   above it. Consulted first, since it is the more recent value.
    pub body: &'a FxHashMap<Vec<u8>, (u64, SymbolSection)>,
    pub outsecs: &'a [OutputSection],
    pub placed: &'a [bool],
    pub regions: &'a [Region],
    /// Where each output section landed in the PREVIOUS pass, by name. A
    /// script may refer to a section the walk has not reached yet —
    /// `_data_load = LOADADDR(.data);` above the
    /// `.data` description is the standard firmware idiom — and the answer
    /// is the one the last pass produced, which is why the walk iterates to
    /// a fixed point.
    pub prev: &'a FxHashMap<Vec<u8>, SectionSnapshot>,
    /// Symbols the LINK defines, which a script may read as freely as the
    /// ones it assigns itself: `LONG(_start)` in a vector table, or
    /// `ASSERT(_end < 0x8000, ...)`. Section-relative ones are held as
    /// (output section, offset) so each pass reads the current address.
    pub objsyms: &'a FxHashMap<Vec<u8>, ObjSym>,
    /// Where `DATA_SEGMENT_RELRO_END` said the RELRO region ends, where
    /// `DATA_SEGMENT_ALIGN` started the data segment, and how long the
    /// region was on the previous pass.
    pub relro_end: &'a std::cell::Cell<Option<(u64, u64)>>,
    pub dataseg: &'a std::cell::Cell<Option<(u64, u64)>>,
    pub prev_relro_len: Option<(u64, u64)>,
    pub headers_size: u64,
    pub page: u64,
    pub empty: &'a EmptySections,
}
/// The symbols a script assigned: their values, and the section ld gives
/// each.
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
    /// A backend symbol relative to a linker-created output section.
    Output(OutputSectionId),
    /// A name the linker defines at the image's bounds (`_end`, `__start_SEC`).
    Bound(bald_layout_script_bounds::Bound),
    /// Allocated COMMON, whose block can move during script replay.
    Common {
        sec: OutputSectionId,
        off: u64,
        val: u64,
    },
    /// `outsecs[sec].addr + off`. The offset is where the defining input
    /// section sat when the map was built, plus the symbol's own offset in
    /// it — and the input section can still move, because a `. = <expr>` or
    /// an `ALIGN` earlier in the same output section is measured against an
    /// address the walk has not handed out yet. `refresh` re-reads it from
    /// the placements at the start of each pass, which is what lets the
    /// kernel's `. = srso_alias_untrain_ret | ...` converge.
    Sec {
        sec: OutputSectionId,
        off: u64,
        input: InputSectionId,
        val: u64,
    },
}
impl ObjSym {
    fn value(&self, outsecs: &[OutputSection]) -> u64 {
        match *self {
            ObjSym::Abs(v) | ObjSym::Undefined(v) => v,
            ObjSym::Output(sec) => outsecs[sec.index()].addr,
            ObjSym::Bound(bound) => bound.value(outsecs),
            ObjSym::Sec { sec, off, .. } | ObjSym::Common { sec, off, .. } => {
                outsecs[sec.index()].addr.wrapping_add(off)
            }
        }
    }
}
/// Collect only COMMON symbols mentioned by the script, using their allocated
/// offsets. Replacing scripts keep these relative to the replayed COMMON block;
/// INSERT scripts already have final offsets within the output section.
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
            let id = resolution.lookup_idx(name.as_bytes())?;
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
            symbols.insert(
                name.as_bytes().to_vec(),
                ObjSym::Common { sec, off: val, val },
            );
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
/// Re-read every section-relative symbol's offset from the current
/// placements. Cheap: the map holds only the names a script's expressions
/// mention.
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
/// A `MEMORY` region while the walk is spending it.
pub struct Region {
    pub name: String,
    pub origin: u64,
    pub length: u64,
    /// Next free address; the section that does not fit is an error, not an
    /// overlap discovered at run time.
    pub cursor: u64,
}
/// Evaluate the constant ORIGIN and LENGTH expressions for every MEMORY
/// region. Layout and late data-command emission must use the same checked
/// representation: substituting zero here can silently place bytes at the
/// wrong address. A region may read the ones declared before it
/// (`ORIGIN = ORIGIN(rom) + LENGTH(rom)`), as in ld and lld.
pub fn evaluate_memory_regions(sections: &Sections, page: u64) -> Result<Vec<Region>> {
    let mut regions: Vec<Region> = Vec::with_capacity(sections.regions().len());
    for region in sections.regions() {
        let environment = RegionEnv {
            constants: bald_script_expr::ConstEnv {
                max_page_size: page,
                common_page_size: sections.common_page_size(),
            },
            sections,
            earlier: &regions,
        };
        let origin = bald_script_expr::eval(&region.origin, &environment).map_err(|message| {
            anyhow::anyhow!("memory region `{}` ORIGIN: {message}", region.name)
        })?;
        let length = bald_script_expr::eval(&region.length, &environment).map_err(|message| {
            anyhow::anyhow!("memory region `{}` LENGTH: {message}", region.name)
        })?;
        regions.push(Region {
            name: region.name.clone(),
            origin,
            length,
            cursor: origin,
        });
    }
    Ok(regions)
}
/// What a MEMORY region's expressions see: constants, and the regions
/// declared before it.
struct RegionEnv<'a> {
    constants: bald_script_expr::ConstEnv,
    sections: &'a Sections,
    earlier: &'a [Region],
}
impl Env for RegionEnv<'_> {
    fn dot(&self) -> u64 {
        self.constants.dot()
    }
    fn symbol(&self, name: &str) -> Option<u64> {
        self.constants.symbol(name)
    }
    fn section(&self, name: &str) -> Option<(u64, u64)> {
        self.constants.section(name)
    }
    fn region(&self, name: &str) -> Option<(u64, u64)> {
        let name = self.sections.region_of(name);
        (self.earlier.iter())
            .find(|r| r.name == name)
            .map(|r| (r.origin, r.length))
    }
    fn headers_size(&self) -> u64 {
        self.constants.headers_size()
    }
    fn max_page_size(&self) -> u64 {
        self.constants.max_page_size()
    }
    fn common_page_size(&self) -> u64 {
        self.constants.common_page_size()
    }
}
impl LayoutEnv<'_> {
    fn placed_section(&self, name: &str) -> Option<&OutputSection> {
        self.outsecs
            .iter()
            .zip(self.placed)
            .find(|(o, p)| **p && o.script_name_primary && o.name.as_ref() == name.as_bytes())
            .map(|(o, _)| o)
    }
}
impl Env for LayoutEnv<'_> {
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
    fn segment_start(&self, name: &str) -> Option<u64> {
        self.sc.overrides().segment(name)
    }
    fn defers(&self, name: &str) -> bool {
        // Only a name this script assigns somewhere. The walk iterates to a
        // fixed point and compares the symbol values pass to pass, so a zero
        // answered here is replaced — and noticed — on the next one. Once
        // the addresses are final (no ASSERT is deferred any more), every
        // value is too: a name still without one was never defined, and
        // reading it is the error it is in ld.
        self.asserts.is_some() && self.sc.symbols().iter().any(|(n, _, _)| *n == name)
    }
    fn note_assert(&self, msg: &str) -> bool {
        match self.asserts {
            Some(seen) => {
                seen.borrow_mut().push(msg.to_string());
                false
            }
            None => true,
        }
    }
    fn symbol(&self, name: &str) -> Option<u64> {
        // A script assignment outranks an object's definition, as in ld.
        if let Some((v, _)) = self.body.get(name.as_bytes()) {
            return Some(*v);
        }
        self.syms
            .get(name.as_bytes())
            .copied()
            .or_else(|| {
                self.objsyms
                    .get(name.as_bytes())
                    .map(|s| s.value(self.outsecs))
            })
            .or_else(|| self.previous?.values.get(name.as_bytes()).copied())
    }
    fn defined(&self, name: &str) -> bool {
        let name = name.as_bytes();
        self.body.contains_key(name)
            || self.syms.contains_key(name)
            || self.objsyms.contains_key(name)
    }
    fn symbol_section(&self, name: &str) -> Option<bald_script_expr::SectionRef> {
        let relative = |section: &SymbolSection| match section {
            SymbolSection::Section(name) => Some(name.clone()),
            SymbolSection::Absolute | SymbolSection::Dot | SymbolSection::DotIn(_) => None,
        };
        if let Some((_, section)) = self.body.get(name.as_bytes()) {
            return relative(section);
        }
        if self.syms.contains_key(name.as_bytes()) {
            return self.sym_sections.get(name.as_bytes()).and_then(relative);
        }
        if let Some(object) = self.objsyms.get(name.as_bytes()) {
            return match object {
                ObjSym::Abs(_) => None,
                ObjSym::Bound(bound) => (bound.section(self.outsecs))
                    .map(|sec| bald_script_expr::SectionRef::Output(sec.index() as u32)),
                ObjSym::Undefined(_) => Some(bald_script_expr::SectionRef::Undefined),
                ObjSym::Sec { sec, .. } | ObjSym::Common { sec, .. } | ObjSym::Output(sec) => {
                    Some(bald_script_expr::SectionRef::Output(sec.index() as u32))
                }
            };
        }
        self.previous?
            .sections
            .get(name.as_bytes())
            .and_then(relative)
    }
    fn sane_expr(&self) -> bool {
        self.sc.sane_expr()
    }
    fn section_identity(&self, name: &str) -> bald_script_expr::SectionRef {
        self.outsecs
            .iter()
            .position(|output| {
                output.script_name_primary && output.name.as_ref() == name.as_bytes()
            })
            .map_or_else(
                || name.into(),
                |index| bald_script_expr::SectionRef::Output(index as u32),
            )
    }
    fn section_ref(&self, section: &bald_script_expr::SectionRef) -> Option<(u64, u64)> {
        match section {
            bald_script_expr::SectionRef::Undefined => Some((0, 0)),
            bald_script_expr::SectionRef::Name(name) => self.section(name),
            bald_script_expr::SectionRef::Output(index) => {
                self.outsecs.get(*index as usize).map(|output| {
                    match self
                        .empty
                        .made_align(&String::from_utf8_lossy(&output.name))
                    {
                        Some(align) if output.size == 0 => (output.addr.next_multiple_of(align), 0),
                        _ => (output.addr, output.size),
                    }
                })
            }
        }
    }
    fn section(&self, name: &str) -> Option<(u64, u64)> {
        self.placed_section(name)
            .map(|o| match self.empty.made_align(name) {
                Some(align) if o.size == 0 => (o.addr.next_multiple_of(align), 0),
                _ => (o.addr, o.size),
            })
            .or_else(|| self.empty.listed.get(name.as_bytes()).map(|&(a, _)| (a, 0)))
            .or_else(|| {
                self.prev
                    .get(name.as_bytes())
                    .map(|section| (section.address, section.size))
            })
            // A forward reference on the first pass: zero now, the real
            // address on the next one. `section_exists` checked the name.
            .or(Some((0, 0)))
    }
    fn section_exists(&self, name: &str) -> bool {
        // `ALIGNOF(NEXT_SECTION)` names whatever section comes next.
        name == "NEXT_SECTION"
            || self.prev.contains_key(name.as_bytes())
            || self
                .outsecs
                .iter()
                .any(|o| o.name.as_ref() == name.as_bytes())
            || self.sc.names().any(|n| n == name.as_bytes())
            // The sections GNU ld's backend makes whether the link needs
            // them or not are there to measure; the others it makes only
            // when needed (`.dynamic`, `.plt`, ...) are not.
            || self.empty.made_align(name).is_some()
    }
    fn section_lma(&self, name: &str) -> Option<u64> {
        self.placed_section(name)
            .map(|o| o.lma)
            .or_else(|| {
                self.prev
                    .get(name.as_bytes())
                    .map(|section| section.load_address)
            })
            .or(Some(0))
    }
    fn note_relro_end(&self, raw: u64, rounded: u64) {
        self.relro_end.set(Some((raw, rounded)));
    }
    fn note_data_segment(&self, addr: u64, max_page: u64) {
        self.dataseg.set(Some((addr, max_page)));
    }
    fn data_segment_page_size(&self) -> u64 {
        self.dataseg.get().map_or(self.page, |(_, max)| max)
    }
    fn relro_len(&self) -> Option<(u64, u64)> {
        self.prev_relro_len
    }
    fn region(&self, name: &str) -> Option<(u64, u64)> {
        let name = self.sc.region_of(name);
        self.regions
            .iter()
            .find(|r| r.name == name)
            .map(|r| (r.origin, r.length))
    }
    fn section_align(&self, name: &str) -> Option<u64> {
        if name == "NEXT_SECTION" {
            return self
                .empty
                .next_section
                .map(|index| self.outsecs[index].align);
        }
        let made = self.empty.made_align(name);
        self.outsecs
            .iter()
            .find(|o| o.name.as_ref() == name.as_bytes())
            .map(|o| match made {
                Some(align) if o.size == 0 => align.max(o.align),
                _ => o.align,
            })
            .or_else(|| self.empty.listed.get(name.as_bytes()).map(|&(_, a)| a))
            .or(made)
            // Listed but not reached yet: the next pass has it.
            .or_else(|| self.sc.names().any(|n| n == name.as_bytes()).then_some(1))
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
    pub sections: &'a Sections,
    pub order: &'a [OutputSectionId],
    pub script_dots: &'a [ScriptDot],
    pub object_symbols: &'a FxHashMap<Vec<u8>, ObjSym>,
    // The PROVIDE names that took effect: something referenced them and
    // nothing else defined them. A PROVIDE nobody needs is never evaluated,
    // as in ld — which is what lets a script write `PROVIDE(a = b)` where `b`
    // does not exist in this configuration.
    pub provided_symbols: &'a rustc_hash::FxHashSet<bald_script_expr::AssignId>,
    pub base: u64,
    pub page: u64,
    /// Code gets LOAD segments of its own (`-z separate-code`).
    pub separate_code: bool,
    /// The image has an interpreter, so a PT_PHDR, or the script reads
    /// SIZEOF_HEADERS: ld then loads the headers, lowering the first LOAD to
    /// cover them when there is room.
    pub load_headers: bool,
    /// [`EmptySections::made`] for the target.
    pub always_made: &'static [(&'static [u8], u64)],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelroBounds {
    pub start: u64,
    pub content_end: u64,
    pub region_end: u64,
    /// The largest alignment of a section in the region.
    pub align: u64,
}
/// Everything one iteration of the linker-script layout walk decided.
pub struct PassResult {
    pub segments: Vec<Segment>,
    pub file_offset: u64,
    pub image_end: u64,
    pub symbols: FxHashMap<Vec<u8>, u64>,
    pub symbol_sections: FxHashMap<Vec<u8>, SymbolSection>,
    pub relro: Option<RelroBounds>,
    /// What replaying the script's section bodies produced this pass.
    pub replayed: Replayed,
    pub regions: Vec<MemoryRegionUsage>,
    /// ASSERTs that were false this pass. Only the settled pass's verdict
    /// counts: an earlier one is reading addresses the walk has not finished
    /// deciding, and the kernel's SRSO alias check is false on every pass but
    /// the last.
    pub assertion_failures: Vec<String>,
    /// [`EmptySections::listed`], for the next pass's forward references.
    pub empty_sections: FxHashMap<Vec<u8>, (u64, u64)>,
}
/// The bytes and marks a pass's replay of the script's sections produced.
#[derive(Default)]
pub struct Replayed {
    pub dots: Vec<ScriptDot>,
    pub data: Vec<ScriptDataSite>,
    pub fills: Vec<ScriptWrite>,
    pub bases: bald_layout_script_types::BlockBases,
}
impl Replayed {
    /// What the pass's replays produced. `absorbed` is (linker-made section,
    /// section holding it, offset there): a linker-made section described under
    /// its own name sits at that offset in itself. Notes and `.eh_frame`'s
    /// writers honor their pattern positions; slot-table writers require zero.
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
                if !outsecs[fill.out_sec.index()].is_nobits() {
                    combined.fills.push(fill);
                }
            }
        }
        Ok(combined)
    }
}
/// One command of the script, or one output section to place, in the order
/// the walk meets them.
#[derive(Clone, Copy)]
pub enum Event {
    /// Run script command `i` (an assignment, an assertion, or an output
    /// section that placed nothing).
    Command(usize),
    /// Place output section `si`; `cmd` is `None` for an orphan.
    Section(usize, Option<usize>),
}

pub struct PassInputs<'a> {
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub layout: ScriptLayoutInputs<'a>,
    pub plans: &'a [ScriptSecPlan],
    /// Per output section, the script command an orphan sits after (see
    /// `order_keys`); -1 for "before the script's first section".
    pub anchors: &'a [i64],
    pub dots: &'a FxHashMap<AssignId, u64>,
    pub previous_sections: &'a FxHashMap<Vec<u8>, SectionSnapshot>,
    pub previous_relro_len: Option<(u64, u64)>,
    /// The symbols the previous pass assigned, so a name read above the
    /// assignment that defines it has its value, as it does in ld.
    pub previous_symbols: Option<ScriptSymbols<'a>>,
    pub headers_size: u64,
    pub assign_addresses: bool,
    /// A `-r` link: orphans sit at address 0 and the walk goes on from their
    /// end, as ld's do, and there are no segments.
    pub relocatable: bool,
    pub lld: bool,
    /// Per output section, the bytes the linker added after a script
    /// section's last contribution (a thunk group), which replaying its body
    /// cannot see.
    pub injected_tails: &'a [u64],
    /// The linker-made sections' sizes before the walk (see `LinkerMade`).
    pub linker_made: &'a [LinkerMade],
}

/// Check what a pass is handed: the page size, anchors, order and plans
/// name sections and commands that exist.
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
    let command_count = inputs.layout.sections.commands.len();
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
            let g = resolution.lookup(name.as_bytes())?;
            let definition = resolution
                .lookup_idx(name.as_bytes())
                .and_then(|id| resolution.rejected_symbols.get(&id))
                .and_then(|original| original.original)
                .unwrap_or(g.def);
            let value = match definition {
                Definition::Absolute(value) => ObjSym::Abs(value),
                Definition::DiscardedCommon { .. } => ObjSym::Abs(0),
                Definition::Section(reference) => {
                    let object = &files[reference.file.index()];
                    let symbol = object.symbols.get(reference.sym.index())?;
                    if symbol.st_shndx == SHN_ABS {
                        ObjSym::Abs(symbol.st_value)
                    } else {
                        let section = object.sym_real_section(reference.sym.index())?;
                        let placement = placements[reference.file.index()].get(section.index())?;
                        let Some(sec) = placement.out_sec.output_section() else {
                            return matches!(g.def, Definition::LinkerDefined).then(|| {
                                (name.as_bytes().to_vec(), ObjSym::Undefined(symbol.st_value))
                            });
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
            Some((name.as_bytes().to_vec(), value))
        })
        .collect()
}

pub fn region_index(sections: &Sections, regions: &[Region], name: &str) -> Result<usize> {
    let resolved = sections.region_of(name);
    regions
        .iter()
        .position(|region| region.name == resolved)
        .ok_or_else(|| anyhow::anyhow!("linker script: no memory region `{name}`"))
}

/// The region a description names, as ld's parser records it: its `>`
/// region or, with neither that nor an address, its `AT>` region, which then
/// holds its run-time address too. An attribute-picked region is not one.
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

/// Where ld puts a symbol taken from `.` outside every section (its
/// `section_for_dot`): in the previous allocated section, or — after an
/// assignment to `.`, which sets up the next section's address — in the next
/// one, except past `_end`.
#[derive(Default)]
pub struct DotSections {
    pub previous: Option<usize>,
    pub prefer_next: bool,
    pub found_end: bool,
    /// Symbols waiting for the next allocated section.
    pub pending: Vec<String>,
}

#[derive(Default)]
pub struct Overlay {
    pub group: Option<u32>,
    pub vma: u64,
    pub lma: u64,
    pub end: u64,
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
            symbols.insert(name.to_vec(), ObjSym::Output(section));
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
            && (self.layout.provided_symbols.is_empty()
                || !self.layout.provided_symbols.contains(&assignment.id))
    }
    pub fn stripped_reference(
        &self,
        section: &SymbolSection,
        outsecs: &[OutputSection],
    ) -> Option<usize> {
        let reference = match section {
            SymbolSection::Section(reference) | SymbolSection::DotIn(reference) => reference,
            _ => return None,
        };
        let index = match reference {
            bald_script_expr::SectionRef::Output(index) => Some(*index as usize),
            bald_script_expr::SectionRef::Name(name) => outsecs.iter().position(|output| {
                output.script_name_primary && output.name.as_ref() == name.as_bytes()
            }),
            bald_script_expr::SectionRef::Undefined => None,
        };
        index.filter(|&index| self.stripped_empty_section(index, &outsecs[index]))
    }

    pub fn update_output_size(
        &self,
        plan: &ScriptSecPlan,
        output: &mut OutputSection,
        replay: &ReplayOut,
        tail: u64,
    ) {
        bald_layout_script_types::update_output_size(
            plan,
            output,
            replay.size + tail,
            self.linker_made,
            self.relocatable,
            self.layout.sections,
            replay.synthetic_padding,
        );
    }

    pub fn restore_empty_cursor(&self, section: usize, output: &OutputSection) -> bool {
        self.stripped_empty_section(section, output)
            && self
                .plans
                .iter()
                .find(|plan| plan.out_sec.index() == section)
                .is_none_or(|plan| {
                    plan.items
                        .iter()
                        .all(bald_layout_script_types::ScriptItem::input_like)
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
        if self.relocatable {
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
        if self.relocatable || output.size != 0 || self.lld && output.inputs != 0 {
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
        if description.body.iter().any(
            |item| matches!(item, bald_script_sections::SecCommand::Assign(a) if a.is_dot_marker()),
        ) {
            return false;
        }
        !self.linker_made.iter().any(|input| {
            let Some(bald_script_sections::Place::Into { rank, .. }) = self.layout.sections.place(self.layout.sections.linker_file(), input.name, input.flags) else { return false; };
            description.body.iter().any(|command| matches!(command, bald_script_sections::SecCommand::Input(spec) if spec.keep && spec.rank == rank))
        })
    }
}

/// `.tbss` occupies no address space in the image, so it does not advance `.`.
pub fn is_tbss(section: &OutputSection) -> bool {
    section.flags & bald_elf_types::SHF_TLS != 0 && section.sh_type == bald_elf_types::SHT_NOBITS
}
