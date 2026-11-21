//! Linker-script replay and rebuilt EH-frame data structures.
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHF_EXECINSTR, SHF_GROUP, SHF_TLS, SHF_WRITE, SHT_NOTE, SHT_PROGBITS};
use bald_gnu_section_policy::array_type;
use bald_input_types::InputSectionId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_section_init::{compatible, empty_section, same_class};
use bald_script_expr::{AssignId, DataCommandId};
use rustc_hash::FxHashMap;
bald_id::define_u32_id! {
    pub struct EhFrameFragmentId;
}
#[derive(Clone, Debug)]
pub struct ScriptWrite {
    pub out_sec: OutputSectionId,
    pub offset: u64,
    pub len: u64,
    pub pattern: Vec<u8>,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptDot {
    pub assignment: AssignId,
    pub section: OutputSectionId,
    pub offset: u64,
}
impl ScriptDot {
    #[inline]
    pub const fn new(assignment: AssignId, section: OutputSectionId, offset: u64) -> Self {
        Self { assignment, section, offset }
    }
}
const _: [(); 16] = [(); std::mem::size_of::<ScriptDot>()];
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptDataSite {
    pub command: DataCommandId,
    pub value: Option<u64>,
    pub section: OutputSectionId,
    pub offset: u64,
    pub size: u8,
}
impl ScriptDataSite {
    #[inline]
    pub const fn new(command: DataCommandId, section: OutputSectionId, offset: u64, size: u8) -> Self {
        Self { command, value: None, section, offset, size }
    }
}
/// Capacity and consumption of one linker-script `MEMORY` region.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRegionUsage {
    pub name: bald_script_name::Name,
    pub origin: u64,
    pub length: u64,
    pub used: u64,
}
const _: [(); std::mem::size_of::<(String, u64, u64, u64)>()] = [(); std::mem::size_of::<MemoryRegionUsage>()];
#[derive(Clone, Debug)]
pub enum ScriptItem {
    /// Position of a section-class input selector, including empty later references.
    ClassSlot { rank: bald_script_sections::InputSpecId, end: bool },
    /// An input section: `advance` is its size plus any --incremental slack.
    Input {
        section: InputSectionId,
        align: u64,
        advance: u64,
        /// This input reserves zero-initialized NOBITS storage.
        zero: bool,
        /// False for same-named orphans, which LLD excludes from SUBALIGN.
        scripted: bool,
    },
    /// `. = ALIGN(n)`.
    Align(u64),
    /// `. = <expr>`: the location counter moved to an address the script computed — the kernel's `.text` aligns a thunk to a 2 MB alias this way. The expression is evaluated by layout, which is the only place that knows what the symbols in it are worth, so the item carries only the assignment's id.
    SetDot { id: AssignId },
    /// `. += n`.
    Advance(u64),
    /// `BYTE`/`SHORT`/`LONG`/`QUAD`, by its id in the script.
    Data { id: DataCommandId, size: u8 },
    /// A symbol assignment, by its id in the script.
    Symbol { id: AssignId },
    /// `FILL(...)`: what padding is made of from here on.
    Fill { pattern: Vec<u8> },
    /// The common symbols allocated in this section (`*(COMMON)`).
    Commons { align: u64, size: u64 },
    /// A section the linker makes (`.got`, the build-id note) that a pattern here claims, as ld's patterns claim the sections of its own internal input: its bytes go here, at whatever size it has by then.
    Synthetic { name: &'static [u8] },
    /// Cold GNU dynamic-relocation input reservation, replaced after sizing.
    RelocationSlot { spec: bald_script_sections::InputSpecId },
    /// Dynamic records owned by a source input, hosted in this script body.
    DynamicRelocations { section: OutputSectionId, size: u64, align: u64 },
    /// The deduplicated contents of the SHF_MERGE inputs of one class (flags, entry size and alignment) in this section, where the first of them stood: ld merges them into that one.
    Merged { block: u32, align: u64, size: u64, scripted: bool },
}
/// Where a script walk's replay put the blocks binning laid out ahead of it, which their contents' offsets are rebased onto.
#[derive(Clone, Debug, Default)]
pub struct BlockBases {
    /// (output section, offset) of the common symbols' block.
    pub commons: Option<(OutputSectionId, u64)>,
    /// (merged block, offset in its section).
    pub merged: Vec<(u32, u64)>,
    /// Offset of the rebuilt `.eh_frame` records in their own output section (`EhFrames::base`).
    pub eh_frame: u64,
    /// (section, start, end): the linker's own contents in an output
    /// section of their name that holds input sections too.
    pub linker_contents: Vec<(OutputSectionId, u64, u64)>,
}
/// Source identity remains available after an ordinary input is merged.
#[derive(Clone, Copy, Debug)]
pub enum ScriptInputKey {
    Input(InputSectionId),
    Synthetic(&'static [u8]),
    Other,
}
#[derive(Clone, Debug)]
pub struct SortedInputs {
    pub range: std::ops::Range<usize>,
    pub kind: bald_script_sort_kind::SortKind,
    pub patterns: Option<Box<bald_script_sections::InputSpec>>,
    pub pattern_order: bool,
    pub files: bald_script_sort_kind::FileSort,
    pub keys: Vec<ScriptInputKey>,
}
/// Only explicitly sorted rebuilt-input runs need source-key storage.
#[derive(Clone, Debug)]
pub enum ScriptOrderGroup {
    Unsorted(std::ops::Range<usize>),
    Sorted(Box<SortedInputs>),
}
impl ScriptOrderGroup {
    pub fn range_mut(&mut self) -> &mut std::ops::Range<usize> {
        match self {
            Self::Unsorted(range) => range,
            Self::Sorted(group) => &mut group.range,
        }
    }
}
impl ScriptItem {
    /// An inputless body's alignment can add padding without aligning its start.
    pub fn alignment_only(&self) -> bool {
        matches!(self, Self::Align(_) | Self::Symbol { .. } | Self::ClassSlot { .. } | Self::Fill { .. })
    }

    pub fn input_like(&self) -> bool {
        matches!(self, Self::Input { .. } | Self::Synthetic { .. } | Self::DynamicRelocations { .. })
    }
    /// Whether this item places nothing: a section of only such items
    /// is not allocated in ld unless they moved the location counter.
    pub fn assignment_only_or_absent(&self, made: &[LinkerMade]) -> bool {
        self.assignment_only()
            || matches!(self, Self::Synthetic { name } if !made.iter().any(|input| input.name == *name))
    }
    pub fn assignment_only(&self) -> bool {
        matches!(
            self,
            Self::Align(_)
                | Self::SetDot { .. }
                | Self::Advance(_)
                | Self::Symbol { .. }
                | Self::Fill { .. }
                | Self::RelocationSlot { .. }
                | Self::ClassSlot { .. }
        )
    }
}
/// One merged block of a script section, as binning laid it out.
#[derive(Clone, Debug)]
pub struct ScriptMergeBlock {
    pub out_sec: OutputSectionId,
    /// Its offset in the section when its fragment maps were built.
    pub base: u64,
    /// Its members' fragment maps, by index in the link's merge maps.
    pub maps: std::ops::Range<usize>,
    /// Its group in the merge write plan, when the plan writes merges, and
    /// the block-relative offset of that group's first write.
    pub group: Option<(usize, u32)>,
}
/// The body of one script output section, ready to replay.
#[derive(Clone, Debug)]
pub struct ScriptSecPlan {
    /// A NOLOAD description suppresses input relocation records.
    /// Bit 0: NOLOAD; bit 1: KEEP matched a regular or COMMON input.
    /// Bit 2: partial-link header removed after property merging.
    /// Bit 3: a property input was available during core binning.
    /// Bit 4: generated notes or attributes can be present.
    /// Bit 5: the output name selects NOTE without a typed input.
    /// Bit 6: a sorted wildcard contains backend input placeholders.
    /// Bit 7: LLD fills restart after each real input contribution.
    pub input_policy: u8,
    /// Allocation before an INFO-like type suppresses it; MEMORY still applies.
    pub memory_eligible: bool,
    /// NOLOAD nonallocated sections retain file space containing zeros.
    pub zero_contents: bool,
    /// Nonallocated INSERT bodies with fixed offsets can keep provisional replay.
    pub address_sensitive: bool,
    pub out_sec: OutputSectionId,
    /// `SUBALIGN(n)`: the alignment forced on every input section in it.
    pub subalign: Option<u64>,
    pub items: Vec<ScriptItem>,
    /// Unsorted wildcard/orphan runs that profile ordering may permute.
    pub order_groups: Vec<ScriptOrderGroup>,
}
/// A generated or input interpreter must contain bytes, even when a script
/// has not assigned its provisional size yet. Empty input sections do not count.
pub fn interpreter_section(
    sections: &[OutputSection],
    names: &SectionNames,
    plans: &[ScriptSecPlan],
    generated: Option<OutputSectionId>,
) -> Option<OutputSectionId> {
    let id = generated.or_else(|| names.get(b".interp".as_slice()).copied())?;
    let output = &sections[id.index()];
    (output.flags & SHF_ALLOC != 0 && (output.size > 0 || plans.iter().any(|p| p.out_sec == id && p.has_input_bytes())))
        .then_some(id)
}
impl ScriptSecPlan {
    /// No input flags or emitted data give this description an allocation class.
    pub fn flagless(&self) -> bool {
        self.items.iter().all(|item| {
            matches!(
                item,
                ScriptItem::ClassSlot { .. }
                    | ScriptItem::Align(_)
                    | ScriptItem::SetDot { .. }
                    | ScriptItem::Advance(_)
                    | ScriptItem::Symbol { .. }
                    | ScriptItem::Fill { .. }
                    | ScriptItem::RelocationSlot { .. }
            )
        })
    }

    /// Input bytes whose provisional output size is not assigned yet.
    pub(crate) fn has_input_bytes(&self) -> bool {
        self.items.iter().any(|item| {
            matches!(item, ScriptItem::Input { advance, .. } if *advance > 0)
                || matches!(item, ScriptItem::DynamicRelocations { size, .. } if *size > 0)
                || matches!(item, ScriptItem::Data { size, .. } if *size > 0)
        })
    }
    /// Partial output addresses retain native alignment even under SUBALIGN.
    pub fn natural_alignment(&self, made: &[LinkerMade]) -> u64 {
        self.items
            .iter()
            .map(|item| match item {
                ScriptItem::Input { align, .. }
                | ScriptItem::Commons { align, .. }
                | ScriptItem::Merged { align, .. }
                | ScriptItem::DynamicRelocations { align, .. } => *align,
                ScriptItem::Synthetic { name } => {
                    made.iter().find(|input| input.name == *name).map_or(1, |input| input.align)
                }
                ScriptItem::Align(_)
                | ScriptItem::SetDot { .. }
                | ScriptItem::Advance(_)
                | ScriptItem::Data { .. }
                | ScriptItem::Symbol { .. }
                | ScriptItem::Fill { .. } => 1,
                ScriptItem::RelocationSlot { .. } | ScriptItem::ClassSlot { .. } => 1,
            })
            .max()
            .unwrap_or(1)
    }
    /// Empty backend inputs keep their native alignment under SUBALIGN.
    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn header_alignment(&self, made: &[LinkerMade], subalign: u64, lld: bool) -> u64 {
        self.items
            .iter()
            .map(|item| match item {
                ScriptItem::Synthetic { name } => made.iter().find(|input| input.name == *name).map_or(1, |input| {
                    if input.size == 0 { input.align } else { header_align(input.align, Some(subalign), lld) }
                }),
                ScriptItem::Input { align, scripted, .. } | ScriptItem::Merged { align, scripted, .. } => {
                    header_align(*align, (!lld || *scripted).then_some(subalign), lld)
                }
                ScriptItem::Commons { align, .. } | ScriptItem::DynamicRelocations { align, .. } => {
                    header_align(*align, Some(subalign), lld)
                }
                _ => 1,
            })
            .max()
            .unwrap_or(1)
    }
    pub fn noload(&self) -> bool {
        self.input_policy & 1 != 0
    }
    pub fn property_input_available(&self) -> bool {
        self.input_policy & 8 != 0
    }
    pub fn name_derived_note(&self) -> bool {
        self.input_policy & 32 != 0
    }
    pub fn metadata_input_available(&self) -> bool {
        self.input_policy & 16 != 0
    }
    pub fn hidden_header(&self) -> bool {
        self.input_policy & 4 != 0
    }
    pub fn kept_inputs(&self) -> bool {
        self.input_policy & 2 != 0
    }
}
#[cfg(target_pointer_width = "64")]
const _: [(); 72] = [(); std::mem::size_of::<ScriptSecPlan>()];
/// A linker-made section's size and alignment as they stood before a walk
/// replays the script sections holding it: the walk rewrites the output
/// section sizes, and one of them may be the very section holding it.
#[derive(Clone, Copy, Debug)]
pub struct LinkerMade {
    pub sh_type: u32,
    pub name: &'static [u8],
    pub id: Option<OutputSectionId>,
    pub size: u64,
    pub align: u64,
    pub flags: u64,
}
#[cfg(target_pointer_width = "64")]
const _: [(); 56] = [(); std::mem::size_of::<LinkerMade>()];
/// What replaying a section's body produced.
#[derive(Default)]
pub struct ReplayOut {
    /// A `. = <expr>` that tried to move the counter backwards, as
    /// (assignment id, from, to). ld refuses this and so does layout; the
    /// replay only reports it.
    pub moved_back: Option<(AssignId, u64, u64)>,
    /// (assignment id, output section, offset).
    pub dots: Vec<ScriptDot>,
    pub data: Vec<ScriptDataSite>,
    /// Padding the section's fill pattern covers.
    pub fills: Vec<ScriptWrite>,
    /// Where the common symbols' block starts in the section.
    pub commons_base: Option<u64>,
    /// (linker-made output section, offset) for each `Synthetic` item.
    pub synthetic: Vec<(OutputSectionId, u64)>,
    /// Implicit padding inserted to align linker-made inputs.
    pub synthetic_padding: u64,
    /// (block, offset) for each `Merged` item.
    pub merged: Vec<(u32, u64)>,
    /// The section's size.
    pub size: u64,
}
/// Output-name bindings used by binning and script expressions.
pub type SectionNames = hashbrown::HashMap<Box<[u8]>, OutputSectionId, rustc_hash::FxBuildHasher>;
#[derive(Clone, Default)]
pub struct OutSecs {
    /// Appended GNU descriptions have identities separate from default outputs.
    pub append_descriptions: bool,
    pub secs: Vec<OutputSection>,
    pub by_name: SectionNames,
    pub by_command: FxHashMap<usize, OutputSectionId>,
}
impl OutSecs {
    /// The allocated sections' total size, saturating rather than wrapping.
    pub fn alloc_size(&self) -> u64 {
        self.secs.iter().filter(|s| s.flags & SHF_ALLOC != 0).map(|s| s.size).fold(0, u64::saturating_add)
    }
    /// Retain distinct descriptions and the primary name binding for expressions.
    pub fn get_script_sec(&mut self, name: &[u8], flags: u64, sh_type: u32, command: usize) -> OutputSectionId {
        if let Some(&index) = self.by_command.get(&command) {
            return index;
        }
        let index = match self.by_name.get(name).copied() {
            Some(previous) if self.secs[previous].script_index().is_some() => {
                let index = self.add_unique(name, flags & !SHF_GROUP, array_type(name, sh_type));
                let earlier = Some(command) < self.secs[previous].script_index();
                self.secs[index].script_name_primary = earlier;
                if earlier {
                    self.secs[previous].script_name_primary = false;
                    *self.by_name.get_mut(name).unwrap() = index;
                }
                index
            }
            // A custom name has no earlier built-in description: its
            // orphan inputs belong after this body's explicit selectors.
            Some(_) if self.append_descriptions && bald_layout_default_names::named_by_default_script(name) => {
                let index = self.add_unique(name, flags & !SHF_GROUP, array_type(name, sh_type));
                self.secs[index].script_name_primary = false;
                index
            }
            Some(previous) if self.secs[previous].flags & SHF_GROUP != 0 => {
                // A preserved COMDAT member cannot also own ordinary script
                // inputs: discarding its group would discard those inputs too.
                let index = self.add_unique(name, flags & !SHF_GROUP, array_type(name, sh_type));
                self.secs[previous].script_name_primary = false;
                *self.by_name.get_mut(name).unwrap() = index;
                index
            }
            Some(previous) => previous,
            None => self.get_sec(name, flags, sh_type),
        };
        self.secs[index].script_command = std::num::NonZeroU32::new(command as u32 + 1);
        self.by_command.insert(command, index);
        index
    }
    /// Keep COMDAT output members distinct under -r, retaining SHF_GROUP.
    pub fn add_unique(&mut self, name: &[u8], flags: u64, sh_type: u32) -> OutputSectionId {
        self.secs.push(empty_section(
            name,
            flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR | SHF_TLS | SHF_EXCLUDE | 0x1000_0000 | SHF_GROUP),
            sh_type,
        ));
        self.secs.last_mut().unwrap().inputs.set_unique();
        OutputSectionId::from_usize_unchecked(self.secs.len() - 1)
    }
    /// Another output section of `name` (SHF_LINK_ORDER sections under -r,
    /// one per section they describe): the first takes the name binding.
    pub fn add_another(&mut self, name: &[u8], flags: u64, sh_type: u32) -> OutputSectionId {
        if self.by_name.contains_key(name) {
            self.add_unique(name, flags & !SHF_GROUP, sh_type)
        } else {
            self.get_sec(name, flags, sh_type)
        }
    }
    #[inline(always)]
    pub fn get_sec(&mut self, name: &[u8], flags: u64, sh_type: u32) -> OutputSectionId {
        self.get_sec_for(name, flags, sh_type, false)
    }
    #[inline(always)]
    pub fn get_sec_for(&mut self, name: &[u8], flags: u64, sh_type: u32, lld: bool) -> OutputSectionId {
        if self.append_descriptions {
            return self.get_default_sec(name, flags, sh_type);
        }
        self.get_sec_impl(name, flags, sh_type, lld, false)
    }
    #[inline(always)]
    pub fn get_default_sec(&mut self, name: &[u8], flags: u64, sh_type: u32) -> OutputSectionId {
        if self.append_descriptions
            && bald_layout_default_names::named_by_default_script(name)
            && self.by_name.get(name).is_some_and(|&i| self.secs[i].script_index().is_some())
        {
            let old = self.by_name[name];
            self.secs[old].script_name_primary = false;
            let index = self.add_unique(name, flags, array_type(name, sh_type));
            *self.by_name.get_mut(name).unwrap() = index;
            return index;
        }
        self.get_sec_impl(name, flags, sh_type, false, true)
    }
    #[inline(always)]
    fn get_sec_impl(&mut self, name: &[u8], flags: u64, sh_type: u32, lld: bool, default: bool) -> OutputSectionId {
        // Legacy .ctors folded into .init_array inherit its array type.
        let sh_type = if lld { sh_type } else { array_type(name, sh_type) };
        // Ordinary tables favor read-only hits; wide tables amortize entries.
        if self.by_name.len() < 256
            && let Some(&index) = self.by_name.get(name)
            && (self.secs[index].script_index().is_some()
                || if lld {
                    (self.secs[index].sh_type == SHT_NOTE) == (sh_type == SHT_NOTE)
                } else {
                    compatible(self.secs[index].flags, self.secs[index].sh_type, flags, sh_type)
                        || default && bald_layout_section_init::default_statement(name)
                })
        {
            if lld && self.secs[index].script_index().is_none() && self.secs[index].sh_type != sh_type {
                self.secs[index].sh_type = SHT_PROGBITS;
            }
            return index;
        }
        let index = match self.by_name.entry_ref(name) {
            hashbrown::hash_map::EntryRef::Occupied(entry) => *entry.get(),
            hashbrown::hash_map::EntryRef::Vacant(entry) => {
                let index = OutputSectionId::from_usize_unchecked(self.secs.len());
                self.secs.push(empty_section(
                    name,
                    flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR | SHF_TLS | SHF_EXCLUDE | 0x1000_0000),
                    sh_type,
                ));
                entry.insert(index);
                return index;
            }
        };
        if !lld
            && self.secs[index].script_index().is_none()
            && !(default && bald_layout_section_init::default_statement(name))
            && !compatible(self.secs[index].flags, self.secs[index].sh_type, flags, sh_type)
        {
            return self.orphan_class(name, flags, sh_type);
        }
        if lld && self.secs[index].script_index().is_none() && self.secs[index].sh_type != sh_type
            || !default && (self.secs[index].sh_type == SHT_NOTE) != (sh_type == SHT_NOTE)
        {
            self.secs[index].sh_type = SHT_PROGBITS;
        }
        index
    }
    /// Keep the primary name binding for script expressions when classes differ.
    #[cold]
    fn orphan_class(&mut self, name: &[u8], flags: u64, sh_type: u32) -> OutputSectionId {
        if let Some(index) = self.secs.iter().position(|section| {
            section.name.as_ref() == name
                && same_class(section.flags, section.sh_type, flags, sh_type, false)
                && section.script_index().is_none()
        }) {
            return OutputSectionId::from_usize_unchecked(index);
        }
        self.add_unique(name, flags, sh_type)
    }
    /// A separately aligned payload inside a scripted section of its name.
    pub fn get_payload_sec(&mut self, name: &[u8], flags: u64, sh_type: u32) -> OutputSectionId {
        if self.append_descriptions {
            return self.get_default_sec(name, flags, sh_type);
        }
        if self.by_name.get(name).is_some_and(|id| self.secs[*id].script_index().is_some()) {
            if let Some(index) = self
                .secs
                .iter()
                .position(|section| section.name.as_ref() == name && section.backend_metadata.produced())
            {
                return OutputSectionId::from_usize_unchecked(index);
            }
            return self.add_unique(name, flags, sh_type);
        }
        self.get_sec(name, flags, sh_type)
    }
}
/// One parsed .eh_frame record (CIE or FDE) placed in the rebuilt section.
#[derive(Clone)]
pub struct Frag {
    pub section: InputSectionId,
    /// Offset of this record within the input section.
    pub in_off: u32,
    /// Record length including the 4-byte length field.
    pub len: u32,
    /// Assigned offset within the output .eh_frame section.
    pub out_off: u64,
    pub kind: FragKind,
}
#[derive(Clone, Copy)]
pub enum FragKind {
    Cie {
        relative_at: u32,
    },
    Fde {
        /// Index into `EhFrames::frags` of the (deduplicated) owning CIE.
        cie: EhFrameFragmentId,
        /// pc_begin pointer encoding, from the CIE's 'R' augmentation.
        pc_enc: u8,
    },
}
#[derive(Clone, Default)]
pub struct EhFrames {
    /// ELF type of the first input, retained by GNU output.
    pub input_type: u32,
    /// Largest input alignment, encoded in existing struct padding.
    pub input_align_power: u8,
    /// Shared: a relayout replays from a copy of the prepared layout, and
    /// the records only change while they are collected or converted.
    pub frags: std::sync::Arc<Vec<Frag>>,
    pub size: u64,
    pub fde_count: usize,
    /// Rebuilt record base, after any input payload a script placed first.
    pub base: u64,
    /// Input sections with out-of-order relocations; the writer sorts them.
    pub unsorted: Vec<InputSectionId>,
    /// `.eh_frame_hdr` uses sdata8 pointers: one is out of sdata4's reach.
    pub wide_hdr: bool,
    pub table: bald_eh_frame_policy::Table,
    pub header_proof: Option<Box<bald_eh_frame_policy::HeaderProof>>,
    pub generated: Option<Box<bald_plt_unwind_types::Plan>>,
    pub input: bald_eh_frame_policy::Input,
    /// `fde_count` already leaves out FDEs presumed to share an address
    /// (see `bald_eh_frame`): the settled layout must check it.
    pub count_estimated: bool,
}
// Larger inline metadata multiplies stack frames through layout's value copies.
const _: () = assert!(core::mem::size_of::<EhFrames>() <= 96);
impl EhFrames {
    /// Locate an input .eh_frame label in its surviving record, the next record
    /// in input-section order, or the terminator (including crtbeginT's label),
    /// with `.eh_frame` at `eh_sec` in `outsecs`.
    pub fn label(
        &self,
        (eh_sec, outsecs): (Option<OutputSectionId>, &[OutputSection]),
        section: bald_input_types::InputSectionId,
        offset: u64,
    ) -> Option<u64> {
        let eh_sec = eh_sec?;
        // Every AArch64 and ARM object labels its .eh_frame with a `$d`
        // mapping symbol, so a scan per label is quadratic in a large link.
        let at = self.frags.partition_point(|f| (f.section, u64::from(f.in_off)) < (section, offset));
        // Exact record starts retain the existing lookup. An interior label
        // belongs to the preceding record, not to the next record's header.
        if offset != 0
            && let Some(previous) = at.checked_sub(1).map(|index| &self.frags[index])
            && previous.section == section
            && offset - u64::from(previous.in_off) < u64::from(previous.len)
        {
            return Some(outsecs[eh_sec].addr + self.relocation_offset(section, offset)?);
        }
        let out_off = match self.frags.get(at) {
            Some(frag) => frag.out_off,
            // lld writes no terminator: a label past every kept record (crtend's
            // `__FRAME_END__`) is at the section's start, as its EhInputSection is.
            None if self.input == bald_eh_frame_policy::Input::Lld => return Some(outsecs[eh_sec].addr),
            None => self.size.saturating_sub(4),
        };
        Some(outsecs[eh_sec].addr + self.base + out_off)
    }
    pub fn rewrite_record(&self, offset: u64) -> Option<&bald_eh_frame_rewrite::Record> {
        self.header_proof.as_ref()?.rewrites.as_ref()?.record(offset)
    }
    pub fn output_len(&self, frag: &Frag) -> u64 {
        self.rewrite_record(frag.out_off).map_or(u64::from(frag.len), |r| r.bytes.len() as u64)
    }
    pub fn relocation_offset(&self, section: bald_input_types::InputSectionId, offset: u64) -> Option<u64> {
        let end = self.frags.partition_point(|f| (f.section, u64::from(f.in_off)) <= (section, offset));
        let f = self.frags.get(end.checked_sub(1)?)?;
        (f.section == section && offset - u64::from(f.in_off) < u64::from(f.len)).then(|| {
            let input = offset - u64::from(f.in_off);
            self.base
                + f.out_off
                + self.rewrite_record(f.out_off).map_or(input, |record| record.offset(input as usize) as u64)
        })
    }
}
/// Script input-spec identity to output-description identity.
#[derive(Default)]
pub struct ScriptBindings(Vec<usize>);
impl ScriptBindings {
    pub fn new(script: Option<&bald_script_sections::Sections>) -> Self {
        let Some(script) = script else {
            return Self::default();
        };
        let mut bindings = Vec::new();
        for (command, description) in script.commands().iter().enumerate() {
            if script.dropped(command) {
                continue;
            }
            if let bald_script_sections::Command::Output(output) = description {
                for item in &output.body {
                    if let bald_script_sections::SecCommand::Input(spec) = item {
                        let index = spec.rank.get() as usize;
                        bindings.resize(bindings.len().max(index + 1), usize::MAX);
                        if bindings[index] == usize::MAX {
                            bindings[index] = command;
                        }
                    }
                }
            }
        }
        Self(bindings)
    }
    pub fn command(&self, spec: bald_script_sections::InputSpecId) -> Option<usize> {
        self.0.get(spec.get() as usize).copied().filter(|&command| command != usize::MAX)
    }
}
/// The description belonging to this actual output section.
pub fn output_description<'a>(
    script: &'a bald_script_sections::Sections,
    output: &OutputSection,
) -> Option<&'a bald_script_sections::OutputSection> {
    match output.script_index().and_then(|index| script.commands().get(index)) {
        Some(bald_script_sections::Command::Output(description)) => Some(description),
        _ if output.script_name_primary && !script.default_precedes && script.insert().is_none() => {
            script.output(&output.name)
        }
        _ => None,
    }
}
pub fn region_slot(region: Option<usize>) -> usize {
    region.map_or(0, |index| index + 1)
}
/// Metadata writers can emit their rebuilt payload at a script-selected offset.
pub fn metadata_name(name: &[u8]) -> bool {
    name.starts_with(b".note") || matches!(name, b".riscv.attributes" | b".ARM.attributes" | b".gnu.attributes")
}
/// SUBALIGN replaces nonempty inputs' section-header alignment in both dialects.
#[inline]
pub fn header_align(natural: u64, subalign: Option<u64>, _lld: bool) -> u64 {
    subalign.unwrap_or(natural).max(1)
}
/// Attributes become allocated when script commands add actual storage.
#[cold]
pub fn update_attribute_flags(
    plan: &ScriptSecPlan,
    output: &mut OutputSection,
    made: &[LinkerMade],
    script: &bald_script_sections::Sections,
    synthetic_padding: u64,
) -> bool {
    if !plan.items.iter().any(|item| {
        matches!(item, ScriptItem::Synthetic { name }
            if matches!(*name, b".riscv.attributes" | b".ARM.attributes" | b".gnu.attributes"))
    }) {
        return false;
    }
    let description = output_description(script, output);
    let mut flags = 0;
    let mut payload = 0;
    let mut attribute_type = None;
    for item in &plan.items {
        match item {
            ScriptItem::Synthetic { name } => {
                if let Some(input) = made.iter().find(|input| input.name == *name) {
                    flags |= input.flags;
                    payload += input.size;
                    if attribute_type.is_none()
                        && matches!(*name, b".riscv.attributes" | b".ARM.attributes" | b".gnu.attributes")
                    {
                        attribute_type = Some(if *name == b".gnu.attributes" {
                            0x6fff_fff5
                        } else {
                            bald_elf_types::SHT_RISCV_ATTRIBUTES
                        });
                    }
                }
            }
            ScriptItem::Input { .. }
            | ScriptItem::Commons { .. }
            | ScriptItem::Merged { .. }
            | ScriptItem::DynamicRelocations { .. } => {
                if let Some(sh_type) = attribute_type
                    && !description.is_some_and(|description| description.noload)
                {
                    output.sh_type = sh_type;
                }
                return false;
            }
            ScriptItem::Align(_)
            | ScriptItem::SetDot { .. }
            | ScriptItem::Advance(_)
            | ScriptItem::Data { .. }
            | ScriptItem::Symbol { .. }
            | ScriptItem::Fill { .. }
            | ScriptItem::RelocationSlot { .. }
            | ScriptItem::ClassSlot { .. } => {}
        }
    }
    let Some(attribute_type) = attribute_type else {
        return false;
    };
    if output.size > payload + synthetic_padding {
        flags |= SHF_ALLOC;
    }
    if description.is_some_and(|description| description.nonalloc) {
        flags &= !SHF_ALLOC;
    }
    output.flags = flags;
    if let Some(description) = description {
        if description.noload {
            output.sh_type =
                if flags & SHF_ALLOC == 0 { bald_elf_types::SHT_PROGBITS } else { bald_elf_types::SHT_NOBITS };
        } else if description.nonalloc {
            output.sh_type = attribute_type;
        }
    }
    true
}
/// Set replayed storage and section type after the counter has settled.
pub fn update_output_size(
    plan: &ScriptSecPlan,
    output: &mut OutputSection,
    size: u64,
    made: &[LinkerMade],
    relocatable: bool,
    script: &bald_script_sections::Sections,
    synthetic_padding: u64,
) {
    output.size = size;
    output.inputs.set_cleared(plan.zero_contents);
    if size == 0 && !script.lld && !script.phdrs().is_empty() {
        phdr_empty_input(plan, output, made, script);
    }
    if (!script.lld
        || !matches!(
            output.sh_type,
            bald_elf_types::SHT_REL
                | bald_elf_types::SHT_RELA
                | bald_elf_types::SHT_RELR
                | 0x6000_0001
                | 0x6000_0002
                | bald_elf_types::SHT_ANDROID_RELR
        ))
        && output.flags & SHF_ALLOC == 0
        && output_description(script, output).is_some_and(|description| description.nonalloc)
        && plan.items.iter().any(|item| item.input_like() && !item.assignment_only_or_absent(made))
    {
        output.sh_type = nonallocated_output_type(&output.name);
    }
    if plan.metadata_input_available() && update_attribute_flags(plan, output, made, script, synthetic_padding) {
        return;
    }
    if !plan.items.iter().all(|item| item.assignment_only_or_absent(made)) {
        return;
    }
    let Some(description) = output_description(script, output) else {
        return;
    };
    // A no-op dot assignment does not discard an empty input's header in LLD.
    // In particular, the synthetic copy-relocation BSS still allocates storage.
    if script.lld && size == 0 && output.inputs.any() && !description.nonalloc {
        return;
    }
    if !description.body.iter().any(|item| matches!(item, bald_script_sections::SecCommand::Assign(a) if a.is_dot())) {
        return;
    }
    // GNU's empty backend descriptions retain their name-derived contract
    // when a dot marker explicitly keeps the header, even without a payload.
    if size == 0
        && !relocatable
        && !description.nonalloc
        && matches!(output.name.as_ref(), b".hash" | b".data.rel.ro" | b".tbss" | b".dynbss")
    {
        output.flags = SHF_ALLOC
            | if description.readonly { 0 } else { SHF_WRITE }
            | if output.name.as_ref() == b".tbss" { SHF_TLS } else { 0 };
        output.sh_type = description.sh_type.unwrap_or(match output.name.as_ref() {
            b".hash" => bald_elf_types::SHT_HASH,
            b".tbss" | b".dynbss" => bald_elf_types::SHT_NOBITS,
            _ => bald_elf_types::SHT_PROGBITS,
        });
        if description.noload {
            output.sh_type = bald_elf_types::SHT_NOBITS;
        }
        return;
    }
    output.flags = bald_elf_types::SHF_WRITE
        | if !script.lld && output.name.as_ref() == b".tbss" { SHF_TLS } else { 0 }
        | if size == 0 || description.nonalloc { 0 } else { bald_elf_types::SHF_ALLOC };
    if size == 0 && !description.nonalloc {
        let named = bald_gnu_section_policy::name_flags(&output.name, script.lld, false);
        if named != 0 {
            output.flags = named & if description.readonly { !SHF_WRITE } else { u64::MAX };
        }
    }
    output.sh_type = if (relocatable || size == 0) && output.name.starts_with(b".note") {
        bald_elf_types::SHT_NOTE
    } else if size == 0 || description.nonalloc {
        bald_elf_types::SHT_PROGBITS
    } else {
        bald_elf_types::SHT_NOBITS
    };
}
/// PHDR state sees real zero-sized inputs even when their headers disappear.
/// KEEP also retains their empty LOAD anchor. Record these already-known facts
/// during body replay; the output-section record stays 88 bytes.
#[cold]
fn phdr_empty_input(
    plan: &ScriptSecPlan,
    output: &mut OutputSection,
    made: &[LinkerMade],
    script: &bald_script_sections::Sections,
) {
    if plan.kept_inputs() {
        output.inputs.set_boundary(true);
    }
    for item in &plan.items {
        if let ScriptItem::Synthetic { name } = item
            && let Some(input) = made.iter().find(|input| input.name == *name)
        {
            if !output.backend_metadata.produced() {
                output.set_generated_alignment(input.align);
            }
            if matches!(
                script.place(script.linker_file(), input.name, input.flags),
                Some(bald_script_sections::Place::Into { keep: true, .. })
            ) {
                output.inputs.set_boundary(true);
            }
        }
    }
}

/// Partial script-only notes keep their name-derived type, including NOLOAD.
#[cold]
pub fn restore_script_only_note_type(plan: &ScriptSecPlan, output: &mut OutputSection, made: &[LinkerMade]) -> bool {
    if plan.items.iter().all(|item| item.assignment_only_or_absent(made) || matches!(item, ScriptItem::Data { .. })) {
        output.sh_type = bald_elf_types::SHT_NOTE;
        return true;
    }
    false
}
/// INFO-like descriptions use the default type implied by the output name.
pub fn nonallocated_output_type(name: &[u8]) -> u32 {
    array_type(
        name,
        if name == b".rela" || name.starts_with(b".rela.") {
            bald_elf_types::SHT_RELA
        } else if name == b".rel" || name.starts_with(b".rel.") {
            bald_elf_types::SHT_REL
        } else {
            bald_elf_types::SHT_PROGBITS
        },
    )
}
/// Rebuilt attributes have no allocation flags of their own; scripts add storage.
pub fn backend_flags(name: &[u8], flags: u64) -> u64 {
    if matches!(name, b".riscv.attributes" | b".ARM.attributes" | b".gnu.attributes") { 0 } else { flags }
}

/// GNU partial links retain named array types and clear their NOLOAD bytes.
#[cold]
pub fn partial_noload_array(plan: &mut ScriptSecPlan, output: &mut OutputSection) {
    let sh_type = array_type(&output.name, 0);
    if plan.noload() && sh_type != 0 {
        output.sh_type = sh_type;
        plan.zero_contents = true;
    }
}
/// The script descriptions' sections ordered by command index (ties by
/// section), for finding a description's nearest predecessor.
pub fn by_command(outsecs: &[OutputSection]) -> Vec<(usize, OutputSectionId)> {
    let mut sections: Vec<_> = (outsecs.iter().enumerate())
        .filter_map(|(id, section)| Some((section.script_index()?, OutputSectionId::from_usize_unchecked(id))))
        .collect();
    sections.sort_unstable();
    sections
}
#[cold]
pub fn lld_empty_header(
    plan: &ScriptSecPlan,
    outsecs: &mut [OutputSection],
    made: &[LinkerMade],
    script: &bald_script_sections::Sections,
    (order, by_command): (&[OutputSectionId], &[(usize, OutputSectionId)]),
) {
    let output = &outsecs[plan.out_sec];
    if output.inputs.any()
        || output.backend_metadata.produced()
        || plan
            .items
            .iter()
            .any(|item| !item.assignment_only_or_absent(made) && !matches!(item, ScriptItem::Data { .. }))
    {
        return;
    }
    let Some(command) = output.script_index() else {
        return;
    };
    let eligible = |section: &&OutputSection| {
        (section.size != 0 && section.flags & SHF_ALLOC != 0)
            || section.inputs.any()
            || section.backend_metadata.produced()
    };
    let predecessor = if script.insert().is_some() {
        // INSERT descriptions are interleaved with builtin outputs, which have
        // no script command index. Their predecessor is in the final order.
        let end = order.iter().position(|&id| id == plan.out_sec).unwrap_or(0);
        order[..end].iter().rev().map(|&id| &outsecs[id]).find(eligible)
    } else if !by_command.is_empty() {
        // The nearest earlier description first: usually the first one is it.
        let end = by_command.partition_point(|&(index, _)| index < command);
        by_command[..end].iter().rev().map(|&(_, id)| &outsecs[id]).find(eligible)
    } else {
        outsecs
            .iter()
            .filter(|section| section.script_index().is_some_and(|index| index < command))
            .filter(eligible)
            .max_by_key(|section| section.script_index())
    };
    let flags = predecessor.map_or(SHF_ALLOC, |section| section.flags & (SHF_ALLOC | SHF_WRITE));
    let output = &mut outsecs[plan.out_sec];
    let Some(description) = output_description(script, output) else {
        return;
    };
    output.flags = flags & if description.readonly { !SHF_WRITE } else { u64::MAX };
    if description.nonalloc {
        output.flags &= !SHF_ALLOC;
    }
    output.sh_type = description.sh_type.unwrap_or(bald_elf_types::SHT_PROGBITS);
    if description.noload {
        output.sh_type = bald_elf_types::SHT_NOBITS;
    }
}
pub fn update_output(
    plan: &ScriptSecPlan,
    outsecs: &mut [OutputSection],
    size: u64,
    made: &[LinkerMade],
    (relocatable, lld): (bool, bool),
    script: &bald_script_sections::Sections,
    (synthetic_padding, order, by_command): (u64, &[OutputSectionId], &[(usize, OutputSectionId)]),
) {
    update_output_size(plan, &mut outsecs[plan.out_sec], size, made, relocatable, script, synthetic_padding);
    if lld {
        lld_empty_header(plan, outsecs, made, script, (order, by_command));
    }
}

/// LLD emits descriptions containing ordinary assignments even without inputs.
pub fn retains_empty_header(description: &bald_script_sections::OutputSection) -> bool {
    description.overlay_lead
        || description.body.iter().any(|item| matches!(item, bald_script_sections::SecCommand::Assign(a) if !a.provide))
}
