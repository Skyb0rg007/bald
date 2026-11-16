//! Shared binary-layout phase state and results.
pub mod flags;
pub mod options;

use bald_input_types::{GlobalId, InputSectionId};
use bald_layout_bin_classify::PreClass;
use bald_layout_bin_merge_dedup::{PreDedup, Prescanned};
use bald_layout_merge_types::{FragMap, LinkOrderTarget, MergeWritePlan, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_types::{
    OutSecs, ScriptDataSite, ScriptDot, ScriptItem, ScriptMergeBlock, ScriptSecPlan, ScriptWrite,
};
use bald_layout_types::{LinkWarning, MetadataLayout};

/// Cold script side tables share one optional pointer in ordinary layout state.
#[derive(Clone, Debug, Default)]
pub struct ScriptAux(Option<Box<(Vec<ScriptDot>, Vec<OutputSectionId>)>>);
impl ScriptAux {
    pub fn dots(&self) -> &[ScriptDot] {
        self.0.as_ref().map_or(&[], |tables| &tables.0)
    }
    pub fn order(&self) -> &[OutputSectionId] {
        self.0.as_ref().map_or(&[], |tables| &tables.1)
    }
    pub fn set_dots(&mut self, dots: Vec<ScriptDot>) {
        if !dots.is_empty() || self.0.is_some() {
            self.0.get_or_insert_with(Box::default).0 = dots;
        }
    }
    pub fn set_order(&mut self, order: Vec<OutputSectionId>) {
        if !order.is_empty() || self.0.is_some() {
            self.0.get_or_insert_with(Box::default).1 = order;
        }
    }
}
impl From<Vec<ScriptDot>> for ScriptAux {
    fn from(dots: Vec<ScriptDot>) -> Self {
        let mut state = Self::default();
        state.set_dots(dots);
        state
    }
}

/// Everything phase 1 decides.
pub struct Bin<'link> {
    pub outsecs: OutSecs,
    /// placements[file][shndx]
    pub placements: Vec<&'link mut [Placement]>,
    /// Per file, the only sections a placement can give an output section
    /// (classification's active words, `shndx << 8 | class`), or `None` when
    /// any can: later passes visit these instead of every section.
    pub placement_candidates: Vec<Option<&'link [u32]>>,
    /// Fragment maps for SHF_MERGE inputs, in `merge_inputs` order. Each
    /// input's otherwise-unused MERGE_SEC placement offset stores its index.
    pub merge: Vec<FragMap<'link>>,
    pub merge_inputs: Vec<InputSectionId>,
    pub merge_writes: MergeWritePlan<'link>,
    pub many_merge_frags: bool,
    /// (global, offset) per common symbol: relative to the replayed COMMON
    /// block under a replacing script, otherwise to its output section.
    pub common_offsets: Vec<(GlobalId, u64)>,
    /// Output section the common symbols were allocated in (`.bss`, or
    /// wherever a script's `*(COMMON)` put them).
    pub common_sec: Option<OutputSectionId>,
    pub tls_common_sec: Option<OutputSectionId>,
    /// The body of each script output section, to be replayed against the
    /// address layout gives it. A replacing script re-runs these; an INSERT
    /// script keeps the offsets binning already wrote from them.
    pub script_plans: Vec<ScriptSecPlan>,
    /// The merged blocks of script sections, to move where layout's replay
    /// puts them.
    pub script_merge: Vec<ScriptMergeBlock>,
    /// The provisional replay: where each symbol assignment, data command
    /// and fill landed with the sections at the offsets binning assumed.
    pub script_aux: ScriptAux,
    pub script_data: Vec<ScriptDataSite>,
    pub script_fills: Vec<ScriptWrite>,
    /// Output sections built from SHF_LINK_ORDER inputs, and the output
    /// section their sh_link points at: the header says so, as ld's does.
    pub link_order_targets: Vec<LinkOrderTarget>,
    /// Synthetic metadata sections and their inseparable payloads.
    pub metadata: MetadataLayout,
    pub stack_exec: bool,
    pub link_warnings: Vec<LinkWarning<'link>>,
    /// Any input section bound for the rebuilt .eh_frame? Lets the dynamic-
    /// shape pass skip the whole-link placement scan when there is none.
    pub has_eh_frame: bool,
    /// Output sections the linker makes contents for that input sections of
    /// the same name also went into (`.got`, `.plt`, `.interp`, ...), with
    /// the inputs' size and alignment. Their sizes are zero until the
    /// linker's contents are sized, and the inputs then go after them.
    pub hosted: Vec<HostedInputs>,
}

/// Input sections in an output section the linker also fills
/// (`Bin::hosted`).
#[derive(Clone, Copy, Debug)]
pub struct HostedInputs {
    pub section: OutputSectionId,
    pub size: u64,
    pub align: u64,
    /// The size of the linker's contents ahead of the inputs, once known.
    pub contents: u64,
}

impl<'link> Bin<'link> {
    /// Default-script LINKER_VERSION is nonallocated data, independent of script layout.
    pub fn append_linker_version(&mut self) {
        let section = self.outsecs.get_default_sec(b".comment", 0, bald_elf_types::SHT_PROGBITS);
        let output = &mut self.outsecs.secs[section];
        let pattern = concat!("bald ", env!("CARGO_PKG_VERSION"), "\0").as_bytes().to_vec();
        let offset = output.size;
        output.size += pattern.len() as u64;
        self.script_fills.push(ScriptWrite { out_sec: section, offset, len: pattern.len() as u64, pattern });
    }

    /// Duplicate a finished binning for another address assignment. Only the
    /// placement tables live in link storage; everything else is owned. The
    /// merge write plan is not copied: address assignment only carries it
    /// into the layout, so a caller retrying layout moves the real plan into
    /// whichever duplicate becomes final.
    pub fn duplicate(&self, storage: &'link bald_input_storage::LinkStorage) -> Self {
        use rayon::prelude::*;
        let (placements, merge) = rayon::join(
            || self.placements.par_iter().map(|table| storage.with_arena(|arena| arena.copy_slice(table))).collect(),
            || self.merge.par_iter().map(|map| map.duplicate(storage)).collect(),
        );
        Self {
            outsecs: self.outsecs.clone(),
            placements,
            placement_candidates: self.placement_candidates.clone(),
            merge,
            merge_inputs: self.merge_inputs.clone(),
            merge_writes: MergeWritePlan::default(),
            many_merge_frags: self.many_merge_frags,
            common_offsets: self.common_offsets.clone(),
            common_sec: self.common_sec,
            tls_common_sec: self.tls_common_sec,
            script_plans: self.script_plans.clone(),
            script_merge: self.script_merge.clone(),
            script_aux: self.script_aux.clone(),
            script_data: self.script_data.clone(),
            script_fills: self.script_fills.clone(),
            link_order_targets: self.link_order_targets.clone(),
            metadata: self.metadata.clone(),
            stack_exec: self.stack_exec,
            link_warnings: self.link_warnings.clone(),
            has_eh_frame: self.has_eh_frame,
            hosted: self.hosted.clone(),
        }
    }

    /// Move the code placements of `core`, a re-binning of the same inputs
    /// under other deletions, into this binning, with the sizes of the code
    /// output sections. Relaxation deletes code bytes only, so nothing else
    /// a binning decides can differ. `false` (and this binning is unusable)
    /// when `core` places a section elsewhere.
    pub fn graft_code(&mut self, core: &BinCore<'link>) -> bool {
        use bald_elf_types::SHF_EXECINSTR;
        use rayon::prelude::*;
        let code: Vec<bool> = core.outsecs.secs.iter().map(|section| section.flags & SHF_EXECINSTR != 0).collect();
        // Inputs hosted after linker-made code (`.plt`, `.iplt`) sit past
        // its contents, which `core`'s sizes and offsets do not count.
        let shifted = |h: &HostedInputs| h.contents != 0 && code.get(h.section.index()) == Some(&true);
        if self.hosted.iter().any(shifted) {
            return false;
        }
        // Retained merge offsets include the original ordinary prefix. A
        // mixed executable host must rebuild both parts after relaxation.
        if self.merge.iter().any(|map| code.get(map.outsec.index()) == Some(&true)) {
            return false;
        }
        for (index, section) in core.outsecs.secs.iter().enumerate() {
            let Some(mine) = self.outsecs.secs.get_mut(index) else {
                return false;
            };
            if mine.name != section.name {
                return false;
            }
            if code[index] {
                mine.size = section.size;
                mine.align = section.align;
            }
        }
        self.placements.par_iter_mut().zip(&core.placements).all(|(mine, theirs)| {
            mine.len() == theirs.len()
                && mine.iter_mut().zip(theirs.iter()).all(|(mine, theirs)| {
                    let Some(output) = theirs.out_sec.output_section() else {
                        return true;
                    };
                    if mine.out_sec != theirs.out_sec {
                        return false;
                    }
                    if code[output.index()] {
                        mine.offset = theirs.offset;
                    }
                    true
                })
        })
    }

    /// Make room for `bytes` the linker inserts at `position` of `output`,
    /// in island-free placement offsets, in the script body that lays the
    /// section out: replayed at its final address, the body places its
    /// inputs afresh. The input section before `position` advances to past
    /// the insertion, so what follows it, a script's trailing `_etext = .`
    /// included, lands after it. At the first input section, the bytes go
    /// right before it. Whether the body makes the room, and with it the
    /// section's size, which replaying the body gives.
    /// Insert at a boundary anchored to an input in the addressed planning layout.
    /// Fresh bins may have different offsets before address-sensitive ALIGN replay.
    pub fn insert_at_input(&mut self, output: OutputSectionId, anchor: (usize, usize, u64), bytes: u64) -> bool {
        let (file, index, delta) = anchor;
        let Some(plan) = self.script_plans.iter_mut().find(|p| p.out_sec == output) else {
            return false;
        };
        let at = plan.items.iter().position(|item| {
            matches!(item,
            ScriptItem::Input { section, .. } if section.file().index() == file && section.section().index() == index)
        });
        let Some(at) = at else {
            return false;
        };
        if delta == 0 {
            plan.items.insert(at, ScriptItem::Advance(bytes));
        } else if let ScriptItem::Input { advance, .. } = &mut plan.items[at] {
            *advance = delta.max(*advance) + bytes;
        }
        true
    }

    /// A landing pad goes right before the input it precedes: stretching the
    /// previous input across script items (`. += N`) would replay them.
    pub fn insert_before_input(&mut self, output: OutputSectionId, position: u64, bytes: u64) -> bool {
        let plan = (self.script_plans.iter_mut()).find(|plan| plan.out_sec == output);
        let Some(plan) = plan else {
            return false;
        };
        let placements = &self.placements;
        let next = plan.items.iter().position(|item| {
            matches!(item, ScriptItem::Input { section, .. }
                if placements[section.file().index()][section.section().index()].offset >= position)
        });
        match next {
            Some(at) => {
                plan.items.insert(at, ScriptItem::Advance(bytes));
                true
            }
            None => self.insert_in_script(output, position, bytes),
        }
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn insert_in_script(&mut self, output: OutputSectionId, position: u64, bytes: u64) -> bool {
        let plan = (self.script_plans.iter_mut()).find(|plan| plan.out_sec == output);
        let Some(plan) = plan else {
            return false;
        };
        let placements = &self.placements;
        let preceding = (plan.items.iter_mut())
            .filter_map(|item| match item {
                ScriptItem::Input { section, advance, .. } => {
                    let offset = placements[section.file().index()][section.section().index()].offset;
                    (offset < position).then_some((offset, advance))
                }
                _ => None,
            })
            .last();
        if let Some((offset, advance)) = preceding {
            *advance = (position - offset).max(*advance) + bytes;
            true
        } else if let Some(first) = (plan.items.iter()).position(|item| matches!(item, ScriptItem::Input { .. })) {
            // Before the first input section: a BTI pad group for it.
            plan.items.insert(first, ScriptItem::Advance(bytes));
            true
        } else {
            false
        }
    }
}

/// What main managed to precompute concurrently with resolution, for the
/// first layout pass. Non-gc links get the whole BinCore (discard masks
/// are final before resolve); gc-sections links get the name-heavy
/// classification pre-pass (gc rewrites the masks after resolve, so
/// packing must see the final ones), plus — computed concurrently with
/// the gc mark itself — the content-only merge-fragment prescan. The sweep
/// retains SHF_MERGE containers; the serial tail later filters their
/// fragments using the completed ordinary-section liveness graph.
pub enum PreLayout<'link> {
    /// Completed binning for links whose discard masks are already final.
    Core(Box<BinCore<'link>>),
    /// Classification and merge work awaiting final GC/ICF masks.
    Pre(Box<PreLayoutPrescan<'link>>),
}

impl PreLayout<'_> {
    /// The name-heavy classification computed before ICF, when it ran.
    pub fn class(&self) -> Option<&PreClass<'_>> {
        match self {
            Self::Pre(pre) => Some(&pre.class),
            Self::Core(_) => None,
        }
    }

    pub fn merge_prescan(&self) -> Option<&Prescanned<'_>> {
        match self {
            Self::Pre(pre) => pre.merge.as_ref(),
            Self::Core(_) => None,
        }
    }

    /// Deduplicated SHF_MERGE bytes already known before layout.
    pub fn merged_bytes(&self) -> u64 {
        match self {
            Self::Core(core) => core.prescanned.as_ref().map_or(0, PreDedup::merged_bytes),
            Self::Pre(pre) => pre.merge.as_ref().map_or(0, |merge| merge.dedup.merged_bytes()),
        }
    }
}

/// Resolution-independent work prepared for a link that must finish binning
/// after GC or ICF.
pub struct PreLayoutPrescan<'link> {
    pub class: PreClass<'link>,
    /// Merge strings scanned before GC, for ICF; binning scans the
    /// surviving sections itself otherwise.
    pub merge: Option<Prescanned<'link>>,
}

const _: () = assert!(std::mem::size_of::<PreLayout<'static>>() <= 16);

/// Binning paused before its serial tail: everything `bin_finish` needs.
/// Split so the caller can run the relocation scan CONCURRENTLY with the
/// tail — the scan reads only placement `out_sec` values and a snapshot of
/// these output sections' flags, while the tail mutates offsets/sizes and
/// appends sections (see bald-layout's build).
pub struct BinCore<'link> {
    pub outsecs: OutSecs,
    pub placements: Vec<&'link mut [Placement]>,
    /// Per file, the only sections a placement can give an output section
    /// (classification's active words, `shndx << 8 | class`), or `None` when
    /// any can: later passes visit these instead of every section.
    pub placement_candidates: Vec<Option<&'link [u32]>>,
    /// The body of each script output section, ready to replay against the
    /// address layout gives it. Empty without a script.
    pub script_plans: Vec<ScriptSecPlan>,
    pub merge_inputs: Vec<InputSectionId>,
    pub property_inputs: Vec<InputSectionId>,
    pub riscv_attribute_inputs: Vec<InputSectionId>,
    pub priority_inputs: Vec<InputSectionId>,
    /// SHF_LINK_ORDER inputs. Empty for almost every link; when it is not,
    /// layout has ordering to honor.
    pub link_order_inputs: Vec<InputSectionId>,
    pub stack_exec: bool,
    pub link_warnings: Vec<LinkWarning<'link>>,
    pub has_eh_frame: bool,
    /// GNU implicit text groups seen while classifying bounded input names.
    pub gnu_text_groups: u8,
    pub prescanned: Option<PreDedup<'link>>,
}
