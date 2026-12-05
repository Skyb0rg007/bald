pub mod demand;
pub mod expressions;
pub mod group_input;
pub mod input_ref;
pub mod lookahead;
pub mod roots;

use bald_input_types::{FileId, GsymMeta, LazySym, LoadedFile, ObjectFile, RawInput};
use std::sync::atomic::Ordering;

/// A symbol-level view shared by materialized inputs and pre-plugin raw input.
pub enum ExtractionView<'a, 'link> {
    Object(&'a ObjectFile<'link>),
    Summary { name: &'link str, data: &'link [u8], syms: &'link [LazySym<'link>], meta: &'link [GsymMeta], lazy: bool },
    Dso(&'a bald_dynamic::SharedObject<'link>),
}

pub trait ExtractionInput<'link>: Sync {
    /// A chronological replay has already retained this conditional input.
    fn group_input_kept(&self) -> bool {
        false
    }
    /// The earliest group pass in which a conditional input publishes events.
    fn group_event_pass(&self) -> u32 {
        0
    }
    fn is_plugin_input(&self) -> bool {
        false
    }
    fn grouped(&self) -> bool {
        false
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link>;
    /// The input's view whatever a group pass shows of it: a library hidden
    /// at one pass is still the library, for indexes shared across passes.
    fn unfiltered_view(&self) -> ExtractionView<'_, 'link> {
        self.extraction_view()
    }
    fn extraction_queries_complete(&self) -> bool {
        true
    }
    fn archive_name_len(&self) -> u32 {
        0
    }
    /// The input's `Origin::rank`; zero where unknown.
    fn rank(&self) -> u32 {
        0
    }
    /// The last rank at which the input is read: an archive member's is
    /// where its archive last appears, as GNU ld scans it again there.
    fn read_until(&self) -> u32 {
        self.rank()
    }
}

impl<'link> ExtractionInput<'link> for LoadedFile<'link> {
    fn grouped(&self) -> bool {
        match self {
            LoadedFile::Lazy(unit) => unit.grouped.load(Ordering::Relaxed),
            LoadedFile::Dso(dso) => dso.grouped,
            LoadedFile::Eager(_) => false,
        }
    }
    fn archive_name_len(&self) -> u32 {
        match self {
            LoadedFile::Eager(object) => object.origin.archive_name_len(),
            LoadedFile::Lazy(member) => member.archive_name_len,
            LoadedFile::Dso(_) => 0,
        }
    }

    fn rank(&self) -> u32 {
        match self {
            LoadedFile::Eager(object) => object.origin.rank(),
            LoadedFile::Lazy(member) => member.rank,
            LoadedFile::Dso(dso) => dso.rank,
        }
    }

    fn read_until(&self) -> u32 {
        match self {
            LoadedFile::Lazy(member) => member.read_until.load(Ordering::Relaxed),
            LoadedFile::Eager(_) | LoadedFile::Dso(_) => self.rank(),
        }
    }

    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match self {
            LoadedFile::Eager(object) => ExtractionView::Object(object),
            LoadedFile::Lazy(member) => ExtractionView::Summary {
                name: member.name,
                data: member.data,
                syms: member.syms,
                meta: member.meta,
                lazy: true,
            },
            LoadedFile::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

impl<'link> ExtractionInput<'link> for RawInput<'link> {
    fn is_plugin_input(&self) -> bool {
        matches!(self, RawInput::Lto(_))
    }
    fn grouped(&self) -> bool {
        match self {
            RawInput::Member(unit) => unit.grouped.load(Ordering::Relaxed),
            RawInput::Lto(unit) => unit.grouped.load(Ordering::Relaxed),
            RawInput::Dso(dso) => dso.grouped,
            RawInput::Object(_) => false,
        }
    }
    fn extraction_queries_complete(&self) -> bool {
        !matches!(self, RawInput::Lto(unit) if unit.syms.is_none())
    }
    fn archive_name_len(&self) -> u32 {
        match self {
            RawInput::Object(object) => object.origin.archive_name_len(),
            RawInput::Lto(unit) => unit.archive_name_len,
            RawInput::Member(unit) => unit.archive_name_len,
            RawInput::Dso(_) => 0,
        }
    }

    fn rank(&self) -> u32 {
        match self {
            RawInput::Object(object) => object.origin.rank(),
            RawInput::Lto(unit) => unit.rank,
            RawInput::Member(unit) => unit.rank,
            RawInput::Dso(dso) => dso.rank,
        }
    }

    fn read_until(&self) -> u32 {
        match self {
            RawInput::Member(unit) => unit.read_until.load(Ordering::Relaxed),
            RawInput::Lto(unit) => unit.read_until.max(unit.rank),
            RawInput::Object(_) | RawInput::Dso(_) => self.rank(),
        }
    }

    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match self {
            RawInput::Object(object) => ExtractionView::Object(object),
            RawInput::Lto(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms.unwrap_or(&[]),
                meta: unit.meta,
                lazy: unit.lazy,
            },
            RawInput::Member(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms,
                meta: unit.meta,
                lazy: true,
            },
            RawInput::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

/// Why one archive member joined the link: the symbol that pulled it in and
/// the input whose reference did it.
pub struct WhyExtract<'link> {
    pub member: FileId,
    pub referrer: WhyReferrer,
    pub symbol: &'link [u8],
}

/// The origin of the undefined reference that extracted an archive member.
#[derive(Clone, Copy)]
pub enum WhyReferrer {
    /// A `-u NAME` option references a symbol no input does.
    CommandLine,
    File(FileId),
}

/// Stable per-shard indices into an archive member's symbol summary.
/// Count/scatter once instead of rescanning every symbol for every shard.
pub struct DefinitionRoutes {
    indices: Vec<usize>,
    offsets: Vec<usize>,
}

impl DefinitionRoutes {
    pub fn for_input<'link>(file: &impl ExtractionInput<'link>, meta: &[GsymMeta], shards: usize) -> Self {
        let syms = match file.extraction_view() {
            ExtractionView::Summary { syms, lazy: true, .. } => syms,
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => &[],
        };
        Self::new(syms, meta, shards)
    }

    pub fn for_input_matching<'link>(
        file: &impl ExtractionInput<'link>,
        meta: &[GsymMeta],
        shards: usize,
        keep: &impl Fn(&GsymMeta) -> bool,
    ) -> Self {
        let syms = match file.extraction_view() {
            ExtractionView::Summary { syms, lazy: true, .. } => syms,
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => &[],
        };
        Self::matching(syms, meta, shards, keep)
    }

    fn new(syms: &[LazySym<'_>], meta: &[GsymMeta], shards: usize) -> Self {
        Self::matching(syms, meta, shards, &|_| true)
    }

    fn matching(syms: &[LazySym<'_>], meta: &[GsymMeta], shards: usize, keep: &impl Fn(&GsymMeta) -> bool) -> Self {
        assert!(shards.is_power_of_two());
        let mut counts = vec![0usize; shards];
        // The scan records each row's kind in its metadata: read only that.
        let rows = syms.len().min(meta.len());
        let is_definition = |index: usize| {
            bald_input_types::LazyKind::of(syms, meta, index).is_some_and(bald_input_types::LazyKind::is_definition)
        };
        for (index, m) in meta[..rows].iter().enumerate() {
            if is_definition(index) && keep(m) {
                counts[m.h as usize & (shards - 1)] += 1;
            }
        }
        let mut offsets = vec![0usize; shards + 1];
        for shard in 0..shards {
            offsets[shard + 1] = offsets[shard] + counts[shard];
        }
        let mut indices = vec![0; offsets[shards]];
        counts.copy_from_slice(&offsets[..shards]);
        for (index, m) in meta[..rows].iter().enumerate() {
            if is_definition(index) && keep(m) {
                let shard = m.h as usize & (shards - 1);
                indices[counts[shard]] = index;
                counts[shard] += 1;
            }
        }
        Self { indices, offsets }
    }

    pub fn shard(&self, shard: usize) -> &[usize] {
        &self.indices[self.offsets[shard]..self.offsets[shard + 1]]
    }

    /// The start of `shard`'s range, for walks that prefetch it ahead.
    fn shard_start(&self, shard: usize) -> Option<&usize> {
        self.offsets.get(shard)
    }
}

/// Initial live mask: regular inputs are eager, archive members remain lazy.
pub fn eager_inputs<'link, T: ExtractionInput<'link>>(files: &[T]) -> Vec<bool> {
    let member = |view| matches!(view, ExtractionView::Summary { lazy: true, .. });
    files.iter().map(|file| !member(file.extraction_view())).collect()
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn partition_retains_only_definitions_in_original_order() {
        let syms = [
            LazySym::StrongUndef(b"u"),
            LazySym::Def(b"w"),
            LazySym::Common(b"c"),
            LazySym::StrongDef(b"d"),
            LazySym::WeakUndef(b"v"),
        ];
        let meta = [1, 3, 2, 1, 0].map(|h| GsymMeta { len: 1, flags: 0, h, c: 0 });
        for shards in [1, 2, 4, 8] {
            let routes = DefinitionRoutes::new(&syms, &meta, shards);
            for shard in 0..shards {
                let expected: Vec<_> =
                    [1, 2, 3].into_iter().filter(|&i| meta[i].h as usize & (shards - 1) == shard).collect();
                assert_eq!(routes.shard(shard), expected);
            }
        }
    }
}

/// Names and options used to seed archive extraction.
#[derive(Clone, Copy, Default)]
pub struct Roots<'a> {
    pub excluded_libraries: &'a [String],
    pub expressions: Option<&'a crate::expressions::Plan>,
    pub undefined: &'a [bald_script_name::Name],
    pub definitions: &'a [(Vec<u8>, usize, bool)],
    pub forced: &'a [bald_script_name::Name],
    pub wrap: &'a [String],
    pub lto: LtoObjects<'a>,
    pub ld_lld: bool,
    pub record_load_order: bool,
    pub keep_commons: bool,
    pub skip_backward: bool,
    pub skip_backward_from_dsos: bool,
}
#[derive(Clone, Copy, Default)]
pub struct LtoObjects<'a> {
    /// Speculative LLD runtime roots, drained one at a time before codegen.
    pub libcalls: &'a [bald_script_name::Name],
    pub ir: Option<&'a bald_lto_abi::IrFacts>,
    /// End of the original scan, before compiler-generated references are read.
    pub library_rescan: Option<usize>,
    pub rescan_original: bool,
    pub start: usize,
    pub count: usize,
    pub references: &'a [String],
    pub undefined: &'a [bald_script_name::Name],
}

pub struct Selection {
    pub script_undefined: Option<Vec<bald_script_name::Name>>,
    /// Accepted GNU openings, published only by the original IR selection.
    pub script_provided: Option<Vec<(Vec<u8>, usize)>>,
    /// Opening-time ready GNU defaults remain settled through plugin rescans.
    pub script_definitions: Vec<Vec<u8>>,
    pub live: Vec<bool>,
    pub order: Vec<usize>,
    pub load_order: Option<Vec<u32>>,
    /// Sparse backward-load positions; forward members join at their archive.
    pub load_at: Vec<(usize, usize)>,
}
impl Selection {
    pub fn eager(live: Vec<bool>) -> Self {
        Self {
            live,
            order: Vec::new(),
            load_order: None,
            load_at: Vec::new(),
            script_undefined: None,
            script_provided: None,
            script_definitions: Vec::new(),
        }
    }
}
