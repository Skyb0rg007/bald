//! Fixed-distance prefetch cursor over stable definition routes.
use crate::{DefinitionRoutes, ExtractionInput, ExtractionView};
use bald_input_types::{GsymMeta, LazySym};
use bald_parallel_write::prefetch_read;

/// Definitions ahead of the partitioned build whose metadata and symbol
/// rows are fetched: a shard reads every member's rows scattered by route.
const DEFINITION_AHEAD: usize = 12;
/// Members ahead whose shard offsets are fetched; the first routed index
/// follows at half the distance. Wide links route under one definition per
/// member to each shard, so the walk is mostly member changes.
const MEMBER_AHEAD: usize = 8;

/// A cursor over one shard's routed definitions, kept a fixed distance ahead
/// of the table build.
pub struct DefinitionLookahead<'a, 'link, T> {
    files: &'a [T],
    lazy_metadata: &'a [(&'link [GsymMeta], usize)],
    routes: &'a [DefinitionRoutes],
    shard: usize,
    /// The file `rest` belongs to (`usize::MAX` before the first).
    file: usize,
    rest: &'a [usize],
    metadata: &'link [GsymMeta],
    syms: &'link [LazySym<'link>],
}

impl<'a, 'link, T: ExtractionInput<'link>> DefinitionLookahead<'a, 'link, T> {
    pub fn new(
        files: &'a [T],
        lazy_metadata: &'a [(&'link [GsymMeta], usize)],
        routes: &'a [DefinitionRoutes],
        shard: usize,
    ) -> Self {
        let mut ahead = Self {
            files,
            lazy_metadata,
            routes,
            shard,
            file: usize::MAX,
            rest: &[],
            metadata: &[],
            syms: &[],
        };
        for _ in 0..DEFINITION_AHEAD {
            ahead.step();
        }
        ahead
    }

    #[inline(always)]
    pub fn step(&mut self) {
        loop {
            if let Some((&index, rest)) = self.rest.split_first() {
                self.rest = rest;
                if let Some(meta) = self.metadata.get(index) {
                    prefetch_read(meta);
                }
                if let Some(sym) = self.syms.get(index) {
                    prefetch_read(sym);
                }
                return;
            }
            if !self.next_file() {
                return;
            }
        }
    }

    #[inline(never)]
    fn next_file(&mut self) -> bool {
        loop {
            let file = self.file.wrapping_add(1);
            let (Some(&(metadata, _)), Some(input), Some(routes)) = (
                self.lazy_metadata.get(file),
                self.files.get(file),
                self.routes.get(file),
            ) else {
                self.file = self.lazy_metadata.len();
                return false;
            };
            self.file = file;
            if let Some(far) = self.routes.get(file + MEMBER_AHEAD)
                && let Some(start) = far.shard_start(self.shard)
            {
                prefetch_read(start);
            }
            if let Some(near) = self.routes.get(file + MEMBER_AHEAD / 2)
                && let Some(first) = near.shard(self.shard).first()
            {
                prefetch_read(first);
            }
            if let ExtractionView::Summary {
                syms, lazy: true, ..
            } = input.extraction_view()
            {
                self.rest = routes.shard(self.shard);
                self.metadata = metadata;
                self.syms = syms;
                return true;
            }
        }
    }
}
