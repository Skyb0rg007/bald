use bald_input_types as input;
use bald_link_lto as lto;
use bald_output_prepopulate::LayoutPrepopulate;
use bald_pool_policy::LatePostRoute;

#[derive(Clone, Copy)]
pub struct TwoStagePlan {
    pub bootstrap_workers: usize,
    pub post_workers: usize,
    /// Build the post-expansion pool before expanding, so it is ready (and
    /// can serve the fast-relink proof) when expansion ends.
    pub precreate_post: bool,
    pub late_post: Option<LatePostRoute>,
    /// The output write's width when narrower than the link's.
    pub write_workers: Option<usize>,
}

pub struct PreparedLink<'link> {
    pub lld_symbol_names: bald_symbol_insertion_names::Insertions<'link>,
    pub lld_member_names: Vec<(usize, input::FileRef<'link>)>,
    pub lto_undefined: Vec<bald_script_name::Name>,
    pub lto_ir: Option<Box<bald_lto_abi::IrFacts>>,
    pub lto_definitions: Vec<&'link [u8]>,
    pub lazy_definitions: Vec<&'link [u8]>,
    /// The lazy definitions that may spell `name@@V`.
    pub lazy_default_versions: Vec<&'link [u8]>,
    pub script_provided: Option<Vec<(Vec<u8>, usize)>>,
    pub early_defined: Option<Box<Vec<bald_script_early::Defined>>>,
    /// `-u` names, with `--undefined-glob` patterns already expanded against
    /// the archive summaries.
    pub undefined: Vec<bald_script_name::Name>,
    /// `(archive, members, extracted)` — kept only for
    /// `--print-symbol-counts`, which needs it after resolution.
    pub archive_counts: Vec<(String, usize, usize)>,
    /// The map's archive-member section, when a map was asked for.
    pub archive_members: Option<Vec<u8>>,
    /// Cold GNU partial-link raw indices for unclaimed LTO inputs. Their native
    /// fallback stays in the outer object, outside its object-only payload.
    pub unclaimed_ir: Option<Box<Vec<usize>>>,
    pub files: Vec<input::FileRef<'link>>,
    pub file_indices: Vec<usize>,
    pub dsos: Vec<bald_dynamic::SharedObject<'link>>,
    pub dso_indices: Vec<usize>,
    /// Exact selected-unit load ranks for delayed native ownership shapes.
    pub load_order: Option<Vec<u32>>,
    pub cross_ref_indices: Option<Vec<usize>>,
    /// What GNU ld loads for the DT_NEEDED of `dsos`.
    pub needed: bald_layout_dyn_common::needed::NeededLibraries<'link>,
    pub merge_pipeline: Option<bald_layout_bin_merge_scan::MergePipeline<'link>>,
    pub gc_pipeline: Option<bald_gc_pre::GcPipeline<'link>>,
    pub lto: Option<bald_link_lto_plugin::Plugins<'link>>,
    /// Symbols an --exclude-libs archive contributed as IR; the plugin's
    /// objects no longer carry the archive name the ordinary check needs.
    pub excluded_lto_symbols: lto::ExcludedLtoSymbols,
    pub layout_prepopulate: Option<LayoutPrepopulate>,
    /// The output write's width when narrower than the link pool's.
    pub write_workers: Option<usize>,
}

impl<'link> PreparedLink<'link> {
    pub fn cross_refs(&mut self, from: Option<usize>) -> Option<Vec<usize>> {
        self.cross_ref_indices.take().or_else(|| from.map(|_| self.file_indices.clone()))
    }

    /// The GNU object-only pass reuses selected native inputs without LTO,
    /// extraction reports, or speculative work from the outer link.
    pub fn native(files: Vec<input::FileRef<'link>>) -> Self {
        let file_indices = (0..files.len()).collect();
        Self {
            lld_symbol_names: Default::default(),
            lld_member_names: Vec::new(),
            lto_undefined: Vec::new(),
            lto_ir: None,
            lto_definitions: Vec::new(),
            lazy_definitions: Vec::new(),
            lazy_default_versions: Vec::new(),
            script_provided: None,
            early_defined: None,
            undefined: Vec::new(),
            archive_counts: Vec::new(),
            archive_members: None,
            unclaimed_ir: None,
            files,
            file_indices,
            dsos: Vec::new(),
            dso_indices: Vec::new(),
            load_order: None,
            cross_ref_indices: None,
            needed: Default::default(),
            merge_pipeline: None,
            gc_pipeline: None,
            lto: None,
            excluded_lto_symbols: Default::default(),
            layout_prepopulate: None,
            write_workers: None,
        }
    }
}
