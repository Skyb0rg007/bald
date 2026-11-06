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
    pub lld_symbol_names: bald_symbol_insertion::Insertions<'link>,
    pub lld_member_names: Vec<(usize, input::FileRef<'link>)>,
    pub lto_undefined: Vec<bald_script_name::Name>,
    pub lazy_definitions: Vec<&'link [u8]>,
    /// The lazy definitions that may spell `name@@V`.
    pub lazy_default_versions: Vec<&'link [u8]>,
    pub early_defined: Option<Box<Vec<bald_script_early::Defined>>>,
    /// `-u` names, with `--undefined-glob` patterns already expanded against
    /// the archive summaries.
    pub undefined: Vec<bald_script_name::Name>,
    /// `(archive, members, extracted)` — kept only for
    /// `--print-symbol-counts`, which needs it after resolution.
    pub archive_counts: Vec<(String, usize, usize)>,
    /// The map's archive-member section, when a map was asked for.
    pub archive_members: Option<Vec<u8>>,
    pub files: Vec<input::FileRef<'link>>,
    pub file_indices: Vec<usize>,
    pub dsos: Vec<bald_dynamic::SharedObject<'link>>,
    pub dso_indices: Vec<usize>,
    /// Exact selected-unit load ranks for delayed native ownership shapes.
    pub load_order: Option<Vec<u32>>,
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
