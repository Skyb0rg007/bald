use bald_input_types as input;
use bald_link_lto as lto;
use bald_output as output;
use bald_route as route;

#[derive(Clone, Copy)]
pub struct TwoStagePlan {
    pub bootstrap_workers: usize,
    pub post_workers: usize,
    pub lifecycle: route::PoolLifecycle,
    pub late_post: Option<bald_pool::LatePostRoute>,
}

pub struct PreparedLink {
    /// `-u` names, with `--undefined-glob` patterns already expanded against
    /// the archive summaries.
    pub undefined: Vec<String>,
    /// `(archive, members, extracted)` — kept only for
    /// `--print-symbol-counts`, which needs it after resolution.
    pub archive_counts: Vec<(String, usize, usize)>,
    pub files: Vec<input::FileRef>,
    pub file_indices: Vec<usize>,
    pub dsos: Vec<bald_dynamic::SharedObject>,
    pub dso_indices: Vec<usize>,
    pub merge_pipeline: Option<bald_layout_bin::MergePipeline>,
    pub gc_pipeline: Option<bald_gc::GcPipeline>,
    pub lto: Option<bald_lto::LtoPlugin>,
    /// Symbols an --exclude-libs archive contributed as IR; the plugin's
    /// objects no longer carry the archive name the ordinary check needs.
    pub excluded_lto_symbols: lto::ExcludedLtoSymbols,
    pub route_record: Option<route::WorkloadRecord>,
    pub resolve_debug: bool,
    pub resolve_started: std::time::Instant,
    pub layout_prepopulate: Option<output::LayoutPrepopulate>,
}
