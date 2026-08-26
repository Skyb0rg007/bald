use std::path::PathBuf;

/// Options consumed only by the Mach-O backend.
pub struct MachoArgs {
    /// `-F`: framework search paths, before the SDK defaults.
    pub framework_dirs: Vec<PathBuf>,
    /// The `-arch` slice requested from universal inputs.
    pub arch: Option<String>,
    pub dead_strip: bool,
    pub bundle: bool,
    pub objc_load: bool,
    pub discard_locals: bool,
    pub undefined_dynamic: bool,
    pub flat_namespace: bool,
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    pub dependency_info: Option<PathBuf>,
    pub sectcreate: Vec<(String, String, PathBuf)>,
    pub lto_library: Option<PathBuf>,
    pub aliases: Vec<(String, String)>,
    pub segprot: Vec<(String, i32, i32)>,
    pub sectalign: Vec<(String, String, u32)>,
    pub order_file: Option<Vec<String>>,
    pub unexported_symbols: Option<Vec<String>>,
    pub headerpad: Option<u64>,
    pub headerpad_max: bool,
    /// SDK root used to re-root ld64 search paths.
    pub syslibroot: Option<PathBuf>,
    /// `(platform id, minimum OS, SDK)` in `LC_BUILD_VERSION` encoding.
    pub platform_version: (u32, u32, u32),
    pub no_fixup_chains: bool,
    pub ignore_optimization_hints: bool,
    pub exported_symbols: Option<Vec<String>>,
    /// `-why_load`: report the symbol that selected each archive member.
    pub why_load: bool,
}
