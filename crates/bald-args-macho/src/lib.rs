use std::path::PathBuf;

/// Options consumed only by the Mach-O backend.
pub struct MachoArgs {
    /// `-F`: framework search paths, before the SDK defaults.
    pub framework_dirs: Vec<PathBuf>,
    /// The `-arch` slice requested from universal inputs.
    pub arch: Option<String>,
    pub dead_strip: bool,
    pub warn_unused_dylibs: bool,
    pub warn_duplicate_libraries: bool,
    pub bundle: bool,
    pub objc_load: bool,
    pub undefined_dynamic: bool,
    pub flat_namespace: bool,
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    pub dependency_info: Option<PathBuf>,
    pub sectcreate: Vec<(String, String, PathBuf)>,
    pub lto_library: Option<PathBuf>,
    pub lto_adapter: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    pub object_path_lto: Option<PathBuf>,
    pub ast_paths: Vec<String>,
    pub dylib_files: Vec<(String, PathBuf)>,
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
    /// `-demangle`: render C++ symbol names readably in diagnostics.
    pub demangle: bool,
}

impl Default for MachoArgs {
    fn default() -> Self {
        Self {
            framework_dirs: Vec::new(),
            arch: None,
            dead_strip: false,
            warn_unused_dylibs: false,
            warn_duplicate_libraries: false,
            bundle: false,
            objc_load: false,
            undefined_dynamic: false,
            flat_namespace: false,
            compatibility_version: None,
            current_version: None,
            dependency_info: None,
            sectcreate: Vec::new(),
            lto_library: None,
            lto_adapter: None,
            lto_cache: None,
            object_path_lto: None,
            ast_paths: Vec::new(),
            dylib_files: Vec::new(),
            aliases: Vec::new(),
            segprot: Vec::new(),
            sectalign: Vec::new(),
            order_file: None,
            unexported_symbols: None,
            headerpad: None,
            headerpad_max: false,
            syslibroot: None,
            platform_version: (1, 11 << 16, 11 << 16),
            no_fixup_chains: false,
            ignore_optimization_hints: false,
            exported_symbols: None,
            why_load: false,
            demangle: false,
        }
    }
}
