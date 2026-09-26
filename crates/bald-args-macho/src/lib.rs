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
    /// `-fixup_chains` / `-no_fixup_chains`, when given; otherwise the
    /// deployment target decides.
    pub fixup_chains: Option<bool>,
    /// The `-O<n>` level; ld64 deduplicates from 1.
    pub optimize: u8,
    /// `-deduplicate` / `-no_deduplicate`, when given.
    pub deduplicate: Option<bool>,
    pub ignore_optimization_hints: bool,
    pub exported_symbols: Option<Vec<String>>,
    /// `-why_load`: report the symbol that selected each archive member.
    pub why_load: bool,
    /// `-demangle`: render C++ symbol names readably in diagnostics.
    pub demangle: bool,
    /// `-search_dylibs_first`: look for a `-l` library's dylib in every
    /// directory before any archive, instead of both per directory.
    pub search_dylibs_first: bool,
    /// `-oso_prefix`: removed from the front of each debug-map object path.
    pub oso_prefix: Option<String>,
    /// `-add_empty_section`: (segment, section) to create empty.
    pub empty_sections: Vec<(String, String)>,
    /// `-application_extension`.
    pub app_extension_safe: bool,
    /// `-mark_dead_strippable_dylib`.
    pub dead_strippable_dylib: bool,
    /// `-stack_size`: the main thread's stack size, in bytes.
    pub stack_size: Option<u64>,
    /// `-umbrella`: the framework this dylib is a subframework of.
    pub umbrella: Option<String>,
    /// `-no_uuid`: leave out LC_UUID.
    pub no_uuid: bool,
    /// `-no_function_starts`: leave out LC_FUNCTION_STARTS.
    pub no_function_starts: bool,
    /// `-U`: names left for dyld to find by flat lookup if nothing defines
    /// them.
    pub dynamic_lookup: Vec<String>,
    /// `-dead_strip_dylibs`: drop dylibs nothing is imported from.
    pub dead_strip_dylibs: bool,
    /// Indices into the inputs of the `-needed_*` and `-reexport_*` ones.
    pub needed_inputs: Vec<usize>,
    pub reexport_inputs: Vec<usize>,
    /// Indices into the inputs of the `-hidden-l` archives.
    pub hidden_inputs: Vec<usize>,
    /// `-bundle_loader`: the executable that loads the bundle, whose
    /// exports its imports may bind to.
    pub bundle_loader: Option<PathBuf>,
    /// `-no_adhoc_codesign`: leave the output unsigned.
    pub no_adhoc_codesign: bool,
    /// `-all_load`: every archive loaded in full.
    pub all_load: bool,
    /// `-why_live`: symbols to report the reference chains of.
    pub why_live: Vec<String>,
    /// `-no_compact_unwind`: no __unwind_info.
    pub no_compact_unwind: bool,
    /// `-pagezero_size`: an executable's __PAGEZERO size.
    pub pagezero_size: Option<u64>,
    /// `-source_version`, packed as LC_SOURCE_VERSION holds it.
    pub source_version: u64,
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
            fixup_chains: None,
            optimize: 0,
            deduplicate: None,
            ignore_optimization_hints: false,
            exported_symbols: None,
            why_load: false,
            demangle: false,
            search_dylibs_first: false,
            oso_prefix: None,
            empty_sections: Vec::new(),
            app_extension_safe: false,
            dead_strippable_dylib: false,
            stack_size: None,
            umbrella: None,
            no_uuid: false,
            no_function_starts: false,
            dynamic_lookup: Vec::new(),
            dead_strip_dylibs: false,
            needed_inputs: Vec::new(),
            reexport_inputs: Vec::new(),
            hidden_inputs: Vec::new(),
            bundle_loader: None,
            no_adhoc_codesign: false,
            all_load: false,
            why_live: Vec::new(),
            no_compact_unwind: false,
            pagezero_size: None,
            source_version: 0,
        }
    }
}

/// The inputs an ld64 `-filelist path[,dirname]` names: one path per line,
/// each under `dirname` if one is given. SwiftPM and Xcode pass every
/// object this way.
pub fn read_filelist(spec: &str) -> std::io::Result<Vec<String>> {
    let (path, directory) = match spec.split_once(',') {
        Some((path, directory)) => (path, Some(directory.trim_end_matches('/'))),
        None => (spec, None),
    };
    Ok(std::fs::read_to_string(path)?
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| match directory {
            Some(directory) if !line.starts_with('/') => format!("{directory}/{line}"),
            _ => line.to_string(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::read_filelist;

    #[test]
    fn filelist_paths_are_read_in_order_under_an_optional_directory() {
        let directory = std::env::temp_dir().join(format!("bald-filelist-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let list = directory.join("inputs.LinkFileList");
        std::fs::write(&list, "b.o\n/abs/a.o\n\nc.o\n").unwrap();
        let plain = read_filelist(list.to_str().unwrap()).unwrap();
        assert_eq!(
            plain,
            ["b.o", "/abs/a.o", "c.o"].map(std::path::PathBuf::from)
        );
        let joined = read_filelist(&format!("{},/objs", list.display())).unwrap();
        assert_eq!(joined, ["/objs/b.o", "/abs/a.o", "/objs/c.o"]);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
