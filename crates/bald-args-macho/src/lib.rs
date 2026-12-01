pub mod obsolete;
pub mod option_policy;
use bald_symbol_pattern::bytes::BytePattern;
use std::path::PathBuf;

/// ld64's `-undefined` treatment of a symbol nothing defines.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UndefinedTreatment {
    /// The default: fail the link.
    Error,
    /// Bind it at runtime by flat lookup.
    DynamicLookup,
    Suppress,
    Warning,
}
impl UndefinedTreatment {
    pub fn dynamic(self) -> bool {
        match self {
            Self::Error => false,
            Self::DynamicLookup | Self::Suppress | Self::Warning => true,
        }
    }
    /// The spelling of a treatment that requires `-flat_namespace`; the last
    /// `-undefined` option decides, independently of namespace order.
    pub fn flat_only(self) -> Option<&'static str> {
        match self {
            Self::Error | Self::DynamicLookup => None,
            Self::Suppress => Some("suppress"),
            Self::Warning => Some("warning"),
        }
    }
}

pub struct MachoArgs {
    /// `-F`: framework search paths, before the SDK defaults.
    pub framework_dirs: Vec<PathBuf>,
    /// The `-arch` slice requested from universal inputs.
    pub arch: Option<TargetArch>,
    /// An explicit file list is an input even when all its records are ignored.
    pub filelist_given: bool,
    pub dead_strip: bool,
    pub call_graph_profile_sort: bool,
    pub warn_unused_dylibs: bool,
    pub warn_duplicate_libraries: bool,
    pub bundle: bool,
    /// ld64's `-static`, wherever it appears: a static executable.
    pub static_executable: bool,
    pub objc_load: bool,
    pub objc_stubs_small: bool,
    /// The last `-undefined` treatment.
    pub undefined: UndefinedTreatment,
    pub flat_namespace: bool,
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    pub dependency_info: Option<PathBuf>,
    pub dependency_misses: std::sync::Mutex<Vec<PathBuf>>,
    /// The final universal output name, before the per-slice temporary path.
    pub final_output: Option<String>,
    pub commons: Commons,
    pub sectcreate: Vec<(String, String, Vec<u8>)>,
    pub sectcreate_paths: Vec<PathBuf>,
    pub lto_library: Option<PathBuf>,
    pub lto_adapter: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    pub object_path_lto: Option<PathBuf>,
    pub ast_paths: Vec<String>,
    pub dylib_files: Vec<(String, PathBuf)>,
    pub aliases: Vec<(String, String)>,
    pub segprot: Vec<(String, i32, i32)>,
    pub sectalign: Vec<(String, String, u32)>,
    pub order_file: Option<Vec<BytePattern>>,
    pub unexported_symbols: Option<Vec<BytePattern>>,
    /// `-reexported_symbols_list`: patterns of dylib symbols a dylib
    /// re-exports through its export trie.
    pub reexported_symbols: Option<Vec<BytePattern>>,
    pub headerpad: Option<u64>,
    pub headerpad_max: bool,
    /// SDK root used to re-root ld64 search paths.
    pub syslibroot: Vec<PathBuf>,
    /// `(platform id, minimum OS, SDK)` in `LC_BUILD_VERSION` encoding.
    pub platform_version: (u32, u32, u32),
    pub platform_variant: Option<(u32, u32, u32)>,
    /// `-sdk_version`: the SDK a `-<platform>_version_min` records, which
    /// otherwise records its minimum as the SDK too.
    pub sdk_version: Option<u32>,
    /// `-platform_version` was given; ld64 then ignores `-sdk_version`.
    pub explicit_platform_version: bool,
    /// A legacy deployment option accepts a later -sdk_version.
    pub legacy_platform_version: bool,
    /// `-fixup_chains` / `-no_fixup_chains`, when given; otherwise the
    /// deployment target decides.
    pub fixup_chains: Option<bool>,
    pub preload: bool,
    /// The `-O<n>` level; ld64 deduplicates from 1.
    pub optimize: u8,
    /// `-deduplicate` / `-no_deduplicate`, when given.
    pub deduplicate: Option<bool>,
    pub ignore_optimization_hints: bool,
    pub exported_symbols: Option<Vec<BytePattern>>,
    /// Explicit prohibition, distinct from an ordinary empty allow list.
    pub no_exported_symbols: bool,
    /// `-why_load`: report the symbol that selected each archive member.
    pub why_load: bool,
    /// `-demangle`: render C++ symbol names readably in diagnostics.
    pub demangle: bool,
    /// `-keep_private_externs`: `-r` leaves private externs global.
    pub keep_private_externs: bool,
    /// `-search_dylibs_first`: look for a `-l` library's dylib in every
    /// directory before any archive, instead of both per directory.
    pub search_dylibs_first: bool,
    /// `-oso_prefix`: removed from the front of each debug-map object path.
    pub oso_prefix: Option<String>,
    /// `-add_empty_section`: (segment, section) to create empty.
    pub empty_sections: Vec<(String, String)>,
    pub app_extension_safe: bool,
    pub dead_strippable_dylib: bool,
    /// `-stack_size`: the main thread's stack size, in bytes.
    pub stack_size: Option<u64>,
    /// `-umbrella`: the framework this dylib is a subframework of.
    pub umbrella: Option<String>,
    /// `-no_uuid`: leave out LC_UUID.
    pub no_uuid: bool,
    /// Explicit LC_FUNCTION_STARTS policy; None uses the output-kind default.
    pub no_function_starts: Option<bool>,
    pub keep_icf_stabs: bool,
    pub encryptable: Option<bool>,
    /// `-U`: names left for dyld to find by flat lookup if nothing defines
    /// them.
    pub dynamic_lookup: Vec<String>,
    /// `-dead_strip_dylibs`: drop dylibs nothing is imported from.
    pub dead_strip_dylibs: bool,
    /// Indices into the inputs of the `-needed_*` and `-reexport_*` ones.
    pub needed_inputs: Vec<usize>,
    pub reexport_inputs: Vec<usize>,
    /// Indices into the inputs of the `-upward_*` ones.
    pub upward_inputs: Vec<usize>,
    /// Indices into the inputs of the `-hidden-l` archives.
    pub hidden_inputs: Vec<usize>,
    /// `-bundle_loader`: the executable that loads the bundle, whose
    /// exports its imports may bind to.
    pub bundle_loader: Option<PathBuf>,
    /// `-no_adhoc_codesign`: leave the output unsigned.
    pub no_adhoc_codesign: Option<bool>,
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
    pub source_version_command: Option<bool>,
    pub version_load_command: bool,
    /// Set by `-arch`, `-platform_version` or `-macos_version_min`: the
    /// command line is ld64's, so an unknown single-dash option is an error
    /// rather than a GNU option with a joined value.
    pub ld64_syntax: bool,
    /// `-no_pie`: an x86-64 executable loaded where it was linked.
    pub no_pie: bool,
    /// A Mach-O output switch that must agree with the detected input format.
    pub output_option: Option<&'static str>,
    /// `-data_const` / `-no_data_const`, when given.
    pub data_const: Option<bool>,
    /// Explicit LC_DATA_IN_CODE policy; None uses the output-kind default.
    pub no_data_in_code: Option<bool>,
    /// `-Z`: no default library or framework search directories.
    pub no_default_search: bool,
    /// `-dyld_env NAME=VALUE`: LC_DYLD_ENVIRONMENT, executables only.
    pub dyld_env: Vec<String>,
    /// `-rename_section`: (segment, section) to (segment, section).
    pub section_renames: Vec<[String; 4]>,
    /// `-rename_segment`: (from, to).
    pub segment_renames: Vec<(String, String)>,
    /// `-allowable_client`: LC_SUB_CLIENT, dylibs only.
    pub allowable_clients: Vec<String>,
    pub client_name: Option<String>,
    /// `-sub_library` / `-sub_umbrella`: (name, is umbrella) of a dylib
    /// input to re-export.
    pub sub_reexports: Vec<(String, bool)>,
    /// `-non_global_symbols_no_strip_list` (true: keep only these locals) or
    /// `-non_global_symbols_strip_list` (false: drop these).
    pub local_symbols: Option<(bool, Vec<BytePattern>)>,
    /// `-ignore_auto_link`: no library an object's LC_LINKER_OPTION names.
    pub ignore_auto_link: bool,
    /// `--ignore-auto-link-option`: libraries and frameworks not auto-linked.
    pub ignore_auto_link_options: Vec<String>,
    /// `--strict-auto-link`: warn for each auto-linked library not found.
    pub strict_auto_link: bool,
    /// `-force_load_swift_libs`: auto-linked `-lswift*` archives load whole.
    pub force_load_swift_libs: bool,
    /// `--warn-duplicate-rpath` (the default).
    pub warn_duplicate_rpath: bool,
    /// `-arch_errors_fatal`: an object for another architecture than
    /// `-arch` is an error, not skipped with a warning.
    pub arch_errors_fatal: bool,
    pub warn_dylib_install_name: bool,
    pub print_dylib_search: bool,
    /// `-export_dynamic`: an executable's globals are dead-strip and LTO
    /// roots, as a dylib's are.
    pub export_dynamic: bool,
    /// `--deduplicate-strings` / `--no-deduplicate-strings`, when given.
    pub deduplicate_strings: Option<bool>,
    /// Keep Objective-C literal namespaces separate rather than merge into __cstring.
    pub separate_cstring_literals: bool,
    /// `--icf=safe_thunks`, which ld64.lld allows only for arm64.
    pub icf_safe_thunks: bool,
    /// `-image_base` / `-seg1addr`: the preferred load address.
    pub image_base: Option<u64>,
    /// `-no_weak_imports`: a weak import is an error.
    pub no_weak_imports: bool,
    /// `-no_inits`: a static initializer is an error.
    pub no_inits: bool,
    /// Convert constructor pointers to header-relative 32-bit offsets.
    pub init_offsets: bool,
    /// `-max_default_common_align`, as a power of two: the most a common
    /// symbol without an alignment of its own is aligned to its size.
    pub max_default_common_align: Option<u8>,
    /// What to warn of about options accepted without their effect.
    pub warnings: Vec<String>,
    /// ld.lld's LTO options and ld64's LTO cache pruning, in order: each
    /// as given, with the LLVM gold plugin options it stands for.
    pub lld_lto: Vec<(String, Vec<String>)>,
    /// `--lto-CGO<level>` in an ld64 command line: LTO's code-generation
    /// optimization level.
    pub lto_cgo: Option<u8>,
    /// `-no_implicit_dylibs`: bind a re-exported public library's symbols
    /// to the library re-exporting it, with no load command of its own.
    pub no_implicit_dylibs: bool,
}

impl Default for MachoArgs {
    fn default() -> Self {
        Self {
            framework_dirs: Vec::new(),
            arch: None,
            filelist_given: false,
            dead_strip: false,
            call_graph_profile_sort: true,
            keep_private_externs: false,
            warn_unused_dylibs: false,
            warn_duplicate_libraries: false,
            bundle: false,
            static_executable: false,
            objc_load: false,
            objc_stubs_small: false,
            undefined: UndefinedTreatment::Error,
            flat_namespace: false,
            compatibility_version: None,
            current_version: None,
            dependency_info: None,
            dependency_misses: std::sync::Mutex::new(Vec::new()),
            final_output: None,
            commons: Commons::IgnoreDylibs,
            sectcreate: Vec::new(),
            sectcreate_paths: Vec::new(),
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
            reexported_symbols: None,
            headerpad: None,
            headerpad_max: false,
            syslibroot: Vec::new(),
            platform_version: (1, 11 << 16, 11 << 16),
            platform_variant: None,
            sdk_version: None,
            explicit_platform_version: false,
            legacy_platform_version: false,
            fixup_chains: None,
            preload: false,
            optimize: 0,
            deduplicate: None,
            ignore_optimization_hints: false,
            exported_symbols: None,
            no_exported_symbols: false,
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
            no_function_starts: None,
            keep_icf_stabs: false,
            encryptable: None,
            dynamic_lookup: Vec::new(),
            dead_strip_dylibs: false,
            needed_inputs: Vec::new(),
            reexport_inputs: Vec::new(),
            upward_inputs: Vec::new(),
            hidden_inputs: Vec::new(),
            bundle_loader: None,
            no_adhoc_codesign: None,
            all_load: false,
            why_live: Vec::new(),
            no_compact_unwind: false,
            pagezero_size: None,
            source_version: 0,
            source_version_command: None,
            version_load_command: false,
            ld64_syntax: false,
            no_pie: false,
            output_option: None,
            data_const: None,
            no_data_in_code: None,
            no_default_search: false,
            dyld_env: Vec::new(),
            section_renames: Vec::new(),
            segment_renames: Vec::new(),
            allowable_clients: Vec::new(),
            client_name: None,
            sub_reexports: Vec::new(),
            local_symbols: None,
            ignore_auto_link: false,
            ignore_auto_link_options: Vec::new(),
            strict_auto_link: false,
            force_load_swift_libs: false,
            warn_duplicate_rpath: true,
            arch_errors_fatal: false,
            warn_dylib_install_name: false,
            print_dylib_search: false,
            export_dynamic: false,
            deduplicate_strings: None,
            separate_cstring_literals: false,
            icf_safe_thunks: false,
            image_base: None,
            no_weak_imports: false,
            no_inits: false,
            init_offsets: false,
            max_default_common_align: None,
            warnings: Vec::new(),
            lld_lto: Vec::new(),
            lto_cgo: None,
            no_implicit_dylibs: false,
        }
    }
}

/// The inputs an ld64 `-filelist path[,dirname]` names: one path per line,
/// each under `dirname` if one is given. SwiftPM and Xcode pass every
/// object this way.
pub enum FilelistPath {
    Text(String),
    Native(PathBuf),
}

pub fn read_filelist(spec: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for_filelist(spec, |path| {
        paths.push(match path {
            FilelistPath::Text(path) => path.into(),
            FilelistPath::Native(path) => path,
        })
    })?;
    Ok(paths)
}

pub fn for_filelist(spec: &str, mut push: impl FnMut(FilelistPath)) -> std::io::Result<()> {
    // ld64 tries the literal path first, then treats the last comma as the
    // optional directory separator. A file list's own path may contain commas.
    let (file, directory) = match std::fs::File::open(spec) {
        Ok(file) => (file, None),
        Err(error) => match spec.rsplit_once(',') {
            Some((path, directory)) => (std::fs::File::open(path)?, Some(directory.trim_end_matches('/'))),
            None => return Err(error),
        },
    };
    use std::io::Read;
    let mut bytes = Vec::new();
    let mut file = file;
    file.read_to_end(&mut bytes)?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        for line in text.lines() {
            let line = line.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            push(FilelistPath::Text(match directory {
                Some(directory) if !line.starts_with('/') => format!("{directory}/{line}"),
                _ => line.to_owned(),
            }));
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        for line in bytes.split(|byte| *byte == b'\n') {
            let padding = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
            let start = line.iter().position(|byte| !padding(byte)).unwrap_or(line.len());
            let line = &line[start..];
            let end = line.iter().rposition(|byte| !padding(byte)).map_or(0, |end| end + 1);
            let line = &line[..end];
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let path = std::path::Path::new(std::ffi::OsStr::from_bytes(line));
            push(FilelistPath::Native(match directory {
                Some(directory) if !path.is_absolute() => {
                    let mut prefixed = std::ffi::OsString::from(directory);
                    prefixed.push("/");
                    prefixed.push(path);
                    prefixed.into()
                }
                _ => path.to_owned(),
            }));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "filelist path is not UTF-8"))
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
        assert_eq!(plain, ["b.o", "/abs/a.o", "c.o"].map(std::path::PathBuf::from));
        let joined = read_filelist(&format!("{},/objs", list.display())).unwrap();
        assert_eq!(joined, ["/objs/b.o", "/abs/a.o", "/objs/c.o"].map(std::path::PathBuf::from));
        let comma = directory.join("with,comma");
        std::fs::write(&comma, "d.o\n").unwrap();
        assert_eq!(read_filelist(comma.to_str().unwrap()).unwrap(), [std::path::PathBuf::from("d.o")]);
        assert_eq!(
            read_filelist(&format!("{},/objs/", comma.display())).unwrap(),
            [std::path::PathBuf::from("/objs/d.o")]
        );
        #[cfg(unix)]
        {
            std::fs::write(&comma, [0xff]).unwrap();
            assert_eq!(read_filelist(comma.to_str().unwrap()).unwrap()[0].as_os_str().as_encoded_bytes(), &[0xff]);
            assert_eq!(
                read_filelist(&format!("{},/", comma.display())).unwrap()[0].as_os_str().as_encoded_bytes(),
                &[b'/', 0xff]
            );
        }
        std::fs::write(&list, b" \t#comment\r\n \x0b\x0c\n\r a b#c.o \r\n\xc2\xa0unicode.o\xc2\xa0\n\r eof.o\r")
            .unwrap();
        assert_eq!(
            read_filelist(list.to_str().unwrap()).unwrap(),
            ["a b#c.o", "\u{a0}unicode.o\u{a0}", "eof.o"].map(std::path::PathBuf::from)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

/// How tentative definitions interact with definitions in shared libraries.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Commons {
    #[default]
    IgnoreDylibs,
    UseDylibs,
    Error,
}

impl MachoArgs {
    pub fn created_sections(&self) -> std::borrow::Cow<'_, [(String, String, Vec<u8>)]> {
        if self.empty_sections.is_empty() {
            std::borrow::Cow::Borrowed(&self.sectcreate)
        } else {
            std::borrow::Cow::Owned(
                self.sectcreate
                    .iter()
                    .cloned()
                    .chain(
                        self.empty_sections
                            .iter()
                            .map(|(segment, section)| (segment.clone(), section.clone(), Vec::new())),
                    )
                    .collect(),
            )
        }
    }
}

/// Select a raw order record for the final target, retaining its object
/// qualifier for placement. Symbol-name colons remain part of the record.
fn order_file_record(line: &[u8], arch: TargetArch) -> Option<&[u8]> {
    fn cpu(name: &str) -> Option<&str> {
        match name {
            "arm64" | "arm64e" => Some("arm64"),
            "x86_64" | "x86_64h" => Some("x86_64"),
            "ppc" | "ppc64" | "i386" | "armv7" => Some(name),
            _ => None,
        }
    }
    let mut line = bald_symbol_pattern::bytes::trim_list_space(line);
    if let Some(at) = line.iter().position(|&byte| byte == b':')
        && let Ok(prefix) = std::str::from_utf8(&line[..at])
        && cpu(prefix).is_some()
    {
        if arch.family().name() != prefix {
            return None;
        }
        line = &line[at + 1..];
    }
    (!line.is_empty()).then_some(line)
}

/// Extract only the spelling for API callers; production ranking retains its
/// object constraint in `order_for_arch`.
pub fn order_file_symbol(line: &[u8], arch: TargetArch) -> Option<&[u8]> {
    let mut line = order_file_record(line, arch)?;
    for end in [b".o:".as_slice(), b".o):".as_slice()] {
        if let Some(at) = line.windows(end.len()).position(|part| part == end) {
            line = &line[at + end.len()..];
            break;
        }
    }
    let symbol = bald_symbol_pattern::bytes::trim_list_space(line);
    (!symbol.is_empty()).then_some(symbol)
}

impl MachoArgs {
    pub fn order_for_arch(&self, arch: TargetArch) -> Option<Vec<BytePattern>> {
        self.order_file.as_ref().map(|lines| {
            lines
                .iter()
                .filter_map(|line| {
                    order_file_record(line.as_bytes(), arch).map(|record| BytePattern::new(record.to_vec()))
                })
                .collect()
        })
    }
    /// Retained snapshots currently encode symbol spellings as UTF-8.
    pub fn byte_policies_fit_snapshot(&self) -> bool {
        self.exported_symbols
            .iter()
            .flatten()
            .chain(self.unexported_symbols.iter().flatten())
            .chain(self.reexported_symbols.iter().flatten())
            .all(|name| std::str::from_utf8(name.as_bytes()).is_ok())
    }
}

impl MachoArgs {
    pub fn finish_syslibroots(&mut self) {
        if self.syslibroot.last().is_some_and(|root| root == std::path::Path::new("/")) {
            self.syslibroot.clear();
        }
        if self.legacy_platform_version
            && self.sdk_version.is_none()
            && self.platform_version.0 != 6
            && let Some(version) = self.syslibroot.first().and_then(|root| sdk_from_root(root))
        {
            self.platform_version.2 = version;
        }
    }
    pub fn export_patterns(&self) -> impl Iterator<Item = &BytePattern> {
        self.exported_symbols.iter().flatten().chain(self.reexported_symbols.iter().flatten())
    }
}

impl MachoArgs {
    pub fn literal_export_names(&self) -> impl Iterator<Item = &[u8]> {
        self.exported_symbols
            .iter()
            .flatten()
            .map(BytePattern::as_bytes)
            .filter(|name| !name.iter().any(|byte| b"*?[".contains(byte)))
    }
}

impl MachoArgs {
    /// Do not silently drop final-image transformations from an MH_OBJECT.
    pub fn validate_partial_options(&self) -> Result<(), String> {
        if !self.aliases.is_empty()
            || !self.sectcreate.is_empty()
            || !self.empty_sections.is_empty()
            || self.order_file.is_some()
            || !self.section_renames.is_empty()
            || !self.segment_renames.is_empty()
        {
            return Err("Mach-O -r does not support aliases, created sections, ordering or renames".into());
        }
        Ok(())
    }
}

impl MachoArgs {
    /// The last value per platform wins; zippered output has one macOS primary.
    pub fn set_platform_version(&mut self, version: (u32, u32, u32)) -> anyhow::Result<()> {
        if !self.explicit_platform_version || self.platform_version.0 == version.0 {
            self.platform_version = version;
        } else if self.platform_variant.is_some_and(|old| old.0 == version.0) {
            self.platform_variant = Some(version);
        } else if self.platform_variant.is_none() && matches!((self.platform_version.0, version.0), (1, 6) | (6, 1)) {
            if version.0 == 1 {
                self.platform_variant = Some(self.platform_version);
                self.platform_version = version;
            } else {
                self.platform_variant = Some(version);
            }
        } else {
            anyhow::bail!("zippered outputs are supported only for macos and mac-catalyst");
        }
        if self.platform_variant.is_some() && self.sdk_version.is_some() {
            anyhow::bail!("-sdk_version may not be used for zippered binaries");
        }
        self.explicit_platform_version = true;
        self.legacy_platform_version = false;
        Ok(())
    }
}

fn sdk_from_root(root: &std::path::Path) -> Option<u32> {
    let name = root.file_name()?.to_str()?.strip_suffix(".sdk")?;
    let name = name.strip_suffix(".Internal").unwrap_or(name);
    let version = [
        "MacOSX",
        "iPhoneOS",
        "iPhoneSimulator",
        "AppleTVOS",
        "AppleTVSimulator",
        "WatchOS",
        "WatchSimulator",
        "XROS",
        "XRSimulator",
        "DriverKit",
        "BridgeOS",
        "bridgeOS",
    ]
    .iter()
    .find_map(|platform| name.strip_prefix(platform))?;
    if !version.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.') {
        return None;
    }
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u32>().ok().filter(|&n| n <= 0xffff)?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok().filter(|&n| n <= 0xff)?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok().filter(|&n| n <= 0xff)?;
    parts.next().is_none().then_some((major << 16) | (minor << 8) | patch)
}

/// `-arch`: the slice of universal inputs to link, and the output's CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetArch {
    Arm64,
    Arm64e,
    X86_64,
    X86_64h,
}

impl TargetArch {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "arm64" => Self::Arm64,
            "arm64e" => Self::Arm64e,
            "x86_64" => Self::X86_64,
            "x86_64h" => Self::X86_64h,
            _ => return None,
        })
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Arm64e => "arm64e",
            Self::X86_64 => "x86_64",
            Self::X86_64h => "x86_64h",
        }
    }
    /// The architecture without its CPU subtype: `arm64` or `x86_64`.
    pub const fn family(self) -> Self {
        match self {
            Self::Arm64 | Self::Arm64e => Self::Arm64,
            Self::X86_64 | Self::X86_64h => Self::X86_64,
        }
    }
    pub const fn is_arm64(self) -> bool {
        matches!(self.family(), Self::Arm64)
    }
}

impl std::fmt::Display for TargetArch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
