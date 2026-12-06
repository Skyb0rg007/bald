use std::path::PathBuf;

pub struct PeArgs {
    pub force_exe_suffix: bool,
    pub auto_import: bool,
    /// `--disable-auto-import` was given. GNU ld and lld's MinGW mode
    /// otherwise import the DLL data a reference names without `dllimport`;
    /// bald does so where some reference needs it.
    pub auto_import_disabled: bool,
    /// lld-link's `-lldmingw`, which lld's MinGW driver passes: MinGW
    /// semantics (auto-import, and a DLL without exports exports all).
    pub lld_mingw: bool,
    /// GNU --dll without an active -shared selects a DLL without auto-export.
    pub gnu_dll_only: bool,
    pub gnu_dll: bool,
    /// Packed warning-policy state; use the named accessors below.
    pub warning_flags: u8,
    /// GNU ld's i386 stdcall export options (`--kill-at`,
    /// `--add-stdcall-alias`, `--disable-stdcall-fixup`).
    pub stdcall: bald_pe_write_types::StdcallExports,
    /// `--enable-auto-image-base`: a DLL's base comes from a hash of its
    /// output name, as GNU ld derives it.
    pub auto_image_base: bool,
    /// GNU ld i386's `--enable-auto-image-base=VALUE`: where the range starts.
    pub auto_image_base_start: Option<u64>,
    /// GNU ld's `--no-default-excludes`: no built-in automatic-export filter.
    pub no_default_excludes: bool,
    pub runtime_pseudo_reloc: bool,
    pub lto_library: Option<PathBuf>,
    pub lto_adapter: Option<PathBuf>,
    pub vfs_overlay: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    /// lld-link's `/opt:lldltojobs=`, `/opt:lldltocgo=`,
    /// `/opt:lldltopartitions=` and `/lldltocachepolicy:`.
    pub lto_tuning: bald_llvm_lto_types::Tuning,
    pub machine: Option<u16>,
    /// SDK paths provisionally chosen before the first input supplies a machine.
    pub provisional_sysroot_dirs: Vec<PathBuf>,
    pub timestamp: u32,
    /// lld-link's /DEBUG[:FULL|GHASH|NOGHASH]: write a PDB.
    pub debug: bool,
    /// lld-link's /DEBUG (but NODWARF): keep the inputs' DWARF sections.
    pub debug_dwarf: bool,
    /// lld-link's /DEBUG:DWARF or /DEBUG:SYMTAB: write the COFF symbol table.
    pub debug_symtab: bool,
    /// Some /DEBUG since the last /DEBUG:NONE turns lld-link's default
    /// /OPT:REF off.
    pub debug_keep_sections: bool,
    /// lld-link's config->debug: some /DEBUG value since the last NONE is
    /// FULL, GHASH, NOGHASH, FASTLINK or DWARF. The image has a CodeView
    /// debug directory entry, all zeros without a PDB.
    pub debug_directory: bool,
    /// Some /DEBUG value, even one a later NONE undid, is DWARF: lld-link
    /// then does not warn of long section names.
    pub debug_dwarf_given: bool,
    pub pdb_page_size: Option<u32>,
    pub pdb_alt_path: Option<String>,
    pub pdb_source_path: Option<PathBuf>,
    pub natvis: Vec<PathBuf>,
    pub delay_load: Vec<String>,
    pub call_graph_profile_sort: bool,
    pub call_graph_order_file: bool,
    pub call_graph_order: Vec<bald_call_graph_types::NamedCallGraphEdge>,
    pub guard_cf: bool,
    /// `/safeseh[:no]`; None is lld-link's default (on for x86 but MinGW).
    pub safe_seh: Option<bool>,
    /// `/noseh`: the image has no exception handlers (IMAGE_DLLCHARACTERISTICS_NO_SEH).
    pub no_seh: bool,
    pub guard_longjmp: bool,
    pub guard_ehcont: bool,
    pub cet_compat: bool,
    pub fixed: bool,
    pub dynamic_base: Option<bool>,
    pub nx_compat: bool,
    pub manifest_embed: bool,
    pub manifest_id: Option<u16>,
    pub manifest_uac: bool,
    /// `/MANIFESTUAC:level=... uiAccess=...`, quotes and all, as lld-link
    /// copies them into the manifest.
    pub manifest_level: String,
    pub manifest_ui_access: String,
    pub manifest_inputs: Vec<PathBuf>,
    /// `/MANIFEST`: write the manifest beside the image, to `manifest_file`
    /// or `<output>.manifest`, for a later `mt.exe` step.
    pub manifest_side_by_side: bool,
    /// An explicit /manifest[:...] overrides dependency-derived defaults.
    pub manifest_explicit: bool,
    pub manifest_file: Option<PathBuf>,
    /// `/MANIFESTDEPENDENCY` values from the command line.
    pub manifest_dependencies: Vec<String>,
    pub directives: Vec<String>,
    pub ignore_env: bool,
    /// GNU ld's `--dll-search-prefix`: `-lNAME` also finds `<prefix>NAME.dll`
    /// ahead of `libNAME.dll` and `NAME.dll`.
    pub dll_search_prefix: Option<String>,
    /// `/NOENTRY`: a DLL with no entry point (resources only, or no CRT).
    pub no_entry: bool,
    /// An `/ENTRY` followed `/NOENTRY`. link.exe takes the later option;
    /// lld-link always takes `/NOENTRY`.
    pub entry_after_no_entry: bool,
    /// `/DEMANGLE[:NO]`: demangle names in the map (the default).
    pub demangle: bool,
    pub profile: bool,
    /// `--subsystem <name>`: Windows PE subsystem (console/windows/...).
    pub subsystem: Option<Subsystem>,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub os_version: (u16, u16),
    /// Which header settings a GNU spelling gave (`explicit` bits); the
    /// rest take GNU ld's defaults in a GNU-style link.
    pub gnu_explicit: u8,
    /// PE emulation-specific switches, validated after target selection.
    pub gnu_emulation_options: u8,
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
    /// Counterfactual version with bare --subsystem options ignored: numeric
    /// major/minor switches anywhere make MinGW retain that positional history.
    pub mingw_subsystem_version: (u16, u16),
    pub mingw_numeric_subsystem: bool,
    pub file_alignment: u32,
    pub section_alignment: u32,
    /// `--pdb FILE`: emit a PE CodeView record and the matching PDB file.
    pub pdb: Option<PathBuf>,
    /// GNU ld's `--base-file FILE`: the base relocations' RVAs, as 64-bit
    /// little-endian words, for dlltool.
    pub base_file: Option<PathBuf>,
    /// `/LLDMAP[:FILE]`: write lld-link's text link map. An empty path,
    /// until the command line is finished, stands for the output's `.map`.
    pub lld_map: Option<PathBuf>,
    /// `/MAP[:FILE]`, resolved as `lld_map` is: lld-link's link.exe-style
    /// map.
    pub map: Option<PathBuf>,
    /// `/MAPINFO:EXPORTS`: `/MAP` lists the exports.
    pub map_exports: bool,
    pub out_implib: Option<PathBuf>,
    pub support_old_code: bool,
    pub compat_implib: bool,
    pub output_def: Option<PathBuf>,
    /// The `.def` file came from lld-link's `-output-def:`, written in its
    /// format rather than GNU ld's.
    pub lld_output_def: bool,
    pub export_all_symbols: bool,
    /// `--exclude-all-symbols`: no automatic export of every symbol.
    pub exclude_all_symbols: bool,
    pub excluded_symbols: Vec<String>,
    pub excluded_libraries: Vec<String>,
    /// Explicit PE exports from `/EXPORT:<spec>` or `--export <spec>`.
    pub exports: Vec<String>,
    /// Module-definition inputs named explicitly with `/DEF:<path>`.
    pub definitions: Vec<PathBuf>,
    /// The first GNU ld PE-emulation option given (`--dynamicbase`), which
    /// an ELF link refuses as GNU ld's ELF emulations do.
    pub gnu_pe_option: Option<String>,
    /// ld.lld's MinGW `--[no-]guard-cf` and `--[no-]guard-longjmp`, the
    /// last of each, which decide lld-link's `/guard:` once all are read.
    pub mingw_guard: (Option<bool>, Option<bool>),
    /// GNU ld's `--disable-long-section-names`: section headers keep the
    /// first 8 bytes of each name, and the string table none.
    pub short_section_names: Option<bool>,
    /// lld-link's `/STUB:file`: the image's DOS program.
    pub stub: Option<PathBuf>,
    /// lld-link's `/print-search-paths`.
    pub print_search_paths: bool,
    /// lld-link's `/SECTIONLAYOUT:file`.
    pub section_layout: Option<PathBuf>,
    /// lld-link's `/lld-allow-duplicate-weak[:no]` (its MinGW mode's
    /// default).
    pub allow_duplicate_weak: Option<bool>,
    /// lld-link's `/fat-lto-objects`: link a fat object's `.llvm.lto`
    /// bitcode rather than its machine code.
    pub fat_lto_objects: bool,
    /// lld-link's `/PDBSTREAM:name=file`, the last file for each name.
    pub pdb_streams: Vec<(String, PathBuf)>,
    /// lld-link's `/PRINT-SYMBOL-ORDER:file`.
    pub print_symbol_order: Option<PathBuf>,
    /// GNU ld's `--exclude-modules-for-implib`: objects not auto-exported,
    /// which the import library carries whole.
    pub excluded_modules: Vec<String>,
    /// GNU ld's `--[no-]leading-underscore`, the last given.
    pub leading_underscore: Option<bool>,
    /// None: the target's default (on for 64-bit images, off for i386).
    pub large_address_aware: Option<bool>,
    /// `-nostdlib`: suppress libraries requested by COFF `/DEFAULTLIB:`
    /// directives.
    pub no_default_libraries: bool,
    /// An lld-link (MSVC-style) invocation rather than a GNU/MinGW one: the
    /// program is named `lld-link` or `link`, or the command line uses a
    /// recognised `/option`. Selects lld-link's defaults (see `pe_defaults`).
    pub lld_link: bool,
    /// Native Microsoft-style input selection (explicit lld-link keeps its own policy).
    pub native_msvc: bool,
    /// `/TSAWARE[:NO]`; `None` is lld-link's default (on for EXEs).
    pub terminal_server_aware: Option<bool>,
    /// `/HIGHENTROPYVA[:NO]` (on by default for 64-bit images).
    pub high_entropy_va: bool,
    /// `/ALLOWBIND[:NO]`, `/ALLOWISOLATION[:NO]`, `/APPCONTAINER[:NO]`,
    /// `/INTEGRITYCHECK[:NO]`.
    pub allow_bind: bool,
    pub allow_isolation: bool,
    pub app_container: bool,
    pub integrity_check: bool,
    /// `/SWAPRUN:CD` and `/SWAPRUN:NET`.
    pub swaprun_cd: bool,
    pub swaprun_net: bool,
    /// `/DRIVER`, `/DRIVER:WDM` and `/DRIVER:UPONLY`.
    pub driver: bool,
    pub driver_wdm: bool,
    pub driver_uponly: bool,
    /// `/RELEASE`: write the PE checksum.
    pub release: bool,
    /// `/Brepro`: the COFF timestamp is a hash of the image.
    pub repro: bool,
    /// `/FUNCTIONPADMIN[:N]`: padding before each hot-patchable function.
    pub function_pad_min: Option<u32>,
    /// `/DEPENDENTLOADFLAG:N`: the load configuration's DependentLoadFlags.
    pub dependent_load_flags: Option<u16>,
    /// Extended DLL characteristics beyond `/CETCOMPAT`: `/CETCOMPATSTRICT`
    /// (0x2), `/CETIPVALIDATIONRELAXED` (0x4), `/CETDYNAMICAPISINPROC` (0x8)
    /// and `/HOTPATCHCOMPATIBLE` (0x80).
    pub ex_dll_characteristics: u32,
    /// `/FORCE:UNRESOLVED`: undefined symbols are warnings and resolve to 0.
    pub force_unresolved: bool,
    /// `/FORCE:MULTIPLE`: duplicate definitions are warnings; the first wins.
    pub force_multiple: bool,
    /// `/FORCE:MULTIPLERES`: duplicate resources are warnings.
    pub force_multiple_res: bool,
    /// `/WHOLEARCHIVE` without a library: every input archive is whole.
    pub whole_archive_all: bool,
    /// `/ORDER:@file`: COMDAT leader names in the order to lay them out.
    pub order: Vec<bstr::BString>,
    /// `/NOIMPLIB`: write no import library.
    pub no_implib: bool,
    /// `/INCLUDEOPTIONAL:sym`: roots that are pulled only from a library.
    pub include_optional: Vec<String>,
    /// `/INCLUDEGLOB:pattern`: root every known symbol the glob matches.
    pub include_glob: Vec<String>,
    /// `/DISCARD-SECTION:name`: input sections dropped by exact name.
    pub discard_sections: Vec<String>,
    /// `/NODBGDIRMERGE`: the debug directory goes in its own `.cvinfo`.
    pub no_dbg_dir_merge: bool,
    /// `/BUILD-ID`: a CodeView record even without a PDB.
    pub build_id: bool,
    /// `/LINKREPROFULLPATHRSP:file`: list the inputs by absolute path.
    pub full_path_rsp: Option<PathBuf>,
}

impl PeArgs {
    pub fn msvc_weak_defaults(&self) -> bool {
        self.native_msvc && !self.force_multiple && self.allow_duplicate_weak.is_none()
    }

    #[inline]
    pub fn ignore_warning(&mut self, code: &str) {
        self.warning_flags |= match code {
            "4037" => 1,
            "4099" => 2,
            "4217" => 16,
            _ => 0,
        };
    }
    #[inline]
    pub fn ignore_local_imports(&self) -> bool {
        self.warning_flags & 16 != 0
    }
    #[inline]
    pub fn ignore_missing_order(&self) -> bool {
        self.warning_flags & 1 != 0
    }
    #[inline]
    pub fn ignore_missing_debug(&self) -> bool {
        self.warning_flags & 2 != 0
    }
    #[inline]
    pub fn note_section_alignment(&mut self) {
        self.warning_flags |= 4;
    }
    #[inline]
    pub fn section_alignment_given(&self) -> bool {
        self.warning_flags & 4 != 0
    }
    #[inline]
    pub fn note_incremental_ref(&mut self, on: bool) {
        self.warning_flags |= u8::from(on) << 3;
    }
    #[inline]
    pub fn warn_incremental_ref(&self) -> bool {
        self.warning_flags & 8 != 0
    }
    /// lld-link's parseManifestUAC(): `NO`, or `level=` and `uiAccess=`
    /// settings separated by spaces. An unknown setting is the error.
    pub fn set_manifest_uac(&mut self, value: &str) -> Result<(), String> {
        self.manifest_uac = true;
        self.manifest_level = "'asInvoker'".to_owned();
        self.manifest_ui_access = "'false'".to_owned();
        if value.eq_ignore_ascii_case("no") {
            self.manifest_uac = false;
            return Ok(());
        }
        let mut rest = value;
        loop {
            rest = rest.trim_start();
            if rest.is_empty() {
                return Ok(());
            }
            let (key, tail) = rest.split_at(rest.find('=').map_or(0, |at| at + 1));
            let (setting, next) = tail.split_once(' ').unwrap_or((tail, ""));
            match key.to_ascii_lowercase().as_str() {
                "level=" => self.manifest_level = setting.to_owned(),
                "uiaccess=" => self.manifest_ui_access = setting.to_owned(),
                _ => return Err(rest.to_owned()),
            }
            rest = next;
        }
    }
}

impl Default for PeArgs {
    fn default() -> Self {
        Self {
            force_exe_suffix: false,
            auto_import: false,
            auto_import_disabled: false,
            lld_mingw: false,
            gnu_dll_only: false,
            gnu_dll: false,
            warning_flags: 0,
            stdcall: bald_pe_write_types::StdcallExports::default(),
            auto_image_base: false,
            auto_image_base_start: None,
            no_default_excludes: false,
            runtime_pseudo_reloc: true,
            gnu_pe_option: None,
            mingw_guard: (None, None),
            short_section_names: None,
            stub: None,
            print_search_paths: false,
            section_layout: None,
            allow_duplicate_weak: None,
            fat_lto_objects: false,
            pdb_streams: Vec::new(),
            print_symbol_order: None,
            excluded_modules: Vec::new(),
            leading_underscore: None,
            lto_library: None,
            lto_adapter: None,
            vfs_overlay: None,
            lto_cache: None,
            lto_tuning: Default::default(),
            machine: None,
            provisional_sysroot_dirs: Vec::new(),
            timestamp: 0,
            debug: false,
            debug_dwarf: false,
            debug_symtab: false,
            debug_keep_sections: false,
            debug_directory: false,
            debug_dwarf_given: false,
            pdb_page_size: None,
            pdb_alt_path: None,
            pdb_source_path: None,
            natvis: Vec::new(),
            delay_load: Vec::new(),
            call_graph_profile_sort: true,
            call_graph_order_file: false,
            call_graph_order: Vec::new(),
            guard_cf: false,
            safe_seh: None,
            no_seh: false,
            guard_longjmp: false,
            guard_ehcont: false,
            cet_compat: false,
            fixed: false,
            dynamic_base: None,
            nx_compat: true,
            manifest_embed: false,
            manifest_id: None,
            manifest_uac: true,
            manifest_level: "'asInvoker'".to_owned(),
            manifest_ui_access: "'false'".to_owned(),
            manifest_inputs: Vec::new(),
            manifest_side_by_side: false,
            manifest_explicit: false,
            manifest_file: None,
            manifest_dependencies: Vec::new(),
            directives: Vec::new(),
            ignore_env: false,
            dll_search_prefix: None,
            no_entry: false,
            entry_after_no_entry: false,
            demangle: true,
            profile: false,
            subsystem: None,
            stack_reserve: 0x10_0000,
            stack_commit: 0x1000,
            heap_reserve: 0x10_0000,
            heap_commit: 0x1000,
            os_version: (6, 0),
            gnu_explicit: 0,
            gnu_emulation_options: 0,
            image_version: (0, 0),
            subsystem_version: (6, 0),
            mingw_subsystem_version: (6, 0),
            mingw_numeric_subsystem: false,
            file_alignment: 0x200,
            section_alignment: 0x1000,
            pdb: None,
            base_file: None,
            lld_map: None,
            map: None,
            out_implib: None,
            support_old_code: false,
            compat_implib: false,
            output_def: None,
            map_exports: false,
            lld_output_def: false,
            export_all_symbols: false,
            exclude_all_symbols: false,
            excluded_symbols: Vec::new(),
            excluded_libraries: Vec::new(),
            exports: Vec::new(),
            definitions: Vec::new(),
            large_address_aware: None,
            no_default_libraries: false,
            lld_link: false,
            native_msvc: false,
            terminal_server_aware: None,
            high_entropy_va: true,
            allow_bind: true,
            allow_isolation: true,
            app_container: false,
            integrity_check: false,
            swaprun_cd: false,
            swaprun_net: false,
            driver: false,
            driver_wdm: false,
            driver_uponly: false,
            release: false,
            repro: false,
            function_pad_min: None,
            dependent_load_flags: None,
            ex_dll_characteristics: 0,
            force_unresolved: false,
            force_multiple: false,
            force_multiple_res: false,
            whole_archive_all: false,
            order: Vec::new(),
            no_implib: false,
            include_optional: Vec::new(),
            include_glob: Vec::new(),
            discard_sections: Vec::new(),
            no_dbg_dir_merge: false,
            build_id: false,
            full_path_rsp: None,
        }
    }
}

/// `PeArgs::gnu_explicit` bits.
pub mod explicit {
    pub const OS_MAJOR: u8 = 1;
    pub const OS_MINOR: u8 = 2;
    pub const IMAGE_MAJOR: u8 = 4;
    pub const IMAGE_MINOR: u8 = 8;
    pub const SUBSYSTEM_MAJOR: u8 = 16;
    pub const SUBSYSTEM_MINOR: u8 = 32;
    pub const STACK_RESERVE: u8 = 64;
    pub const HEAP_RESERVE: u8 = 128;
}

/// A PE optional header's Subsystem field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subsystem(pub u16);

impl Subsystem {
    pub const NATIVE: Self = Self(1);
    pub const WINDOWS: Self = Self(2);
    pub const CONSOLE: Self = Self(3);
    pub const POSIX: Self = Self(7);
    pub const WINDOWS_CE: Self = Self(9);

    /// The subsystem a lowercase `/SUBSYSTEM` (or GNU `--subsystem`) name selects.
    pub fn named(name: &str) -> Option<Self> {
        Some(Self(match name {
            "native" => 1,
            "windows" | "gui" => 2,
            "console" => 3,
            "posix" => 7,
            "windowsce" | "wince" => 9,
            "efi_application" => 10,
            "efi_boot_service_driver" => 11,
            "efi_runtime_driver" => 12,
            "efi_rom" => 13,
            "xbox" => 14,
            "boot_application" => 16,
            _ => return None,
        }))
    }
}
