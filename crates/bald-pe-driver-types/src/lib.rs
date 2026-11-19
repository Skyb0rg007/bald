use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_definition_types::ModuleDefinition;
use std::path::PathBuf;

pub struct LoadedInputs<'link> {
    pub implicit_assignments: Vec<bald_script_expr::Assign>,
    pub objects: Vec<CoffObject<'link>>,
    pub imports: Vec<ShortImport>,
    pub entry: String,
    pub paths: Vec<PathBuf>,
    /// Response-file inputs, excluding actual generated LTO data. Computed
    /// only when requested; display names do not identify synthetic inputs.
    pub response_paths: Option<Vec<PathBuf>>,
    /// The bytes of each of `paths`.
    pub datas: Vec<&'link [u8]>,
    pub thin_paths: Vec<PathBuf>,
    pub resource_paths: Vec<PathBuf>,
    pub type_server_inputs: Vec<([u8; 16], PathBuf)>,
    pub module_definition: Option<ModuleDefinition>,
    pub explicit_exports: Vec<bald_pe_export_request::ExportRequest>,
    pub auto_import_names: Vec<Vec<u8>>,
    /// Exact linear GNU scan positions can be reused for import side effects.
    pub auto_import_linear: bool,
    /// LLD's symbol table knows the MinGW relocator, possibly only lazily.
    pub runtime_relocator_known: bool,
    pub auto_export_exclusions: rustc_hash::FxHashSet<Vec<u8>>,
    /// lld-link's inferred subsystem, when the command line gave none and
    /// the entry functions decide it.
    pub subsystem: Option<u16>,
    /// The live objects' `.drectve` image settings.
    pub settings: bald_pe_driver_directives::ImageSettings,
    pub warnings: Vec<String>,
    /// `/lldemit:llvm` or `/lldemit:asm`: the files LTO emitted, which are
    /// the output instead of an image.
    pub lto_emitted: Option<Vec<(PathBuf, Vec<u8>)>>,
}

use bald_args_common::Input;
use bald_args_pe::PeArgs;
use bald_pe_write_plan::IcfMode;

/// `/SUBSYSTEM:WINDOWS` (or GNU's `gui`) rather than a console image.
pub fn is_gui_subsystem(subsystem: Option<&str>) -> bool {
    subsystem.is_some_and(|s| subsystem_id(s) == Some(2))
}

/// The subsystem number a `/SUBSYSTEM` (or GNU `--subsystem`) name selects.
pub fn subsystem_id(name: &str) -> Option<u16> {
    Some(match name.to_ascii_lowercase().as_str() {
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
        // GNU `--subsystem` numbers, which `parse_pe_subsystem` writes in
        // decimal.
        number => return number.parse().ok(),
    })
}

/// Format-neutral inputs the PE backend shares with the other drivers.
pub struct LinkRequest<'view, 'arg> {
    pub script_sections: Option<&'view bald_script_sections::Sections>,
    pub section_starts: &'view [(String, u64)],
    pub script_targets: &'view [String],
    pub script_arch: Option<&'view str>,
    pub ignore_ir_undefined: bool,
    pub stats: bool,
    pub retry_archive_selection: bool,
    /// GNU-style PE options invoked through ld.lld retain LLD precedence.
    pub ld_lld: bool,
    pub worker_route: Option<bald_pool_policy::PeRoute>,
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [std::path::PathBuf],
    pub output: &'view std::path::Path,
    /// `/out:` or `-o` as named: the DLL's own name and the manifest's
    /// base, wherever the image is written.
    pub output_name: &'view std::path::Path,
    pub output_transaction: &'view bald_output_io::OutputTransaction,
    pub entry: &'view str,
    pub entry_explicit: bool,
    pub shared: bool,
    pub image_base: Option<u64>,
    pub allow_multiple_definition: bool,
    pub noinhibit_exec: bool,
    pub gc_sections: bool,
    pub icf: IcfMode,
    pub incremental: bool,
    pub llvm_options: &'view [String],
    pub options: &'view PeArgs,
    /// GNU `-Map FILE`, which a PE link writes as `/LLDMAP:FILE` would.
    pub map_file: Option<&'view std::path::Path>,
    /// Where the link reports what it survived (`/FORCE`, ignored options).
    pub diagnostics: &'view bald_args_diagnostics::Diagnostics,
    /// `-S`: no DWARF in a GNU-style image.
    pub strip_debug: bool,
    /// `-s`: no DWARF or COFF symbol table in a GNU-style image.
    pub strip_all: bool,
    /// GNU `-u`/`--undefined` roots, `--wrap` symbols, and `--defsym`
    /// absolute values and aliases.
    pub undefined: &'view [bald_script_name::Name],
    /// GNU `--require-defined`: the subset of `undefined` that must be
    /// defined by the end of the link.
    pub require_defined: &'view [String],
    /// GNU `--version-script`, which hides automatic exports.
    pub version_script: Option<&'view bald_version_script::VersionScript>,
    pub wrap: &'view [String],
    pub defsyms: &'view [(String, u64)],
    pub defsym_aliases: &'view [(String, String)],
    /// GNU `--build-id`: a CodeView record without a PDB, as GNU ld writes
    /// it.
    pub gnu_build_id: Option<GnuBuildId>,
    /// GNU `-x`, `--retain-symbols-file` and `-N`: no local symbols in the
    /// COFF symbol table, only the listed names in it, a writable `.text`.
    pub discard_locals: bool,
    pub retain_symbols: Option<&'view [Vec<u8>]>,
    pub omagic: bool,
}

impl<'view> LinkRequest<'view, '_> {
    /// The PDB, import library, .def and manifest outputs written beside
    /// the image.
    pub fn side_outputs(&self) -> Vec<std::path::PathBuf> {
        [&self.options.pdb, &self.options.out_implib, &self.options.output_def, &self.options.base_file]
            .into_iter()
            .flatten()
            .cloned()
            .chain(manifest_path(self.options, self.output_name))
            .chain(self.map_files().into_iter().map(std::path::Path::to_path_buf))
            .collect()
    }

    /// Cache a possible dependency-derived manifest even when no directive is
    /// visible until inputs load. Missing optional outputs are sealed as missing.
    pub fn cache_side_outputs(&self) -> Vec<std::path::PathBuf> {
        let mut paths = self.side_outputs();
        if let Some(path) = dependency_manifest_path(self.options, self.output_name)
            && !paths.contains(&path)
        {
            paths.push(path);
        }
        paths
    }

    /// Where the link map goes: each of `/LLDMAP`, `/MAP` and `-Map`, once.
    pub fn map_files(&self) -> Vec<&'view std::path::Path> {
        let mut paths: Vec<&std::path::Path> = Vec::new();
        for path in [self.options.lld_map.as_deref(), self.options.map.as_deref(), self.map_file].into_iter().flatten()
        {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        paths
    }
}

/// Where `/MANIFEST` writes the manifest: `/MANIFESTFILE`, else beside the image.
pub fn manifest_path(options: &PeArgs, output: &std::path::Path) -> Option<PathBuf> {
    options.manifest_side_by_side.then(|| {
        options.manifest_file.clone().unwrap_or_else(|| {
            let mut path = output.as_os_str().to_owned();
            path.push(".manifest");
            path.into()
        })
    })
}

/// Implicit dependency manifests apply only to lld-link's Default mode.
pub fn dependency_manifest_path(options: &PeArgs, output: &std::path::Path) -> Option<PathBuf> {
    (options.lld_link && !options.manifest_explicit).then(|| {
        options.manifest_file.clone().unwrap_or_else(|| {
            let mut path = output.as_os_str().to_owned();
            path.push(".manifest");
            path.into()
        })
    })
}

pub fn with_implicit_assignments(
    sections: Option<&bald_script_sections::Sections>,
    implicit_assignments: Vec<bald_script_expr::Assign>,
) -> Option<bald_script_sections::Sections> {
    let mut script_sections = sections.cloned();
    if !implicit_assignments.is_empty() {
        let script = script_sections.get_or_insert_with(|| {
            let mut sections = bald_script_sections::Sections::from_parsed(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            );
            sections.default_precedes = true;
            sections
        });
        script.edit_commands(|commands| {
            commands.extend(implicit_assignments.into_iter().map(bald_script_sections::Command::Assign))
        });
    }
    script_sections
}

/// The GUID of GNU `--build-id`'s CodeView record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GnuBuildId {
    /// A hash of the output.
    Hashed,
    /// The GUID the style fixes (`0x<hex>`, `uuid`).
    Fixed([u8; 16]),
}

impl GnuBuildId {
    /// The GUID the style fixes, if it fixes one.
    pub fn guid(self) -> Option<[u8; 16]> {
        match self {
            Self::Hashed => None,
            Self::Fixed(guid) => Some(guid),
        }
    }
}

/// GNU ld: the names a script assigns outside any output section and
/// PROVIDE, which open_input_bfds folds before choosing archive members, so
/// no member is extracted to define them.
pub fn script_definitions(sections: Option<&bald_script_sections::Sections>, gnu: bool) -> Vec<Vec<u8>> {
    let commands = sections.filter(|_| gnu).into_iter().flat_map(|script| script.commands().iter());
    let top = commands.filter_map(|command| match command {
        bald_script_sections::Command::Assign(a) => (!a.provide && !a.is_dot_marker()).then(|| a.name.as_bytes()),
        bald_script_sections::Command::Output(_)
        | bald_script_sections::Command::Discard(_)
        | bald_script_sections::Command::Assert(..) => None,
    });
    top.map(<[u8]>::to_vec).collect()
}
