use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_definition::ModuleDefinition;
use std::path::PathBuf;

pub struct LoadedInputs<'link> {
    pub objects: Vec<CoffObject<'link>>,
    pub imports: Vec<ShortImport>,
    pub entry: String,
    pub paths: Vec<PathBuf>,
    /// The bytes of each of `paths`.
    pub datas: Vec<&'link [u8]>,
    pub thin_paths: Vec<PathBuf>,
    pub resource_paths: Vec<PathBuf>,
    pub module_definition: Option<ModuleDefinition>,
    pub explicit_exports: Vec<String>,
    pub auto_import_names: Vec<String>,
}

use bald_args_common::Input;
use bald_args_pe::PeArgs;
use bald_pe_write_plan::IcfMode;

/// `/SUBSYSTEM:WINDOWS` (or GNU's `gui`) rather than a console image.
pub fn is_gui_subsystem(subsystem: Option<&str>) -> bool {
    subsystem.is_some_and(|s| s.eq_ignore_ascii_case("windows") || s.eq_ignore_ascii_case("gui"))
}

/// Format-neutral inputs the PE backend shares with the other drivers.
pub struct LinkRequest<'view, 'arg> {
    pub worker_route: Option<bald_pool_policy::PeRoute>,
    pub inputs: &'view [Input<'arg>],
    pub lib_dirs: &'view [std::path::PathBuf],
    pub output: &'view std::path::Path,
    pub output_transaction: &'view bald_output_io::OutputTransaction,
    pub entry: &'view str,
    pub shared: bool,
    pub image_base: Option<u64>,
    pub allow_multiple_definition: bool,
    pub gc_sections: bool,
    pub icf: IcfMode,
    pub incremental: bool,
    pub llvm_options: &'view [String],
    pub options: &'view PeArgs,
}

impl LinkRequest<'_, '_> {
    /// The PDB, import library, .def and manifest outputs written beside
    /// the image.
    pub fn side_outputs(&self) -> Vec<std::path::PathBuf> {
        [
            &self.options.pdb,
            &self.options.out_implib,
            &self.options.output_def,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .chain(manifest_path(self.options, self.output))
        .collect()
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
