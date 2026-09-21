use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_definition::ModuleDefinition;
use std::path::PathBuf;

pub struct LoadedInputs<'link> {
    pub objects: Vec<CoffObject<'link>>,
    pub imports: Vec<ShortImport>,
    pub entry: String,
    pub paths: Vec<PathBuf>,
    pub thin_paths: Vec<PathBuf>,
    pub resource_paths: Vec<PathBuf>,
    pub module_definition: Option<ModuleDefinition>,
    pub explicit_exports: Vec<String>,
    pub auto_import_names: Vec<String>,
}

use bald_args_common::Input;
use bald_args_pe::PeArgs;
use bald_pe_write_plan::IcfMode;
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
