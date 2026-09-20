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
