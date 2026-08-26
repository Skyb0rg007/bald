use std::path::PathBuf;

/// Options consumed only by the PE/COFF backend.
///
/// Keeping these out of the format-neutral argument object gives the PE
/// driver a stable, narrow input and prevents unrelated ELF and Mach-O option
/// work from leaking into its API.
pub struct PeArgs {
    /// `--subsystem <name>`: Windows PE subsystem (console/windows/...).
    pub subsystem: Option<String>,
    /// PE32+ optional-header controls.
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub os_version: (u16, u16),
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
    pub file_alignment: u32,
    pub section_alignment: u32,
    /// `--pdb FILE`: emit a PE CodeView record and the matching PDB file.
    pub pdb: Option<PathBuf>,
    /// MinGW DLL side outputs and automatic export selection.
    pub out_implib: Option<PathBuf>,
    pub output_def: Option<PathBuf>,
    pub export_all_symbols: bool,
    /// Explicit PE exports from `/EXPORT:<spec>` or `--export <spec>`.
    pub exports: Vec<String>,
    /// Module-definition inputs named explicitly with `/DEF:<path>`.
    pub definitions: Vec<PathBuf>,
    pub large_address_aware: bool,
    /// `-nostdlib`: suppress libraries requested by COFF `/DEFAULTLIB:`
    /// directives.
    pub no_default_libraries: bool,
}

impl Default for PeArgs {
    fn default() -> Self {
        Self {
            subsystem: None,
            stack_reserve: 0x10_0000,
            stack_commit: 0x1000,
            heap_reserve: 0x10_0000,
            heap_commit: 0x1000,
            os_version: (6, 0),
            image_version: (0, 0),
            subsystem_version: (6, 0),
            file_alignment: 0x200,
            section_alignment: 0x1000,
            pdb: None,
            out_implib: None,
            output_def: None,
            export_all_symbols: false,
            exports: Vec::new(),
            definitions: Vec::new(),
            large_address_aware: true,
            no_default_libraries: false,
        }
    }
}
