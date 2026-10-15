//! PE32+ executable and DLL writer for AMD64 and ARM64 COFF inputs.
//!
//! It resolves symbols and archives, deduplicates COMDATs, applies COFF
//! relocations, and emits imports, exports, SEH metadata, TLS, base
//! relocations, CodeView/PDB debugging information, and MinGW-compatible
//! import-library side outputs.

pub mod export_filter;
use bald_pe_names::names;

use bald_pe_import as import;
use bald_pe_write_types::{ExportSymbol, OutputSectionId};

use anyhow::{Context, Result, bail};
use bald_coff::CoffObject;
use bald_coff_archive::{IMPORT_NAME_ORDINAL, IMPORT_TYPE_CODE, ShortImport};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub const SUBSYSTEM_CONSOLE: u16 = 3;
pub const SUBSYSTEM_GUI: u16 = 2;

const DEFAULT_FILE_ALIGN: u32 = 0x200;
const DEFAULT_SECT_ALIGN: u32 = 0x1000;

// Base-relocation entry types (.reloc).
pub const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
pub const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
pub const IMAGE_REL_BASED_DIR64: u16 = 10;
/// Empty local-symbol slot; validated PE image RVAs are at most `u32::MAX`.
pub const NO_RVA: u64 = u64::MAX;

pub fn validate_options<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: ValidationOptions,
) -> Result<(u64, u64, bool, u64)> {
    let total_sections = objects.iter().try_fold(0usize, |total, object| {
        u32::try_from(object.sections.len()).context("PE object section count exceeds u32")?;
        total
            .checked_add(object.sections.len())
            .context("aggregate PE section count overflows usize")
    })?;
    validate_id_capacities(objects.len(), total_sections)?;
    if !matches!(
        opts.machine,
        IMAGE_FILE_MACHINE_AMD64
            | IMAGE_FILE_MACHINE_ARM64
            | bald_coff_types::IMAGE_FILE_MACHINE_I386
    ) {
        return Err(bald_error::unsupported(format!(
            "unsupported PE machine {:#06x}",
            opts.machine
        )));
    }
    for object in objects {
        if object.header.machine != 0 && object.header.machine != opts.machine {
            bail!(
                "{}: COFF machine {:#06x} does not match output machine {:#06x}",
                object.name,
                object.header.machine,
                opts.machine
            );
        }
    }
    for import in imports {
        if import.machine != opts.machine {
            bail!(
                "import `{}` from {} has COFF machine {:#06x}, but the output machine is {:#06x}",
                import.name,
                import.dll,
                import.machine,
                opts.machine
            );
        }
    }
    bald_coff::validate_fail_if_mismatch(objects)?;
    let file_align = opts.file_alignment as u64;
    let sect_align = opts.section_alignment as u64;
    if !(0x200..=0x1_0000).contains(&opts.file_alignment) || !opts.file_alignment.is_power_of_two()
    {
        bail!("PE file alignment must be a power of two from 512 through 65536");
    }
    if !opts.section_alignment.is_power_of_two()
        || opts.section_alignment < opts.file_alignment
        || (opts.section_alignment < 0x1000 && opts.section_alignment != opts.file_alignment)
    {
        bail!(
            "PE section alignment must be a power of two at least as large as file alignment; below 4096 they must be equal"
        );
    }
    if opts.stack_commit > opts.stack_reserve {
        bail!("PE stack commit size exceeds its reserve size");
    }
    if opts.heap_commit > opts.heap_reserve {
        bail!("PE heap commit size exceeds its reserve size");
    }
    let arm64 = opts.machine == IMAGE_FILE_MACHINE_ARM64;
    let thunk_size = if arm64 { 12 } else { 6 };
    Ok((file_align, sect_align, arm64, thunk_size))
}

fn validate_id_capacities(objects: usize, input_sections: usize) -> Result<()> {
    u32::try_from(objects).context("PE object count exceeds u32")?;
    // Preparation can add at most the ctor/dtor/common sections plus five
    // import/export/debug/thunk sections. Reserve all eight up front so every
    // subsequent ID construction is a branch-free cast.
    let output_section_bound = input_sections
        .checked_add(8)
        .context("PE output-section bound overflows usize")?;
    u32::try_from(output_section_bound).context("PE output-section count exceeds u32")?;
    Ok(())
}

#[cfg(test)]
mod capacity_tests {
    use bald_pe_write_types::OutputSectionId;

    use super::{Def, validate_id_capacities};

    #[test]
    fn compact_id_bounds_are_fallible() {
        validate_id_capacities(10, 20).unwrap();
        let overflow = u32::MAX as usize + 1;
        assert!(validate_id_capacities(overflow, 0).is_err());
        assert!(validate_id_capacities(0, overflow).is_err());
    }

    #[test]
    fn definition_sources_distinguish_inputs_from_synthetics() {
        let out = OutputSectionId::from_u32(2);
        let input = Def::from_input(10, out, 3, 4);
        assert!(input.is_source(3, 4));
        assert!(!input.is_source(3, 5));
        assert_eq!(input.source_object(), Some(3));

        let synthetic = Def::synthetic(10, out);
        assert!(!synthetic.is_source(3, 4));
        assert_eq!(synthetic.source_object(), None);
    }
}

#[derive(Clone, Copy)]
pub struct ValidationOptions {
    pub machine: u16,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IcfMode {
    #[default]
    None,
    Safe,
    All,
}

impl IcfMode {
    pub fn enabled(self) -> bool {
        self != Self::None
    }
}

/// An archive's path, imports-and-bitcode digest, and symbol index as
/// (member key, digest of the names it defines), as a re-placing patch
/// records it.
pub type ArchiveIndex = (String, [u8; 16], Vec<(u64, u64)>);

/// An import a re-placing patch may add: the DLL, the name to import (by
/// ordinal when `None`), the hint or ordinal, and the import library.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ImportSpec {
    pub dll: String,
    pub name: Option<String>,
    pub hint: u16,
    pub library: String,
}

/// Names a full link would bind to an import it has not made yet.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Importable {
    pub specs: Vec<ImportSpec>,
    /// Sorted (name key, spec index << 1 | 1 for a code thunk, 0 for the
    /// `__imp_` address slot).
    pub names: Vec<(u128, u32)>,
}

/// What incremental patches record of the input archives: each one's path
/// and selection digest, so a patch can tell whether a rebuilt archive
/// still selects the same members; their indexes by member; and the names
/// a full link would bind to imports.
#[derive(Default)]
pub struct ArchiveRecord {
    pub digests: Vec<(String, [u8; 16])>,
    pub indexes: Vec<ArchiveIndex>,
    pub importable: Importable,
}

pub struct PeOptions {
    pub auto_import: bool,
    /// `/IGNORE:4217`: no LNK4217 warning for a locally defined import.
    pub ignore_local_imports: bool,
    pub runtime_pseudo_reloc: bool,
    pub auto_import_symbols: Vec<String>,
    pub incremental: bool,
    pub incremental_record: bool,
    /// Objects eligible for changed-object patches, by name: loose inputs
    /// and archive members (`archive(member)`).
    pub incremental_inputs: Option<FxHashSet<String>>,
    /// What incremental patches record of the input archives, computed
    /// alongside the link and received when the link records its state.
    pub incremental_archives: Option<std::sync::Mutex<std::sync::mpsc::Receiver<ArchiveRecord>>>,
    /// Per output section, how many times its default reserve to leave,
    /// grown where patches ran out of room.
    pub incremental_reserve_scales: Vec<(Vec<u8>, u32)>,
    pub cet_compat: bool,
    /// Extended DLL characteristics besides CET_COMPAT (`/CETCOMPATSTRICT`,
    /// `/HOTPATCHCOMPATIBLE`, ...), written in the debug directory.
    pub ex_dll_characteristics: u32,
    pub fixed: bool,
    pub dynamic_base: bool,
    pub nx_compat: bool,
    pub high_entropy_va: bool,
    /// COFF and optional-header characteristics the options add (swap-run,
    /// driver, binding, isolation, Terminal Server and similar bits).
    pub file_characteristics: u16,
    pub dll_characteristics: u16,
    /// `/RELEASE`: write the PE checksum.
    pub checksum: bool,
    /// `/Brepro`: the timestamps are a hash of the image.
    pub repro: bool,
    /// `/FUNCTIONPADMIN`: bytes before each hot-patchable code section.
    pub function_pad_min: u32,
    /// `/DEPENDENTLOADFLAG`: the load configuration's DependentLoadFlags.
    pub dependent_load_flags: Option<u16>,
    /// `/FORCE:UNRESOLVED`: undefined symbols warn and resolve to zero.
    pub force_unresolved: bool,
    /// `/FORCE:MULTIPLE`: duplicate definitions warn; the first wins.
    pub force_multiple: bool,
    /// `/ORDER`: COMDAT leaders laid out first, in this order.
    pub order: Vec<String>,
    /// `/NODBGDIRMERGE`: the debug directory in its own `.cvinfo` section.
    pub separate_debug_directory: bool,
    /// `/BUILD-ID`: a CodeView record even without a PDB.
    pub build_id: bool,
    /// The record's GUID, when GNU `--build-id=0x<hex>` or `uuid` fixes it.
    pub build_id_guid: Option<[u8; 16]>,
    /// GNU ld's: the debug directory in its own `.buildid` section.
    pub gnu_debug_directory: bool,
    /// lld-link's `/DEBUG:DWARF`: a CodeView record of zeros, without a PDB.
    pub debug_record: bool,
    /// lld-link: a DLL's entry point (`_DllMainCRTStartup` by default) must
    /// be defined unless `/NOENTRY`.
    pub require_entry: bool,
    pub call_graph_profile_sort: bool,
    pub call_graph_order: Vec<bald_call_graph_types::NamedCallGraphEdge>,
    pub guard_cf: bool,
    /// x86 `/safeseh`: every object SafeSEH-compatible, and its handlers in
    /// the load configuration's table.
    pub safe_seh: bool,
    /// A COFF symbol table at the end of the image, as GNU ld writes one.
    pub coff_symbols: bool,
    /// lld-link's warning for each long section name it writes.
    pub warn_long_section_names: bool,
    /// GNU `-x`: that table without the inputs' local symbols.
    pub discard_local_symbols: bool,
    /// GNU `--retain-symbols-file`: the only names that table lists.
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    /// GNU `-N`: `.text` writable.
    pub writable_text: bool,
    /// Define GNU ld's PE script and emulation symbols (see
    /// `bald_pe_gnu_symbols`).
    pub gnu_symbols: bool,
    /// x86 `/noseh`.
    pub no_seh: bool,
    pub guard_longjmp: bool,
    pub guard_ehcont: bool,
    pub delay_load: Vec<String>,
    pub timestamp: u32,
    pub pdb_page_size: Option<u32>,
    pub pdb_source_path: Option<String>,
    /// The PDB's `* Linker *` environment: cwd, program, PDB path, command.
    pub pdb_environment: Option<[String; 4]>,
    pub natvis: Vec<(String, Vec<u8>)>,
    /// Discard unreferenced COMDAT sections after duplicate selection.
    pub gc_sections: bool,
    /// Fold identical code and compatible COMDAT metadata.
    pub icf: IcfMode,
    pub image_base: u64,
    pub subsystem: u16,
    pub entry: String,
    /// GNU ld's: an executable without its entry symbol starts at `.text`,
    /// with a warning (`true`) when `-e` named the symbol.
    pub entry_fallback: Option<bool>,
    pub machine: u16,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub os_version: (u16, u16),
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
    /// UTF-8 path stored in the CodeView RSDS record. `None` omits the PE
    /// debug directory entirely.
    pub pdb_path: Option<String>,
    /// Image output directory used to locate compiler type-server PDBs.
    pub type_server_dir: Option<std::path::PathBuf>,
    /// Populate `LinkOutput::exports` for import-library/definition writers.
    /// The PE image export directory is emitted regardless of this setting.
    pub collect_export_metadata: bool,
    /// GNU ld's `--base-file`: return the base relocations' RVAs.
    pub base_file: bool,
    pub export_all_symbols: bool,
    /// GNU ld's rule for a MinGW DLL: with nothing exported explicitly (no
    /// `dllexport`, `.def` or `--export`), export every global symbol.
    pub auto_export_all: bool,
    pub stdcall: bald_pe_write_types::StdcallExports,
    pub excluded_symbols: Vec<String>,
    pub excluded_libraries: Vec<String>,
    /// Explicit `/EXPORT:` specifications supplied by the command line.
    pub exports: Vec<String>,
    pub large_address_aware: bool,
    pub allow_multiple_definition: bool,
    /// Build a DLL (`-shared` / `/dll`): IMAGE_FILE_DLL, an export table, and
    /// an optional (possibly empty) entry point.
    pub dll: bool,
    pub dll_name: String,
    /// Each object's name as the link map shows it; `Some` requests the map.
    pub map_names: Option<Vec<String>>,
    /// Each object's PDB module and object file names, as lld-link's: the
    /// absolute object path, or an archive member and the absolute archive.
    pub pdb_names: Option<Vec<(String, String)>>,
    /// `/DEMANGLE` (the default) or `/DEMANGLE:NO`, for the map's names.
    pub map_demangle: bool,
}

impl Default for PeOptions {
    fn default() -> Self {
        PeOptions {
            auto_import: false,
            ignore_local_imports: false,
            runtime_pseudo_reloc: true,
            auto_import_symbols: Vec::new(),
            incremental: false,
            incremental_record: false,
            incremental_inputs: None,
            incremental_archives: None,
            incremental_reserve_scales: Vec::new(),
            cet_compat: false,
            ex_dll_characteristics: 0,
            fixed: false,
            dynamic_base: true,
            nx_compat: true,
            high_entropy_va: true,
            file_characteristics: 0,
            dll_characteristics: 0,
            checksum: false,
            repro: false,
            function_pad_min: 0,
            dependent_load_flags: None,
            force_unresolved: false,
            force_multiple: false,
            order: Vec::new(),
            separate_debug_directory: false,
            build_id: false,
            build_id_guid: None,
            gnu_debug_directory: false,
            debug_record: false,
            require_entry: false,
            call_graph_profile_sort: true,
            call_graph_order: Vec::new(),
            safe_seh: false,
            coff_symbols: false,
            warn_long_section_names: false,
            discard_local_symbols: false,
            retain_symbols: None,
            writable_text: false,
            gnu_symbols: false,
            no_seh: false,
            guard_cf: false,
            guard_longjmp: false,
            guard_ehcont: false,
            delay_load: Vec::new(),
            timestamp: 0,
            pdb_page_size: None,
            pdb_environment: None,
            pdb_source_path: None,
            natvis: Vec::new(),
            gc_sections: false,
            icf: IcfMode::None,
            image_base: 0x1_4000_0000,
            subsystem: SUBSYSTEM_CONSOLE,
            entry: "mainCRTStartup".into(),
            entry_fallback: None,
            machine: IMAGE_FILE_MACHINE_AMD64,
            file_alignment: DEFAULT_FILE_ALIGN,
            section_alignment: DEFAULT_SECT_ALIGN,
            stack_reserve: 0x10_0000,
            stack_commit: 0x1000,
            heap_reserve: 0x10_0000,
            heap_commit: 0x1000,
            os_version: (6, 0),
            image_version: (0, 0),
            subsystem_version: (6, 0),
            pdb_path: None,
            type_server_dir: None,
            collect_export_metadata: true,
            base_file: false,
            export_all_symbols: false,
            auto_export_all: false,
            stdcall: bald_pe_write_types::StdcallExports::default(),
            excluded_symbols: Vec::new(),
            excluded_libraries: Vec::new(),
            exports: Vec::new(),
            large_address_aware: true,
            allow_multiple_definition: false,
            dll: false,
            dll_name: "a.dll".into(),
            map_names: None,
            pdb_names: None,
            map_demangle: true,
        }
    }
}

/// Deterministic identity shared by the PE CodeView record and PDB stream 1,
/// and the per-object digests it mixes, which an incremental snapshot records
/// too.
pub fn codeview_guid_and_digests(
    objects: &[CoffObject],
    imports: &[ShortImport],
) -> ([u8; 16], Vec<[u8; 16]>) {
    // Objects dominate the work and are independent. Hashing each one's
    // semantic content separately lets the linker use its worker pool without
    // making the final identity depend on scheduling: `collect` retains input
    // order and the small reduction below remains serial. This deliberately
    // excludes the COFF timestamp, preserving reproducible-build behavior.
    let object_digests: Vec<[u8; 16]> = objects.par_iter().map(coff_content_digest).collect();

    let mut hash = GuidHash::new();
    for digest in &object_digests {
        hash.mix(digest);
    }
    for import in imports {
        hash.mix(&import.machine.to_le_bytes());
        hash.mix(import.dll.as_bytes());
        hash.mix(import.name.as_bytes());
        hash.mix(import.import_name.as_bytes());
        hash.mix(&import.import_type.to_le_bytes());
        hash.mix(&import.name_type.to_le_bytes());
        hash.mix(&import.ordinal_or_hint.to_le_bytes());
    }
    (hash.finish(), object_digests)
}

pub fn coff_content_digest(object: &CoffObject<'_>) -> [u8; 16] {
    coff_bytes_digest(object.data).expect("a parsed COFF object has a complete file header")
}

/// `coff_content_digest` of an object's bytes, without parsing them: none
/// if they are too short to hold a file header.
pub fn coff_bytes_digest(data: &[u8]) -> Option<[u8; 16]> {
    if bald_coff_archive::is_bigobj(data) {
        let header_identity = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
        return Some(
            twox_hash::XxHash3_128::oneshot_with_seed(header_identity, data.get(12..)?)
                .to_le_bytes(),
        );
    }
    // Hash the file's representation directly (past a complete 20-byte file
    // header) instead of revisiting every parsed section and symbol. Besides
    // avoiding many tiny hash calls, this covers relocation records and
    // section attributes that also affect the linked image. TimeDateStamp
    // occupies bytes 4..8 and is the one intentionally excluded input to a
    // reproducible debug ID.
    if data.len() < 20 {
        return None;
    }
    let header_identity = u32::from_le_bytes(data[..4].try_into().ok()?) as u64;
    Some(twox_hash::XxHash3_128::oneshot_with_seed(header_identity, &data[8..]).to_le_bytes())
}

pub struct GuidHash {
    a: u64,
    b: u64,
}

impl Default for GuidHash {
    fn default() -> Self {
        Self::new()
    }
}

impl GuidHash {
    pub fn new() -> Self {
        Self {
            a: 0xcbf2_9ce4_8422_2325,
            b: 0x8422_2325_cbf2_9ce4,
        }
    }

    pub fn mix(&mut self, bytes: &[u8]) {
        const A_PRIME: u64 = 0x9e37_79b1_85eb_ca87;
        const B_PRIME: u64 = 0xc2b2_ae3d_27d4_eb4f;
        let Self { a, b } = self;
        let (chunks, rest) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            *a = (*a ^ word).rotate_left(27).wrapping_mul(A_PRIME);
            *b = (*b ^ word.swap_bytes())
                .rotate_left(31)
                .wrapping_mul(B_PRIME);
        }
        let mut tail = 0u64;
        for (shift, &byte) in rest.iter().enumerate() {
            tail |= (byte as u64) << (shift * 8);
        }
        let len = bytes.len() as u64;
        *a = (*a ^ tail ^ len.rotate_left(17)).wrapping_mul(A_PRIME);
        *b = (*b ^ tail.swap_bytes() ^ len.rotate_left(41)).wrapping_mul(B_PRIME);
    }

    pub fn finish(self) -> [u8; 16] {
        let mut guid = [0u8; 16];
        guid[..8].copy_from_slice(&avalanche(self.a).to_le_bytes());
        guid[8..].copy_from_slice(&avalanche(self.b).to_le_bytes());
        guid
    }
}

fn avalanche(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod guid_hash_tests {
    use bald_coff::CoffObject;
    use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64};

    use super::{GuidHash, coff_content_digest};

    fn digest(parts: &[&[u8]]) -> [u8; 16] {
        let mut hash = GuidHash::new();
        for part in parts {
            hash.mix(part);
        }
        hash.finish()
    }

    #[test]
    fn debug_identity_distinguishes_content_and_field_boundaries() {
        assert_ne!(digest(&[b"abc"]), digest(&[b"abd"]));
        assert_ne!(digest(&[b"ab", b"c"]), digest(&[b"a", b"bc"]));
    }

    #[test]
    fn bigobj_identity_ignores_its_timestamp_without_ignoring_header_fields() {
        let mut bytes = vec![0; 56];
        bytes[..8].copy_from_slice(&[0, 0, 255, 255, 2, 0, 0x64, 0x86]);
        bytes[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ]);
        let initial = coff_content_digest(&CoffObject::parse("big", &bytes).unwrap());
        bytes[8..12].copy_from_slice(&123u32.to_le_bytes());
        assert_eq!(
            initial,
            coff_content_digest(&CoffObject::parse("big", &bytes).unwrap())
        );
        bytes[6..8].copy_from_slice(&IMAGE_FILE_MACHINE_ARM64.to_le_bytes());
        assert_ne!(
            initial,
            coff_content_digest(&CoffObject::parse("big", &bytes).unwrap())
        );
    }

    #[test]
    fn coff_identity_ignores_only_the_timestamp() {
        fn object(timestamp: u32, characteristics: u16) -> Vec<u8> {
            let mut bytes = vec![0; 20];
            bytes[..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
            bytes[4..8].copy_from_slice(&timestamp.to_le_bytes());
            bytes[18..20].copy_from_slice(&characteristics.to_le_bytes());
            bytes
        }

        let first_bytes = object(1, 0);
        let timestamp_bytes = object(2, 0);
        let content_bytes = object(1, 1);
        let first = CoffObject::parse("first.obj", &first_bytes).unwrap();
        let timestamp = CoffObject::parse("timestamp.obj", &timestamp_bytes).unwrap();
        let content = CoffObject::parse("content.obj", &content_bytes).unwrap();

        assert_eq!(coff_content_digest(&first), coff_content_digest(&timestamp));
        assert_ne!(coff_content_digest(&first), coff_content_digest(&content));
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExportRequest {
    /// Name visible to consumers in the DLL export table.
    pub name: String,
    /// Local COFF definition, or the `DLL.symbol` destination of a forwarder.
    pub target: String,
    /// `name=DLL.symbol` is a PE forwarder rather than a local symbol alias.
    pub forwarder: bool,
    pub ordinal: Option<u16>,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
}

/// Export request after the ordinal-assignment phase. Downstream PE writers
/// consume this type, so an export without an ordinal cannot reach them.
pub struct AssignedExport {
    pub name: String,
    pub target: String,
    pub forwarder: bool,
    pub ordinal: u16,
    pub noname: bool,
    pub data: bool,
    pub private: bool,
}

/// Parse the common grammar used by command-line and `.drectve` `/EXPORT:`
/// requests. Options after a comma (`DATA`, `NONAME`, `PRIVATE`, or an
/// ordinal) do not change which COFF definition supplies an alias's RVA.
pub fn parse_export(value: &[u8], source: &str) -> Result<ExportRequest> {
    let spec_end = value
        .iter()
        .position(|&byte| byte == b',')
        .unwrap_or(value.len());
    let spec = &value[..spec_end];
    let (name, target, aliased) = match spec.iter().position(|&byte| byte == b'=') {
        Some(equal) => (&spec[..equal], &spec[equal + 1..], true),
        None => (spec, spec, false),
    };
    if name.is_empty() || target.is_empty() {
        bail!("{source}: /EXPORT directive has an empty public or target name");
    }
    // link.exe and LLD interpret an aliased target containing a dot as a
    // forwarder even if a COFF definition happens to have that spelling. The
    // final component is a symbol or `#ordinal`; the preceding portion names
    // the destination module.
    let forwarder = aliased && target.contains(&b'.');
    if forwarder {
        let dot = target.iter().rposition(|&byte| byte == b'.').unwrap();
        if dot == 0 || dot + 1 == target.len() {
            bail!("{source}: /EXPORT forwarder has an empty module or symbol");
        }
    }
    let mut ordinal = None;
    let mut noname = false;
    let mut data = false;
    let mut private = false;
    if spec_end < value.len() {
        for option in value[spec_end + 1..].split(|&byte| byte == b',') {
            if option.eq_ignore_ascii_case(b"noname") {
                noname = true;
            } else if option.eq_ignore_ascii_case(b"data") {
                data = true;
            } else if option.eq_ignore_ascii_case(b"private") {
                private = true;
            } else if let Some(number) = option.strip_prefix(b"@") {
                let text = std::str::from_utf8(number)
                    .with_context(|| format!("{source}: /EXPORT ordinal is not ASCII"))?;
                let parsed = text
                    .parse::<u16>()
                    .with_context(|| format!("{source}: invalid /EXPORT ordinal `{text}`"))?;
                if parsed == 0 {
                    bail!("{source}: /EXPORT ordinal must be from 1 through 65535");
                }
                if ordinal.replace(parsed).is_some() {
                    bail!("{source}: /EXPORT directive specifies multiple ordinals");
                }
            } else if !option.is_empty() {
                return Err(bald_error::unsupported(format!(
                    "{source}: unsupported /EXPORT option `{}`",
                    String::from_utf8_lossy(option)
                )));
            }
        }
    }
    if noname && ordinal.is_none() {
        bail!("{source}: a NONAME export requires an explicit ordinal");
    }
    Ok(ExportRequest {
        name: String::from_utf8_lossy(name).into_owned(),
        target: String::from_utf8_lossy(target).into_owned(),
        forwarder,
        ordinal,
        noname,
        data,
        private,
    })
}

pub fn collect_exports(objects: &[CoffObject], explicit: &[String]) -> Result<Vec<ExportRequest>> {
    let mut out = Vec::new();
    for object in objects {
        for value in object.directive_values(b"export") {
            out.push(parse_export(value, &object.name)?);
        }
    }
    for value in explicit {
        out.push(parse_export(value.as_bytes(), "command line")?);
    }
    Ok(out)
}

/// Symbols named by `/INCLUDE:` directives. They are link roots even without
/// relocations and must remain diagnosed if no object or import defines them.
pub fn collect_forced_symbols<'a>(objects: &'a [CoffObject<'a>]) -> Result<Vec<&'a [u8]>> {
    let mut out = Vec::new();
    let mut seen: FxHashSet<&[u8]> = FxHashSet::default();
    for object in objects {
        for name in object.directive_values(b"include") {
            if name.is_empty() {
                bail!("{}: /INCLUDE directive has an empty symbol", object.name);
            }
            if seen.insert(name) {
                out.push(name);
            }
        }
    }
    Ok(out)
}

pub struct ImportSelection<'a> {
    pub alternate_names: &'a FxHashMap<&'a [u8], &'a [u8]>,
    pub defined: &'a names::NameMap<'a, ()>,
    pub coff_weak: &'a FxHashMap<&'a [u8], &'a [u8]>,
    pub available: &'a FxHashMap<&'a str, &'a ShortImport>,
    pub needed: &'a mut Vec<import::Needed>,
    pub needed_seen: &'a mut FxHashSet<String>,
    pub thunk_symbols: &'a mut Vec<String>,
    pub thunk_seen: &'a mut FxHashSet<String>,
}

pub fn select_import(name: &[u8], selection: &mut ImportSelection<'_>) -> bool {
    let mut current = name;
    for _ in 0..=selection.alternate_names.len() + selection.coff_weak.len() {
        // A real definition or a COFF auxiliary weak alias wins over a
        // `/ALTERNATENAME` directive at every point in an alias chain.
        if selection.defined.contains_key(current) {
            return false;
        }
        if let Some(&next) = selection.coff_weak.get(current) {
            current = next;
            continue;
        }
        let Ok(symbol) = std::str::from_utf8(current) else {
            return false;
        };
        let base = symbol.strip_prefix("__imp_").unwrap_or(symbol);
        if let Some(import) = selection.available.get(base) {
            if !selection.needed_seen.contains(base) {
                selection.needed_seen.insert(base.to_string());
                selection.needed.push(import::Needed {
                    dll: import.dll.clone(),
                    symbol: base.to_string(),
                    name: import.import_name.clone(),
                    hint: import.ordinal_or_hint,
                    by_ordinal: import.name_type == IMPORT_NAME_ORDINAL,
                });
            }
            // A bare code reference (no __imp_ prefix) needs a thunk. A forced
            // data import has no relocation to resolve, but still keeps its
            // IAT entry and import descriptor live.
            if symbol == base
                && import.import_type == IMPORT_TYPE_CODE
                && !selection.thunk_seen.contains(base)
            {
                selection.thunk_seen.insert(base.to_string());
                selection.thunk_symbols.push(base.to_string());
            }
            return true;
        }
        let Some(&next) = selection.alternate_names.get(current) else {
            return false;
        };
        current = next;
    }
    // A cycle has no defined destination and remains unresolved.
    false
}

/// Canonical output-section name: everything before a COFF grouping `$`
/// (`.text$mn` → `.text`), so grouped contributions coalesce.
pub fn canonical(name: &[u8]) -> &[u8] {
    match name.iter().position(|&c| c == b'$') {
        Some(i) => &name[..i],
        None => name,
    }
}

/// An output section accumulating input contributions.
pub struct OutSec {
    pub name: Vec<u8>,
    pub chars: u32,
    pub align: u64,
    pub size: u64,     // virtual size (bytes actually used)
    pub rva: u64,      // assigned by layout
    pub file_off: u64, // assigned by layout (0 for .bss)
    pub has_raw: bool, // any initialized data?
}

pub struct DebugPlan {
    pub directory_size: u32,
    pub cet_off: Option<u64>,
    pub timestamp: u32,
    pub out: OutputSectionId,
    pub directory_off: u64,
    pub record_off: u64,
    pub record_size: u32,
    pub guid: [u8; 16],
    /// Each object's `coff_content_digest`, in input order.
    pub object_digests: Vec<[u8; 16]>,
    /// The CodeView path validated while the debug section was planned.
    pub pdb_path: String,
    /// The extended DLL characteristics record's value, at `cet_off`.
    pub ex_characteristics: u32,
    /// A `/BUILD-ID` CodeView record with no PDB behind it.
    pub build_id_only: bool,
    /// The record is zeros (`/DEBUG:DWARF`), with no signature or GUID.
    pub unsigned_record: bool,
}

impl DebugPlan {
    /// Whether the CodeView record names a PDB this link writes.
    pub fn has_pdb(&self) -> bool {
        self.record_size != 0 && !self.build_id_only
    }
}

/// Import metadata contributed by a traditional GNU/MinGW import library.
/// Those archives contain ordinary COFF `.idata$2`/`$4`/`$5`/`$6`/`$7`
/// sections instead of Microsoft's compact short-import records.
#[derive(Clone, Copy)]
pub struct TraditionalImportPlan {
    pub out: OutputSectionId,
    pub dir_off: u64,
    pub dir_size: u64,
    pub iat_off: u64,
    pub iat_size: u64,
}

pub struct LinkOutput {
    pub incremental: Option<Vec<u8>>,
    /// The re-placing patch's state (`bald_pe_incr_state`), with `incremental`.
    pub incremental_state: Option<Vec<u8>>,
    /// The use-count tables (`bald_pdb_uses`) beside `incremental_state`.
    pub incremental_uses: Option<[Vec<u8>; 2]>,
    pub image: Vec<u8>,
    pub pdb: Option<Vec<u8>>,
    pub exports: Vec<ExportSymbol>,
    /// The `/LLDMAP` text, when `PeOptions::map_names` asked for it.
    pub map: Option<Vec<u8>>,
    /// The base relocations' RVAs, in order, when `PeOptions::base_file`.
    pub base_relocations: Option<Vec<u64>>,
    /// Diagnostics the link survived (`/FORCE`), for the driver to report.
    pub warnings: Vec<String>,
}

/// Where an input section landed: (out-section index, offset within it).
#[derive(Clone, Copy, Default)]
pub struct Placement {
    pub out: OutputSectionId,
    pub off: u64,
    pub dropped: bool,
    /// A selected COMDAT that /OPT:REF collected. Its definitions still
    /// conflict with other definitions, as lld-link resolves before GC.
    pub collected: bool,
    /// Symbols stay live, but the representative owns the bytes and relocations.
    pub folded: bool,
}

#[derive(Clone, Copy)]
pub struct Def {
    pub rva: u64,
    // A defined symbol's containing output section, for SECREL.
    pub out: OutputSectionId,
    source: u64,
}

impl Def {
    const NO_SOURCE: u64 = u64::MAX;

    pub fn from_input(rva: u64, out: OutputSectionId, object: usize, symbol: usize) -> Self {
        debug_assert!(object < u32::MAX as usize && symbol < u32::MAX as usize);
        Self {
            rva,
            out,
            source: ((object as u64) << 32) | symbol as u64,
        }
    }

    pub fn synthetic(rva: u64, out: OutputSectionId) -> Self {
        Self {
            rva,
            out,
            source: Self::NO_SOURCE,
        }
    }

    pub fn is_source(self, object: usize, symbol: usize) -> bool {
        self.source == (((object as u64) << 32) | symbol as u64)
    }

    /// The defining input's (object, symbol-table index).
    pub fn source(self) -> Option<(usize, usize)> {
        (self.source != Self::NO_SOURCE)
            .then_some(((self.source >> 32) as usize, self.source as u32 as usize))
    }

    pub fn source_object(self) -> Option<usize> {
        (self.source != Self::NO_SOURCE).then_some((self.source >> 32) as usize)
    }
}

/// A relocation target may be a section-backed definition or an absolute /
/// synthesized address. Section-relative relocations require the former.
#[derive(Clone, Copy)]
pub struct RelocTarget {
    pub absolute: bool,
    pub rva: u64,
    pub out: Option<OutputSectionId>,
}

/// PE uses the same deterministic growth ladder as ELF incremental links.
pub fn incremental_slot(object: &CoffObject<'_>, index: usize) -> u64 {
    let section = &object.sections[index];
    let name = object.section_name_at(index);
    let eligible = [b".text".as_slice(), b".data", b".rdata", b".xdata"]
        .iter()
        .any(|prefix| {
            name == *prefix
                || name
                    .strip_prefix(*prefix)
                    .is_some_and(|tail| tail.starts_with(b"$"))
        });
    if eligible && section.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0 {
        bald_input_types::incremental_slot_of(section.size_of_raw_data as u64)
    } else {
        section.size_of_raw_data.max(section.virtual_size) as u64
    }
}
