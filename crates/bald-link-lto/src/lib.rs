//! LTO orchestration: if any input is IR and a linker plugin is available,
//! run the ld-plugin.h handshake (claim IR files, answer symbol
//! resolutions, collect the plugin's compiled objects) and splice the
//! generated machine-code objects back into the raw input list. Non-IR
//! inputs pass through untouched.
#![cfg_attr(windows, allow(dead_code))]

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::ffi::c_int;
use std::path::{Path, PathBuf};

use bald_args_common::{Input, InputKind};
use bald_dynamic::DsoRefKind;
#[cfg(all(test, target_os = "linux"))]
use bald_gcc_lto_route::GCC_LTO_ROUTE_GLIBC_TUNABLES;
use bald_gcc_lto_route::{
    GccLtoWrapper, route_gcc_lto_options, route_gcc_lto_tunables, route_gcc_relocatable_options,
};
#[cfg(test)]
use bald_gcc_lto_route::{gcc_ltrans_elf_has_cache_pressure, route_gcc_ltrans_makefile};
use bald_input::expand_inputs;
use bald_input_load::{InputContext, mmap_input};
use bald_input_origin::archive_member_is_excluded;
use bald_input_parse::{parse_object, parse_relocatable_lto_object};
use bald_input_scan::{is_slim_lto, scan_lazy_symbols};
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
use bald_lto::{GeneratedInputs, InputFdPolicy, LtoPlugin};
use bald_lto_abi::{
    LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPO_DYN, LDPO_EXEC, LDPO_PIE, LDPO_REL,
    OnloadFailed,
};
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};
use bald_lto_wrap::redirect_wrapped_references;

use bald_gcc_lto_discovery::{default_llvm_plugin, default_lto_wrapper, default_plugin};

/// Symbol names an --exclude-libs archive defined in IR.
///
/// The ordinary check matches the defining file's `archive.a(member.o)` name,
/// but the plugin replaces those members with its own objects, so by export
/// time the provenance is a temporary file in /tmp and the exclusion silently
/// stops applying. Recording the names while the members are still
/// identifiable is what keeps it working across LTO.
pub type ExcludedLtoSymbols = FxHashSet<Vec<u8>>;

#[derive(Clone, Copy)]
pub enum OutputKind {
    Executable,
    Pie,
    Shared,
    Relocatable,
}

impl OutputKind {
    fn plugin_type(self) -> c_int {
        match self {
            Self::Executable => LDPO_EXEC,
            Self::Pie => LDPO_PIE,
            Self::Shared => LDPO_DYN,
            Self::Relocatable => LDPO_REL,
        }
    }

    fn is_relocatable(self) -> bool {
        matches!(self, Self::Relocatable)
    }

    fn is_final_executable(self) -> bool {
        matches!(self, Self::Executable | Self::Pie)
    }
}

#[derive(Clone, Copy)]
pub struct PluginOptions<'a> {
    pub path: Option<&'a str>,
    pub arguments: &'a [String],
    pub output: &'a Path,
    pub kind: OutputKind,
    pub save_temps: bool,
}

#[derive(Clone, Copy)]
pub struct SymbolOptions<'a> {
    pub entry: &'a str,
    /// `-init` and `-fini`: DT_INIT and DT_FINI read them after codegen.
    pub init_fini: [Option<&'a str>; 2],
    /// Every name that extracts archive members before an input refers to
    /// it: `-u`, expanded `--undefined-glob`, the entry, and what
    /// `--defsym` and script expressions read.
    pub undefined: &'a [String],
    pub wrap: &'a [String],
    pub defsym_aliases: &'a [(String, String)],
    /// The link's script, `--defsym` expressions included: what it reads.
    pub script: Option<&'a bald_script_sections::Sections>,
    pub exclude_libs: &'a [String],
    pub exports_all: bool,
    pub allow_multiple_definitions: bool,
    pub demangle: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    /// The libraries GNU ld loads for the DT_NEEDED of those on the line:
    /// what they reference must stay exported too.
    pub needed: &'a [bald_dynamic::SharedObject<'a>],
    /// How archive members are chosen, as for the final extraction.
    pub extraction: bald_resolve_extract::Roots<'a>,
}

#[derive(Clone, Copy)]
pub struct LibraryOptions<'a> {
    pub directories: &'a [PathBuf],
    pub link_static: bool,
}

#[derive(Clone, Copy)]
pub struct RunOptions<'a> {
    /// Refuses IR the plugin must not compile, given the inputs and which
    /// lazy ones are extracted (`None`: none was selected).
    pub check_targets: fn(&[RawInput<'_>], Option<&[bool]>) -> Result<()>,
    pub plugin: PluginOptions<'a>,
    pub symbols: SymbolOptions<'a>,
    pub libraries: LibraryOptions<'a>,
}

/// Drop only unreachable lazy IR archive members before the plugin handshake.
/// Regular lazy members stay available for references introduced by codegen.
fn select_archive_ir<'link>(
    storage: &'link LinkStorage,
    raw: Vec<RawInput<'link>>,
    roots: bald_resolve_extract::Roots<'_>,
) -> Result<(Vec<RawInput<'link>>, Option<Vec<bool>>)> {
    // Native archives also need selection: an unselected member must not
    // preempt an eager IR definition during the plugin's resolution handshake.
    if !raw.iter().any(|unit| matches!(unit, RawInput::Lto(_)))
        || !raw.iter().any(|unit| {
            matches!(unit, RawInput::Member(_)) || matches!(unit, RawInput::Lto(lto) if lto.lazy)
        })
    {
        return Ok((raw, None));
    }
    let Some(live) = bald_resolve_extract::select_live_raw(storage, &raw, roots)? else {
        return Ok((raw, None));
    };
    let mut kept = Vec::with_capacity(raw.len());
    let mut kept_live = Vec::with_capacity(raw.len());
    for (unit, live) in raw.into_iter().zip(live) {
        if live || !matches!(&unit, RawInput::Lto(lto) if lto.lazy) {
            kept.push(unit);
            kept_live.push(live);
        }
    }
    Ok((kept, Some(kept_live)))
}

struct PluginSetup<'link> {
    plugin: LtoPlugin<'link>,
    gcc: bool,
    resolution_file: Option<tempfile::NamedTempFile>,
    gcc_wrapper: Option<GccLtoWrapper>,
}

/// Configure and load the selected linker plugin, including the GCC wrapper
/// environment that compiler drivers normally supply on our behalf. `None`
/// when no plugin was named and every IR input also has machine code, or
/// the plugin found for it declined to load.
fn load_plugin<'link>(
    input_context: &InputContext<'link>,
    raw: &[RawInput<'link>],
    config: PluginOptions<'_>,
    wrap: &[String],
) -> Result<Option<PluginSetup<'link>>> {
    let storage = input_context.storage();
    // Without -plugin, GNU ld leaves a fat object to its machine code (only
    // slim IR needs a plugin there), and `gcc -fno-lto` or `-r` without
    // -flto rely on that. A plugin is found only for IR with nothing else.
    if config.path.is_none()
        && !raw.iter().any(|unit| {
            matches!(unit, RawInput::Lto(unit) if is_slim_lto(storage, unit.name, unit.data))
        })
    {
        return Ok(None);
    }
    // LLVM bitcode needs the LLVM plugin; GCC's would decline it.
    let llvm = raw
        .iter()
        .any(|unit| matches!(unit, RawInput::Lto(unit) if bald_input_scan::is_bitcode(unit.data)));
    let default = || {
        if llvm {
            let bitcode = raw.iter().filter_map(|unit| match unit {
                RawInput::Lto(unit) => Some(unit.data),
                _ => None,
            });
            default_llvm_plugin(bitcode, input_context.verbose())
        } else {
            Ok(default_plugin())
        }
    };
    let plugin_path = match config.path {
        Some(path) => Some(path.to_owned()),
        None => default()?,
    };
    let Some(plugin_path) = plugin_path else {
        bail!(
            "LTO input present but no linker plugin found (pass -plugin <liblto_plugin.so> \
             or -plugin <LLVMgold.so>, or recompile without -flto / with -ffat-lto-objects)"
        );
    };
    // A static frontend must exec its companion before wrapper directories
    // and resolution files acquire cleanup owners that exec would discard.
    LtoPlugin::prepare_runtime()?;
    let gcc = Path::new(&plugin_path)
        .file_name()
        .and_then(|file| file.to_str())
        .is_some_and(|file| file.contains("lto_plugin"));
    let mut options = config.arguments.to_vec();
    let mut resolution_file = None;
    let mut gcc_wrapper = None;
    if gcc {
        let wrapper_option = options
            .iter()
            .position(|option| option.ends_with("lto-wrapper"));
        let explicit_wrapper = wrapper_option.map(|index| PathBuf::from(&options[index]));
        let real_wrapper = match explicit_wrapper {
            Some(path) => path.is_file().then_some(path),
            None => Path::new(&plugin_path)
                .parent()
                .map(|directory| directory.join("lto-wrapper"))
                .filter(|path| path.is_file())
                .or_else(default_lto_wrapper),
        };
        let Some(real_wrapper) = real_wrapper else {
            bail!("GCC LTO plugin {plugin_path} has no usable lto-wrapper");
        };
        let wrapper = GccLtoWrapper::create(&real_wrapper).with_context(|| {
            format!(
                "cannot create child environment proxy for {}",
                real_wrapper.display()
            )
        })?;
        let proxy = wrapper.plugin_path().display().to_string();
        if let Some(index) = wrapper_option {
            options[index] = proxy;
        } else {
            options.insert(0, proxy);
        }
        gcc_wrapper = Some(wrapper);
        let have_resolution = options
            .iter()
            .any(|option| option.starts_with("-fresolution="));
        if !have_resolution {
            let file = tempfile::Builder::new()
                .prefix("bald-lto-")
                .suffix(".res")
                .tempfile()
                .context("cannot create GCC LTO resolution control file")?;
            options.push(format!("-fresolution={}", file.path().display()));
            resolution_file = Some(file);
        }
        let has_regular = raw
            .iter()
            .any(|unit| matches!(unit, RawInput::Object(_) | RawInput::Member(_)));
        if config.kind.is_relocatable()
            && let Some(wrapper) = &mut gcc_wrapper
            && let Some(current) = wrapper.collect_gcc_options()
            && let Some(routed) = route_gcc_relocatable_options(current, has_regular)
        {
            if !options
                .iter()
                .any(|option| option == "-linker-output-known")
            {
                options.push("-linker-output-known".to_string());
            }
            wrapper
                .set_collect_gcc_options(routed)
                .context("cannot configure GCC relocatable LTO wrapper")?;
        }
    }
    if config.save_temps && !gcc {
        options.push("save-temps".to_owned()); // As ld.lld: LLVM's stages beside the output.
    }
    let fd_policy = if gcc {
        InputFdPolicy::ReleaseAfterClaim
    } else {
        InputFdPolicy::RetainThroughFinish
    };
    let mut plugin = match LtoPlugin::load(
        &plugin_path,
        &options,
        &config.output.display().to_string(),
        config.kind.plugin_type(),
        fd_policy,
        wrap,
    ) {
        Ok(plugin) => plugin,
        // A plugin nobody named may decline the link, as GCC's does under
        // -fno-use-linker-plugin; GNU ld then links what machine code there is.
        Err(error) if config.path.is_none() && error.is::<OnloadFailed>() => return Ok(None),
        Err(error) => return Err(error),
    };
    if config.save_temps {
        plugin.preserve_temporaries_on_drop();
    }
    Ok(Some(PluginSetup {
        plugin,
        gcc,
        resolution_file,
        gcc_wrapper,
    }))
}

/// Parse code-generated objects into the final raw input stream at
/// `generated_at`, and materialize non-relocatable pass-through libraries
/// after it.
///
/// `redirect_wrap` names the `--wrap` symbols whose same-object references
/// LLVM left in place for the linker to redirect.
fn integrate_generated<'link>(
    input_context: &InputContext<'link>,
    mut kept: Vec<RawInput<'link>>,
    generated_at: usize,
    generated: GeneratedInputs,
    output_kind: OutputKind,
    library_options: LibraryOptions<'_>,
    redirect_wrap: &[String],
) -> Result<Vec<RawInput<'link>>> {
    let GeneratedInputs {
        objects,
        libraries,
        library_paths: extra_paths,
    } = generated;
    let storage = input_context.storage();
    let parse_generated = |path: &PathBuf| -> Result<RawInput<'link>> {
        let mut data = mmap_input(input_context, path)
            .with_context(|| format!("reading LTO-generated object {}", path.display()))?;
        if let Some(rewritten) = redirect_wrapped_references(data, redirect_wrap) {
            data = storage.retain(rewritten).as_slice();
        }
        let name = storage.retain(path.display().to_string()).as_str();
        Ok(RawInput::Object(if output_kind.is_relocatable() {
            parse_relocatable_lto_object(storage, name, data)?
        } else {
            parse_object(storage, name, data)?
        }))
    };
    let generated: Vec<RawInput<'link>> =
        if bald_performance_policy::lto::PRODUCTION.parse_generated_in_parallel(objects.len()) {
            objects
                .par_iter()
                .map(parse_generated)
                .collect::<Result<_>>()?
        } else {
            objects.iter().map(parse_generated).collect::<Result<_>>()?
        };
    kept.splice(generated_at..generated_at, generated);
    input_context.forget_dependencies(&objects);
    // A relocatable link produces an object, not a program; plugin
    // pass-through libraries have nothing valid to contribute under -r.
    if !libraries.is_empty() && !output_kind.is_relocatable() {
        let mut library_dirs = library_options.directories.to_vec();
        library_dirs.extend(extra_paths);
        let inputs = libraries
            .iter()
            .map(|library| Input {
                weak: false,
                kind: InputKind::Lib(library.trim_start_matches("-l").to_string()),
                direct: false,
                script_applied: false,
                as_needed: false,
                copy_needed: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
                group: 0,
            })
            .collect::<Vec<_>>();
        let added = expand_inputs(
            input_context,
            &inputs,
            &library_dirs,
            library_options.link_static,
            &kept,
        )?;
        kept.extend(added);
    }
    Ok(kept)
}

struct ClaimedInputs<'link, 'names> {
    kept: Vec<RawInput<'link>>,
    /// The link-order position of each `kept` input.
    kept_positions: Vec<usize>,
    claimed: Vec<ClaimedFile<'link>>,
    /// The first claimed file is an archive member.
    claimed_member: bool,
    excluded_symbols: ExcludedLtoSymbols,
    claimed_bytes: usize,
    native: NativeSymbols<'names>,
    temporary_directory: Option<tempfile::TempDir>,
}

struct BackendShape {
    claimed_units: usize,
    claimed_bytes: usize,
}

fn finish_plugin(
    plugin: &mut LtoPlugin<'_>,
    resolutions: Vec<(usize, Vec<c_int>)>,
    final_executable: bool,
    shape: BackendShape,
    gcc_wrapper: Option<&mut GccLtoWrapper>,
) -> Result<GeneratedInputs> {
    let BackendShape {
        claimed_units,
        claimed_bytes,
    } = shape;
    let mut options_routed = false;
    if let Some(wrapper) = gcc_wrapper {
        if final_executable && let Some(options) = wrapper.collect_gcc_options() {
            let cpus = std::thread::available_parallelism().map_or(1, usize::from);
            if let Some(routed) = route_gcc_lto_options(options, cpus, claimed_units, claimed_bytes)
            {
                options_routed = true;
                wrapper
                    .set_collect_gcc_options(routed)
                    .context("cannot configure GCC LTO child options")?;
            }
        }
        if final_executable
            && let Some(tunables) =
                route_gcc_lto_tunables(std::env::var_os("GLIBC_TUNABLES").as_deref(), claimed_bytes)
        {
            wrapper
                .set_glibc_tunables(tunables)
                .context("cannot configure GCC LTO child allocator")?;
        }
        wrapper
            .configure_ltrans_route(
                options_routed,
                final_executable,
                claimed_units,
                claimed_bytes,
            )
            .context("cannot configure GCC LTRANS child routing")?;
    }
    plugin.finish(resolutions)
}

/// Offer IR to the plugin while collecting the regular and dynamic symbol
/// context needed for the resolution callback.
fn claim_inputs<'link: 'names, 'names>(
    storage: &'link LinkStorage,
    raw: Vec<RawInput<'link>>,
    archive_live: Option<&[bool]>,
    plugin: &mut LtoPlugin<'link>,
    gcc: bool,
    symbol_options: SymbolOptions<'names>,
    lto_count: usize,
) -> Result<ClaimedInputs<'link, 'names>> {
    let mut temporary_directory = None;
    let mut extract = |name: &str, data: &[u8], index: usize| -> Result<String> {
        if Path::new(name).is_file() {
            return Ok(name.to_string());
        }
        if temporary_directory.is_none() {
            temporary_directory = Some(
                tempfile::Builder::new()
                    .prefix("bald-lto-in-")
                    .tempdir()
                    .context("cannot create LTO temporary directory")?,
            );
        }
        let path = temporary_directory
            .as_ref()
            .expect("temporary directory was just created")
            .path()
            .join(format!("m{index}.o"));
        std::fs::write(&path, data)
            .with_context(|| format!("cannot write LTO temporary {}", path.display()))?;
        Ok(path.display().to_string())
    };

    let raw_count = raw.len();
    let mut claimed = Vec::with_capacity(lto_count);
    let mut claimed_member = false;
    let mut excluded_symbols = ExcludedLtoSymbols::default();
    let mut claimed_bytes = 0usize;
    let mut kept = Vec::with_capacity(raw_count - lto_count);
    let mut kept_positions = Vec::with_capacity(raw_count - lto_count);
    let mut native = NativeSymbols::default();
    native.references.insert(symbol_options.entry.as_bytes());
    for name in symbol_options.init_fini.into_iter().flatten() {
        native.references.insert(name.as_bytes());
    }
    for undefined in symbol_options.undefined {
        native.references.insert(undefined.as_bytes());
    }
    // These names are rewritten or consumed after plugin resolution; keep
    // their IR definitions externally visible even without an ordinary ref.
    for wrapped in symbol_options.wrap {
        native.references.insert(wrapped.as_bytes());
        for name in [format!("__wrap_{wrapped}"), format!("__real_{wrapped}")] {
            native
                .references
                .insert(storage.retain(name.into_bytes()).as_slice());
        }
    }
    for (_, target) in symbol_options.defsym_aliases {
        native.references.insert(target.as_bytes());
    }
    for name in (symbol_options.script.iter()).flat_map(|script| script.symbol_refs()) {
        native.references.insert(name.as_bytes());
    }
    for dso in symbol_options.needed {
        native.dynamic.extend(dso.defs.keys().copied());
        native.references.extend(dso_references(dso));
    }
    // LLVM names a module by the name it was claimed under, and ThinLTO
    // needs those names unique: two archive members can share one. GNU ld
    // passes the member's archive offset for the plugin to append; these
    // inputs are staged on their own, so a repeated name gets an ordinal.
    let mut claim_names: FxHashMap<&str, usize> = FxHashMap::default();
    for (index, unit) in raw.into_iter().enumerate() {
        let live = archive_live.map(|live| live[index]);
        match unit {
            RawInput::Lto(unit) => {
                let handle = if gcc {
                    let name = extract(unit.name, unit.data, index)?;
                    plugin.claim(&name, unit.data)?
                } else {
                    let seen = claim_names.entry(unit.name).or_default();
                    *seen += 1;
                    if *seen == 1 {
                        plugin.claim(unit.name, unit.data)?
                    } else {
                        plugin.claim(&format!("{}#{seen}", unit.name), unit.data)?
                    }
                };
                if let Some(handle) = handle {
                    let symbols = plugin.take_symbols(handle);
                    if archive_member_is_excluded(
                        unit.name,
                        unit.archive_name_len,
                        symbol_options.exclude_libs,
                    ) {
                        for symbol in &symbols {
                            if matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON) {
                                excluded_symbols.insert(symbol.name.clone());
                            }
                        }
                    }
                    claimed_bytes = claimed_bytes.saturating_add(unit.data.len());
                    claimed_member |= claimed.is_empty() && unit.archive_name_len != 0;
                    claimed.push(ClaimedFile {
                        handle,
                        name: unit.name,
                        position: index,
                        symbols,
                    });
                } else {
                    if let Ok(symbols) = scan_lazy_symbols(storage, unit.name, unit.data) {
                        let loaded = !unit.lazy || live == Some(true);
                        for symbol in symbols {
                            native.record(symbol, unit.name, index, loaded);
                        }
                    }
                    kept_positions.push(index);
                    kept.push(RawInput::Lto(unit));
                }
            }
            RawInput::Member(unit) => {
                // Without a selection, a member's references still count;
                // its definitions only once it is known to load.
                if live != Some(false) {
                    for &symbol in unit.syms {
                        native.record(symbol, unit.name, index, live == Some(true));
                    }
                }
                kept_positions.push(index);
                kept.push(RawInput::Member(unit));
            }
            RawInput::Object(object) => {
                object
                    .for_each_lazy_symbol(|symbol| native.record(symbol, object.name, index, true));
                kept_positions.push(index);
                kept.push(RawInput::Object(object));
            }
            RawInput::Dso(dso) => {
                native.dynamic.extend(dso.defs.keys().copied());
                native.references.extend(dso_references(&dso));
                kept_positions.push(index);
                kept.push(RawInput::Dso(dso));
            }
        }
    }
    Ok(ClaimedInputs {
        kept,
        kept_positions,
        claimed,
        claimed_member,
        excluded_symbols,
        claimed_bytes,
        native,
        temporary_directory,
    })
}

/// A library's undefined dynsym entries, weak ones too: references the IR
/// definition must stay exported for, as GNU ld and lld export a definition
/// any shared library uses.
fn dso_references<'a>(dso: &bald_dynamic::SharedObject<'a>) -> impl Iterator<Item = &'a [u8]> {
    (dso.refs.iter())
        .filter(|reference| reference.kind != DsoRefKind::Needed)
        .map(|reference| reference.name)
}

pub struct RunOutput<'link> {
    pub raw_inputs: Vec<RawInput<'link>>,
    pub plugin: Option<LtoPlugin<'link>>,
    pub excluded_symbols: ExcludedLtoSymbols,
    pub lto_objects: GeneratedObjects,
}

impl<'link> RunOutput<'link> {
    /// The inputs as they were, with no plugin run.
    fn unchanged(raw_inputs: Vec<RawInput<'link>>) -> Self {
        Self {
            raw_inputs,
            plugin: None,
            excluded_symbols: ExcludedLtoSymbols::default(),
            lto_objects: GeneratedObjects::default(),
        }
    }
}

/// Where the plugin's objects joined the inputs, for the extraction pass.
#[derive(Default)]
pub struct GeneratedObjects {
    pub start: usize,
    pub count: usize,
    /// The names the claimed IR referenced strongly.
    pub references: Vec<String>,
}

/// The names claimed IR references strongly, once each. References codegen
/// adds later, such as library calls, are not among them.
fn strong_references(claimed: &[ClaimedFile<'_>]) -> Vec<String> {
    let mut seen = FxHashSet::default();
    claimed
        .iter()
        .flat_map(|file| &file.symbols)
        .filter(|symbol| symbol.kind == LDPK_UNDEF && seen.insert(symbol.name.as_slice()))
        .map(|symbol| String::from_utf8_lossy(&symbol.name).into_owned())
        .collect()
}

/// Run LTO over the expanded inputs. Returns the rewritten input list and,
/// when the plugin ran, the live plugin handle (kept so its temp files
/// survive until the output is written, then cleaned up by the caller).
pub fn run<'link: 'options, 'options>(
    input_context: &InputContext<'link>,
    raw: Vec<RawInput<'link>>,
    options: RunOptions<'options>,
) -> Result<RunOutput<'link>> {
    // A linker plugin should see only archive IR members selected by ordinary
    // symbol reachability: offering every member makes GCC optimize code a
    // conventional archive scan never extracts (and can retain constructors
    // from otherwise-unused members), and lets an unused member's copy of a
    // name count as a definition. Regular lazy members stay for the final
    // extraction pass over the generated objects. Only IR whose symbol table
    // cannot be read makes the selector return None, dropping nothing.
    let storage = input_context.storage();
    let (raw, archive_live) = select_archive_ir(storage, raw, options.symbols.extraction)?;
    (options.check_targets)(&raw, archive_live.as_deref())?;
    // Expansion already classified LTO candidates (bitcode / .gnu.lto_*
    // objects), so detecting IR is a variant check, not a byte scan.
    let lto_count = raw.iter().filter(|u| matches!(u, RawInput::Lto(_))).count();
    if lto_count == 0 {
        return Ok(RunOutput::unchanged(raw));
    }
    let Some(setup) = load_plugin(input_context, &raw, options.plugin, options.symbols.wrap)?
    else {
        return Ok(RunOutput::unchanged(raw));
    };
    // Declare the scoped resources before the plugin so error-path drop order
    // tears the plugin down while its child proxy and resolution file are
    // still available. Successful finish drops them explicitly below.
    let mut gcc_wrapper = setup.gcc_wrapper;
    let resolution_file = setup.resolution_file;
    let is_gcc_plugin = setup.gcc;
    let mut plugin = setup.plugin;

    let ClaimedInputs {
        kept,
        kept_positions,
        claimed,
        claimed_member,
        excluded_symbols,
        claimed_bytes,
        native,
        temporary_directory,
    } = claim_inputs(
        storage,
        raw,
        archive_live.as_deref(),
        &mut plugin,
        is_gcc_plugin,
        options.symbols,
        lto_count,
    )?;
    if claimed.is_empty() {
        // Fat LTO objects the plugin declined, or a false positive: nothing
        // to do. (The plugin is dropped; its onload state is torn down.)
        plugin.cleanup()?;
        return Ok(RunOutput::unchanged(kept));
    }

    let lto_references = strong_references(&claimed);
    let resolutions = build_resolutions(
        &claimed,
        &native,
        ResolutionOptions {
            exports_all: options.symbols.exports_all,
            preserve_all: options.plugin.kind.is_relocatable(),
            allow_multiple_definitions: options.symbols.allow_multiple_definitions,
            demangle: options.symbols.demangle,
            version_script: options.symbols.version_script,
            dynamic_list: options.symbols.dynamic_list,
        },
    )?;
    // The compiled objects take the first claimed file's place, as in GNU
    // ld (lld appends them). Their sections, constructors included, are
    // then ordered as GNU ld orders them, and the ordinary resolver, which
    // keeps the first of equal definitions, sees an IR definition that beat
    // a later native one by coming first ahead of it.
    let generated_at = kept_positions.partition_point(|&position| position < claimed[0].position);
    let generated = finish_plugin(
        &mut plugin,
        resolutions.values,
        options.plugin.kind.is_final_executable(),
        BackendShape {
            claimed_units: claimed.len(),
            claimed_bytes,
        },
        gcc_wrapper.as_mut(),
    )?;
    let generated_count = generated.objects.len();
    if generated_count != 0 || !generated.libraries.is_empty() {
        bald_input_rank::rescan_after_plugin(&kept, generated_at, claimed_member);
    }
    drop(gcc_wrapper);
    drop(resolution_file);
    let out = integrate_generated(
        input_context,
        kept,
        generated_at,
        generated,
        options.plugin.kind,
        options.libraries,
        // GCC ignores get_wrap_symbols and may already have inlined the
        // wrapped function, so only LLVM's output is redirected.
        if is_gcc_plugin {
            &[]
        } else {
            options.symbols.wrap
        },
    )?;
    // Only now that every generated object is mapped: under -save-temps GCC
    // can place a generated `.debug.temp.o` beside an extracted archive
    // member.
    drop(temporary_directory);
    Ok(RunOutput {
        raw_inputs: out,
        plugin: Some(plugin),
        excluded_symbols,
        lto_objects: GeneratedObjects {
            start: generated_at,
            count: generated_count,
            references: lto_references,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_resources_are_unique_and_clean_up_on_drop() {
        let root = tempfile::tempdir().unwrap();
        let first_path;
        {
            let file = tempfile::Builder::new()
                .prefix("control-")
                .tempfile_in(root.path())
                .unwrap();
            first_path = file.path().to_owned();
            assert!(first_path.is_file());
        }
        assert!(!first_path.exists());

        let directory_path;
        {
            let directory = tempfile::Builder::new()
                .prefix("objects-")
                .tempdir_in(root.path())
                .unwrap();
            directory_path = directory.path().to_owned();
            std::fs::write(directory.path().join("member.o"), b"object").unwrap();
        }
        assert!(!directory_path.exists());
    }

    #[test]
    fn compiler_reported_default_plugin_exists() {
        if let Some(plugin) = default_plugin() {
            assert!(Path::new(&plugin).is_file());
            assert!(default_lto_wrapper().is_some());
        }
    }

    fn ltrans_shape_elf(second_payload: bool) -> Vec<u8> {
        fn put_u16(data: &mut [u8], offset: usize, value: u16) {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(data: &mut [u8], offset: usize, value: u64) {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut names = b"\0.shstrtab\0".to_vec();
        let first_name = names.len() as u32;
        names.extend_from_slice(b".gnu.lto_large_function\0");
        let second_name = names.len() as u32;
        names.extend_from_slice(if second_payload {
            b".gnu.lto_large_table\0"
        } else {
            b".gnu.lto_.decls\0"
        });

        let section_offset = 64usize;
        let string_offset = section_offset + 4 * 64;
        let mut data = vec![0u8; string_offset];
        data.extend_from_slice(&names);
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        put_u64(&mut data, 0x28, section_offset as u64);
        put_u16(&mut data, 0x3a, 64);
        put_u16(&mut data, 0x3c, 4);
        put_u16(&mut data, 0x3e, 1);

        let string_header = section_offset + 64;
        put_u32(&mut data, string_header, 1);
        put_u64(&mut data, string_header + 24, string_offset as u64);
        put_u64(&mut data, string_header + 32, names.len() as u64);
        for (index, name) in [(2usize, first_name), (3, second_name)] {
            let header = section_offset + index * 64;
            put_u32(&mut data, header, name);
            put_u64(&mut data, header + 32, (512 << 10) as u64);
        }
        data
    }

    #[test]
    fn isolates_only_co_located_large_lto_payloads() {
        assert!(gcc_ltrans_elf_has_cache_pressure(&ltrans_shape_elf(true)));
        assert!(!gcc_ltrans_elf_has_cache_pressure(&ltrans_shape_elf(false)));
    }

    #[test]
    fn isolates_gccs_first_ltrans_make_target() {
        let makefile = concat!(
            "/tmp/x.ltrans0.ltrans.o:\n",
            "\t@/usr/bin/g++ '-fltrans' '-o' '/tmp/x.ltrans0.ltrans.o'\n",
            "/tmp/x.ltrans1.ltrans.o:\n",
            "\t@/usr/bin/g++ '-fltrans' '-o' '/tmp/x.ltrans1.ltrans.o'\n",
            "all: \\\n",
            "\t/tmp/x.ltrans1.ltrans.o \\\n",
            "\t/tmp/x.ltrans0.ltrans.o\n",
        );
        let routed = route_gcc_ltrans_makefile(makefile, "0", "1-7").unwrap();
        assert!(routed.contains(
            "\t@/usr/bin/taskset -c 0 /usr/bin/g++ '-fltrans' '-o' \
             '/tmp/x.ltrans1.ltrans.o'"
        ));
        assert!(routed.contains(
            "\t@/usr/bin/taskset -c 1-7 /usr/bin/g++ '-fltrans' '-o' \
             '/tmp/x.ltrans0.ltrans.o'"
        ));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn routes_large_lto_malloc_without_overriding_the_user() {
        assert_eq!(
            route_gcc_lto_tunables(None, 22_253_392).as_deref(),
            Some(GCC_LTO_ROUTE_GLIBC_TUNABLES)
        );
        assert_eq!(
            route_gcc_lto_tunables(
                Some(std::ffi::OsStr::new("glibc.cpu.hwcaps=-AVX512F")),
                22_253_392,
            )
            .as_deref(),
            Some(concat!(
                "glibc.cpu.hwcaps=-AVX512F:",
                "glibc.malloc.hugetlb=1:glibc.malloc.mmap_threshold=67108864"
            ))
        );
        assert_eq!(route_gcc_lto_tunables(None, (16 << 20) - 1), None);
        for existing in [
            "glibc.malloc.hugetlb=0",
            "glibc.malloc.mmap_threshold=131072",
        ] {
            assert_eq!(
                route_gcc_lto_tunables(Some(std::ffi::OsStr::new(existing)), 22_253_392),
                None,
                "overrode {existing}"
            );
        }
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            route_gcc_lto_tunables(Some(std::ffi::OsStr::from_bytes(b"other=\xff")), 22_253_392),
            None
        );
    }

    #[test]
    fn limits_saturated_lto_backend_concurrency() {
        let options = "'-O3' '-flto=auto'";
        assert_eq!(
            route_gcc_lto_options(options, 96, 168, 145_108_448).as_deref(),
            Some("'-O3' '-flto=auto' '-flto=48'")
        );
        assert_eq!(
            route_gcc_lto_options(options, 48, 168, 145_108_448).as_deref(),
            None
        );
        assert_eq!(
            route_gcc_lto_options(options, 96, 127, 145_108_448).as_deref(),
            None
        );
        assert_eq!(
            route_gcc_lto_options(options, 96, 168, (128 << 20) - 1).as_deref(),
            None
        );
    }

    #[test]
    fn leaves_explicit_lto_partition_routing_alone() {
        for options in [
            "'-flto=auto' '-flto-partition=1to1'",
            "'-flto=auto' '--param=lto-min-partition=4000'",
            "'-flto=auto' '--param=lto-partitions=64'",
            "'-flto=8'",
        ] {
            assert_eq!(
                route_gcc_lto_options(options, 96, 168, 145_108_448),
                None,
                "unexpected route for {options}"
            );
        }
    }

    #[test]
    fn honors_the_effective_lto_mode() {
        assert_eq!(
            route_gcc_lto_options("'-flto=auto' '-flto=8'", 96, 168, 145_108_448),
            None
        );
        assert!(route_gcc_lto_options("'-flto=8' '-flto=auto'", 96, 168, 145_108_448).is_some());
    }

    #[test]
    fn routes_only_implicit_mixed_relocatable_lto() {
        assert_eq!(
            route_gcc_relocatable_options("'-O2' '-flto'", true).as_deref(),
            Some("'-O2' '-flto' '-flinker-output=nolto-rel'")
        );
        assert_eq!(route_gcc_relocatable_options("'-flto'", false), None);
        assert_eq!(
            route_gcc_relocatable_options("'-flto' '-flinker-output=rel'", true),
            None
        );
    }

    #[test]
    fn leaves_small_or_low_parallelism_lto_alone() {
        let options = "'-flto=auto'";
        assert_eq!(route_gcc_lto_options(options, 31, 34, 4_747_472), None);
        assert_eq!(route_gcc_lto_options(options, 96, 7, 4_747_472), None);
        assert_eq!(route_gcc_lto_options(options, 96, 34, 262_143), None);
    }
}
