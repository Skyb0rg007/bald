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

use bald_args_common::{Input, InputKind};
#[cfg(test)]
use bald_gcc_lto_route::{
    GCC_LTO_ROUTE_GLIBC_TUNABLES, gcc_ltrans_elf_has_cache_pressure, route_gcc_ltrans_makefile,
};
use bald_gcc_lto_route::{
    GccLtoWrapper, route_gcc_lto_options, route_gcc_lto_tunables, route_gcc_relocatable_options,
};
use bald_input::expand_inputs;
use bald_input_load::{InputContext, mmap_input};
use bald_input_name::archive_member_is_excluded;
use bald_input_parse::{parse_object, parse_relocatable_lto_object};
use bald_input_scan::scan_lazy_symbols;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, RawInput};
use bald_lto::{
    GeneratedInputs, InputFdPolicy, LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF,
    LDPK_WEAKUNDEF, LDPO_DYN, LDPO_EXEC, LDPO_PIE, LDPO_REL, LDPR_PREEMPTED_IR, LDPR_PREEMPTED_REG,
    LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_RESOLVED_DYN, LDPR_RESOLVED_EXEC,
    LDPR_RESOLVED_IR, LDPR_UNDEF, LtoPlugin, PluginSym,
};

struct TemporaryFile(std::path::PathBuf);

impl TemporaryFile {
    fn create(path: &std::path::Path) -> std::io::Result<Self> {
        std::fs::write(path, b"")?;
        Ok(Self(path.to_owned()))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _cleanup_result = std::fs::remove_file(&self.0);
    }
}

struct TemporaryDirectory(std::path::PathBuf);

impl TemporaryDirectory {
    fn create(path: &std::path::Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(path)?;
        Ok(Self(path.to_owned()))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _cleanup_result = std::fs::remove_dir_all(&self.0);
    }
}

/// Candidate GCC plugin locations when the driver didn't pass -plugin.
fn default_plugin() -> Option<String> {
    for base in [
        "/usr/libexec/gcc/x86_64-linux-gnu",
        "/usr/lib/gcc/x86_64-linux-gnu",
    ] {
        if let Ok(rd) = std::fs::read_dir(base) {
            let mut versions: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            versions.sort();
            for v in versions.into_iter().rev() {
                let p = v.join("liblto_plugin.so");
                if p.exists() {
                    return Some(p.display().to_string());
                }
            }
        }
    }
    None
}

/// Run LTO over the expanded inputs. Returns the rewritten input list and,
/// when the plugin ran, the live plugin handle (kept so its temp files
/// survive until the output is written, then cleaned up by the caller).
/// Symbol names an --exclude-libs archive defined in IR.
///
/// The ordinary check matches the defining file's `archive.a(member.o)` name,
/// but the plugin replaces those members with its own objects, so by export
/// time the provenance is a temporary file in /tmp and the exclusion silently
/// stops applying. Recording the names while the members are still
/// identifiable is what keeps it working across LTO.
pub type ExcludedLtoSymbols = rustc_hash::FxHashSet<Vec<u8>>;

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
    pub output: &'a std::path::Path,
    pub kind: OutputKind,
    pub save_temps: bool,
}

#[derive(Clone, Copy)]
pub struct SymbolOptions<'a> {
    pub entry: &'a str,
    pub undefined: &'a [String],
    pub wrap: &'a [String],
    pub defsym_aliases: &'a [(String, String)],
    pub exclude_libs: &'a [String],
    pub exports_all: bool,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
}

#[derive(Clone, Copy)]
pub struct LibraryOptions<'a> {
    pub directories: &'a [std::path::PathBuf],
    pub link_static: bool,
}

#[derive(Clone, Copy)]
pub struct RunOptions<'a> {
    pub plugin: PluginOptions<'a>,
    pub symbols: SymbolOptions<'a>,
    pub libraries: LibraryOptions<'a>,
}

/// Drop only unreachable lazy IR archive members before the plugin handshake.
/// Regular lazy members stay available for references introduced by codegen.
fn select_archive_ir<'link>(
    storage: &'link LinkStorage,
    raw: Vec<RawInput<'link>>,
    undefined: &[String],
    wrap: &[String],
) -> Result<(Vec<RawInput<'link>>, Option<Vec<bool>>)> {
    if !raw
        .iter()
        .any(|unit| matches!(unit, RawInput::Lto(lto) if lto.lazy))
    {
        return Ok((raw, None));
    }
    let Some(live) = bald_resolve_extract::select_live_raw(storage, &raw, undefined, wrap)? else {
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
    resolution_file: Option<TemporaryFile>,
    gcc_wrapper: Option<GccLtoWrapper>,
}

/// Configure and load the selected linker plugin, including the GCC wrapper
/// environment that compiler drivers normally supply on our behalf.
fn load_plugin<'link>(
    raw: &[RawInput<'link>],
    config: PluginOptions<'_>,
) -> Result<PluginSetup<'link>> {
    let Some(plugin_path) = config.path.map(str::to_owned).or_else(default_plugin) else {
        bail!(
            "LTO input present but no linker plugin found (pass -plugin <liblto_plugin.so>, \
             or recompile without -flto / with -ffat-lto-objects)"
        );
    };
    let gcc = std::path::Path::new(&plugin_path)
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
        let explicit_wrapper =
            wrapper_option.map(|index| std::path::PathBuf::from(&options[index]));
        let real_wrapper = explicit_wrapper.or_else(|| {
            std::path::Path::new(&plugin_path)
                .parent()
                .map(|directory| directory.join("lto-wrapper"))
        });
        let Some(real_wrapper) = real_wrapper.filter(|path| path.is_file()) else {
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
            let path = std::env::temp_dir().join(format!("bald-lto-{}.res", std::process::id()));
            let file = TemporaryFile::create(&path).with_context(|| {
                format!(
                    "cannot create GCC LTO resolution control file {}",
                    path.display()
                )
            })?;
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
    let fd_policy = if gcc {
        InputFdPolicy::ReleaseAfterClaim
    } else {
        InputFdPolicy::RetainThroughFinish
    };
    let mut plugin = LtoPlugin::load(
        &plugin_path,
        &options,
        &config.output.display().to_string(),
        config.kind.plugin_type(),
        fd_policy,
    )?;
    if config.save_temps {
        plugin.preserve_temporaries_on_drop();
    }
    Ok(PluginSetup {
        plugin,
        gcc,
        resolution_file,
        gcc_wrapper,
    })
}

/// Parse code-generated objects and materialize non-relocatable pass-through
/// libraries into the final raw input stream.
fn integrate_generated<'link>(
    input_context: &InputContext<'link>,
    mut kept: Vec<RawInput<'link>>,
    objects: Vec<std::path::PathBuf>,
    libraries: Vec<String>,
    extra_paths: Vec<std::path::PathBuf>,
    output_kind: OutputKind,
    library_options: LibraryOptions<'_>,
) -> Result<Vec<RawInput<'link>>> {
    let storage = input_context.storage();
    let parse_generated = |path: &std::path::PathBuf| -> Result<RawInput<'link>> {
        let data = mmap_input(input_context, path)
            .with_context(|| format!("reading LTO-generated object {}", path.display()))?;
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
    kept.extend(generated);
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
                as_needed: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
            })
            .collect::<Vec<_>>();
        kept.extend(expand_inputs(
            input_context,
            &inputs,
            &library_dirs,
            library_options.link_static,
        )?);
    }
    Ok(kept)
}

struct ClaimedInputs<'link, 'names> {
    kept: Vec<RawInput<'link>>,
    claimed: Vec<(usize, Vec<PluginSym>)>,
    excluded_symbols: ExcludedLtoSymbols,
    claimed_bytes: usize,
    regular_definitions: FxHashSet<&'names [u8]>,
    dynamic_definitions: FxHashSet<&'names [u8]>,
    regular_references: FxHashSet<&'names [u8]>,
    temporary_directory: Option<TemporaryDirectory>,
}

fn build_resolutions(
    claimed: &[(usize, Vec<PluginSym>)],
    regular_definitions: &FxHashSet<&[u8]>,
    dynamic_definitions: &FxHashSet<&[u8]>,
    regular_references: &FxHashSet<&[u8]>,
    exports_all: bool,
    dynamic_list: Option<&bald_version_script::DynamicList>,
) -> Vec<(usize, Vec<c_int>)> {
    // First strong IR definition in command-line order, otherwise first weak.
    let mut prevailing: FxHashMap<&[u8], (usize, usize)> = Default::default();
    for (claim_index, (_, symbols)) in claimed.iter().enumerate() {
        for (symbol_index, symbol) in symbols.iter().enumerate() {
            if !matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON) {
                continue;
            }
            let strong = symbol.kind == LDPK_DEF;
            prevailing
                .entry(symbol.name.as_slice())
                .and_modify(|current| {
                    let current_is_weak = claimed[current.0].1[current.1].kind != LDPK_DEF;
                    if strong && current_is_weak {
                        *current = (claim_index, symbol_index);
                    }
                })
                .or_insert((claim_index, symbol_index));
        }
    }
    let context = LtoResolutionContext {
        prevailing: &prevailing,
        regular_definitions,
        dynamic_definitions,
        regular_references,
        exports_all,
        dynamic_list,
    };
    claimed
        .iter()
        .enumerate()
        .map(|(claim_index, (handle, symbols))| {
            let values = symbols
                .iter()
                .enumerate()
                .map(|(symbol_index, symbol)| {
                    resolve_one(symbol, claim_index, symbol_index, &context)
                })
                .collect();
            (*handle, values)
        })
        .collect()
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
                if let Some(tunables) = route_gcc_lto_tunables(
                    std::env::var_os("GLIBC_TUNABLES").as_deref(),
                    claimed_bytes,
                ) {
                    wrapper
                        .set_glibc_tunables(tunables)
                        .context("cannot configure GCC LTO child allocator")?;
                }
            }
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
    let temporary_directory_path =
        std::env::temp_dir().join(format!("bald-lto-in-{}", std::process::id()));
    let mut temporary_directory = None;
    let mut extract = |name: &str, data: &[u8], index: usize| -> Result<String> {
        if std::path::Path::new(name).is_file() {
            return Ok(name.to_string());
        }
        if temporary_directory.is_none() {
            temporary_directory = Some(
                TemporaryDirectory::create(&temporary_directory_path).with_context(|| {
                    format!(
                        "cannot create LTO temporary directory {}",
                        temporary_directory_path.display()
                    )
                })?,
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
    let mut excluded_symbols = ExcludedLtoSymbols::default();
    let mut claimed_bytes = 0usize;
    let mut kept = Vec::with_capacity(raw_count - lto_count);
    let mut regular_definitions: FxHashSet<&'names [u8]> = Default::default();
    let mut dynamic_definitions: FxHashSet<&'names [u8]> = Default::default();
    let mut regular_references: FxHashSet<&'names [u8]> = Default::default();
    regular_references.insert(symbol_options.entry.as_bytes());
    for undefined in symbol_options.undefined {
        regular_references.insert(undefined.as_bytes());
    }
    // These names are rewritten or consumed after plugin resolution; keep
    // their IR definitions externally visible even without an ordinary ref.
    for wrapped in symbol_options.wrap {
        regular_references.insert(wrapped.as_bytes());
        for name in [format!("__wrap_{wrapped}"), format!("__real_{wrapped}")] {
            regular_references.insert(storage.retain(name.into_bytes()).as_slice());
        }
    }
    for (_, target) in symbol_options.defsym_aliases {
        regular_references.insert(target.as_bytes());
    }
    let mut record_regular = |symbol: LazySym<'link>| match symbol {
        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => {
            regular_definitions.insert(name);
        }
        LazySym::StrongUndef(name) => {
            regular_references.insert(name);
        }
        LazySym::WeakUndef(_) => {}
    };
    for (index, unit) in raw.into_iter().enumerate() {
        match unit {
            RawInput::Lto(unit) => {
                let handle = if gcc {
                    let name = extract(unit.name, unit.data, index)?;
                    plugin.claim(&name, unit.data)?
                } else {
                    plugin.claim(unit.name, unit.data)?
                };
                if let Some(handle) = handle {
                    let symbols = plugin.take_symbols(handle);
                    if archive_member_is_excluded(unit.name, symbol_options.exclude_libs) {
                        for symbol in &symbols {
                            if matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON) {
                                excluded_symbols.insert(symbol.name.clone());
                            }
                        }
                    }
                    claimed_bytes = claimed_bytes.saturating_add(unit.data.len());
                    claimed.push((handle, symbols));
                } else {
                    if let Ok(symbols) = scan_lazy_symbols(storage, unit.name, unit.data) {
                        symbols.iter().copied().for_each(&mut record_regular);
                    }
                    kept.push(RawInput::Lto(unit));
                }
            }
            RawInput::Member(unit) => {
                if archive_live.is_none_or(|live| live[index]) {
                    unit.syms.iter().copied().for_each(&mut record_regular);
                }
                kept.push(RawInput::Member(unit));
            }
            RawInput::Object(object) => {
                object.for_each_lazy_symbol(&mut record_regular);
                kept.push(RawInput::Object(object));
            }
            RawInput::Dso(dso) => {
                dynamic_definitions.extend(dso.defs.keys().copied());
                kept.push(RawInput::Dso(dso));
            }
        }
    }
    Ok(ClaimedInputs {
        kept,
        claimed,
        excluded_symbols,
        claimed_bytes,
        regular_definitions,
        dynamic_definitions,
        regular_references,
        temporary_directory,
    })
}

pub struct RunOutput<'link> {
    pub raw_inputs: Vec<RawInput<'link>>,
    pub plugin: Option<LtoPlugin<'link>>,
    pub excluded_symbols: ExcludedLtoSymbols,
}

pub fn run<'link: 'options, 'options>(
    input_context: &InputContext<'link>,
    raw: Vec<RawInput<'link>>,
    options: RunOptions<'options>,
) -> Result<RunOutput<'link>> {
    // A linker plugin should see only archive IR members selected by ordinary
    // symbol reachability. Offering every member makes GCC deserialize and
    // optimize code that a conventional archive scan never extracts (and can
    // incorrectly retain constructors from otherwise-unused members). The
    // expansion pass already preserved each GCC LTO member's embedded IR
    // symbol summary, so run the same archive fixpoint used after code
    // generation and discard only unreachable lazy IR. Keep regular lazy
    // members: the generated machine-code objects still perform the
    // authoritative final extraction pass over them. Raw LLVM bitcode has no
    // such summary, and the selector returns None so this optional
    // optimization fails closed.
    let storage = input_context.storage();
    let (raw, archive_live) = select_archive_ir(
        storage,
        raw,
        options.symbols.undefined,
        options.symbols.wrap,
    )?;
    // Expansion already classified LTO candidates (bitcode / .gnu.lto_*
    // objects), so detecting IR is a variant check, not a byte scan.
    let lto_count = raw.iter().filter(|u| matches!(u, RawInput::Lto(_))).count();
    if lto_count == 0 {
        return Ok(RunOutput {
            raw_inputs: raw,
            plugin: None,
            excluded_symbols: ExcludedLtoSymbols::default(),
        });
    }
    let setup = load_plugin(&raw, options.plugin)?;
    // Declare the scoped resources before the plugin so error-path drop order
    // tears the plugin down while its child proxy and resolution file are
    // still available. Successful finish drops them explicitly below.
    let mut gcc_wrapper = setup.gcc_wrapper;
    let resolution_file = setup.resolution_file;
    let is_gcc_plugin = setup.gcc;
    let mut plugin = setup.plugin;

    let ClaimedInputs {
        kept,
        claimed,
        excluded_symbols,
        claimed_bytes,
        regular_definitions: regular_defs,
        dynamic_definitions: dynamic_defs,
        regular_references: regular_refs,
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
        return Ok(RunOutput {
            raw_inputs: kept,
            plugin: None,
            excluded_symbols: ExcludedLtoSymbols::default(),
        });
    }

    let resolutions = build_resolutions(
        &claimed,
        &regular_defs,
        &dynamic_defs,
        &regular_refs,
        options.symbols.exports_all,
        options.symbols.dynamic_list,
    );
    let GeneratedInputs {
        objects,
        libraries,
        library_paths,
    } = finish_plugin(
        &mut plugin,
        resolutions,
        options.plugin.kind.is_final_executable(),
        BackendShape {
            claimed_units: claimed.len(),
            claimed_bytes,
        },
        gcc_wrapper.as_mut(),
    )?;
    drop(gcc_wrapper);
    drop(resolution_file);
    let out = integrate_generated(
        input_context,
        kept,
        objects,
        libraries,
        library_paths,
        options.plugin.kind,
        options.libraries,
    )?;
    // The plugin has finished reading the IR, and every generated object has
    // now been mapped. Under -save-temps GCC can place a generated
    // `.debug.temp.o` beside an extracted archive member, so deleting this
    // directory immediately after finish() made that valid output disappear
    // before the mmap above.
    drop(temporary_directory);
    Ok(RunOutput {
        raw_inputs: out,
        plugin: Some(plugin),
        excluded_symbols,
    })
}

struct LtoResolutionContext<'a> {
    prevailing: &'a FxHashMap<&'a [u8], (usize, usize)>,
    regular_definitions: &'a FxHashSet<&'a [u8]>,
    dynamic_definitions: &'a FxHashSet<&'a [u8]>,
    regular_references: &'a FxHashSet<&'a [u8]>,
    exports_all: bool,
    dynamic_list: Option<&'a bald_version_script::DynamicList>,
}

fn resolve_one(s: &PluginSym, ci: usize, si: usize, context: &LtoResolutionContext<'_>) -> c_int {
    let LtoResolutionContext {
        prevailing,
        regular_definitions,
        dynamic_definitions,
        regular_references,
        exports_all,
        dynamic_list,
    } = context;
    let name = s.name.as_slice();
    let reg = regular_definitions.contains(name);
    match s.kind {
        LDPK_UNDEF | LDPK_WEAKUNDEF => {
            if reg {
                LDPR_RESOLVED_EXEC
            } else if prevailing.contains_key(name) {
                LDPR_RESOLVED_IR
            } else if dynamic_definitions.contains(name) {
                LDPR_RESOLVED_DYN
            } else {
                LDPR_UNDEF
            }
        }
        // A definition. A regular object always wins over IR.
        LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON => {
            if reg {
                LDPR_PREEMPTED_REG
            } else if prevailing.get(name) == Some(&(ci, si)) {
                // The prevailing IR copy. If a regular object references it, or
                // the link exports its symbols, it is a root the plugin must
                // keep visible. Otherwise it is referenced only by other IR:
                // mark it IR-only so the plugin owns it and may dead-strip it
                // when optimization makes it unreachable.
                // A definition that shadows one a linked shared library
                // exports becomes dynamic on its own — the executable's copy
                // has to be the one the library's references reach — so it is
                // a root even though nothing in this link names it. Left
                // IR-only, the plugin deletes it and the export disappears
                // with it, which is the same failure as an unclaimed
                // dynamic-list symbol one level up.
                if *exports_all
                    || regular_references.contains(name)
                    || dynamic_definitions.contains(name)
                    || dynamic_list.is_some_and(|list| list.matches(name, false))
                {
                    LDPR_PREVAILING_DEF
                } else {
                    LDPR_PREVAILING_DEF_IRONLY
                }
            } else {
                LDPR_PREEMPTED_IR
            }
        }
        _ => LDPR_UNDEF,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_resources_report_creation_errors_and_clean_up_on_drop() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "bald-link-lto-resource-test-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();

        assert!(TemporaryFile::create(&root.join("missing/control")).is_err());

        let file_path = root.join("control");
        {
            let _file = TemporaryFile::create(&file_path).unwrap();
            assert!(file_path.is_file());
        }
        assert!(!file_path.exists());

        let directory_path = root.join("objects");
        {
            let directory = TemporaryDirectory::create(&directory_path).unwrap();
            std::fs::write(directory.path().join("member.o"), b"object").unwrap();
        }
        assert!(!directory_path.exists());
        std::fs::remove_dir(root).unwrap();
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
    fn undefined_ir_symbol_reports_dynamic_resolution() {
        let symbol = PluginSym {
            name: b"from_dso".to_vec(),
            kind: LDPK_UNDEF,
            visibility: 0,
            size: 0,
            has_comdat: false,
        };
        let empty_map = FxHashMap::default();
        let empty_set = FxHashSet::default();
        let dynamic_defs = FxHashSet::from_iter([b"from_dso".as_slice()]);
        let context = LtoResolutionContext {
            prevailing: &empty_map,
            regular_definitions: &empty_set,
            dynamic_definitions: &dynamic_defs,
            regular_references: &empty_set,
            exports_all: false,
            dynamic_list: None,
        };
        assert_eq!(resolve_one(&symbol, 0, 0, &context), LDPR_RESOLVED_DYN);
    }

    #[test]
    fn routes_large_auto_lto_on_many_core_hosts() {
        let options = "'-O3' '-flto=auto' '-fno-fat-lto-objects'";
        assert_eq!(
            route_gcc_lto_options(options, 96, 34, 4_747_472).as_deref(),
            Some(
                "'-O3' '-flto=auto' '-fno-fat-lto-objects' \
                 '--param=lto-min-partition=2000'"
            )
        );
    }

    #[test]
    fn scales_auto_lto_grain_with_ir_shape() {
        let options = "'-O3' '-flto=auto'";
        for (units, bytes, minimum) in [
            (14, 22_253_392, 6_000),
            (81, 20_625_664, 4_000),
            (87, 2_411_216, 2_000),
            (156, 65_473_856, 2_000),
        ] {
            assert_eq!(
                route_gcc_lto_options(options, 96, units, bytes).as_deref(),
                Some(format!("{options} '--param=lto-min-partition={minimum}'").as_str()),
                "unexpected route for {units} units and {bytes} bytes"
            );
        }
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
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000' '-flto=48'")
        );
        assert_eq!(
            route_gcc_lto_options(options, 48, 168, 145_108_448).as_deref(),
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000'")
        );
        assert_eq!(
            route_gcc_lto_options(options, 96, 127, 145_108_448).as_deref(),
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000'")
        );
        assert_eq!(
            route_gcc_lto_options(options, 96, 168, (128 << 20) - 1).as_deref(),
            Some("'-O3' '-flto=auto' '--param=lto-min-partition=2000'")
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
                route_gcc_lto_options(options, 96, 34, 4_747_472),
                None,
                "unexpected route for {options}"
            );
        }
    }

    #[test]
    fn honors_the_effective_lto_mode() {
        assert_eq!(
            route_gcc_lto_options("'-flto=auto' '-flto=8'", 96, 34, 4_747_472),
            None
        );
        assert!(route_gcc_lto_options("'-flto=8' '-flto=auto'", 96, 34, 4_747_472).is_some());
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
