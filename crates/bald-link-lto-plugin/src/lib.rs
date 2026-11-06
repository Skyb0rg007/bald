//! Plugin selection, compiler child setup and lifetime management for ELF LTO.
#![cfg_attr(windows, allow(dead_code))]
pub mod fat;
pub mod generated;
pub mod runtime;
pub mod saved;
use anyhow::{Result, bail};
use bald_error::implementation::{io_context as io_lit, io_context_message as io_msg};
use bald_gcc_lto_discovery::{default_llvm_plugin, default_lto_wrapper, default_plugin};
use bald_gcc_lto_route::{GccLtoWrapper, route_gcc_lto_options, route_gcc_lto_tunables, route_gcc_relocatable_options};
use bald_input_load::InputContext;
use bald_input_scan::is_slim_lto;
use bald_input_types::RawInput;
use bald_lto::{GeneratedInputs, InputFdPolicy, LtoPlugin};
use bald_lto_abi::{LDPO_DYN, LDPO_EXEC, LDPO_PIE, LDPO_REL, OnloadFailed};
use bald_lto_index::host::Host;
use std::ffi::c_int;
use std::path::{Path, PathBuf};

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

    pub fn is_relocatable(self) -> bool {
        matches!(self, Self::Relocatable)
    }

    pub fn is_final_executable(self) -> bool {
        matches!(self, Self::Executable | Self::Pie)
    }
}

#[derive(Clone, Copy)]
pub struct PluginOptions<'a> {
    pub path: Option<&'a str>,
    pub previous: &'a [(String, Vec<String>)],
    pub arguments: &'a [String],
    pub output: &'a Path,
    pub kind: OutputKind,
    pub save_temps: bool,
    pub lld: bool,
}

pub struct PluginSetup<'link> {
    pub plugin: Host<'link>,
    pub index: Option<bald_lto_index::Plan<'link>>,
    pub gcc: bool,
    pub resolution_file: Option<tempfile::NamedTempFile>,
    pub gcc_wrapper: Option<GccLtoWrapper>,
}

/// Assembly-only links stop before the native linker even when no IR survived
/// archive selection. This path never registers a compiler exit callback.
pub fn finish_empty_assembly(arguments: &[String]) -> Result<()> {
    if arguments.iter().any(|option| option == "bald-lld-emit-asm") {
        anyhow::ensure!(
            !bald_execution::embedded(),
            "LTO assembly output requires LinkOptions::with_isolated_linker for embedded linking"
        );
        std::process::exit(0);
    }
    Ok(())
}

/// Whether this input/configuration requests a plugin rather than native fallback.
pub fn requested(input_context: &InputContext<'_>, raw: &[RawInput<'_>], config: PluginOptions<'_>) -> bool {
    let storage = input_context.storage();
    let preserve_gcc = !config.lld && config.kind.is_relocatable() && config.previous.is_empty();
    config.path.is_some()
        || raw.iter().any(|unit| {
            matches!(unit, RawInput::Lto(unit)
                if (!preserve_gcc || bald_input_scan::is_bitcode(unit.data))
                    && is_slim_lto(storage, unit.name, unit.data))
        })
}

/// Configure and load the selected linker plugin, including the GCC wrapper
/// environment that compiler drivers normally supply on our behalf. `None`
/// when no plugin was named and every IR input also has machine code, or
/// the plugin found for it declined to load.
pub fn load_plugin<'link>(
    input_context: &InputContext<'link>,
    raw: &[RawInput<'link>],
    config: PluginOptions<'_>,
    wrap: &[String],
    session: std::rc::Rc<std::sync::MutexGuard<'static, ()>>,
) -> Result<Option<PluginSetup<'link>>> {
    // GNU -r without an explicit plugin preserves GCC IR, including slim
    // objects. Final links and LLVM bitcode still need their default plugin.
    if !requested(input_context, raw, config) {
        return Ok(None);
    }
    anyhow::ensure!(
        bald_lto::ENABLED,
        "this Bald was built without LTO support; reinstall with the default `lto` feature"
    );
    if bald_execution::embedded() {
        return Err(bald_error::unsupported(
            "GNU LTO plugins require LinkOptions::with_isolated_linker for embedded linking",
        ));
    }
    let llvm = raw.iter().any(|unit| matches!(unit, RawInput::Lto(unit) if bald_input_scan::is_bitcode(unit.data)));
    let default = || {
        if llvm {
            let bitcode = raw.iter().filter_map(|unit| match unit {
                RawInput::Lto(unit) => Some(unit.data),
                RawInput::Object(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
            });
            let minimum = config.arguments.iter().any(|option| option.starts_with("bald-unified-lto=")).then_some(20);
            default_llvm_plugin(bitcode, input_context.verbose(), minimum)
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
    LtoPlugin::prepare_runtime()?;
    let gcc = Path::new(&plugin_path)
        .file_name()
        .and_then(|file| file.to_str())
        .is_some_and(|file| file.contains("lto_plugin"));
    let mut options = config.arguments.to_vec();
    let mut resolution_file = None;
    let mut gcc_wrapper = None;
    if gcc {
        let wrapper_option = options.iter().position(|option| option.ends_with("lto-wrapper"));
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
        let wrapper = GccLtoWrapper::create(&real_wrapper).map_err(|error| {
            io_msg(error, format!("cannot create child environment proxy for {}", real_wrapper.display()))
        })?;
        let proxy = bald_input_file_name::of_path(wrapper.plugin_path()).into_owned();
        if let Some(index) = wrapper_option {
            options[index] = proxy;
        } else {
            options.insert(0, proxy);
        }
        gcc_wrapper = Some(wrapper);
        let have_resolution = options.iter().any(|option| option.starts_with("-fresolution="));
        if !have_resolution {
            let file = tempfile::Builder::new()
                .prefix("bald-lto-")
                .suffix(".res")
                .tempfile()
                .map_err(|error| io_lit(error, "cannot create GCC LTO resolution control file"))?;
            options.push(format!("-fresolution={}", bald_input_file_name::of_path(file.path())));
            resolution_file = Some(file);
        }
        if config.kind.is_relocatable() && !options.iter().any(|option| option == "-linker-output-known") {
            options.push("-linker-output-known".to_owned());
        }
    }
    if config.save_temps && !gcc {
        options.push("save-temps".to_owned()); // As ld.lld: LLVM's stages beside the output.
    }
    if config.lld && !gcc {
        options.extend(["-function-sections".to_owned(), "-data-sections".to_owned()]);
    }
    if config.lld
        && !gcc
        && bald_lto_index::skipped::enabled(&options)
        && bald_lto_index::skipped::empty_object_suffix(&options)
    {
        // The host rewrites archive member names. With an empty OLD, LLVMgold
        // would also append NEW after their closing parenthesis; rewrite plain
        // objects in the host too and suppress that second pass.
        for mapping in options.iter().filter_map(|option| option.strip_prefix("thinlto-object-suffix-replace=")) {
            anyhow::ensure!(mapping.split(';').count() == 2, "invalid ThinLTO object suffix replacement");
        }
        options.retain(|option| !option.starts_with("thinlto-object-suffix-replace="));
    }
    if config.lld
        && !gcc
        && options.iter().any(|option| option == "emit-llvm")
        && raw.iter().any(|input| {
            matches!(input, RawInput::Lto(unit)
            if bald_llvm_irsymtab::bitstream::is_thin(unit.data).is_ok_and(|thin| thin))
        })
    {
        options.push("bald-lld-emit-llvm".to_owned());
    }
    let output = direct_assembly_output(&mut options, raw, config.output, config.save_temps);
    let mut index = if !gcc {
        bald_lto_index::Plan::take(&plugin_path, &mut options, config.output, config.kind.plugin_type(), wrap)
    } else {
        options.retain(|s| !s.starts_with("bald-thinlto-"));
        None
    };
    let assembly_output = index.as_mut().map(|plan| plan.prepare_assembly()).transpose()?.flatten();
    let output = assembly_output.as_deref().unwrap_or(output.as_ref());
    let fd_policy = if gcc { InputFdPolicy::ReleaseAfterClaim } else { InputFdPolicy::RetainThroughFinish };
    let loaded = if index.as_ref().is_some_and(|plan| plan.compilation) {
        Host::isolated(&plugin_path, &options, &output.display().to_string(), config.kind.plugin_type(), wrap, session)
    } else {
        LtoPlugin::load(
            &plugin_path,
            &options,
            &output.display().to_string(),
            config.kind.plugin_type(),
            fd_policy,
            wrap,
            Some(session),
        )
        .map(Host::local)
    };
    let mut plugin = match loaded {
        Ok(plugin) => plugin,
        // A plugin nobody named may decline the link, as GCC's does under
        // -fno-use-linker-plugin; GNU ld then links what machine code there is.
        Err(error) if config.path.is_none() && error.is::<OnloadFailed>() => return Ok(None),
        Err(error) => return Err(error),
    };
    if config.save_temps {
        plugin.preserve_temporaries_on_drop();
    }
    Ok(Some(PluginSetup { plugin, index, gcc, resolution_file, gcc_wrapper }))
}

/// A regular single-task assembly link can retain LLVMgold's direct exit path.
/// Other tasks need a host that can publish each module's distinct name.
fn direct_assembly_output<'a>(
    options: &mut Vec<String>,
    raw: &[RawInput<'_>],
    output: &'a Path,
    save_temps: bool,
) -> std::borrow::Cow<'a, Path> {
    if options.iter().any(|option| option == "bald-lld-emit-asm")
        && !save_temps
        && !options.iter().any(|option| {
            option.starts_with("thinlto-index-only")
                || option == "bald-thinlto-emit-index-files"
                || option.strip_prefix("lto-partitions=").is_some_and(|count| count != "1")
        })
        && raw.iter().all(|input| match input {
            RawInput::Lto(unit) => bald_llvm_irsymtab::bitstream::is_thin(unit.data).is_ok_and(|thin| !thin),
            RawInput::Object(_) | RawInput::Member(_) | RawInput::Dso(_) => true,
        })
    {
        options.retain(|option| option != "bald-lld-emit-asm" && !option.starts_with("obj-path="));
        options.push("emit-asm".to_owned());
        let mut assembly = output.as_os_str().to_owned();
        assembly.push(".lto.s");
        return std::borrow::Cow::Owned(assembly.into());
    }
    std::borrow::Cow::Borrowed(output)
}

pub struct BackendShape {
    pub claimed_units: usize,
    pub claimed_bytes: usize,
    pub has_regular: bool,
}

pub fn finish_plugin(
    plugin: &mut Host<'_>,
    resolutions: Vec<(usize, Vec<c_int>)>,
    output_kind: OutputKind,
    shape: BackendShape,
    gcc_wrapper: Option<&mut GccLtoWrapper>,
) -> Result<GeneratedInputs> {
    let BackendShape { claimed_units, claimed_bytes, has_regular } = shape;
    let final_executable = output_kind.is_final_executable();
    let mut options_routed = false;
    if let Some(wrapper) = gcc_wrapper {
        if output_kind.is_relocatable()
            && let Some(current) = wrapper.collect_gcc_options()
            && let Some(routed) = route_gcc_relocatable_options(current, has_regular)
        {
            wrapper
                .set_collect_gcc_options(routed)
                .map_err(|error| io_lit(error, "cannot configure GCC relocatable LTO wrapper"))?;
        }
        if final_executable && let Some(options) = wrapper.collect_gcc_options() {
            let cpus = std::thread::available_parallelism().map_or(1, usize::from);
            if let Some(routed) = route_gcc_lto_options(options, cpus, claimed_units, claimed_bytes) {
                options_routed = true;
                wrapper
                    .set_collect_gcc_options(routed)
                    .map_err(|error| io_lit(error, "cannot configure GCC LTO child options"))?;
            }
        }
        if final_executable
            && let Some(tunables) = route_gcc_lto_tunables(std::env::var_os("GLIBC_TUNABLES").as_deref(), claimed_bytes)
        {
            wrapper
                .set_glibc_tunables(tunables)
                .map_err(|error| io_lit(error, "cannot configure GCC LTO child allocator"))?;
        }
        wrapper
            .configure_ltrans_route(options_routed, final_executable, claimed_units, claimed_bytes)
            .map_err(|error| io_lit(error, "cannot configure GCC LTRANS child routing"))?;
    }
    plugin.finish(resolutions)
}

/// Plugin handles retained until every generated input has been consumed.
pub struct Plugins<'link>(pub Vec<Host<'link>>);

impl Plugins<'_> {
    pub fn cleanup(&mut self) -> Result<()> {
        for plugin in &mut self.0 {
            plugin.cleanup()?;
        }
        Ok(())
    }
}

pub fn load_plugins<'link>(
    input_context: &InputContext<'link>,
    raw: &[RawInput<'link>],
    config: PluginOptions<'_>,
    wrap: &[String],
) -> Result<Vec<PluginSetup<'link>>> {
    if !config.previous.is_empty() {
        let mut seen = std::collections::HashSet::new();
        for path in config.previous.iter().map(|(path, _)| path.as_str()).chain(config.path) {
            let path = PathBuf::from(path);
            let path = path.canonicalize().unwrap_or(path);
            anyhow::ensure!(seen.insert(path.clone()), "LTO plugin {} is already loaded", path.display());
        }
    }
    let session = bald_dynamic_library::library::plugin_session();
    let mut plugins = Vec::new();
    for (path, arguments) in config.previous {
        if let Some(plugin) = load_plugin(
            input_context,
            raw,
            PluginOptions { path: Some(path), arguments, previous: &[], ..config },
            wrap,
            session.clone(),
        )? {
            plugins.push(plugin);
        }
    }
    if let Some(plugin) = load_plugin(input_context, raw, config, wrap, session)? {
        plugins.push(plugin);
    }
    Ok(plugins)
}

/// Backend files must never acquire a directory inside the member parentheses.
/// Original names remain on the units for provenance and archive exclusions.
pub fn module_name(
    name: &str,
    archive_name_len: u32,
    offset: Option<std::num::NonZeroU64>,
    lld: bool,
) -> std::borrow::Cow<'_, str> {
    let prefix = archive_name_len as usize;
    if prefix == 0 {
        return std::borrow::Cow::Borrowed(name);
    }
    let Some(member) =
        name.get(prefix..).and_then(|tail| tail.strip_prefix('(')).and_then(|tail| tail.strip_suffix(')'))
    else {
        return std::borrow::Cow::Borrowed(name);
    };
    if lld && let Some(offset) = offset {
        return std::borrow::Cow::Owned(bald_input_archive::lto::format(
            &name[..prefix],
            member,
            offset.get(),
            bald_input_archive::lto::Port::Elf,
        ));
    }
    let basename = member.rsplit(['/', '\\']).next().unwrap_or(member);
    if basename == member {
        return std::borrow::Cow::Borrowed(name);
    }
    std::borrow::Cow::Owned(format!("{}({basename})", &name[..prefix]))
}

pub fn next_claim_name<'link>(
    unit: &bald_input_types::LtoUnit<'link>,
    names: &mut rustc_hash::FxHashMap<std::borrow::Cow<'link, str>, usize>,
    lld: bool,
    index_options: Option<(&[String], bool)>,
) -> String {
    let mut base = module_name(unit.name, unit.archive_name_len, unit.archive_offset, lld);
    if let Some((options, plain)) = index_options
        && (plain || unit.archive_name_len != 0)
        && let Some(replaced) = bald_lto_index::skipped::replace_object_suffix(&base, options)
    {
        base = std::borrow::Cow::Owned(replaced);
    }
    let seen = names.entry(base.clone()).or_default();
    *seen += 1;
    if *seen == 1 { base.into_owned() } else { format!("{base}#{seen}") }
}
