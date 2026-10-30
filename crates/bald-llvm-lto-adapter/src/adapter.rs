//! Version-matched LLVM shared helper for controls absent from libLTO.
//! The caller supplies selected modules and per-symbol resolutions.
use anyhow::{ensure, Context, Result};
use bald_llvm_lto_bridge::{Compiler, Select};
use bald_llvm_lto_core::runtime::Runtime;
use bald_llvm_lto_types::{Module, NativeSymbols};
use bald_lto_request::{self as request_data, Module as ModulePayload};
use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

/// An installed backend selects its reader and compiler together. Paths are
/// relative to the manifest so moving a toolchain does not change selection.
pub struct Backend {
    pub library: PathBuf,
    pub helper: PathBuf,
    helper_sha256: String,
    llvm_major: u32,
    pub manifest: PathBuf,
}
impl Backend {
    pub fn discover(explicit: Option<&Path>, explicit_override: bool) -> Result<Option<Self>> {
        let manifest = if let Some(directory) = explicit {
            directory.join("backend.json")
        } else if explicit_override {
            return Ok(None);
        } else {
            let executable = std::env::current_exe()?;
            let directory = executable.parent().context("missing linker directory")?;
            let manifest = directory.join("../lib/bald/wasm-lto/backend.json");
            if !manifest.try_exists()? {
                return Ok(None);
            }
            manifest
        };
        Self::read(&manifest)
            .with_context(|| format!("loading WebAssembly LTO backend {}", manifest.display()))
            .map(Some)
    }

    fn read(manifest: &Path) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_slice(&std::fs::read(manifest)?)?;
        let major = value["llvm_major"]
            .as_u64()
            .context("missing LLVM major version")?;
        let resolve = |key: &str| -> Result<PathBuf> {
            let path = Path::new(
                value[key]
                    .as_str()
                    .with_context(|| format!("missing {key}"))?,
            );
            ensure!(
                !path.as_os_str().is_empty()
                    && path
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "backend {key} must be a relative path within the installation"
            );
            let path = manifest.parent().unwrap().join(path);
            ensure!(
                path.is_file(),
                "backend {key} not found: {}",
                path.display()
            );
            Ok(path)
        };
        let digest = value["helper_sha256"]
            .as_str()
            .context("missing or invalid adapter SHA256")?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid adapter SHA256"
        );
        let helper_sha256 = digest.to_ascii_lowercase();
        Ok(Self {
            library: resolve("library")?,
            helper: resolve("helper")?,
            llvm_major: major.try_into()?,
            manifest: manifest.to_owned(),
            helper_sha256,
        })
    }

    pub fn validate(&self, runtime: &Runtime) -> Result<()> {
        let library_version = runtime.version();
        ensure!(
            llvm_major(library_version) == Some(self.llvm_major),
            "backend {} expects LLVM {}, but libLTO reports {library_version}",
            self.manifest.display(),
            self.llvm_major
        );
        // Verify consistency with the packaged helper, not its origin.
        let bytes = std::fs::read(&self.helper)?;
        let actual: String = bald_sha256::sha256(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        ensure!(
            actual == self.helper_sha256,
            "backend adapter SHA256 mismatch: {}",
            self.helper.display()
        );
        Compiler::open(&self.helper, runtime)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Whole IR groups rejected by the format resolver before optimization.
    pub discarded_comdats: Vec<(usize, Vec<u8>)>,
    /// Native resolution may keep the first of duplicate strong definitions.
    pub force_multiple: bool,
    /// Keep the module relocation model for a Wasm partial link.
    pub preserve_relocation_model: bool,
    pub helper: Option<PathBuf>,
    /// When no helper matches libLTO, build one with the selected LLVM's
    /// development files (see `build`), including for an explicit library.
    pub build_missing: bool,
    /// Report each discovered helper that is skipped, and why.
    pub verbose: bool,
    /// Only for a one-shot process: let exit reclaim a completed compiler graph.
    pub process_lifetime: bool,
    pub codegen_level: Option<u8>,
    pub partitions: Option<usize>,
    pub save_temps: bool,
    pub save_macho_objects: bool,
    pub save_temps_stages: Option<String>,
    pub cache_policy: Option<String>,
    pub emit_indexes: bool,
    pub emit_imports: bool,
    pub index_only: bool,
    pub profiles: Option<Box<bald_llvm_lto_types::Profiles>>,
    pub native_object: Option<PathBuf>,
    pub linked_objects: Option<PathBuf>,
    pub prefix_replace: Option<String>,
    pub suffix_replace: Option<String>,
    pub debug_pass_manager: bool,
    /// lld's `--lto-emit-llvm`: each task's optimized bitcode, not code.
    pub emit_llvm: bool,
    /// lld's `--lto-emit-asm`: each task's assembly, which the compiled
    /// output holds after its module's name and a NUL (see `split_named`).
    pub emit_asm: bool,
    pub dwo_dir: Option<PathBuf>,
}
impl Options {
    /// Explicit paths are strict. Automatic discovery keeps searching past an
    /// adapter that does not load with this libLTO, so multiple LLVM
    /// installations (and builds of one release) can coexist.
    pub fn helper(&self, library: &Path, runtime: &Runtime) -> Result<PathBuf> {
        self.discover(library, runtime, |_| Ok(()))
    }

    pub fn discover(
        &self,
        library: &Path,
        runtime: &Runtime,
        mut probe: impl FnMut(&Path) -> Result<()>,
    ) -> Result<PathBuf> {
        let version = runtime.version();
        if let Some(path) = self
            .helper
            .clone()
            .or_else(|| std::env::var_os("BALD_LTO_ADAPTER").map(Into::into))
        {
            probe(&path)?;
            Compiler::open(&path, runtime)?;
            return Ok(path);
        }
        // Source-built static SDKs can embed the helper in libLTO itself.
        probe(library)?;
        if Compiler::open(library, runtime).is_ok() {
            return Ok(library.to_owned());
        }
        let major = llvm_major(version).context("cannot determine libLTO version")?;
        let (prefix, suffix) = if cfg!(windows) {
            ("", ".dll")
        } else if cfg!(target_os = "macos") {
            ("lib", ".dylib")
        } else {
            ("lib", ".so")
        };
        let names = [
            format!("{prefix}bald-lto-{major}{suffix}"),
            format!("{prefix}bald-lto{suffix}"),
        ];
        let mut dirs = Vec::new();
        if let Some(dir) = library.parent() {
            dirs.push(dir.to_path_buf());
            dirs.push(dir.join("../bin"));
        }
        if let Some(dir) = std::env::current_exe()?.parent() {
            dirs.push(dir.to_path_buf());
            dirs.push(dir.join("../lib/bald/wasm-lto"));
        }
        dirs.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        let mut checked = std::collections::HashSet::new();
        // A discovered helper that does not load with this libLTO (built for
        // another LLVM, or for another build of the same release, so that
        // libLLVM lacks a symbol it needs) does not match it: skip it, as
        // its name was only a guess, and say why if nothing else serves.
        let mut skipped = Vec::new();
        let mut skip = |path: &Path, error: anyhow::Error| {
            if self.verbose {
                eprintln!("bald: skipping LTO helper {}: {error:#}", path.display());
            }
            skipped.push(format!("{}: {error:#}", path.display()));
        };
        for dir in dirs {
            for name in &names {
                let path = dir.join(name);
                if !checked.insert(path.clone()) {
                    continue;
                }
                probe(&path)?;
                if !path.is_file() {
                    continue;
                }
                match Compiler::open(&path, runtime) {
                    Ok(_) => return Ok(path),
                    Err(error) => skip(&path, error),
                }
            }
        }
        let manifest = bald_lto_built::bundle::manifest()?;
        probe(&manifest)?;
        match bald_lto_built::bundle::find(&manifest, version, runtime.image()) {
            Ok(Some(path)) => {
                probe(&path)?;
                match Compiler::open(&path, runtime) {
                    Ok(_) => return Ok(path),
                    Err(error) => skip(&path, error),
                }
            }
            Ok(None) => {}
            Err(error) => skip(&manifest, error),
        }
        match bald_lto_built::builtin::helper(version) {
            Ok(Some(path)) => {
                probe(&path)?;
                match Compiler::open(&path, runtime) {
                    Ok(_) => return Ok(path),
                    Err(error) => skip(&path, error),
                }
            }
            Ok(None) => {}
            Err(error) => skip(Path::new("<embedded LTO helper>"), error),
        }
        let mut message = helper_message(version, library, &skipped);
        if self.build_missing {
            match crate::build::helper(library, runtime)? {
                Ok(path) => {
                    probe(&path)?;
                    return Ok(path);
                }
                Err(why) => message.push_str(&format!("; bald cannot build one itself: {why}")),
            }
        }
        Err(NoMatchingHelper(message).into())
    }
}
/// What to run to give `library` a helper: build one with its LLVM's
/// llvm-config into this linker's directory, which discovery searches.
fn helper_message(version: &str, library: &Path, skipped: &[String]) -> String {
    let library = library
        .canonicalize()
        .unwrap_or_else(|_| library.to_owned());
    let directory = library.parent().unwrap_or(Path::new("."));
    let config = directory
        .parent()
        .unwrap_or(directory)
        .join(format!("bin/llvm-config{}", std::env::consts::EXE_SUFFIX));
    let sdk = if config.is_file() {
        String::new()
    } else {
        " (it needs that LLVM's development files and llvm-config: on Debian and Ubuntu, \
         llvm-<major>-dev)"
            .to_owned()
    };
    let install = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.to_owned()))
        .unwrap_or_else(|| directory.to_owned());
    let embedded = if bald_lto_built::builtin::embedded() {
        ""
    } else {
        "; this bald embeds no LLVM LTO helper"
    };
    format!(
        "LTO requires a shared helper matching libLTO {} ({version}); build one with \
         `bald-lto-build --llvm-config {} --install-dir {}`{sdk} (install that tool with \
         `{INSTALL_BUILD_TOOL}`), or pass --lto-adapter=PATH{embedded}{}",
        library.display(),
        config.display(),
        install.display(),
        if skipped.is_empty() {
            String::new()
        } else {
            format!("; skipped: {}", skipped.join(", "))
        }
    )
}

/// The command that installs `bald-lto-build` (`--path crates/bald-lto-build`
/// in a checkout).
pub const INSTALL_BUILD_TOOL: &str =
    "cargo install --locked --git https://github.com/kevinheavey/bald bald-lto-build";

/// No helper, or only discovered helpers that do not load with this libLTO:
/// a driver with another way to compile may use it.
#[derive(Debug)]
pub struct NoMatchingHelper(String);

impl std::fmt::Display for NoMatchingHelper {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for NoMatchingHelper {}

pub(crate) fn llvm_major(text: &str) -> Option<u32> {
    text.split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())?
        .parse()
        .ok()
}

pub struct Request<'a> {
    pub options: &'a Options,
    pub modules: &'a [Module<'a>],
    pub skipped: &'a [String],
    pub output: &'a Path,
    pub optimize: u8,
    pub threads: usize,
    pub pic: bool,
    pub cache: Option<&'a Path>,
    pub llvm_args: &'a [String],
}

pub fn compile(compiler: &Compiler, request: Request<'_>) -> Result<Vec<Vec<u8>>> {
    compile_request(compiler, request, None, None)
}

/// Native drivers supply required external symbols and runtime binding rules.
/// The Rust bridge resolves IR duplicates and orchestrates native COMDAT probes.
pub fn compile_native<'a>(
    compiler: &Compiler,
    request: Request<'_>,
    native_symbols: NativeSymbols<'_>,
    select: Option<&'a mut Select<'a>>,
) -> Result<Vec<Vec<u8>>> {
    compile_request(compiler, request, Some(native_symbols), select)
}

fn compile_request<'a>(
    compiler: &Compiler,
    request: Request<'_>,
    native: Option<NativeSymbols<'_>>,
    select: Option<&'a mut Select<'a>>,
) -> Result<Vec<Vec<u8>>> {
    // The cache holds objects, which these modes do not produce.
    let emits = request.options.emit_llvm || request.options.emit_asm || request.options.index_only;
    if request.options.index_only {
        if let Some(root) = request.cache {
            std::fs::create_dir_all(root)
                .with_context(|| format!("creating ThinLTO cache {}", root.display()))?;
        }
    }
    // Saved-stage hooks must run even when a cached native object exists.
    let cache = (request
        .cache
        .filter(|_| !emits && !request.options.save_temps))
    .map(|root| crate::cache::namespace(root, compiler.cache_fingerprints()?, &request))
    .transpose()?;
    let request = Request {
        cache: cache.as_deref(),
        ..request
    };
    let opts = request.options;
    let mut modules = vec![];
    for module in request.modules {
        let mut identifier = Cow::Borrowed(module.identifier);
        if let Some(replacement) = opts.suffix_replace.as_ref().filter(|_| opts.index_only) {
            let (old, new) = replacement
                .split_once(';')
                .context("invalid ThinLTO suffix replacement")?;
            if let Some(prefix) = identifier.strip_suffix(old) {
                identifier = Cow::Owned(format!("{prefix}{new}"));
            }
        }
        // Retain borrowed resolutions until the compact message is encoded.
        modules.push(ModulePayload {
            identifier,
            symbols: &module.resolutions,
        });
    }
    let prefixes: Vec<_> = opts
        .prefix_replace
        .as_deref()
        .unwrap_or("")
        .split(';')
        .collect();
    let mut flags = 0;
    for (enabled, bit) in [
        (opts.process_lifetime, request_data::PROCESS_LIFETIME),
        (request.pic, request_data::PIC),
        (
            opts.preserve_relocation_model,
            request_data::PRESERVE_RELOCATION_MODEL,
        ),
        (
            request
                .llvm_args
                .iter()
                .any(|a| a == "-disable-llvm-verifier"),
            request_data::DISABLE_VERIFY,
        ),
        (opts.debug_pass_manager, request_data::DEBUG_PASS_MANAGER),
        (opts.index_only, request_data::INDEX_ONLY),
        (
            opts.emit_indexes || opts.index_only,
            request_data::EMIT_INDEXES,
        ),
        (opts.emit_imports, request_data::EMIT_IMPORTS),
        (opts.emit_llvm, request_data::EMIT_LLVM),
        (opts.emit_asm, request_data::EMIT_ASM),
        (opts.force_multiple, request_data::FORCE_MULTIPLE),
        (opts.save_macho_objects, request_data::SAVE_MACHO_OBJECTS),
        (
            opts.profiles
                .as_ref()
                .is_some_and(|profile| profile.generate_cs),
            request_data::CS_PROFILE_GENERATE,
        ),
    ] {
        if enabled {
            flags |= bit;
        }
    }
    fn optional_path(path: Option<&Path>) -> Result<&str> {
        path.map(request_data::path)
            .transpose()
            .map(|p| p.unwrap_or(""))
    }
    let config = request_data::Config {
        discarded_comdats: &opts.discarded_comdats,
        flags: flags
            | if native.is_some_and(|s| s.linker_redefined) {
                request_data::LINKER_REDEFINED
            } else {
                0
            },
        opt: u32::from(request.optimize),
        cgo: u32::from(opts.codegen_level.unwrap_or(2)),
        threads: bald_execution::limit(request.threads).try_into()?,
        partitions: bald_execution::limit(opts.partitions.unwrap_or(1)).try_into()?,
        strings: [
            optional_path(opts.save_temps.then_some(request.output))?,
            optional_path(opts.linked_objects.as_deref())?,
            optional_path(request.cache)?,
            opts.cache_policy.as_deref().unwrap_or(""),
            prefixes[0],
            prefixes.get(1).copied().unwrap_or(""),
            prefixes.get(2).copied().unwrap_or(""),
            opts.suffix_replace.as_deref().unwrap_or(""),
            optional_path(opts.dwo_dir.as_deref())?,
            opts.save_temps_stages.as_deref().unwrap_or(""),
            optional_path(opts.profiles.as_ref().and_then(|p| p.sample.as_deref()))?,
            optional_path(opts.profiles.as_ref().and_then(|p| p.cs_profile.as_deref()))?,
            optional_path(opts.native_object.as_deref())?,
        ],
        skipped: request.skipped,
        native: native.map(|s| s.definitions),
        visible: native.map_or(&[], |s| s.visible),
        interposable: native.map_or(&[], |s| s.interposable),
    };
    let payload = request_data::encode(&config, &modules)?;
    let objects = compiler.run_selected(&payload, request.modules, select)?;
    ensure!(
        opts.index_only || !objects.is_empty(),
        "LLVM helper produced no objects"
    );
    Ok(objects)
}

/// An emitted assembly output (see `Options::emit_asm`): its module's name,
/// `ld-temp.o` for the regular LTO module, and the assembly.
pub fn split_named(output: &[u8]) -> (&[u8], &[u8]) {
    match output.iter().position(|&byte| byte == 0) {
        Some(at) => (&output[..at], &output[at + 1..]),
        None => (&[], output),
    }
}

#[cfg(test)]
mod tests {
    use super::{helper_message, INSTALL_BUILD_TOOL};
    use std::path::Path;

    #[test]
    fn missing_helper_names_the_installed_build_tool_and_linker_directory() {
        let root = tempfile::tempdir().unwrap();
        let library = root.path().join("lib/libLTO.so");
        std::fs::create_dir_all(library.parent().unwrap()).unwrap();
        std::fs::write(&library, b"").unwrap();
        let message = helper_message("LLVM version 18.1.3", &library, &[]);
        let config = library
            .canonicalize()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("bin/llvm-config");
        let exe = std::env::current_exe().unwrap();
        let install = exe.parent().unwrap_or(Path::new("."));
        let command = format!(
            "`bald-lto-build --llvm-config {} --install-dir {}`",
            config.display(),
            install.display()
        );
        assert!(message.contains(&command), "{message}");
        assert!(message.contains(INSTALL_BUILD_TOOL), "{message}");
        assert!(message.contains("llvm-<major>-dev"), "{message}");
        assert!(!message.contains("cargo run"), "{message}");
        assert_eq!(
            message.contains("embeds no LLVM LTO helper"),
            !bald_lto_built::builtin::embedded(),
            "{message}"
        );
    }
}
