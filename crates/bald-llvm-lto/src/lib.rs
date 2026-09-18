//! Shared LLVM LTO interfaces for Mach-O, PE/COFF and WebAssembly.
//!
//! This is a DIFFERENT interface from the one `bald-lto` speaks. That crate
//! implements the GNU linker-plugin API (`ld-plugin.h`), where the compiler's
//! plugin drives the linker through callbacks; it is what gold and BFD use and
//! it does not exist on macOS. Here the linker drives instead: hand every
//! bitcode module to a code generator, say which symbols must survive, and get
//! back native objects to link normally.
//!
//! ThinLTO inputs use LLVM's parallel, cached ThinLTO pipeline. By default, mixed inputs
//! compile through separate full/ThinLTO generators with native symbol resolution
//! across that boundary; incompatible module flags are never merged.
//! An optional version-matched C++ worker coordinates prevailing definitions
//! across those pipelines without isolating each module when definitions overlap.
//!
//! The library is loaded dynamically on Unix and Windows. The driver supplies
//! its path, using `-lto_library` for Mach-O or `--lto-library` for PE. Use the
//! compiler's matching library because LLVM bitcode compatibility is versioned.

use anyhow::{Context, Result};
pub use bald_llvm_lto_worker::discovery;
use std::ffi::{c_char, CStr, CString};
use std::path::Path;

/// LLVM bitcode, either bare or inside a Darwin wrapper.
///
/// `-flto` produces objects that are ONLY bitcode: nothing identifies them as
/// Mach-O, so a linker that dispatches on the first input's magic sends the
/// whole link to the wrong backend. bald did, and the symptom was "cannot find
/// -lSystem" — the ELF backend looking for a library that is not an ELF one.
pub fn is_bitcode(d: &[u8]) -> bool {
    d.starts_with(b"BC\xc0\xde") || d.starts_with(&0x0B17C0DEu32.to_le_bytes())
}

use bald_dynamic_library::library;
use bald_llvm_lto_core::*;
mod mixed;
mod native;
pub use bald_llvm_lto_worker::worker;
pub use bald_llvm_wasm_metadata::wasm_metadata;
pub use native::{NativeInput, NativeLink};
/// What a bitcode module defines and what it still needs.
///
/// An archive member is pulled in only when it defines something the link is
/// looking for, and a bitcode member has no Mach-O symbol table to read that
/// from — libLTO is the only thing that can say. The undefined half matters
/// as much: one bitcode member may need another, so selection has to run to a
/// fixpoint just as it does for ordinary members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleSymbolKind {
    Defined,
    Undefined,
}

/// One loaded libLTO instance and symbol table for a single link.
///
/// Module and code-generator handles borrow this session, so native objects
/// are always disposed before the dynamic library is closed. Reusing the
/// session also makes archive scanning pay for `dlopen`/`dlsym` only once.
pub struct Session {
    lib: Lib,
    helper: std::cell::RefCell<Option<worker::Compiler>>,
    compiler_options: std::cell::RefCell<Option<Vec<CString>>>,
}

impl Session {
    /// Prepare a native link whose worker selection and legacy compilation
    /// share module analysis. Parsing remains lazy until a path needs it.
    pub fn native_link<'session, 'input>(
        &'session self,
        inputs: &'input [&'input NativeInput<'input>],
        options: CompileOptions<'input>,
    ) -> NativeLink<'session, 'input> {
        NativeLink::new(self, inputs, options)
    }

    /// Return `None` only when the worker requests legacy compilation for an
    /// unsupported native IR feature. Compiler errors remain errors.
    fn compile_native(
        &self,
        helper: &Path,
        modules: &[&[u8]],
        native_definitions: &[String],
        options: CompileOptions<'_>,
        pic: bool,
    ) -> Result<Option<Vec<Vec<u8>>>> {
        self.configure(options)?;
        let compiler = self.helper(helper)?;
        let identifiers: Vec<_> = (0..modules.len())
            .map(|i| format!("bald-module-{i}"))
            .collect();
        let modules: Vec<_> = modules
            .iter()
            .zip(&identifiers)
            .map(|(bytes, identifier)| worker::Module {
                identifier,
                bytes,
                resolutions: worker::Resolutions::Named(Default::default()),
            })
            .collect();
        let mut optimize = 2;
        let backend: Vec<_> = options
            .backend
            .iter()
            .filter_map(|arg| {
                if let Some(level) = arg
                    .strip_prefix("-O")
                    .filter(|level| matches!(*level, "0" | "1" | "2" | "3"))
                {
                    optimize = level.parse().unwrap();
                    None
                } else {
                    Some(arg.clone())
                }
            })
            .collect();
        match worker::compile_native(
            &compiler,
            worker::Request {
                options: &worker::Options::default(),
                modules: &modules,
                skipped: &[],
                output: Path::new("bald-lto"),
                optimize,
                threads: options.threads,
                pic,
                cache: options.cache_dir,
                llvm_args: &backend,
            },
            native_definitions,
        ) {
            Ok(objects) => Ok(Some(objects)),
            Err(error) if error.is::<worker::UnsupportedNativeResolution>() => Ok(None),
            Err(error) => Err(error),
        }
    }
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            helper: Default::default(),
            compiler_options: std::cell::RefCell::new(None),
            lib: Lib::open(path)
                .with_context(|| format!("loading the LTO library {}", path.display()))?,
        })
    }

    fn compile_full<'session, 'name>(
        &'session self,
        data: &[&[u8]],
        modules: impl IntoIterator<Item = Module<'session>>,
        preserve: impl IntoIterator<Item = &'name [u8]>,
        model: u32,
        options: CompileOptions<'_>,
    ) -> Result<Vec<u8>> {
        if !options.backend.is_empty() {
            drop(modules);
            let helper = if let Some(compiler) = self.helper.borrow().as_ref() {
                compiler.path().to_owned()
            } else {
                worker::Options::default()
                    .helper(self.lib.path(), &self.version()?, true)?
                    .unwrap()
            };
            let compiler = self.helper(&helper)?;
            let opt = options
                .backend
                .iter()
                .filter_map(|a| a.strip_prefix("-O"))
                .filter_map(|n| n.parse::<u32>().ok())
                .next_back()
                .unwrap_or(2);
            return compiler.full(
                data,
                &preserve.into_iter().collect::<Vec<_>>(),
                model,
                opt,
                options
                    .backend
                    .iter()
                    .any(|a| a == "-disable-llvm-verifier"),
            );
        }
        compile_full(&self.lib, modules, preserve, model)
    }

    fn helper(&self, path: &Path) -> Result<std::cell::Ref<'_, worker::Compiler>> {
        if self
            .helper
            .borrow()
            .as_ref()
            .is_none_or(|h| h.path() != path)
        {
            *self.helper.borrow_mut() = Some(worker::Compiler::open(path, &self.version()?)?);
        }
        Ok(std::cell::Ref::map(self.helper.borrow(), |h| {
            h.as_ref().unwrap()
        }))
    }

    fn configure(&self, options: CompileOptions<'_>) -> Result<()> {
        let mut values = vec![CString::new(format!(
            "-threads={}",
            options.threads.max(1)
        ))?];
        for value in options.backend {
            values.push(CString::new(value.as_bytes())?);
        }
        let mut configured = self.compiler_options.borrow_mut();
        if let Some(previous) = configured.as_ref() {
            anyhow::ensure!(previous == &values, "LLVM options changed within a session");
            return Ok(());
        }
        let pointers: Vec<_> = values.iter().map(|value| value.as_ptr()).collect();
        let count = i32::try_from(pointers.len())?;
        *configured = Some(values);
        // SAFETY: LLVM parses the options here. Keep their storage for every
        // subsequent generator, including legacy libraries that borrow argv.
        unsafe { (self.lib.thin().debug)(pointers.as_ptr(), count) };
        Ok(())
    }

    /// Version of the loaded library, used to match a resolution worker.
    pub fn version(&self) -> Result<String> {
        type Version = unsafe extern "C" fn() -> *const c_char;
        let get = library::symbol!(self.lib.handle(), "lto_get_version", Version);
        // SAFETY: the loaded library owns the static terminated version string.
        let p = unsafe { get() };
        anyhow::ensure!(!p.is_null(), "libLTO returned a null version");
        Ok(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
    }

    /// Load LLVM and configure backend options before parsing any modules.
    /// LLVM's process-global option parser must be configured only once.
    pub fn open_with_options(path: &Path, options: &[String]) -> Result<Self> {
        let session = Self::open(path)?;
        if !options.is_empty() {
            type SetOptions = unsafe extern "C" fn(*const *const c_char, i32);
            let set_options =
                library::symbol!(session.lib.handle(), "lto_set_debug_options", SetOptions);
            let strings: Vec<_> = options
                .iter()
                .map(|s| CString::new(s.as_str()))
                .collect::<std::result::Result<_, _>>()?;
            let pointers: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
            let count = pointers
                .len()
                .try_into()
                .context("too many LLVM backend options")?;
            // SAFETY: the typed function belongs to the live library; all strings
            // and the pointer array remain alive throughout this synchronous call.
            unsafe { set_options(pointers.as_ptr(), count) };
        }
        Ok(session)
    }

    /// Compile bitcode modules into position-independent native objects.
    ///
    /// `preserve` names the symbols that must survive: anything a non-bitcode
    /// object refers to, the entry point, and — for a dylib — everything it
    /// exports. Without them libLTO is free to internalise a definition and
    /// drop it, and the link then fails on a symbol the bitcode plainly defined.
    pub fn compile<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        options: CompileOptions<'_>,
    ) -> Result<Vec<Vec<u8>>> {
        self.compile_model(
            modules,
            preserve,
            LTO_CODEGEN_PIC_MODEL_DYNAMIC,
            options,
            false,
        )
    }

    /// Compile a static WebAssembly link using LLVM's static relocation model.
    pub fn compile_wasm<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        options: CompileOptions<'_>,
    ) -> Result<Vec<Vec<u8>>> {
        self.compile_model(modules, preserve, 0, options, false)
    }

    /// Preserve link-time interposition through the C API, which lacks LLVM
    /// LTO's per-symbol canInline resolution. Backend optimization still runs;
    /// cross-function IR optimization must not remove calls before wrapping.
    pub fn compile_interposable<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        options: CompileOptions<'_>,
        pic: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.compile_model(
            modules,
            preserve,
            if pic {
                LTO_CODEGEN_PIC_MODEL_DYNAMIC
            } else {
                0
            },
            options,
            true,
        )
    }

    fn compile_model<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        model: u32,
        options: CompileOptions<'_>,
        codegen_only: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.configure(options)?;
        let mut prepared = native::ParsedModules::new(modules.len(), false);
        for data in modules {
            prepared.push(self, data)?;
        }
        self.compile_parsed(modules, preserve, model, options, codegen_only, prepared)
    }

    fn compile_parsed<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        model: u32,
        options: CompileOptions<'_>,
        codegen_only: bool,
        prepared: native::ParsedModules<'_>,
    ) -> Result<Vec<Vec<u8>>> {
        let native::ParsedModules {
            parsed,
            cross_references,
            definitions,
        } = prepared;
        let parsed: Vec<_> = parsed
            .into_iter()
            .zip(modules)
            .map(|(module, data)| {
                Ok(match module {
                    native::ParsedModule::Thin => None,
                    native::ParsedModule::Full(Some(module)) => Some(module),
                    native::ParsedModule::Full(None) => Some(Module::parse(&self.lib, data)?),
                })
            })
            .collect::<Result<_>>()?;
        if !parsed.is_empty() && parsed.iter().all(Option::is_none) {
            drop(definitions);
            return thin::compile(
                &self.lib,
                modules,
                preserve,
                &cross_references,
                model,
                options,
                codegen_only,
            );
        }
        if codegen_only {
            let mut codegen = Codegen::new(&self.lib)?;
            codegen.set_pic(model)?;
            for (module, data) in parsed.into_iter().zip(modules) {
                codegen.add_module(match module {
                    Some(module) => module,
                    None => Module::parse(&self.lib, data)?,
                })?;
            }
            for name in preserve {
                codegen.preserve(name);
            }
            return Ok(vec![codegen.compile(true)?]);
        }
        if parsed.iter().any(Option::is_none) {
            return mixed::compile(self, modules, parsed, preserve, model, options, definitions);
        }
        drop(definitions);
        Ok(vec![self.compile_full(
            modules,
            parsed.into_iter().flatten(),
            preserve,
            model,
            options,
        )?])
    }

    /// Copy the metadata needed for format-specific symbol resolution.
    pub fn metadata(&self, data: &[u8]) -> Result<ModuleMetadata> {
        Ok(Module::parse_metadata(&self.lib, data)?.metadata())
    }
}

pub use bald_llvm_lto_types::{CompileOptions, ModuleMetadata};
