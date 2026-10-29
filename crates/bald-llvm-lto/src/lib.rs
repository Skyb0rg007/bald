//! Shared LLVM LTO interfaces for Mach-O, PE/COFF and WebAssembly.
//!
//! This is a DIFFERENT interface from the one `bald-lto` speaks. That crate
//! implements the GNU linker-plugin API (`ld-plugin.h`), where the compiler's
//! plugin drives the linker through callbacks; it is what gold and BFD use and
//! it does not exist on macOS. Here the linker drives instead: hand every
//! bitcode module to a code generator, say which symbols must survive, and get
//! back native objects to link normally.
//!
//! Rust coordinates prevailing definitions and COMDAT probes for full and
//! ThinLTO; the matching C++ helper owns LLVM inputs and runs code generation.
//!
//! The library is loaded dynamically on Unix and Windows. The driver supplies
//! its path, using `-lto_library` for Mach-O or `--lto-library` for PE. Use the
//! compiler's matching library because LLVM bitcode compatibility is versioned.

pub mod native;

use anyhow::{Context, Result};
use bald_llvm_lto_adapter::adapter;
use bald_llvm_lto_bridge::{Compiler, Select};
use bald_llvm_lto_core::{
    Lib, Module, LTO_SYMBOL_DEFINITION_MASK, LTO_SYMBOL_DEFINITION_UNDEFINED,
    LTO_SYMBOL_DEFINITION_WEAKUNDEF,
};
use bald_llvm_lto_types::{CompileOptions, ModuleMetadata, NativeSymbols, Resolutions};
use native::{NativeInput, NativeLink};
use std::cell::{Ref, RefCell};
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
    helper: RefCell<Option<Compiler>>,
}

impl Session {
    /// Reject LTO before drivers probe or load an explicitly selected backend.
    pub fn require_support() -> Result<()> {
        bald_lto_built::require_lto()
    }

    /// Prepare the selected native bitcode inputs for resolution LTO.
    pub fn native_link<'session, 'input>(
        &'session self,
        inputs: &'input [&'input NativeInput<'input>],
        options: CompileOptions<'input>,
    ) -> NativeLink<'session, 'input> {
        NativeLink::new(self, inputs, options)
    }

    /// Compile through the shared helper; native COMDAT choices reach the
    /// existing object-format resolver without discarding contributions.
    fn compile_native<'a>(
        &self,
        helper: &Path,
        (modules, names, adapter_options): (&[&[u8]], &[Option<&str>], &adapter::Options),
        native_symbols: NativeSymbols<'_>,
        options: CompileOptions<'_>,
        pic: bool,
        select: Option<&'a mut Select<'a>>,
    ) -> Result<Vec<Vec<u8>>> {
        self.configure(options)?;
        let compiler = self.helper(helper)?;
        // Index files are written beside the inputs they are named after.
        // So are emitted assembly files.
        let indexes = adapter_options.index_only
            || adapter_options.emit_indexes
            || adapter_options.emit_imports
            || adapter_options.emit_asm
            || adapter_options.save_temps
            || options
                .tuning
                .is_some_and(|tuning| tuning.emit_asm || tuning.save_temps.is_some());
        let identifiers: Vec<_> = (0..modules.len())
            .map(|i| match names.get(i).copied().flatten() {
                Some(name) if indexes => name.to_owned(),
                _ => format!("bald-module-{i}"),
            })
            .collect();
        let modules: Vec<_> = modules
            .iter()
            .zip(&identifiers)
            .map(|(bytes, identifier)| bald_llvm_lto_types::Module {
                identifier,
                bytes,
                resolutions: Resolutions::Named(Default::default()),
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
        // A driver's tuning (PE's lld-link options) over the helper's controls.
        let tuning = options.tuning.cloned().unwrap_or_default();
        let settings = adapter::Options {
            codegen_level: tuning.codegen_level.or(adapter_options.codegen_level),
            profiles: tuning
                .profiles
                .clone()
                .or_else(|| adapter_options.profiles.clone()),
            partitions: tuning.partitions.or(adapter_options.partitions),
            cache_policy: tuning.cache_policy.or(adapter_options.cache_policy.clone()),
            emit_llvm: tuning.emit_llvm || adapter_options.emit_llvm,
            emit_asm: tuning.emit_asm || adapter_options.emit_asm,
            dwo_dir: tuning.dwo_dir.or(adapter_options.dwo_dir.clone()),
            save_temps: tuning.save_temps.is_some() || adapter_options.save_temps,
            save_macho_objects: tuning.save_macho_objects || adapter_options.save_macho_objects,
            save_temps_stages: tuning
                .save_temps
                .as_ref()
                .map(|temps| temps.stages.join(","))
                .or(adapter_options.save_temps_stages.clone()),
            ..adapter_options.clone()
        };
        adapter::compile_native(
            &compiler,
            adapter::Request {
                options: &settings,
                modules: &modules,
                skipped: &[],
                output: tuning
                    .save_temps
                    .as_ref()
                    .map_or(Path::new("bald-lto"), |temps| temps.output.as_path()),
                optimize,
                threads: options.threads,
                pic,
                cache: options.cache_dir,
                llvm_args: &backend,
            },
            native_symbols,
            select,
        )
    }
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_options(path, &[])
    }
    pub fn runtime(&self) -> &bald_llvm_lto_core::runtime::Runtime {
        self.lib.runtime()
    }

    fn helper(&self, path: &Path) -> Result<Ref<'_, Compiler>> {
        if self
            .helper
            .borrow()
            .as_ref()
            .is_none_or(|h| h.path() != path)
        {
            *self.helper.borrow_mut() = Some(Compiler::open(path, self.runtime())?);
        }
        Ok(Ref::map(self.helper.borrow(), |h| h.as_ref().unwrap()))
    }

    fn configure(&self, options: CompileOptions<'_>) -> Result<()> {
        self.lib.configure(options.backend)
    }
    pub fn runtime_libcalls(&self) -> Result<Option<Vec<Vec<u8>>>> {
        self.lib.runtime_libcalls()
    }
    pub fn version(&self) -> Result<String> {
        Ok(self.runtime().version().to_owned())
    }

    /// Sessions sharing an LLVM runtime must agree on process-global backend
    /// options. Per-link optimization levels and scheduling remain independent.
    pub fn open_with_options(path: &Path, options: &[String]) -> Result<Self> {
        let lib = Lib::open(path)
            .with_context(|| format!("loading the LTO library {}", path.display()))?;
        lib.configure(options)?;
        Ok(Self {
            lib,
            helper: Default::default(),
        })
    }

    pub fn has_objc(&self, data: &[u8]) -> Result<bool> {
        match self.lib.has_objc_category(data)? {
            Some(category) => Ok(category),
            None => bald_llvm_irsymtab::bitstream::has_objc_category(data),
        }
    }
    pub fn has_objc_category(&self, data: &[u8]) -> Result<Option<bool>> {
        self.lib.has_objc_category(data)
    }

    /// Copy the metadata needed for format-specific symbol resolution.
    pub fn metadata(&self, data: &[u8]) -> Result<ModuleMetadata> {
        Ok(Module::parse_metadata(&self.lib, data)?.metadata())
    }
}
