//! Native bitcode metadata and resolution LTO.
use super::{
    adapter, CompileOptions, Module, ModuleMetadata, ModuleSymbolKind, NativeSymbols, Path, Result,
    Select, Session, LTO_SYMBOL_DEFINITION_MASK, LTO_SYMBOL_DEFINITION_UNDEFINED,
    LTO_SYMBOL_DEFINITION_WEAKUNDEF,
};

/// One native bitcode input for a link. Metadata is loaded on first use and
/// follows the input from archive discovery through native code generation.
pub struct NativeInput<'input> {
    bytes: &'input [u8],
    metadata: std::cell::OnceCell<ModuleMetadata>,
}

impl<'input> NativeInput<'input> {
    pub fn new(bytes: &'input [u8]) -> Self {
        Self {
            bytes,
            metadata: std::cell::OnceCell::new(),
        }
    }

    pub fn bytes(&self) -> &'input [u8] {
        self.bytes
    }

    pub fn metadata(&self, session: &Session) -> Result<&ModuleMetadata> {
        if self.metadata.get().is_none() {
            let metadata = Module::parse_metadata(&session.lib, self.bytes)?.metadata();
            // Metadata access is single-threaded, just like the owning session.
            let _ = self.metadata.set(metadata);
        }
        Ok(self.metadata.get().unwrap())
    }

    pub fn visit_symbols(
        &self,
        session: &Session,
        mut visit: impl FnMut(ModuleSymbolKind, &[u8]),
    ) -> Result<()> {
        for (name, attributes) in &self.metadata(session)?.symbols {
            let kind = match attributes & LTO_SYMBOL_DEFINITION_MASK {
                LTO_SYMBOL_DEFINITION_UNDEFINED | LTO_SYMBOL_DEFINITION_WEAKUNDEF => {
                    ModuleSymbolKind::Undefined
                }
                _ => ModuleSymbolKind::Defined,
            };
            visit(kind, name);
        }
        Ok(())
    }
}

/// A single selected set of native bitcode inputs.
pub struct NativeLink<'session, 'input> {
    session: &'session Session,
    modules: Vec<&'input [u8]>,
    options: CompileOptions<'input>,
}

impl<'session, 'input> NativeLink<'session, 'input> {
    pub(super) fn new(
        session: &'session Session,
        inputs: &'input [&'input NativeInput<'input>],
        options: CompileOptions<'input>,
    ) -> Self {
        Self {
            session,
            modules: inputs.iter().map(|input| input.bytes).collect(),
            options,
        }
    }

    /// Record every discovery probe so installing an adapter defeats null reuse.
    /// With `build_missing` (libLTO was found, not named), a missing helper
    /// is built with libLTO's own LLVM when its development files allow.
    /// `verbose` reports each discovered helper skipped.
    pub fn adapter(
        &mut self,
        explicit: Option<&Path>,
        build_missing: bool,
        verbose: bool,
        probe: impl FnMut(&Path) -> Result<()>,
    ) -> Result<std::path::PathBuf> {
        adapter::Options {
            helper: explicit.map(Path::to_owned),
            build_missing,
            verbose,
            ..Default::default()
        }
        .discover(self.session.lib.path(), self.session.runtime(), probe)
    }

    /// Whether discovery found no helper for this libLTO, as opposed to a
    /// broken one.
    pub fn no_matching_adapter(error: &anyhow::Error) -> bool {
        error.is::<adapter::NoMatchingHelper>()
    }

    /// The helper preserves native COMDAT choices until object-format linking.
    pub fn compile_selected<'a>(
        &mut self,
        helper: &Path,
        native_symbols: NativeSymbols<'_>,
        pic: bool,
        select: &'a mut Select<'a>,
    ) -> Result<Vec<Vec<u8>>> {
        self.session.compile_native(
            helper,
            &self.modules,
            native_symbols,
            self.options,
            pic,
            Some(select),
        )
    }
    /// Compile through libLTO's own code generators, keeping `preserve` and
    /// internalizing the rest, as Apple's linker does. For a libLTO no
    /// resolution helper can match, such as Xcode's.
    pub fn compile_liblto(&mut self, preserve: &[&[u8]]) -> Result<Vec<Vec<u8>>> {
        self.session.configure(self.options)?;
        bald_llvm_lto_capi::compile(&self.session.lib, &self.modules, preserve, self.options)
    }
    pub fn compile_adapter(
        &mut self,
        helper: &Path,
        native_symbols: NativeSymbols<'_>,
        pic: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.session.compile_native(
            helper,
            &self.modules,
            native_symbols,
            self.options,
            pic,
            None,
        )
    }
}
