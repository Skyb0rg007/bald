//! Reuse native LTO symbol analysis through compiler selection and fallback.
use super::*;

/// One native bitcode input for a link. Metadata is loaded on first use and
/// follows the input from archive discovery through native code generation.
pub struct NativeInput<'input> {
    bytes: &'input [u8],
    metadata: std::cell::OnceCell<InputMetadata>,
}

struct InputMetadata {
    thin: bool,
    module: ModuleMetadata,
}

impl<'input> NativeInput<'input> {
    pub fn new(bytes: &'input [u8]) -> Self {
        Self {
            bytes,
            metadata: std::cell::OnceCell::new(),
        }
    }

    fn analysis(&self, session: &Session) -> Result<&InputMetadata> {
        if self.metadata.get().is_none() {
            let module = Module::parse_metadata(&session.lib, self.bytes)?;
            // SAFETY: the module belongs to this live library.
            let thin = module.is_thin();
            let metadata = InputMetadata {
                thin,
                module: module.metadata(),
            };
            // Metadata access is single-threaded, just like the owning session.
            let _ = self.metadata.set(metadata);
        }
        Ok(self.metadata.get().unwrap())
    }

    pub fn metadata(&self, session: &Session) -> Result<&ModuleMetadata> {
        Ok(&self.analysis(session)?.module)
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

pub(super) struct ParsedModules<'session> {
    pub parsed: Vec<ParsedModule<'session>>,
    pub cross_references: Vec<Vec<u8>>,
    pub definitions: Option<mixed::Definitions>,
}

pub(super) enum ParsedModule<'session> {
    Thin,
    // Metadata-only modules own a separate context and cannot enter codegen.
    // None retains their classification without retaining incompatible IR.
    Full(Option<Module<'session>>),
}

impl<'session> ParsedModules<'session> {
    pub fn new(capacity: usize, native: bool) -> Self {
        Self {
            parsed: Vec::with_capacity(capacity),
            cross_references: Vec::new(),
            definitions: native.then(mixed::Definitions::default),
        }
    }

    fn push_metadata(&mut self, metadata: &InputMetadata) {
        for (name, attributes) in &metadata.module.symbols {
            if let Some(definitions) = &mut self.definitions {
                definitions.record_symbol(name, *attributes, !metadata.thin);
            }
            if metadata.thin
                && matches!(
                    attributes & LTO_SYMBOL_DEFINITION_MASK,
                    LTO_SYMBOL_DEFINITION_UNDEFINED | LTO_SYMBOL_DEFINITION_WEAKUNDEF
                )
            {
                self.cross_references.push(name.clone());
            }
        }
        self.parsed.push(if metadata.thin {
            ParsedModule::Thin
        } else {
            ParsedModule::Full(None)
        });
    }

    pub fn push(&mut self, session: &'session Session, data: &[u8]) -> Result<()> {
        let module = Module::parse(&session.lib, data)?;
        // SAFETY: the module belongs to this live library.
        let thin = module.is_thin();
        if thin {
            for index in 0..module.num_symbols() {
                if matches!(
                    module.symbol_attribute(index) & LTO_SYMBOL_DEFINITION_MASK,
                    LTO_SYMBOL_DEFINITION_UNDEFINED | LTO_SYMBOL_DEFINITION_WEAKUNDEF
                ) {
                    if let Some(name) = module.symbol_name(index) {
                        self.cross_references.push(name.to_vec());
                    }
                }
            }
            // ThinLTO borrows bitcode directly. Retain only symbol analysis so
            // its LLVM context does not accumulate across input modules.
            self.parsed.push(ParsedModule::Thin);
        } else {
            self.parsed.push(ParsedModule::Full(Some(module)));
        }
        Ok(())
    }
}

/// A single selected set of native bitcode inputs. Symbol analysis survives
/// worker discovery and is consumed by legacy compilation.
pub struct NativeLink<'session, 'input> {
    session: &'session Session,
    inputs: &'input [&'input NativeInput<'input>],
    modules: Vec<&'input [u8]>,
    options: CompileOptions<'input>,
    prepared: ParsedModules<'session>,
}

impl<'session, 'input> NativeLink<'session, 'input> {
    pub(super) fn new(
        session: &'session Session,
        inputs: &'input [&'input NativeInput<'input>],
        options: CompileOptions<'input>,
    ) -> Self {
        Self {
            session,
            inputs,
            modules: inputs.iter().map(|input| input.bytes).collect(),
            options,
            prepared: ParsedModules::new(inputs.len(), true),
        }
    }

    /// Record every discovery probe so installing a worker defeats null reuse.
    pub fn worker(
        &mut self,
        explicit: Option<&Path>,
        probe: impl FnMut(&Path) -> Result<()>,
    ) -> Result<Option<std::path::PathBuf>> {
        let mut comdat = false;
        if explicit.is_none() && self.options.backend.is_empty() {
            for input in &self.inputs[self.prepared.parsed.len()..] {
                self.prepared.push_metadata(input.analysis(self.session)?);
            }
            let definitions = self.prepared.definitions.as_ref().unwrap();
            comdat = definitions.comdat;
            if !definitions.shared && !comdat {
                return Ok(None);
            }
        }
        worker::Options {
            helper: explicit.map(Path::to_owned),
            ..Default::default()
        }
        .discover(
            self.session.lib.path(),
            &self.session.version()?,
            explicit.is_some() || !self.options.backend.is_empty() || comdat,
            probe,
        )
    }

    /// The helper preserves native COMDAT choices until object-format linking.
    pub fn compile_selected<'a>(
        &mut self,
        helper: &Path,
        native_definitions: &[String],
        pic: bool,
        select: &'a mut crate::Select<'a>,
    ) -> Result<Vec<Vec<u8>>> {
        self.session.compile_native(
            helper,
            &self.modules,
            native_definitions,
            self.options,
            pic,
            Some(select),
        )
    }
    pub fn compile_worker(
        &mut self,
        helper: &Path,
        native_definitions: &[String],
        pic: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.session.compile_native(
            helper,
            &self.modules,
            native_definitions,
            self.options,
            pic,
            None,
        )
    }

    /// Consume the analysis using Mach-O's PIC or COFF's default model.
    pub fn compile<'name>(
        mut self,
        preserve: impl IntoIterator<Item = &'name [u8]>,
        pic: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.session.configure(self.options)?;
        for input in &self.inputs[self.prepared.parsed.len()..] {
            if self.inputs.len() == 1 && input.metadata.get().is_none() {
                // A direct single input needs no resolution analysis. Keep
                // its existing one-parse path unless a loader needed metadata.
                self.prepared.push(self.session, input.bytes)?;
            } else {
                self.prepared.push_metadata(input.analysis(self.session)?);
            }
        }
        self.session.compile_parsed(
            &self.modules,
            preserve,
            if pic {
                LTO_CODEGEN_PIC_MODEL_DYNAMIC
            } else {
                3
            },
            self.options,
            false,
            self.prepared,
        )
    }
}
