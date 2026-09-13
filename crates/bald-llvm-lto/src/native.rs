//! Reuse native LTO symbol analysis through compiler selection and fallback.
use super::*;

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

    pub fn push(&mut self, session: &'session Session, data: &[u8]) -> Result<()> {
        let metadata_only = self.definitions.is_some();
        let module = if metadata_only {
            Module::parse_metadata(&session.lib, data)?
        } else {
            Module::parse(&session.lib, data)?
        };
        // SAFETY: the module belongs to this live library.
        let thin = unsafe { (session.lib.thin.is_thin)(module.raw) };
        if let Some(definitions) = &mut self.definitions {
            definitions.record(&module, !thin);
        }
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
            self.parsed
                .push(ParsedModule::Full((!metadata_only).then_some(module)));
        }
        Ok(())
    }
}

/// A single selected set of native bitcode inputs. Symbol analysis survives
/// worker discovery and is consumed by legacy compilation.
pub struct NativeLink<'session, 'input> {
    session: &'session Session,
    modules: &'input [&'input [u8]],
    options: CompileOptions<'input>,
    prepared: ParsedModules<'session>,
}

impl<'session, 'input> NativeLink<'session, 'input> {
    pub(super) fn new(
        session: &'session Session,
        modules: &'input [&'input [u8]],
        options: CompileOptions<'input>,
    ) -> Self {
        Self {
            session,
            modules,
            options,
            prepared: ParsedModules::new(modules.len(), modules.len() > 1),
        }
    }

    /// Record every discovery probe so installing a worker defeats null reuse.
    pub fn worker(
        &mut self,
        explicit: Option<&Path>,
        probe: impl FnMut(&Path) -> Result<()>,
    ) -> Result<Option<std::path::PathBuf>> {
        if explicit.is_none() {
            if self.modules.len() < 2 {
                return Ok(None);
            }
            while !self.prepared.definitions.as_ref().unwrap().shared {
                let Some(data) = self.modules.get(self.prepared.parsed.len()) else {
                    return Ok(None);
                };
                self.prepared.push(self.session, data)?;
            }
        }
        worker::Options {
            executable: explicit.map(Path::to_owned),
            ..Default::default()
        }
        .discover(
            &self.session.lib.path,
            &self.session.version()?,
            explicit.is_some(),
            true,
            probe,
        )
    }

    /// The worker owns code generation. Keep the lightweight symbol analysis
    /// available in case it requests legacy compilation for unsupported IR.
    pub fn compile_worker(
        &mut self,
        executable: &Path,
        native_definitions: &[String],
        pic: bool,
    ) -> Result<Option<Vec<Vec<u8>>>> {
        self.session.compile_native(
            executable,
            self.modules,
            native_definitions,
            self.options,
            pic,
        )
    }

    /// Consume the analysis using Mach-O's PIC or COFF's default model.
    pub fn compile<'name>(
        mut self,
        preserve: impl IntoIterator<Item = &'name [u8]>,
        pic: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.session.configure(self.options)?;
        for data in &self.modules[self.prepared.parsed.len()..] {
            self.prepared.push(self.session, data)?;
        }
        self.session.compile_parsed(
            self.modules,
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
