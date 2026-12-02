//! Keep ordinary plugin calls local and LLVM code generation in one remote session.
#[cfg(unix)]
use crate::remote::Remote;
use anyhow::Result;
use bald_lto::{GeneratedInputs, LtoPlugin};
use bald_lto_abi::PluginSym;
use std::{ffi::c_int, rc::Rc, sync::MutexGuard};

enum Kind<'a> {
    Local(Box<LtoPlugin<'a>>),
    #[cfg(unix)]
    Isolated(Box<Remote>),
}
/// A loaded plugin and the path it was loaded from.
pub struct Host<'a> {
    kind: Kind<'a>,
    path: String,
    completes_on_exit: bool,
}
impl<'a> Host<'a> {
    pub fn local(path: &str, plugin: LtoPlugin<'a>, completes_on_exit: bool) -> Self {
        Self { kind: Kind::Local(Box::new(plugin)), path: path.to_owned(), completes_on_exit }
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn isolated(
        path: &str,
        options: &[String],
        output: &str,
        kind: c_int,
        wrap: &[String],
        session: Rc<MutexGuard<'static, ()>>,
    ) -> Result<Self> {
        #[cfg(unix)]
        {
            let remote = Remote::load(path, options, output, kind, wrap, session)?;
            Ok(Self { kind: Kind::Isolated(Box::new(remote)), path: path.to_owned(), completes_on_exit: false })
        }
        #[cfg(not(unix))]
        {
            let _ = (path, options, output, kind, wrap, session);
            anyhow::bail!("isolated GNU LTO plugins require Unix")
        }
    }
    pub fn is_isolated(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(&self.kind, Kind::Isolated(_))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
    pub fn claim_many(&mut self, inputs: &[(&str, &'a [u8])]) -> Result<Vec<Option<usize>>> {
        match &mut self.kind {
            Kind::Local(plugin) => inputs.iter().map(|(name, data)| plugin.claim(name, data)).collect(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.claim_many(inputs),
        }
    }
    pub fn claim(&mut self, name: &str, data: &'a [u8]) -> Result<Option<usize>> {
        self.claim_with_used(name, data, true)
    }
    pub fn claim_with_used(&mut self, name: &str, data: &'a [u8], known_used: bool) -> Result<Option<usize>> {
        match &mut self.kind {
            Kind::Local(plugin) => plugin.claim_with_used(name, data, known_used),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.claim(name, data),
        }
    }
    pub fn take_symbols(&mut self, handle: usize) -> Vec<PluginSym> {
        match &mut self.kind {
            Kind::Local(plugin) => plugin.take_symbols(handle),
            #[cfg(unix)]
            Kind::Isolated(plugin) => std::mem::take(&mut plugin.symbols[handle]),
        }
    }
    pub fn comdat_keys(&self, handle: usize) -> &[(usize, Vec<u8>)] {
        match &self.kind {
            Kind::Local(plugin) => plugin.comdat_keys(handle),
            #[cfg(unix)]
            Kind::Isolated(plugin) => &plugin.keys[handle],
        }
    }
    pub fn needs_section_policy(&self) -> bool {
        match &self.kind {
            Kind::Local(plugin) => plugin.needs_section_policy(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.section_policy,
        }
    }
    pub fn set_section_roots(&mut self, roots: &[String]) -> Result<()> {
        match &mut self.kind {
            Kind::Local(plugin) => {
                plugin.set_section_roots(roots);
                Ok(())
            }
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.set_section_roots(roots),
        }
    }
    pub fn finish(&mut self, resolutions: Vec<(usize, Vec<c_int>)>) -> Result<GeneratedInputs> {
        let _completion = self.completes_on_exit.then(bald_lto_assembly::register_completion).transpose()?;
        match &mut self.kind {
            Kind::Local(plugin) => plugin.finish(resolutions),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.finish(resolutions),
        }
    }
    pub fn preserve_temporaries_on_drop(&mut self) {
        match &mut self.kind {
            Kind::Local(plugin) => plugin.preserve_temporaries_on_drop(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.preserve = true,
        }
    }
    pub fn cleanup(&mut self) -> Result<()> {
        match &mut self.kind {
            Kind::Local(plugin) => plugin.cleanup(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.close(true),
        }
    }
}
