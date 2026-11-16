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
pub struct Host<'a>(Kind<'a>, String);
impl<'a> Host<'a> {
    pub fn local(path: &str, plugin: LtoPlugin<'a>) -> Self {
        Self(Kind::Local(Box::new(plugin)), path.to_owned())
    }
    pub fn path(&self) -> &str {
        &self.1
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
            Ok(Self(Kind::Isolated(Box::new(remote)), path.to_owned()))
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
            matches!(&self.0, Kind::Isolated(_))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
    pub fn claim_many(&mut self, inputs: &[(&str, &'a [u8])]) -> Result<Vec<Option<usize>>> {
        match &mut self.0 {
            Kind::Local(plugin) => inputs.iter().map(|(name, data)| plugin.claim(name, data)).collect(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.claim_many(inputs),
        }
    }
    pub fn claim(&mut self, name: &str, data: &'a [u8]) -> Result<Option<usize>> {
        self.claim_with_used(name, data, true)
    }
    pub fn claim_with_used(&mut self, name: &str, data: &'a [u8], known_used: bool) -> Result<Option<usize>> {
        match &mut self.0 {
            Kind::Local(plugin) => plugin.claim_with_used(name, data, known_used),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.claim(name, data),
        }
    }
    pub fn take_symbols(&mut self, handle: usize) -> Vec<PluginSym> {
        match &mut self.0 {
            Kind::Local(plugin) => plugin.take_symbols(handle),
            #[cfg(unix)]
            Kind::Isolated(plugin) => std::mem::take(&mut plugin.symbols[handle]),
        }
    }
    pub fn comdat_keys(&self, handle: usize) -> &[(usize, Vec<u8>)] {
        match &self.0 {
            Kind::Local(plugin) => plugin.comdat_keys(handle),
            #[cfg(unix)]
            Kind::Isolated(plugin) => &plugin.keys[handle],
        }
    }
    pub fn needs_section_policy(&self) -> bool {
        match &self.0 {
            Kind::Local(plugin) => plugin.needs_section_policy(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.section_policy,
        }
    }
    pub fn set_section_roots(&mut self, roots: &[String]) -> Result<()> {
        match &mut self.0 {
            Kind::Local(plugin) => {
                plugin.set_section_roots(roots);
                Ok(())
            }
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.set_section_roots(roots),
        }
    }
    pub fn finish(&mut self, resolutions: Vec<(usize, Vec<c_int>)>) -> Result<GeneratedInputs> {
        match &mut self.0 {
            Kind::Local(plugin) => plugin.finish(resolutions),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.finish(resolutions),
        }
    }
    pub fn preserve_temporaries_on_drop(&mut self) {
        match &mut self.0 {
            Kind::Local(plugin) => plugin.preserve_temporaries_on_drop(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.preserve = true,
        }
    }
    pub fn cleanup(&mut self) -> Result<()> {
        match &mut self.0 {
            Kind::Local(plugin) => plugin.cleanup(),
            #[cfg(unix)]
            Kind::Isolated(plugin) => plugin.close(true),
        }
    }
}
