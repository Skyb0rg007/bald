//! The ELF-header anchor exists only where the output personality supplies it.
use anyhow::Result;
use bald_elf_abi::Phdr;
use bald_elf_types::{Arch, PT_LOAD};
use bald_layout_placement::{Segment, ehdr_size};
use bald_resolve_types::Global;
use bald_script_sections::Sections;

pub struct Geometry<'a> {
    pub raw: bool,
    pub base: u64,
    pub arch: Arch,
    pub segments: &'a [Segment],
    pub declared: Option<&'a [Phdr]>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub address: Option<u64>,
    assigned: bool,
    lld: bool,
    noinhibit: bool,
}

impl Policy {
    pub fn inactive() -> Self {
        Self { address: None, assigned: true, lld: false, noinhibit: false }
    }
    pub fn new(lld: bool, script: Option<&Sections>, geometry: Geometry<'_>, assigned: bool, noinhibit: bool) -> Self {
        let Geometry { raw, base, arch, segments, declared } = geometry;
        let bytes = ehdr_size(arch);
        let mapped = (!raw)
            .then(|| {
                if let Some(phdrs) = declared {
                    phdrs
                        .iter()
                        .find(|p| p.p_type == PT_LOAD && p.p_offset == 0 && p.p_filesz >= bytes)
                        .map(|p| p.p_vaddr)
                } else {
                    segments.iter().find(|p| p.offset == 0 && p.filesz >= bytes).map(|p| p.vaddr)
                }
            })
            .flatten();
        let address =
            mapped.or_else(|| lld.then(|| if script.is_some_and(|s| s.insert().is_none()) { 0 } else { base }));
        Self { address, assigned, lld, noinhibit }
    }

    pub fn auto(self, name: &[u8]) -> bool {
        !self.assigned && name == b"__ehdr_start"
    }

    pub fn missing(self, global: &Global<'_>, live: bool, diagnose: bool) -> Result<bool> {
        if self.lld || self.address.is_some() || !self.auto(global.name()) {
            return Ok(false);
        }
        if diagnose && global.strong_reference().is_some() && live {
            let message = "undefined symbol: __ehdr_start (ELF headers are not mapped by a PT_LOAD segment)";
            if !self.noinhibit {
                return Err(bald_error::implementation::message(message.to_owned()));
            }
            eprintln!("bald: {message}; writing output anyway (--noinhibit-exec)");
        }
        Ok(true)
    }
}
