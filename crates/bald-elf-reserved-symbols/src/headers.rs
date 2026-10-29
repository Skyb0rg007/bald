//! The ELF-header anchor exists only where the output personality supplies it.
use anyhow::Result;
use bald_elf_abi::Phdr;
use bald_elf_types::{Arch, PT_LOAD};
use bald_layout_placement::{Segment, ehdr_size};
use bald_layout_types::Layout;
use bald_resolve_types::{Definition, Global, RANK_UNDEF, Resolution};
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
        Self {
            address: None,
            assigned: true,
            lld: false,
            noinhibit: false,
        }
    }
    pub fn new(
        lld: bool,
        script: Option<&Sections>,
        geometry: Geometry<'_>,
        assigned: bool,
        noinhibit: bool,
    ) -> Self {
        let Geometry {
            raw,
            base,
            arch,
            segments,
            declared,
        } = geometry;
        let bytes = ehdr_size(arch);
        let mapped = (!raw)
            .then(|| {
                if let Some(phdrs) = declared {
                    phdrs
                        .iter()
                        .find(|p| p.p_type == PT_LOAD && p.p_offset == 0 && p.p_filesz >= bytes)
                        .map(|p| p.p_vaddr)
                } else {
                    segments
                        .iter()
                        .find(|p| p.offset == 0 && p.filesz >= bytes)
                        .map(|p| p.vaddr)
                }
            })
            .flatten();
        let address = mapped.or_else(|| {
            lld.then(|| {
                if script.is_some_and(|s| s.insert().is_none()) {
                    0
                } else {
                    base
                }
            })
        });
        Self {
            address,
            assigned,
            lld,
            noinhibit,
        }
    }

    pub fn auto(self, name: &[u8]) -> bool {
        !self.assigned && name == b"__ehdr_start"
    }

    pub fn missing(self, global: &Global<'_>, live: bool, diagnose: bool) -> Result<bool> {
        if self.lld || self.address.is_some() || !self.auto(global.name) {
            return Ok(false);
        }
        if diagnose && global.strong_reference().is_some() && live {
            let message =
                "undefined symbol: __ehdr_start (ELF headers are not mapped by a PT_LOAD segment)";
            if !self.noinhibit {
                return Err(bald_error::implementation::message(message.to_owned()));
            }
            eprintln!("bald: {message}; writing output anyway (--noinhibit-exec)");
        }
        Ok(true)
    }
}

/// Missing GNU anchors must be weak-null before the relocation scan, too:
/// otherwise a shared weak reference would acquire a spurious RELATIVE record.
/// Only links actually naming the automatic anchor can take a second pass.
pub fn settle<'link>(
    resolution: &mut Resolution<'link>,
    lld: bool,
    raw: bool,
    script: Option<&Sections>,
    arch: Arch,
    mut compute: impl FnMut(&mut Resolution<'link>) -> Result<Layout<'link>>,
) -> Result<Layout<'link>> {
    let index = (!lld)
        .then(|| resolution.lookup_idx(b"__ehdr_start"))
        .flatten()
        .filter(|id| {
            let g = &resolution.globals[id.index()];
            g.rank == RANK_UNDEF
                && matches!(g.def, Definition::LinkerDefined | Definition::WeakUndef)
                && !script.is_some_and(|s| {
                    s.effective_assignments()
                        .any(|a| a.name.as_bytes() == b"__ehdr_start")
                })
                && !resolution
                    .linker_aliases
                    .iter()
                    .any(|(a, _)| *a == b"__ehdr_start")
        });
    let Some(index) = index else {
        return compute(resolution);
    };
    let visibility = resolution.globals[index.index()].visibility;
    for _ in 0..8 {
        let layout = compute(resolution)?;
        let policy = Policy::new(
            false,
            script,
            Geometry {
                raw,
                base: layout.image.base,
                arch,
                segments: &layout.image.segments,
                declared: layout.script.script_phdrs.as_deref(),
            },
            false,
            false,
        );
        let missing = policy.address.is_none();
        let global = &mut resolution.globals[index.index()];
        if missing == matches!(global.def, Definition::WeakUndef) {
            return Ok(layout);
        }
        global.def = if missing {
            Definition::WeakUndef
        } else {
            Definition::LinkerDefined
        };
        global.visibility = if missing { 2 } else { visibility };
    }
    Err(bald_error::implementation::literal(
        "__ehdr_start header mapping did not stabilize",
    ))
}
