//! Typed pre-placement offsets used by LLD partial script assignments.
use bald_elf_types::{SHF_ALLOC, SHF_TLS};
use bald_layout_merge_types::OutputSection;
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;
use rustc_hash::FxHashMap;

type Values = FxHashMap<Vec<u8>, u64>;

fn output(section: &SectionRef, sections: &[OutputSection]) -> Option<usize> {
    match section {
        SectionRef::Output(index) => Some(*index as usize),
        SectionRef::Name(name) => sections.iter().position(|section| {
            section.script_name_primary && section.name.as_ref() == name.as_bytes()
        }),
        SectionRef::Undefined => None,
    }
}

pub fn unplaced(section: &SectionRef, sections: &[OutputSection], placed: &[bool]) -> bool {
    output(section, sections).and_then(|index| placed.get(index)) == Some(&false)
}

/// Before placement, dot belongs to the future output but its value is an offset.
#[inline]
pub fn capture(
    section: SymbolSection,
    sections: &[OutputSection],
    placed: &[bool],
    partial_lld: bool,
) -> SymbolSection {
    if partial_lld
        && let SymbolSection::BodyDot(owner) = &section
        && unplaced(owner, sections, placed)
    {
        return SymbolSection::DotIn(owner.clone());
    }
    section
}

/// Script-map lookup preserves raw pre-placement offsets through later aliases.
pub struct Lookup<'a> {
    pub current: &'a Values,
    pub previous: Option<&'a Values>,
    pub assignment: Option<&'a [u8]>,
}
impl Lookup<'_> {
    #[inline]
    pub fn value(&self, name: &[u8], object: impl FnOnce() -> Option<u64>) -> Option<u64> {
        self.current
            .get(name)
            .copied()
            .or_else(|| {
                (self.assignment != Some(name))
                    .then(|| self.previous?.get(name).copied())
                    .flatten()
            })
            .or_else(object)
            .or_else(|| self.previous?.get(name).copied())
    }
}

#[derive(Default)]
pub struct DotSections {
    /// LLD retains this output even when a nonalloc/TLS command restores dot.
    pub lld_current: Option<usize>,
    pub previous: Option<usize>,
    pub prefer_next: bool,
    pub found_end: bool,
    pub pending: Vec<Vec<u8>>,
}
pub fn dot_in(section: usize) -> SymbolSection {
    SymbolSection::DotIn(SectionRef::Output(section as u32))
}
impl DotSections {
    /// Complete assignments waiting for the last processed section's dot owner.
    pub fn finish_pending(&mut self, symbols: &mut rustc_hash::FxHashMap<Vec<u8>, SymbolSection>) {
        if let Some(previous) = self.previous {
            let owner = dot_in(previous);
            for name in std::mem::take(&mut self.pending) {
                symbols.insert(name, owner.clone());
            }
        }
    }

    /// Bind pending dot assignments when an ordinary allocated output arrives.
    pub fn note(
        &mut self,
        section: usize,
        output: &OutputSection,
        stripped: bool,
        symbols: &mut FxHashMap<Vec<u8>, SymbolSection>,
    ) {
        if output.flags & SHF_ALLOC == 0 || output.flags & SHF_TLS != 0 || stripped {
            return;
        }
        let owner = dot_in(section);
        for name in std::mem::take(&mut self.pending) {
            symbols.insert(name, owner.clone());
        }
        self.previous = Some(section);
        self.prefer_next = false;
    }
    pub fn owner(&self, lld: bool, next: Option<usize>) -> Option<usize> {
        if lld {
            self.lld_current.or(next)
        } else {
            self.previous.or(next)
        }
    }
    pub fn bind(
        &mut self,
        name: &[u8],
        context: Option<&SectionRef>,
        outputs: &[OutputSection],
        stripped: impl Fn(usize) -> bool,
        predecessor: impl Fn(usize, Option<usize>) -> Option<usize>,
    ) -> SymbolSection {
        if let Some(section) = context.and_then(|context| {
            if let SectionRef::Output(index) = context {
                return (outputs[*index as usize].flags & (SHF_ALLOC | SHF_TLS) == SHF_ALLOC)
                    .then_some(*index as usize);
            }
            outputs.iter().position(|o| {
                matches!(context, SectionRef::Name(name) if o.name.as_ref() == name.as_bytes())
                    && o.flags & SHF_ALLOC != 0
                    && o.flags & SHF_TLS == 0
            })
        }) {
            if !stripped(section) {
                return dot_in(section);
            }
            if let Some(previous) = predecessor(section, self.previous) {
                return dot_in(previous);
            }
            self.pending.push(name.to_vec());
            return SymbolSection::Dot;
        }
        match self.previous {
            Some(previous) if !self.prefer_next || self.found_end => dot_in(previous),
            _ => {
                self.pending.push(name.to_vec());
                SymbolSection::Dot
            }
        }
    }
}
