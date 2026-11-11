//! Lazily index references that cannot follow a retained entry thunk.
use crate::Object;
use bald_elf_types::{R_X86_64_PC32, R_X86_64_PLT32, SHF_EXECINSTR, STB_LOCAL, STT_SECTION};
use rustc_hash::FxHashSet;
use std::cell::OnceCell;
#[derive(Default)]
pub struct Proof(OnceCell<Result<FxHashSet<(usize, u64)>, String>>);
impl Proof {
    pub fn prove(&self, object: &Object<'_>, section: usize, value: u64) -> Result<(), String> {
        let entries = self.0.get_or_init(|| scan(object));
        match entries {
            Err(reason) => Err(reason.clone()),
            Ok(entries) if entries.contains(&(section, value)) => {
                Err("a moved entry has a local section reference".into())
            }
            Ok(_) => Ok(()),
        }
    }
}
/// Whether a compiler says it wrote `object` (`.comment`, which GCC, Clang
/// and rustc each sign and an assembler given a source file leaves out).
/// Compiled x86-64 code takes an address with a RIP-relative `lea` or a
/// relocation, and calls to call; what a person wrote in assembly may read
/// a return address and compute anything from it. Compiled AArch64 code
/// takes one with an `adr` (a jump table's base, say) or a relocation.
fn compiled(object: &Object<'_>) -> bool {
    let signed = |i: usize| object.section_name(i) == b".comment" && object.elf.sections[i].size != 0;
    (0..object.elf.sections.len()).any(signed)
}
fn scan(object: &Object<'_>) -> Result<FxHashSet<(usize, u64)>, String> {
    let mut entries = FxHashSet::default();
    let compiled = compiled(object);
    for source in 0..object.elf.sections.len() {
        // Runtime consumers constrain preserved entry identity. Debug and
        // unwind descriptions are rebuilt by their own planners.
        if object.ignored_by_patch(source) {
            continue;
        }
        let relocations = object.applied_relocations_of(source);
        for r in &relocations {
            if let Some(s) = object.symbols.get(r.sym as usize)
                && s.in_section()
                && (s.binding() == STB_LOCAL || s.kind() == STT_SECTION)
            {
                let value = s
                    .value
                    .wrapping_add_signed(r.addend)
                    .wrapping_add(if matches!(r.kind, R_X86_64_PC32 | R_X86_64_PLT32) { 4 } else { 0 });
                entries.insert((s.shndx as usize, value));
            }
        }
        if object.elf.sections[source].flags & SHF_EXECINSTR != 0 {
            let bytes = object.elf.bytes(source).ok_or("unreadable code")?;
            // These are original bytes: TLS calls removed by relaxation
            // still have source relocations and cannot capture a local PC.
            let source_relocations = object.relocations_of(source);
            // The section moves whole: what it computes of its own
            // addresses matters where it names an entry left behind.
            let sites = || bald_code_addresses::relocation_sites(source_relocations.iter().map(|r| r.offset as usize));
            let aarch64 = object.elf.header.machine == bald_elf_types::EM_AARCH64;
            // Assembly keeps the stricter rule: any call or `lea` the
            // assembler bound may be how it learns where it runs.
            let captures = if aarch64 {
                bald_code_addresses::arm64(bytes, sites())
            } else {
                bald_code_addresses::x86(bytes, true, sites())
            };
            if !compiled && captures {
                return Err("a moved entry has an implicit code address".into());
            }
            let named = if aarch64 {
                bald_code_addresses::arm64_references(bytes, sites())
            } else {
                bald_code_addresses::x86_64_references(bytes, sites())
            };
            let Some(named) = named else {
                return Err("a moved entry has an implicit code address".into());
            };
            entries.extend(named.into_iter().map(|target| (source, target as u64)));
        }
    }
    Ok(entries)
}

/// `owned` says whether the image's definition of a name is this object's,
/// and then whether it was weak.
pub fn visibility(
    object: &Object<'_>,
    globals: &rustc_hash::FxHashMap<Vec<u8>, bald_elf_replace_elf::Symbol>,
    owned: &dyn Fn(&[u8]) -> Option<bool>,
) -> Result<(), String> {
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.binding() != STB_LOCAL && symbol.shndx != 0 && !symbol.in_section() {
            return Err("non-section definitions need a full link".into());
        }
        if symbol.binding() != STB_LOCAL
            && symbol.in_section()
            && (globals.get(object.symbol_name(i))).is_some_and(|s| {
                s.visibility() != symbol.visibility() && !(s.binding() == STB_LOCAL && s.visibility() == 0)
            })
        {
            return Err("a global visibility transition needs a full link".into());
        }
        // The image has this object's definition of the name. If it won
        // as a strong one, then weak it may lose to another weak one
        // earlier in the link, which a full link finds. A group's
        // definition is chosen with its group, first in the link.
        let weak = bald_elf_types::STB_WEAK;
        let name = object.symbol_name(i);
        if symbol.binding() == weak
            && symbol.in_section()
            && object.elf.sections[symbol.shndx as usize].flags & bald_elf_types::SHF_GROUP == 0
            && owned(name) == Some(false)
        {
            return Err("a definition that may have turned weak needs a full link to choose again".into());
        }
    }
    Ok(())
}

/// A retained address must preserve code/data, TLS and RELRO protection.
pub fn protection(object: &Object<'_>, i: usize, base: u64, image: &bald_elf_replace_elf::Elf<'_>) -> bool {
    let section = object.elf.sections[i];
    let end = base.saturating_add(section.size.max(1));
    let overlaps =
        |kind| image.segments.iter().any(|p| p.kind == kind && base < p.vaddr.saturating_add(p.memsz) && p.vaddr < end);
    if overlaps(bald_elf_types::PT_TLS) {
        return false;
    }
    let relro = object.section_name(i).starts_with(b".data.rel.ro")
        && image.segments.iter().any(|p| p.kind == bald_elf_types::PT_GNU_RELRO);
    if overlaps(bald_elf_types::PT_GNU_RELRO) != relro {
        return false;
    }
    image
        .sections
        .iter()
        .find(|s| s.addr <= base && end <= s.addr.saturating_add(s.size) && s.flags & bald_elf_types::SHF_ALLOC != 0)
        .is_some_and(|s| (s.flags ^ section.flags) & (bald_elf_types::SHF_EXECINSTR | bald_elf_types::SHF_WRITE) == 0)
}

/// Pinning cannot retain a winner whose resolution strength changed.
///
/// `was_weak` is what the link's records say of the definition the image
/// has, which a link may have written as a local: LLD writes a hidden one
/// so, and GNU a hidden one of a link that exports dynamically or one a
/// version script makes local, with its visibility cleared.
pub fn binding(
    new: bald_elf_replace_elf::Symbol,
    old: Option<&bald_elf_replace_elf::Symbol>,
    was_weak: bool,
) -> Result<(), String> {
    let weak = new.binding() == bald_elf_types::STB_WEAK;
    if old.is_some_and(|old| match old.binding() {
        STB_LOCAL => was_weak != weak || old.visibility() != 0 && old.visibility() != new.visibility(),
        binding => binding != new.binding(),
    }) {
        return Err("a pinned binding changed".into());
    }
    Ok(())
}
