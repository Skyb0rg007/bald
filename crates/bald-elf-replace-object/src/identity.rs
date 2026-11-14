//! Lazily index references that cannot follow a retained entry thunk.
use crate::Object;
use bald_elf_types::{
    EM_AARCH64, EM_RISCV, EM_X86_64, R_X86_64_PC32, R_X86_64_PLT32, SHF_EXECINSTR, STB_LOCAL, STT_SECTION,
};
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
/// takes one with an `adr` (a jump table's base, say) or a relocation, and
/// compiled RISC-V code with an `auipc`, which an assembler that leaves
/// relaxation to the link always relocates.
fn compiled(object: &Object<'_>) -> bool {
    let signed = |i: usize| object.section_name(i) == b".comment" && object.elf.sections[i].size != 0;
    (0..object.elf.sections.len()).any(signed)
}
/// Whether a RISC-V relocation of type `kind` subtracts its label from a
/// field, or sets or adds it there; `None` for any other.
fn riscv_distance(kind: u32) -> Option<bool> {
    use bald_elf_types::{
        R_RISCV_ADD8, R_RISCV_ADD64, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET32, R_RISCV_SUB_ULEB128,
        R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB64,
    };
    match kind {
        R_RISCV_SUB8..=R_RISCV_SUB64 | R_RISCV_SUB6 | R_RISCV_SUB_ULEB128 => Some(true),
        R_RISCV_ADD8..=R_RISCV_ADD64 | R_RISCV_SET6..=R_RISCV_SET32 | R_RISCV_SET_ULEB128 => Some(false),
        _ => None,
    }
}
/// Where x86-64 code takes the address of data by a section's own name:
/// each (section, offset) a RIP-relative field of code names so. A jump
/// table's base is among them.
fn bases(object: &Object<'_>) -> FxHashSet<(usize, u64)> {
    let code = |&i: &usize| object.elf.sections[i].flags & SHF_EXECINSTR != 0 && !object.ignored_by_patch(i);
    let mut bases = FxHashSet::default();
    for source in (0..object.elf.sections.len()).filter(code) {
        for r in object.applied_relocations_of(source).iter().filter(|r| r.kind == R_X86_64_PC32) {
            if let Some(s) = object.symbols.get(r.sym as usize).filter(|s| s.in_section() && s.kind() == STT_SECTION) {
                bases.insert((s.shndx as usize, s.value.wrapping_add_signed(r.addend).wrapping_add(4)));
            }
        }
    }
    bases
}

fn scan(object: &Object<'_>) -> Result<FxHashSet<(usize, u64)>, String> {
    let mut entries = FxHashSet::default();
    let compiled = compiled(object);
    let machine = object.elf.header.machine;
    let tables = if machine == EM_X86_64 && compiled { bases(object) } else { FxHashSet::default() };
    for source in 0..object.elf.sections.len() {
        // Runtime consumers constrain preserved entry identity. Debug and
        // unwind descriptions are rebuilt by their own planners.
        if object.ignored_by_patch(source) {
            continue;
        }
        let relocations = object.applied_relocations_of(source);
        // A RISC-V low part names the instruction of its high part, to
        // read its value: no address is taken of it. Nor of two labels of
        // one section whose distance a field holds, one set or added and
        // the other subtracted: the section moves whole.
        let mut distances: rustc_hash::FxHashMap<u64, (Option<u32>, Option<u32>)> = rustc_hash::FxHashMap::default();
        for r in relocations.iter().filter(|r| machine == EM_RISCV && riscv_distance(r.kind).is_some()) {
            let home = object.symbols.get(r.sym as usize).filter(|s| s.in_section()).map(|s| s.shndx);
            let ends = distances.entry(r.offset).or_default();
            *(if riscv_distance(r.kind) == Some(true) { &mut ends.1 } else { &mut ends.0 }) = home;
        }
        let label = |r: &bald_elf_replace_elf::Rela| {
            let within = |&(from, to): &(Option<u32>, Option<u32>)| from.is_some() && from == to;
            machine == EM_RISCV
                && (matches!(r.kind, bald_elf_types::R_RISCV_PCREL_LO12_I | bald_elf_types::R_RISCV_PCREL_LO12_S)
                    || riscv_distance(r.kind).is_some() && distances.get(&r.offset).is_some_and(within))
        };
        // An x86-64 PC-relative field of an instruction is measured from
        // its end. One of data is measured from itself (`f - .`), unless it
        // is a word of a table the compiler's code takes the base of: a
        // jump table's, measured from that base, whose words name places
        // inside functions. Taken for measured from their own ends, they
        // named a function's entry whenever the sum happened on one.
        let code = object.elf.sections[source].flags & SHF_EXECINSTR != 0;
        let relative = |kind: u32| machine == EM_X86_64 && matches!(kind, R_X86_64_PC32 | R_X86_64_PLT32);
        let (mut base, mut last) = (None, u64::MAX);
        for r in relocations.iter().filter(|r| !label(r)) {
            // A table runs from its base in consecutive words.
            let follows = r.offset == last.wrapping_add(4) && relative(r.kind);
            base = if tables.contains(&(source, r.offset)) { Some(r.offset) } else { base.filter(|_| follows) };
            last = r.offset;
            if let Some(s) = object.symbols.get(r.sym as usize)
                && s.in_section()
                && (s.binding() == STB_LOCAL || s.kind() == STT_SECTION)
            {
                let from = match (relative(r.kind), code) {
                    (true, true) => 4,
                    (true, false) => {
                        base.filter(|_| !code).map_or(0, |base| (base as i64).wrapping_sub(r.offset as i64))
                    }
                    (false, _) => 0,
                };
                entries.insert((s.shndx as usize, s.value.wrapping_add_signed(r.addend).wrapping_add_signed(from)));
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
            // Assembly keeps the stricter rule: any call or `lea` the
            // assembler bound may be how it learns where it runs.
            let captures = match machine {
                EM_AARCH64 => bald_code_addresses::arm64(bytes, sites()),
                EM_RISCV => bald_code_addresses::riscv(bytes, sites()),
                _ => bald_code_addresses::x86(bytes, true, sites()),
            };
            if !compiled && captures {
                return Err("a moved entry has an implicit code address".into());
            }
            let named = match machine {
                EM_AARCH64 => bald_code_addresses::arm64_references(bytes, sites()),
                EM_RISCV => bald_code_addresses::riscv_references(bytes, sites()),
                _ => bald_code_addresses::x86_64_references(bytes, compiled, sites()),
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
                // Another object's view hides a name this one leaves
                // default (an inline function a library compiles hidden):
                // a view of its own that went is told from the records.
                let hidden_elsewhere = matches!(s.visibility(), 1 | 2) && symbol.visibility() == 0;
                let differs = s.visibility() != symbol.visibility() && !hidden_elsewhere;
                differs && !(s.binding() == STB_LOCAL && s.visibility() == 0)
            })
        {
            let name = String::from_utf8_lossy(object.symbol_name(i));
            return Err(format!("a global visibility transition needs a full link: {name} in the image"));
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
        // Another object's view hides a name this one leaves default, as
        // `visibility` allows: the image has the stricter of the two.
        STB_LOCAL => {
            let hidden_elsewhere = matches!(old.visibility(), 1 | 2) && new.visibility() == 0;
            was_weak != weak || old.visibility() != 0 && old.visibility() != new.visibility() && !hidden_elsewhere
        }
        binding => binding != new.binding(),
    }) {
        return Err("a pinned binding changed".into());
    }
    Ok(())
}
