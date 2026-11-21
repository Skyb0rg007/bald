//! Where a re-placing patch puts a changed object's thread-local sections.

use bald_elf_replace_arch::Machine;
use bald_elf_replace_elf::{RELA_SIZE, Rela, Symbol, Writes, u64_at};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_reloc::ThreadUse;
use bald_elf_types::{
    R_AARCH64_TLS_TPREL64, R_AARCH64_TLSDESC, R_RISCV_TLS_DTPMOD64, R_RISCV_TLS_DTPREL64, R_RISCV_TLS_TPREL64,
    R_X86_64_DTPMOD64, R_X86_64_DTPOFF64, R_X86_64_TPOFF64, SHT_NOBITS, STT_TLS,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// An object's thread-local sections, each by its type, size and alignment.
pub fn shape(object: &Object<'_>) -> u64 {
    let thread_local = object.elf.sections.iter().filter(|section| section.flags & bald_elf_types::SHF_TLS != 0);
    bald_input_fingerprint::tls_shape(thread_local.map(|section| (section.kind, section.size, section.align)))
}

/// The slots a shared library's link made for its code to reach
/// thread-locals through, which a patch's code reads too: by the name the
/// loader binds each to. A patch makes none: an edit that needs another,
/// or leaves one unread, changes what the loader is told, as a link in
/// full would ([`uses`]).
#[derive(Default)]
pub struct Slots<'a> {
    /// Each pair that holds a variable's module and its offset there.
    pub(crate) pairs: FxHashMap<&'a [u8], u64>,
    /// Each slot that holds a variable's offset from the thread pointer.
    pub(crate) offsets: FxHashMap<&'a [u8], u64>,
    /// The same of the variables no other module may define, which the
    /// loader is given no name for: by each one's offset in the library's
    /// own block. The pair of offset 0 holds the library's module for
    /// whatever reads its own block from the start.
    pub(crate) own_pairs: FxHashMap<u64, u64>,
    pub(crate) own_offsets: FxHashMap<u64, u64>,
    /// The thread-locals the loader has a name for: one of these is read
    /// through a slot of its name or, where the link read it another way
    /// (a GNU link reads initial-exec what any object reads so), not by a
    /// patch.
    pub named: FxHashSet<&'a [u8]>,
    /// Every pair, and every offset slot, of the library's own: what a
    /// template laid out afresh fills anew ([`Refills`]).
    pub(crate) own: [Vec<u64>; 2],
}

/// A slot of the library's own as a block laid out afresh leaves it: its
/// address, whether it is a pair, and the variable's offset in the block;
/// or one the patch makes, for a variable no slot of the link's was left
/// for; or one of the link's that nothing reads any more, which goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Own {
    pub slot: u64,
    pub pair: bool,
    pub(crate) at: u64,
    pub made: bool,
    pub(crate) gone: bool,
}

/// What tells the loader of such a slot: the relocations at its address,
/// in place of any the image has there, and for a pair whose offset is a
/// word, that word's address and what it holds.
pub fn refill(machine: Machine, own: Own) -> (Vec<Rela>, Option<(u64, u64)>) {
    let (module, second, thread_offset, bias) = told(machine);
    let told = |kind: u32, addend: u64| vec![Rela { offset: own.slot, sym: 0, kind, addend: addend as i64 }];
    match (own.pair, second) {
        _ if own.gone => (Vec::new(), None),
        (false, _) => (told(thread_offset, own.at), None),
        (true, None) => (told(module, own.at), None),
        (true, Some(_)) => {
            (if own.made { told(module, 0) } else { Vec::new() }, Some((own.slot + 8, own.at.wrapping_sub(bias))))
        }
    }
}

/// Tell the loader where each such slot's variable is now, in `records`,
/// the table a patch writes whole: a slot that goes loses its record, one
/// refilled has its addend changed, one made gets a record. A slot the
/// image tells of elsewhere (a GNU link of AArch64 has a descriptor among
/// its procedure linkage relocations) has its addend written there, and
/// cannot go.
pub fn retell(image: &Image<'_>, own: &[Own], records: &mut Vec<Rela>, writes: &mut Writes) -> Result<(), String> {
    let machine = image.machine.ok_or("the image's machine is not re-placed")?;
    let lazy =
        image.elf.find(b".rela.plt").map(|i| (image.elf.sections[i].offset, image.elf.bytes(i).unwrap_or_default()));
    let (module, _, thread_offset, _) = self::told(machine);
    for &own in own {
        let kind = if own.pair { module } else { thread_offset };
        let same = |record: &Rela| record.offset == own.slot && record.kind == kind && record.sym == 0;
        let told = refill(machine, own).0;
        let before = records.len();
        if own.made {
            records.extend(told);
            continue;
        }
        if own.gone {
            records.retain(|record| !same(record));
        } else if let (Some(told), Some(record)) = (told.first(), records.iter_mut().find(|record| same(record))) {
            record.addend = told.addend;
            continue;
        }
        let Some(told) = told.first().filter(|_| !own.gone) else {
            if own.gone && records.len() == before {
                return Err("a thread-local slot that goes is told to the loader elsewhere".into());
            }
            continue;
        };
        let (offset, table) = lazy.ok_or("a refilled thread-local slot has no relocation")?;
        let entries = table.as_chunks::<RELA_SIZE>().0.iter().map(|record| Rela::read(record, 0));
        let at = entries.into_iter().position(|record| record.is_some_and(|record| same(&record)));
        let at = at.ok_or("a refilled thread-local slot has no relocation")?;
        writes.put(offset + (at * RELA_SIZE + 16) as u64, told.addend.to_le_bytes().to_vec());
    }
    Ok(())
}

/// The library's own slots as a template laid out afresh has them. Every
/// object that reads a variable of the library's own is laid out again
/// with it, and each of its accesses to one takes the next of the link's
/// slots of its kind, filled with where the variable is now; then a slot
/// the patch makes. What is left of the link's goes. A link in full has a
/// slot for each such variable some object reads each way: these.
#[derive(Default)]
pub struct Refills {
    given: [FxHashMap<Option<u64>, u64>; 2],
    pub(crate) filled: Vec<Own>,
}

impl Refills {
    /// The slot for an access of `kind` to what is at offset `at` of the
    /// block (the block itself, for a local-dynamic access); `more` takes
    /// room for a slot of so many bytes.
    pub fn take(
        &mut self,
        slots: &Slots<'_>,
        kind: ThreadUse,
        at: Option<u64>,
        more: &mut dyn FnMut(u64) -> Result<u64, String>,
    ) -> Result<Option<u64>, String> {
        let (which, key) = match (kind, at) {
            (ThreadUse::GeneralDynamic, Some(at)) => (0, Some(at)),
            (ThreadUse::InitialExec, Some(at)) => (1, Some(at)),
            (ThreadUse::LocalDynamic, _) => (0, None),
            _ => return Ok(None),
        };
        if let Some(&slot) = self.given[which].get(&key) {
            return Ok(Some(slot));
        }
        // A GNU link reads by its offset what any object reads so: one
        // variable read both ways is a full link's to settle.
        if key.is_some() && self.given[1 - which].contains_key(&key) {
            return Err("a thread-local of the library's own is read two ways".into());
        }
        let (slot, made) = match slots.own[which].get(self.given[which].len()) {
            Some(&slot) => (slot, false),
            None => (more(if which == 0 { 16 } else { 8 })?, true),
        };
        self.given[which].insert(key, slot);
        self.filled.push(Own { slot, pair: which == 0, at: key.unwrap_or(0), made, gone: false });
        Ok(Some(slot))
    }

    /// Every such slot, with those of the link's that nothing took.
    pub fn done(mut self, slots: &Slots<'_>) -> Vec<Own> {
        for which in 0..2 {
            let left = slots.own[which].iter().skip(self.given[which].len());
            self.filled.extend(left.map(|&slot| Own { slot, pair: which == 0, at: 0, made: false, gone: true }));
        }
        self.filled
    }
}

impl Slots<'_> {
    /// The slot of `kind` for the variable called `name`, if the loader
    /// may bind that, or else at offset `at` of the library's block.
    pub fn of(&self, kind: ThreadUse, name: Option<&[u8]>, at: Option<u64>) -> Option<u64> {
        let (named, own) = match kind {
            ThreadUse::GeneralDynamic => (&self.pairs, &self.own_pairs),
            ThreadUse::InitialExec => (&self.offsets, &self.own_offsets),
            ThreadUse::LocalDynamic => return self.own_pairs.get(&0).copied(),
            ThreadUse::LocalExec => return None,
        };
        match name.filter(|name| self.named.contains(name)) {
            Some(name) => named.get(name).copied(),
            None => own.get(&at?).copied(),
        }
    }
}

/// Whether the image exports the thread-local called `name` for any
/// module to define: at default visibility, by the table the loader finds
/// a name in. Every access to such a variable is by its name.
pub fn interposable(image: &Image<'_>, name: &[u8]) -> bool {
    let symbols = image.dynsym.and_then(|table| image.elf.symbols(table)).unwrap_or_default();
    let found = image.exported(name).flatten().and_then(|index| symbols.get(index));
    found.is_some_and(|symbol| symbol.kind() == STT_TLS && symbol.visibility() == 0 && symbol.in_section())
}

/// How a machine's loader is told of thread-locals: the relocation types
/// of a pair's module and offset words (AArch64 tells both in one, a
/// descriptor's), that of an offset from the thread pointer, and what the
/// offset word of a pair for the library's own variable stores less than
/// the offset (RISC-V counts from 0x800 into a block).
fn told(machine: Machine) -> (u32, Option<u32>, u32, u64) {
    match machine {
        Machine::X86_64 => (R_X86_64_DTPMOD64, Some(R_X86_64_DTPOFF64), R_X86_64_TPOFF64, 0),
        Machine::Aarch64 => (R_AARCH64_TLSDESC, None, R_AARCH64_TLS_TPREL64, 0),
        Machine::Riscv64 => (R_RISCV_TLS_DTPMOD64, Some(R_RISCV_TLS_DTPREL64), R_RISCV_TLS_TPREL64, 0x800),
    }
}

/// The [`Slots`] of an image among those `linked` takes: the ones its
/// link made, not an earlier patch.
pub fn slots<'a>(image: &Image<'a>, linked: &dyn Fn(u64) -> bool) -> Slots<'a> {
    let mut slots = Slots::default();
    let (Some(machine), Some(table)) = (image.machine, image.dynsym) else {
        return slots;
    };
    let (module, second, thread_offset, bias) = told(machine);
    let symbols = image.elf.symbols(table).unwrap_or_default();
    let named = |sym: u32| symbols.get(sym as usize).and_then(|symbol| image.elf.symbol_name(table, *symbol));
    let thread_local = |symbol: &&Symbol| symbol.kind() == STT_TLS;
    slots.named =
        symbols.iter().filter(thread_local).filter_map(|symbol| image.elf.symbol_name(table, *symbol)).collect();
    let kinds = [module, second.unwrap_or(module), thread_offset];
    // (One a patch made for a variable of the library's own is the image's
    // too, as no other slot of a patch is: see [`Refills`].)
    let told: Vec<&Rela> = (image.dynamic_relocations().iter())
        .filter(|rela| kinds.contains(&rela.kind) && (linked(rela.offset) || rela.sym == 0))
        .collect();
    let at: FxHashMap<u64, &Rela> = told.iter().map(|rela| (rela.offset, *rela)).collect();
    let word = |at: u64| image.elf.offset_of(at).and_then(|offset| u64_at(image.elf.data, offset as usize));
    for rela in told {
        let name = Some(rela.sym).filter(|&sym| sym != 0).and_then(named);
        let own = |slots: &mut FxHashMap<u64, u64>, offset: u64| {
            let slot = slots.entry(offset).or_insert(rela.offset);
            *slot = rela.offset.min(*slot);
        };
        match (name, second, at.get(&(rela.offset + 8))) {
            _ if rela.kind == thread_offset => match name {
                Some(name) if rela.addend == 0 => drop(slots.offsets.entry(name).or_insert(rela.offset)),
                None if rela.sym == 0 => {
                    own(&mut slots.own_offsets, rela.addend as u64);
                    slots.own[1].push(rela.offset);
                }
                _ => {}
            },
            _ if rela.kind != module => {}
            // A descriptor: the variable's name, or its offset as the addend.
            (Some(name), None, _) if rela.addend == 0 => drop(slots.pairs.entry(name).or_insert(rela.offset)),
            (None, None, _) if rela.sym == 0 => {
                own(&mut slots.own_pairs, rela.addend as u64);
                slots.own[0].push(rela.offset);
            }
            (Some(name), Some(second), Some(offset))
                if offset.kind == second && offset.sym == rela.sym && offset.addend == 0 =>
            {
                slots.pairs.entry(name).or_insert(rela.offset);
            }
            // The library's own: its module, and the offset as a word.
            (None, Some(_), None) if rela.sym == 0 => {
                if let Some(offset) = word(rela.offset + 8) {
                    own(&mut slots.own_pairs, offset.wrapping_add(bias));
                    slots.own[0].push(rela.offset);
                }
            }
            _ => {}
        }
    }
    // The link's first, to be taken first: one of them may be told to the
    // loader where a patch can change what it tells, but not take it away.
    slots.own.iter_mut().for_each(|own| own.sort_by_key(|&slot| !linked(slot)));
    slots
}

/// One access, as [`used`] makes it: its kind, and the variable's name as
/// the cache has names, or a local symbol's index.
pub type Used = (u8, (u32, u64, u64));

/// One access for [`uses`]: its kind and the name it reads, as the cache
/// has the name (`named`, if the object's symbol for it is not a local
/// one), or else the local symbol's index in the object. The library's own
/// module is every local-dynamic access's.
pub fn used(kind: ThreadUse, named: Option<(u32, u64, u64)>, symbol: u32) -> Used {
    match named {
        _ if kind == ThreadUse::LocalDynamic => (kind as u8, Default::default()),
        Some(named) => (kind as u8, named),
        None => (kind as u8 | LOCAL, (0, u64::from(symbol), 0)),
    }
}

/// Whether an object whose accesses were `had` and are `has` leaves the
/// slots it read read: none of them is the link's to drop. Each variable
/// it read by a name, and the library's module if it read that, it still
/// reads the same way, and as many of its own local ones each way (another
/// has no slot, and is refused where it is looked for). Another access by
/// name reads the slot some object's access had the link make.
///
/// Where the block is laid out afresh the slots of the library's own
/// follow what reads them ([`Refills`]): only those of `named`, the names
/// the loader binds, are asked after.
pub fn kept(had: &[Used], has: &[Used], named: Option<&FxHashSet<(u32, u64, u64)>>) -> bool {
    let asked = |&&(kind, name): &&Used| kind & LOCAL == 0 && named.is_none_or(|named| named.contains(&name));
    let local = |uses: &[Used], kind: u8| {
        let read: FxHashSet<&Used> = uses.iter().filter(|(of, _)| *of == kind | LOCAL).collect();
        read.len()
    };
    let kinds = [ThreadUse::GeneralDynamic, ThreadUse::InitialExec, ThreadUse::LocalExec];
    had.iter().filter(asked).all(|read| has.contains(read))
        && (named.is_some() || kinds.iter().all(|&kind| local(had, kind as u8) == local(has, kind as u8)))
}

/// Marks an access to a variable only its object names: a link makes a
/// slot for each such variable an object reads, so how many it reads each
/// way is what its slots are, whichever its symbols for them are.
const LOCAL: u8 = 0x40;

/// What tells one object's accesses to thread-locals through the loader
/// from another's: each one's kind, and the name it reads (its length and
/// two hashes of it, as the cache has a name), in no order and once each.
/// A link makes a slot for each access some object has, so an edit that
/// leaves an object's the same leaves the link's slots the same.
pub fn uses(mut all: Vec<Used>) -> u64 {
    all.sort_unstable();
    all.dedup();
    // Each kind's local variables, counted: a symbol's index is the edit's to change.
    let (local, mut all): (Vec<_>, Vec<_>) = all.into_iter().partition(|&(kind, _)| kind & LOCAL != 0);
    for kind in [ThreadUse::GeneralDynamic, ThreadUse::InitialExec, ThreadUse::LocalExec] {
        let count = local.iter().filter(|&&(of, _)| of == kind as u8 | LOCAL).count();
        all.extend((count != 0).then_some((kind as u8 | LOCAL, (count as u32, 0, 0))));
    }
    let mix = |hash: u64, word: u64| (hash ^ word).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(29);
    all.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &(kind, (len, h, c))| {
        [u64::from(kind), u64::from(len), h, c].into_iter().fold(hash, mix)
    })
}

/// Where the image has an object: its sections with bytes, each's address,
/// size and whether it is code, and its zero-filled thread-local data.
type Had<'a> = (&'a [(u64, u64, bool)], &'a [(u64, u64)]);

/// Fail unless the changed object's live thread-local sections are, in
/// size and number, the ones the image has of it (`ranges` its sections
/// with bytes, `zeroed` those without, whose addresses in the template
/// the sections after it in memory share and so say nothing), and its
/// thread-local sections have the sizes and alignments `had` records.
/// Every thread's block is the template's size and alignment, which the
/// loader reads from the image: one a full link would lay out otherwise is
/// its to write.
pub fn same_template(
    object: &Object<'_>,
    live: &[bool],
    (ranges, zeroed): Had<'_>,
    image: &Image<'_>,
    had: Option<u64>,
) -> Result<(), String> {
    if had.is_some_and(|had| had != shape(object)) {
        return Err("a changed object's thread-local data changes each thread's block".into());
    }
    let within = |&(at, size): &(u64, u64)| {
        size != 0 && image.tls.is_some_and(|tls| tls.start <= at && at.saturating_add(size) <= tls.initialized)
    };
    let stored = ranges.iter().map(|&(at, size, _)| (at, size)).filter(within);
    let mut had: Vec<u64> =
        stored.chain(zeroed.iter().copied().filter(|&(_, size)| size != 0)).map(|(_, size)| size).collect();
    let mut has: Vec<u64> = (object.elf.sections.iter().enumerate())
        .filter(|(i, section)| section.flags & bald_elf_types::SHF_TLS != 0 && section.size != 0 && live[*i])
        .map(|(_, section)| section.size)
        .collect();
    had.sort_unstable();
    has.sort_unstable();
    if had == has { Ok(()) } else { Err("a changed object's thread-local data changes each thread's block".into()) }
}

/// Where a changed object's thread-local section goes: where it was, as its
/// globals' old addresses say, or failing those its symbols' names in the
/// image. Each thread's block is laid out from the template, so a section
/// that would move or grow links in full.
///
/// `ranges` are where the object was, and `pinned` the section's globals:
/// each one's value, old address, and the room it had there.
pub fn place(
    object: &Object<'_>,
    i: usize,
    ranges: &[(u64, u64, bool)],
    pinned: &[(u64, u64, u64)],
    image: &Image<'_>,
) -> Result<u64, String> {
    let tls = image.tls.ok_or("a changed object has thread-local data the image lacks")?;
    let section = object.elf.sections[i];
    let mut bases: Vec<u64> = (pinned.iter()).map(|&(value, address, _)| address.wrapping_sub(value)).collect();
    // A local's name is the image's only when one symbol has it, and then
    // the place is this object's only if the full link put it there.
    let named = bases.is_empty();
    if named {
        let symbols: Vec<(usize, &[u8])> = (object.symbols.iter().enumerate())
            .filter(|(_, s)| s.shndx as usize == i && s.kind() == STT_TLS)
            .map(|(k, _)| (k, object.symbol_name(k)))
            .filter(|(_, name)| !name.is_empty())
            .collect();
        let found = image.thread_locals(&symbols.iter().map(|&(_, name)| name).collect());
        for (k, name) in symbols {
            if let Some(&at) = found.get(name) {
                bases.push(at.wrapping_sub(object.symbols[k].value));
            }
        }
    }
    let Some(&base) = bases.first() else {
        return Err("a changed object's thread-local data has no known place".into());
    };
    let end = base.saturating_add(section.size);
    let room = if section.kind == SHT_NOBITS {
        tls.initialized <= base && end <= tls.end
    } else {
        tls.start <= base && end <= tls.initialized
    };
    let owned = || (ranges.iter()).any(|&(at, size, _)| at <= base && end <= at.saturating_add(size));
    let fits = (pinned.iter()).all(|&(value, _, room)| value <= section.size && section.size - value <= room);
    if bases.iter().any(|&b| b != base) || !fits || base % section.align.max(1) != 0 || !room || (named && !owned()) {
        return Err("a changed object's thread-local data would move or grow".into());
    }
    Ok(base)
}

/// A thread-local template a patch lays out afresh, when a changed object
/// has thread-local data more, fewer or of another shape: every thread's
/// block is the template's size and alignment, and x86-64 measures each
/// variable's offset from the block's end (AArch64 from a control block
/// before it, padded to the alignment), so every object that has or reads
/// thread-local data is laid out again with it.
#[derive(Clone, Copy, Debug)]
pub struct Rebuilt {
    pub start: u64,
    /// The initialized part's size, and where the zero-filled part begins.
    pub initialized: u64,
    pub zeroed: u64,
    pub size: u64,
    pub align: u64,
}

/// The thread pointer of the image's template, or of the one a patch lays
/// out afresh: what the image's machine, and its linker (`lld`), make it.
///
/// In a `shared` library no access is by an offset from the thread
/// pointer: what its code measures from (x86-64's local-dynamic accesses)
/// is the library's own block, from its start.
pub fn thread_pointer(image: &Image<'_>, template: Option<Rebuilt>, lld: bool, shared: bool) -> Option<u64> {
    let machine = image.machine?;
    if shared {
        return template.map(|template| template.start).or(image.tls.map(|tls| tls.start));
    }
    match template {
        Some(template) => Some(machine.thread_pointer(lld, template.start, template.size, template.align)),
        None => image.tls.map(|tls| machine.thread_pointer(lld, tls.start, tls.end - tls.start, tls.align)),
    }
}

impl Rebuilt {
    /// The block's aligned end: x86-64's thread pointer.
    pub fn end(&self) -> u64 {
        self.start + self.size.next_multiple_of(self.align)
    }

    /// Lay out sections given in link order, each by whether it is
    /// zero-filled, its size and its alignment, as a full link does:
    /// initialized data, then zero-filled data from its strictest
    /// alignment on. Returns each one's offset in the template.
    pub fn lay_out(sections: &[(bool, u64, u64)]) -> (Vec<u64>, Rebuilt) {
        let strictest = |zeroed: bool| sections.iter().filter(|s| s.0 == zeroed).map(|s| s.2.max(1)).max().unwrap_or(1);
        let mut offsets = vec![0; sections.len()];
        let mut at = 0u64;
        let mut fill = |zeroed: bool, at: &mut u64| {
            for (offset, &(_, size, align)) in offsets.iter_mut().zip(sections).filter(|(_, s)| s.0 == zeroed) {
                *at = at.next_multiple_of(align.max(1));
                *offset = *at;
                *at += size;
            }
        };
        fill(false, &mut at);
        let initialized = at;
        if sections.iter().any(|s| s.0) {
            at = at.next_multiple_of(strictest(true));
        }
        let zeroed = at;
        fill(true, &mut at);
        let align = strictest(false).max(strictest(true));
        (offsets, Rebuilt { start: 0, initialized, zeroed, size: at, align })
    }
}

#[cfg(test)]
mod tests {
    use super::Rebuilt;

    #[test]
    fn a_template_is_initialized_data_then_zeroed_data_each_aligned() {
        // Two objects: 8 and 4 bytes of data, then 0x43 bytes aligned to 64
        // and 0x24 aligned to 32 of zero-filled data, as a full link of
        // them measured.
        let sections = [(false, 8, 4), (true, 0x43, 64), (false, 4, 4), (true, 0x24, 32)];
        let (offsets, template) = Rebuilt::lay_out(&sections);
        assert_eq!(offsets, [0, 0x40, 8, 0xa0]);
        assert_eq!((template.initialized, template.zeroed, template.size, template.align), (0xc, 0x40, 0xc4, 64));
        assert_eq!(Rebuilt { start: 0x1000, ..template }.end(), 0x1100);
    }
}
