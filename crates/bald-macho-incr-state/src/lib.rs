//! What an incremental Mach-O link records so that a later link can
//! re-place only the objects that changed.
//!
//! The image itself already holds the symbol table, unwind table, function
//! starts and data-in-code entries; a patch decodes those from the output
//! and replaces the changed objects' share, found by their atoms' old
//! addresses. This state holds only what the image does not say: where
//! each atom is and how much room it has, which names other objects can
//! see, and where the import slots are.

use bald_id::NonMaxU32;
use bald_macho_incr_slots_state::{local_slots, objc_slots, selector_refs};

/// The state of the image whose `LC_UUID` is `uuid`.
pub struct IncrState {
    /// Dylib ordinals made optional by their imports, rather than explicit
    /// weak-library options: a patch can make these required again.
    pub optional_dylibs: Vec<u32>,
    pub uuid: [u8; 16],
    /// How much of the string table holds names, before the zero padding
    /// a patch appends to; 0 when unknown.
    pub strings_used: u64,
    /// The linked objects' bytes, as the full link read them: what a patch
    /// weighs its changed objects against.
    pub object_bytes: u64,
    /// A classic patch must refresh coalescing metadata when exports change.
    pub has_weak_exports: bool,
    pub has_weak_dylib_exports: bool,
    pub sections: Vec<SectionState>,
    pub globals: Vec<GlobalState>,
    pub imports: Vec<ImportState>,
    /// Internal names some code loads through a GOT slot of the image's.
    pub local_got: Vec<(String, u64)>,
    pub local_symbol_slots: local_slots::LocalSlots,
    pub objects: Vec<ObjectState>,
}

/// An output section, by index.
pub struct SectionState {
    pub segname: String,
    pub sectname: String,
    pub flags: u32,
    pub align_pow2: u32,
    pub addr: u64,
    /// File offset; 0 for zerofill.
    pub offset: u64,
    /// Its whole extent, reserve included.
    pub size: u64,
    /// Where its free reserve begins, relative to `addr`.
    pub cursor: u64,
}

/// A defined external or private-extern name.
pub struct GlobalState {
    pub name: String,
    pub addr: u64,
    /// The defining object, or None for a linker-made definition (stored
    /// as `u32::MAX`).
    pub definer: Option<NonMaxU32>,
    pub flags: u8,
}

impl GlobalState {
    /// Some object other than the definer refers to it.
    pub const SEEN_OUTSIDE: u8 = 1;
    /// A weak definition.
    pub const WEAK: u8 = 2;
    /// Its address holds a thunk to its code, which a patch moved: a
    /// 12-byte branch a later patch may point elsewhere.
    pub const THUNK: u8 = 4;
    /// An `N_ABS` symbol: `addr` is its value, which no slide moves.
    pub const ABSOLUTE: u8 = 8;
    /// A retained relocation uses a nonzero displacement from this address.
    /// Its code must remain here: an entry thunk cannot preserve that offset.
    pub const INTERIOR: u8 = 16;
    /// Storage allocated for tentative input definitions.
    pub const COMMON: u8 = 32;
    /// An original IR definition, including names optimized out of codegen.
    pub const LTO: u8 = 64;
}

/// A name bound to a dylib, with the image's slots for it. The state
/// records a slot it does not have as 0.
pub struct ImportState {
    pub name: String,
    pub ordinal: i64,
    pub weak: bool,
    /// The selected provider defines this name weakly, independently of reference strength.
    pub weak_definition: bool,
    pub stub: Option<u64>,
    pub got: Option<u64>,
    pub tlv: Option<u64>,
    /// A selector stub's slots, which make this a pseudo-import.
    pub objc: Option<objc_slots::ObjcSlot>,
}

/// An input object, by its name in the link (`path` or `archive(member)`).
pub struct ObjectState {
    pub name: String,
    /// Active common declarations, whose allocation a patch cannot rebuild.
    pub commons: u64,
    pub atoms: Vec<AtomState>,
    /// The globals and imports it refers to and does not define, by name.
    pub refs: Vec<String>,
    pub selector_refs: selector_refs::SelectorRefs,
    /// Sorted names this object declares as weak undefined references.
    pub weak_refs: Vec<String>,
    /// Sorted declarations with no reference from a retained atom.
    pub dead_refs: Vec<String>,
    /// The weak names it holds a copy of, winning or not, by name, and
    /// whether its copy is hidden: which copy wins, and whether the name
    /// stays visible, depends on them all.
    pub weak_copies: Vec<(String, bool)>,
}

/// A live atom: where it is, and how far it may grow there.
#[derive(Clone, Copy)]
pub struct AtomState {
    /// A hash of the first symbol naming its start, else of its section and
    /// position, which matches a changed object's atom to its old place.
    pub key: u64,
    pub addr: u64,
    pub size: u64,
    /// The room from `addr` that it may fill.
    pub slot: u64,
    pub out_sec: u32,
    /// Input section attributes, excluding its type.
    pub section_attrs: u32,
    /// It defines a name other objects may refer to, so it must stay put.
    pub pinned: bool,
    /// Another object's identical atom was folded into it: its bytes serve
    /// that object too.
    pub shared: bool,
}

const MAGIC: &[u8; 8] = b"BMOINC26";
/// The XXH3-128 of everything before it ends the file.
const CHECKSUM: usize = 16;
const HEADER: usize = 8 + 16 + 24 + 16 * (TABLES + 1);
const SECTION: usize = 72;
const GLOBAL: usize = 40;
const IMPORT: usize = 64;
const LOCAL_GOT: usize = 16;
const OBJECT: usize = 64;
const ATOM: usize = 40;
const REF: usize = 4;
const DEF: usize = 4;
const IMPORT_REF: usize = 8;
const WEAK_COPY: usize = 4;
const TABLES: usize = 13;
const LOCAL_SYMBOL_SLOT: usize = local_slots::WIDTH;
/// A weak copy's entry: its global's index, with this bit if it is hidden.
const HIDDEN_COPY: u32 = 1 << 31;

impl IncrState {
    /// The flat form [`StateView`] reads in place: fixed-size records,
    /// globals and imports sorted by name, and one block of names.
    pub fn encode(&self) -> Vec<u8> {
        let name_bytes = self.globals.iter().map(|g| g.name.len()).sum::<usize>()
            + self.imports.iter().map(|i| i.name.len()).sum::<usize>()
            + self.local_got.iter().map(|(name, _)| name.len()).sum::<usize>()
            + self.objects.iter().map(|o| o.name.len()).sum::<usize>();
        let mut names = Vec::with_capacity(name_bytes);
        let mut name = |text: &str| -> [u8; 8] {
            let offset = names.len() as u32;
            names.extend_from_slice(text.as_bytes());
            let mut field = [0u8; 8];
            field[..4].copy_from_slice(&offset.to_le_bytes());
            field[4..].copy_from_slice(&(text.len() as u32).to_le_bytes());
            field
        };
        let mut sections = Vec::with_capacity(self.sections.len() * SECTION);
        for section in &self.sections {
            sections.extend_from_slice(&fixed16(&section.segname));
            sections.extend_from_slice(&fixed16(&section.sectname));
            sections
                .extend_from_slice(&(u64::from(section.flags) | (u64::from(section.align_pow2) << 32)).to_le_bytes());
            for value in [section.addr, section.offset, section.size, section.cursor] {
                sections.extend_from_slice(&value.to_le_bytes());
            }
        }
        let mut globals_sorted: Vec<&GlobalState> = self.globals.iter().collect();
        globals_sorted.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        let index_of: rustc_hash::FxHashMap<&str, u32> =
            (globals_sorted.iter().enumerate()).map(|(index, global)| (global.name.as_str(), index as u32)).collect();
        // How many objects refer to each global, and which each defines.
        let mut users = vec![0u32; globals_sorted.len()];
        let mut defines: Vec<Vec<u32>> = vec![Vec::new(); self.objects.len()];
        // How many objects hold a weak copy of each, and a visible one;
        // serialize their copies once, retaining just the per-object counts.
        let mut copies = vec![(0u32, 0u32); globals_sorted.len()];
        let mut weak_copies = Vec::new();
        let mut held_counts = Vec::with_capacity(self.objects.len());
        for object in &self.objects {
            for name in &object.refs {
                if let Some(&index) = index_of.get(name.as_str()) {
                    users[index as usize] += 1;
                }
            }
            let start = weak_copies.len() / WEAK_COPY;
            for entry in (object.weak_copies.iter()).filter_map(|(name, hidden)| {
                let index = *index_of.get(name.as_str())?;
                let count = &mut copies[index as usize];
                count.0 += 1;
                count.1 += u32::from(!hidden);
                Some(if *hidden { index | HIDDEN_COPY } else { index })
            }) {
                weak_copies.extend_from_slice(&entry.to_le_bytes());
            }
            held_counts.push(weak_copies.len() / WEAK_COPY - start);
        }
        let mut globals = Vec::with_capacity(self.globals.len() * GLOBAL);
        let mut has_lto_definitions = false;
        for (index, global) in globals_sorted.iter().enumerate() {
            has_lto_definitions |= global.flags & GlobalState::LTO != 0;
            globals.extend_from_slice(&name(&global.name));
            globals.extend_from_slice(&global.addr.to_le_bytes());
            globals.extend_from_slice(&NonMaxU32::encode(global.definer).to_le_bytes());
            globals.extend_from_slice(&u32::from(global.flags).to_le_bytes());
            globals.extend_from_slice(&users[index].to_le_bytes());
            globals.extend_from_slice(&copies[index].0.to_le_bytes());
            globals.extend_from_slice(&copies[index].1.to_le_bytes());
            globals.extend_from_slice(&0u32.to_le_bytes());
            if let Some(list) = (global.definer).and_then(|object| defines.get_mut(object.index())) {
                list.push(index as u32);
            }
        }
        let mut imports_sorted: Vec<&ImportState> = self.imports.iter().collect();
        imports_sorted.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        // Selector dependencies use numeric stub addresses, so their pseudo
        // names never enter an object's ordinary import-reference table.
        let mut import_of = rustc_hash::FxHashMap::with_capacity_and_hasher(imports_sorted.len(), Default::default());
        for (index, import) in imports_sorted.iter().enumerate().filter(|(_, i)| i.objc.is_none()) {
            import_of.insert(import.name.as_str(), index as u32);
        }
        let mut import_users = vec![(0u32, 0u32); imports_sorted.len()];
        for object in &self.objects {
            for name in &object.refs {
                if let Some(&index) = import_of.get(name.as_str()) {
                    let counts = &mut import_users[index as usize];
                    counts.0 += u32::from(object.dead_refs.binary_search(name).is_err());
                    counts.1 += u32::from(object.weak_refs.binary_search(name).is_err());
                }
            }
        }
        let mut imports = Vec::with_capacity(self.imports.len() * IMPORT);
        for (import, users) in imports_sorted.into_iter().zip(import_users) {
            imports.extend_from_slice(&name(&import.name));
            let meta = import.objc;
            let packed_users = u64::from(users.0) | (u64::from(users.1) << 32);
            for value in [
                meta.map_or(import.ordinal as u64, |slot| slot.span),
                meta.map_or(u64::from(import.weak) | (u64::from(import.weak_definition) << 1), |slot| slot.selref),
                meta.map_or(import.stub.unwrap_or(0), |slot| slot.string),
                import.got.unwrap_or(0),
                import.tlv.unwrap_or(0),
                meta.map_or(0, |slot| slot.stub),
                meta.map_or(packed_users, |slot| slot.users),
            ] {
                imports.extend_from_slice(&value.to_le_bytes());
            }
        }
        let mut local_got = Vec::with_capacity(self.local_got.len() * LOCAL_GOT);
        for (local, slot) in &self.local_got {
            local_got.extend_from_slice(&name(local));
            local_got.extend_from_slice(&slot.to_le_bytes());
        }
        let mut selectors = Vec::new();
        let mut objects = Vec::with_capacity(self.objects.len() * OBJECT);
        let mut atoms = Vec::new();
        let mut refs = Vec::new();
        let mut defs = Vec::new();
        let mut import_refs = Vec::new();
        let mut has_weak_import_refs = false;
        let mut copy_at = 0usize;
        for ((object, defined), &copy_count) in self.objects.iter().zip(&defines).zip(&held_counts) {
            objects.extend_from_slice(&name(&object.name));
            objects.extend_from_slice(&((atoms.len() / ATOM) as u32).to_le_bytes());
            objects.extend_from_slice(&(object.atoms.len() as u32).to_le_bytes());
            let start = refs.len() / REF;
            objects.extend_from_slice(&(start as u32).to_le_bytes());
            for index in (object.refs.iter()).filter_map(|name| index_of.get(name.as_str())) {
                refs.extend_from_slice(&index.to_le_bytes());
            }
            objects.extend_from_slice(&((refs.len() / REF - start) as u32).to_le_bytes());
            objects.extend_from_slice(&((defs.len() / DEF) as u32).to_le_bytes());
            objects.extend_from_slice(&(defined.len() as u32).to_le_bytes());
            for index in defined {
                defs.extend_from_slice(&index.to_le_bytes());
            }
            let start = import_refs.len() / IMPORT_REF;
            objects.extend_from_slice(&(start as u32).to_le_bytes());
            for index in (object.refs.iter()).filter_map(|name| {
                let index = *import_of.get(name.as_str())?;
                let weak = object.weak_refs.binary_search(name).is_ok();
                has_weak_import_refs |= weak;
                Some(
                    u64::from(index)
                        | (u64::from(weak) << 32)
                        | (u64::from(object.dead_refs.binary_search(name).is_ok()) << 33),
                )
            }) {
                import_refs.extend_from_slice(&index.to_le_bytes());
            }
            objects.extend_from_slice(&((import_refs.len() / IMPORT_REF - start) as u32).to_le_bytes());
            objects.extend_from_slice(&(copy_at as u32).to_le_bytes());
            objects.extend_from_slice(&(copy_count as u32).to_le_bytes());
            copy_at += copy_count;
            objects.extend_from_slice(&((selectors.len() / selector_refs::WIDTH) as u32).to_le_bytes());
            objects.extend_from_slice(&(object.selector_refs.len() as u32).to_le_bytes());
            selectors.extend_from_slice(object.selector_refs.encoded());
            objects.extend_from_slice(&object.commons.to_le_bytes());
            for atom in &object.atoms {
                for value in [atom.key, atom.addr, atom.size, atom.slot] {
                    atoms.extend_from_slice(&value.to_le_bytes());
                }
                atoms.extend_from_slice(&atom.out_sec.to_le_bytes());
                let flags = atom.section_attrs | u32::from(atom.pinned) | u32::from(atom.shared) << 1;
                atoms.extend_from_slice(&flags.to_le_bytes());
            }
        }
        let local_symbols = self.local_symbol_slots.encoded();
        let optional: Vec<u8> = self.optional_dylibs.iter().flat_map(|ordinal| ordinal.to_le_bytes()).collect();
        let tables: [(&[u8], usize); TABLES] = [
            (&sections, self.sections.len()),
            (&globals, self.globals.len()),
            (&imports, self.imports.len()),
            (&local_got, self.local_got.len()),
            (&objects, self.objects.len()),
            (&atoms, atoms.len() / ATOM),
            (&refs, refs.len() / REF),
            (&defs, defs.len() / DEF),
            (&import_refs, import_refs.len() / IMPORT_REF),
            (&weak_copies, weak_copies.len() / WEAK_COPY),
            (&optional, self.optional_dylibs.len()),
            (local_symbols, self.local_symbol_slots.len()),
            (&selectors, selectors.len() / selector_refs::WIDTH),
        ];
        let mut out = Vec::with_capacity(
            HEADER + CHECKSUM + names.len() + tables.iter().map(|(table, _)| table.len()).sum::<usize>(),
        );
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.uuid);
        out.extend_from_slice(&self.strings_used.to_le_bytes());
        out.extend_from_slice(&self.object_bytes.to_le_bytes());
        out.extend_from_slice(
            &(u64::from(has_weak_import_refs)
                | (u64::from(self.has_weak_dylib_exports) << 1)
                | (u64::from(self.has_weak_exports) << 2)
                | (u64::from(has_lto_definitions) << 3))
                .to_le_bytes(),
        );
        let mut at = HEADER as u64;
        for (table, count) in tables {
            out.extend_from_slice(&at.to_le_bytes());
            out.extend_from_slice(&(count as u64).to_le_bytes());
            at += table.len() as u64;
        }
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&(names.len() as u64).to_le_bytes());
        for (table, _) in tables {
            out.extend_from_slice(table);
        }
        out.extend_from_slice(&names);
        out.extend_from_slice(&checksum(&out));
        out
    }

    /// Replace the state at `path` atomically.
    pub fn save(&self, path: &std::path::Path) -> Option<()> {
        bald_atomic_write::replace(path, &self.encode()).ok()
    }
}

fn fixed16(text: &str) -> [u8; 16] {
    let mut field = [0u8; 16];
    let bytes = &text.as_bytes()[..text.len().min(16)];
    field[..bytes.len()].copy_from_slice(bytes);
    field
}

/// The checksum sealing `bytes`: a hash of its 4 MiB chunks' hashes, which
/// the chunks' threads compute at once.
fn checksum(bytes: &[u8]) -> [u8; CHECKSUM] {
    use rayon::prelude::*;
    let chunks: Vec<u8> = (bytes.par_chunks(4 << 20))
        .map(|chunk| twox_hash::XxHash3_128::oneshot(chunk).to_le_bytes())
        .collect::<Vec<_>>()
        .concat();
    twox_hash::XxHash3_128::oneshot(&chunks).to_le_bytes()
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default())
}

/// An encoded state, read in place.
#[derive(Clone, Copy)]
pub struct StateView<'a> {
    pub uuid: [u8; 16],
    pub strings_used: u64,
    pub object_bytes: u64,
    pub has_lto_definitions: bool,
    pub has_weak_import_refs: bool,
    pub has_weak_exports: bool,
    pub has_weak_dylib_exports: bool,
    has_dead_import_refs: bool,
    bytes: &'a [u8],
    tables: [(&'a [u8], usize); TABLES],
    names: &'a str,
}

/// The image UUID and object names a state records, read alone: without
/// the checksum or the rest, which a plain-byte patch neither reads nor
/// keeps but for a checked copy it renames after the link.
pub struct ObjectNames<'a> {
    pub uuid: [u8; 16],
    pub names: Vec<&'a str>,
}

impl<'a> ObjectNames<'a> {
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < HEADER + CHECKSUM || &bytes[..8] != MAGIC {
            return None;
        }
        let bytes = &bytes[..bytes.len() - CHECKSUM];
        let table = |index: usize| -> Option<(usize, usize)> {
            Some((
                usize::try_from(u64_at(bytes, 48 + index * 16)).ok()?,
                usize::try_from(u64_at(bytes, 56 + index * 16)).ok()?,
            ))
        };
        let ((objects, count), (names, len)) = (table(4)?, table(TABLES)?);
        let names = bytes.get(names..names.checked_add(len)?)?;
        let records = bytes.get(objects..objects.checked_add(count.checked_mul(OBJECT)?)?)?;
        let names = (records.as_chunks::<OBJECT>().0.iter())
            .map(|record| {
                let (offset, len) = (u32_at(record, 0) as usize, u32_at(record, 4) as usize);
                std::str::from_utf8(names.get(offset..offset.checked_add(len)?)?).ok()
            })
            .collect::<Option<_>>()?;
        Some(Self { uuid: bytes[8..24].try_into().ok()?, names })
    }
}

/// A global read from a [`StateView`].
pub struct Global<'a> {
    pub name: &'a str,
    pub addr: u64,
    pub definer: Option<NonMaxU32>,
    pub flags: u8,
}

/// An import read from a [`StateView`].
pub struct Import<'a> {
    pub name: &'a str,
    pub ordinal: i64,
    pub weak: bool,
    /// The selected provider defines this name weakly, independently of reference strength.
    pub weak_definition: bool,
    pub stub: Option<u64>,
    pub got: Option<u64>,
    pub tlv: Option<u64>,
    /// A selector stub's slots, which make this a pseudo-import.
    pub objc: Option<objc_slots::ObjcSlot>,
}

impl<'a> StateView<'a> {
    /// `None` unless `bytes` is a complete, intact state of this version
    /// whose every run and index lies within its tables.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < HEADER + CHECKSUM || &bytes[..8] != MAGIC {
            return None;
        }
        let (bytes, checksum) = bytes.split_at(bytes.len() - CHECKSUM);
        if self::checksum(bytes) != checksum {
            return None;
        }
        let uuid = bytes[8..24].try_into().ok()?;
        let mut tables = [(&bytes[..0], 0); TABLES];
        let widths = [
            SECTION,
            GLOBAL,
            IMPORT,
            LOCAL_GOT,
            OBJECT,
            ATOM,
            REF,
            DEF,
            IMPORT_REF,
            WEAK_COPY,
            4,
            LOCAL_SYMBOL_SLOT,
            selector_refs::WIDTH,
        ];
        for (index, width) in widths.into_iter().enumerate() {
            let at = usize::try_from(u64_at(bytes, 48 + index * 16)).ok()?;
            let count = usize::try_from(u64_at(bytes, 56 + index * 16)).ok()?;
            let end = at.checked_add(count.checked_mul(width)?)?;
            tables[index] = (bytes.get(at..end)?, count);
        }
        let at = usize::try_from(u64_at(bytes, 48 + TABLES * 16)).ok()?;
        let len = usize::try_from(u64_at(bytes, 56 + TABLES * 16)).ok()?;
        let names = std::str::from_utf8(bytes.get(at..at.checked_add(len)?)?).ok()?;
        let mut view = (at + len == bytes.len()).then_some(Self {
            bytes,
            uuid,
            strings_used: u64_at(bytes, 24),
            object_bytes: u64_at(bytes, 32),
            has_lto_definitions: u64_at(bytes, 40) & 8 != 0,
            has_weak_import_refs: u64_at(bytes, 40) & 1 != 0,
            has_weak_exports: u64_at(bytes, 40) & 4 != 0,
            has_weak_dylib_exports: u64_at(bytes, 40) & 2 != 0,
            has_dead_import_refs: false,
            tables,
            names,
        })?;
        let mut has_dead = false;
        let valid = view.valid(&mut has_dead);
        view.has_dead_import_refs = has_dead;
        valid.then_some(view)
    }

    /// Preserve every layout table after a proven byte-only edit, replacing
    /// the image UUID and sealing the result with a fresh checksum.
    pub fn encode_with_uuid(&self, uuid: [u8; 16]) -> Vec<u8> {
        let mut bytes = self.bytes.to_vec();
        bytes[8..24].copy_from_slice(&uuid);
        bytes.extend_from_slice(&checksum(&bytes));
        bytes
    }

    /// As `encode_with_uuid`, with each object `rename` names anew: in
    /// place, so `None` where a new name's length differs.
    pub fn encode_renamed(&self, uuid: [u8; 16], rename: impl Fn(&str) -> Option<String>) -> Option<Vec<u8>> {
        let mut bytes = self.bytes.to_vec();
        let names = self.names.as_ptr() as usize - self.bytes.as_ptr() as usize;
        for index in 0..self.object_count() {
            let field = self.record(4, OBJECT, index);
            let Some(new) = rename(self.name(field)) else { continue };
            let (offset, len) = (names + u32_at(field, 0) as usize, u32_at(field, 4) as usize);
            (new.len() == len).then(|| bytes[offset..offset + len].copy_from_slice(new.as_bytes()))?;
        }
        bytes[8..24].copy_from_slice(&uuid);
        bytes.extend_from_slice(&checksum(&bytes));
        Some(bytes)
    }

    /// Every object's runs lie within their tables, and every index and
    /// section number they hold names an entry: the accessors index freely.
    fn valid(&self, has_dead: &mut bool) -> bool {
        let count = |table: usize| self.tables[table].1;
        let within =
            |(start, len): (usize, usize), table: usize| start.checked_add(len).is_some_and(|end| end <= count(table));
        selector_refs::valid(self.tables[12].0)
            && (0..count(11)).all(|index| {
                let record = self.record(11, LOCAL_SYMBOL_SLOT, index);
                (u32_at(record, 0) as usize) < self.object_count()
                    && u32_at(record, 4) != 0
                    && u64_at(record, 8).checked_add(u64::from(u32_at(record, 4)) * 8).is_some()
            })
            && (0..self.object_count()).all(|object| {
                within(self.object_run(object, 8), 5)
                    && within(self.object_run(object, 16), 6)
                    && within(self.object_run(object, 24), 7)
                    && within(self.object_run(object, 32), 8)
                    && within(self.object_run(object, 40), 9)
                    && within(self.object_run(object, 48), 12)
            })
            && (0..count(5)).all(|atom| (u32_at(self.record(5, ATOM, atom), 32) as usize) < count(0))
            && (0..count(6)).all(|at| (u32_at(self.record(6, REF, at), 0) as usize) < count(1))
            && (0..count(7)).all(|at| (u32_at(self.record(7, DEF, at), 0) as usize) < count(1))
            && (0..count(8)).all(|at| {
                let entry = self.record(8, IMPORT_REF, at);
                *has_dead |= u32_at(entry, 4) & 2 != 0;
                (u32_at(entry, 0) as usize) < count(2)
            })
            && (0..count(9)).all(|at| ((u32_at(self.record(9, WEAK_COPY, at), 0) & !HIDDEN_COPY) as usize) < count(1))
    }

    fn record(&self, table: usize, width: usize, index: usize) -> &'a [u8] {
        &self.tables[table].0[index * width..(index + 1) * width]
    }

    fn name_bytes(&self, field: &[u8]) -> &'a [u8] {
        let (offset, len) = (u32_at(field, 0) as usize, u32_at(field, 4) as usize);
        self.names.as_bytes().get(offset..offset + len).unwrap_or_default()
    }

    fn name(&self, field: &[u8]) -> &'a str {
        let (offset, len) = (u32_at(field, 0) as usize, u32_at(field, 4) as usize);
        self.names.get(offset..offset.saturating_add(len)).unwrap_or_default()
    }

    pub fn section_count(&self) -> usize {
        self.tables[0].1
    }

    pub fn section(&self, index: usize) -> SectionState {
        let record = self.record(0, SECTION, index);
        let text = |range: std::ops::Range<usize>| {
            let field = &record[range];
            let len = field.iter().position(|&byte| byte == 0).unwrap_or(16);
            String::from_utf8_lossy(&field[..len]).into_owned()
        };
        SectionState {
            segname: text(0..16),
            sectname: text(16..32),
            flags: u64_at(record, 32) as u32,
            align_pow2: u32_at(record, 36),
            addr: u64_at(record, 40),
            offset: u64_at(record, 48),
            size: u64_at(record, 56),
            cursor: u64_at(record, 64),
        }
    }

    pub fn global_at(&self, index: usize) -> Global<'a> {
        let record = self.record(1, GLOBAL, index);
        Global {
            name: self.name(record),
            addr: u64_at(record, 8),
            definer: NonMaxU32::new(u32_at(record, 16)),
            flags: u32_at(record, 20) as u8,
        }
    }

    pub fn global_count(&self) -> usize {
        self.tables[1].1
    }

    /// The global named `name`, by binary search.
    pub fn global(&self, name: &str) -> Option<Global<'a>> {
        self.global_index(name).map(|index| self.global_at(index))
    }

    /// The index of the global named `name`.
    pub fn global_index(&self, name: &str) -> Option<usize> {
        self.global_index_bytes(name.as_bytes())
    }

    /// The index of the global whose name is `name`.
    pub fn global_index_bytes(&self, name: &[u8]) -> Option<usize> {
        let (mut low, mut high) = (0, self.global_count());
        while low < high {
            let middle = (low + high) / 2;
            let record = self.record(1, GLOBAL, middle);
            match self.name_bytes(record).cmp(name) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(middle),
            }
        }
        None
    }

    /// How many objects refer to global `index`.
    pub fn users(&self, index: usize) -> u32 {
        u32_at(self.record(1, GLOBAL, index), 24)
    }

    /// How many objects hold a weak copy of global `index`, and how many
    /// of those copies are visible.
    pub fn weak_copy_counts(&self, index: usize) -> (u32, u32) {
        let record = self.record(1, GLOBAL, index);
        (u32_at(record, 28), u32_at(record, 32))
    }

    /// The weak names object `index` holds a copy of, by global index, and
    /// whether its copy is hidden.
    pub fn weak_copies(&self, index: usize) -> impl Iterator<Item = (usize, bool)> + '_ {
        let (start, count) = self.object_run(index, 40);
        (start..start + count).map(|at| {
            let entry = u32_at(self.record(9, WEAK_COPY, at), 0);
            ((entry & !HIDDEN_COPY) as usize, entry & HIDDEN_COPY != 0)
        })
    }

    /// The globals object `index` defines, by index.
    pub fn defines(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        let (start, count) = self.object_run(index, 24);
        (start..start + count).map(|at| u32_at(self.record(7, DEF, at), 0) as usize)
    }

    /// The globals object `index` refers to, by index.
    pub fn refs(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        let (start, count) = self.object_run(index, 16);
        (start..start + count).map(|at| u32_at(self.record(6, REF, at), 0) as usize)
    }

    /// Import declarations: index, weak flag, and retained-reference flag.
    pub fn import_declarations(&self, index: usize) -> impl Iterator<Item = (usize, bool, bool)> + '_ {
        let (start, count) = self.object_run(index, 32);
        (start..start + count).map(|at| {
            let entry = self.record(8, IMPORT_REF, at);
            let flags = u32_at(entry, 4);
            (u32_at(entry, 0) as usize, flags & 1 != 0, flags & 2 == 0)
        })
    }

    /// The imports retained atoms of object `index` reference.
    pub fn import_refs(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        self.import_declarations(index).filter_map(|(index, _, live)| live.then_some(index))
    }

    /// Import declarations with no retained relocation in this object.
    pub fn dead_import_refs(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        self.import_declarations(index)
            .take(if self.has_dead_import_refs { usize::MAX } else { 0 })
            .filter_map(|(index, _, live)| (!live).then_some(index))
    }

    /// Each import declaration, with its object-specific weak flag.
    pub fn import_ref_strengths(&self, index: usize) -> impl Iterator<Item = (usize, bool)> + '_ {
        self.import_declarations(index).map(|(index, weak, _)| (index, weak))
    }

    /// Strong declarations include dead atoms, so this can exceed live users.
    pub fn strong_import_users(&self, index: usize) -> u32 {
        (u64_at(self.record(2, IMPORT, index), 56) >> 32) as u32
    }

    /// How many objects have a retained reference to import `index`.
    pub fn import_users(&self, index: usize) -> u32 {
        u64_at(self.record(2, IMPORT, index), 56) as u32
    }

    /// The index of the import named `name`.
    pub fn import_index(&self, name: &str) -> Option<usize> {
        let (mut low, mut high) = (0, self.tables[2].1);
        while low < high {
            let middle = (low + high) / 2;
            match self.import_at(middle).name.cmp(name) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(middle),
            }
        }
        None
    }

    pub fn import_at(&self, index: usize) -> Import<'a> {
        let record = self.record(2, IMPORT, index);
        let stub = u64_at(record, 48);
        let objc = (stub != 0).then(|| objc_slots::ObjcSlot {
            stub,
            span: u64_at(record, 8),
            selref: u64_at(record, 16),
            string: u64_at(record, 24),
            users: u64_at(record, 56),
        });
        Import {
            name: self.name(record),
            ordinal: if stub == 0 { u64_at(record, 8) as i64 } else { 0 },
            weak: stub == 0 && u64_at(record, 16) & 1 != 0,
            weak_definition: stub == 0 && u64_at(record, 16) & 2 != 0,
            stub: Some(u64_at(record, 24)).filter(|&slot| stub == 0 && slot != 0),
            got: Some(u64_at(record, 32)).filter(|&slot| slot != 0),
            tlv: Some(u64_at(record, 40)).filter(|&slot| slot != 0),
            objc,
        }
    }

    /// Dylibs automatically made optional by the full link.
    pub fn optional_dylibs(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.tables[10].1).map(|index| u32_at(self.record(10, 4, index), 0))
    }

    /// Every import, sorted by name.
    pub fn imports(&self) -> impl Iterator<Item = Import<'a>> + '_ {
        (0..self.tables[2].1).map(|index| self.import_at(index))
    }

    /// The import named `name`, by binary search.
    pub fn import(&self, name: &str) -> Option<Import<'a>> {
        self.import_index(name).map(|index| self.import_at(index))
    }

    /// Every internal name with a GOT slot, and the slot.
    pub fn local_got(&self) -> impl Iterator<Item = (&'a str, u64)> + '_ {
        (0..self.tables[3].1).map(|index| {
            let record = self.record(3, LOCAL_GOT, index);
            (self.name(record), u64_at(record, 8))
        })
    }

    pub fn encoded_local_slots(&self) -> &'a [u8] {
        self.tables[11].0
    }
    pub fn local_symbol_slots(&self) -> impl Iterator<Item = local_slots::LocalSlot> + '_ {
        (0..self.tables[11].1).flat_map(|index| {
            let record = self.record(11, LOCAL_SYMBOL_SLOT, index);
            (0..u32_at(record, 4)).map(move |cell| local_slots::LocalSlot {
                object: u32_at(record, 0),
                slot: u64_at(record, 8) + u64::from(cell) * 8,
            })
        })
    }

    pub fn objc_slots(&self) -> impl Iterator<Item = objc_slots::ObjcSlot> + '_ {
        self.imports().filter_map(|import| import.objc)
    }
    pub fn encoded_selector_refs(&self, object: usize) -> &'a [u8] {
        if object >= self.object_count() {
            return &[];
        }
        let (start, len) = self.object_run(object, 48);
        &self.tables[12].0[start * selector_refs::WIDTH..(start + len) * selector_refs::WIDTH]
    }
    pub fn selector_refs(&self, object: usize) -> impl Iterator<Item = u64> + '_ {
        selector_refs::values(self.encoded_selector_refs(object))
    }

    pub fn object_count(&self) -> usize {
        self.tables[4].1
    }

    /// The active common-allocation declarations this object held.
    pub fn object_commons(&self, index: usize) -> u64 {
        u64_at(self.record(4, OBJECT, index), 56)
    }
    /// Object `index`'s name; empty for an object a patch adds.
    pub fn object_name(&self, index: usize) -> &'a str {
        if index >= self.object_count() {
            return "";
        }
        self.name(self.record(4, OBJECT, index))
    }

    /// The (start, count) run at `field` of object `index`'s record: none
    /// for an object the state does not hold.
    fn object_run(&self, index: usize, field: usize) -> (usize, usize) {
        if index >= self.object_count() {
            return (0, 0);
        }
        let record = self.record(4, OBJECT, index);
        (u32_at(record, field) as usize, u32_at(record, field + 4) as usize)
    }

    /// The live atoms of object `index`.
    pub fn atoms(&self, index: usize) -> impl Iterator<Item = AtomState> + '_ {
        let (start, count) = self.object_run(index, 8);
        (start..start + count).map(|atom| {
            let record = self.record(5, ATOM, atom);
            AtomState {
                key: u64_at(record, 0),
                addr: u64_at(record, 8),
                size: u64_at(record, 16),
                slot: u64_at(record, 24),
                out_sec: u32_at(record, 32),
                section_attrs: u32_at(record, 36) & !0xff,
                pinned: u32_at(record, 36) & 1 != 0,
                shared: u32_at(record, 36) & 2 != 0,
            }
        })
    }
}

/// Where the state for the relink cache at `cache` lives.
pub fn path_beside(cache: &std::path::Path) -> std::path::PathBuf {
    bald_input_cache_io::side_file(cache, ".macho-incremental")
}

/// The key of an atom: a hash of the bytes naming it.
pub fn key(name: &[u8]) -> u64 {
    // FNV-1a: stable across builds and hosts, unlike a seeded hasher.
    name.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3))
}
