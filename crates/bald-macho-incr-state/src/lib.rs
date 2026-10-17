//! What an incremental Mach-O link records so that a later link can
//! re-place only the objects that changed (docs/macho-incremental.md).
//!
//! The image itself already holds the symbol table, unwind table, function
//! starts and data-in-code entries; a patch decodes those from the output
//! and replaces the changed objects' share, found by their atoms' old
//! addresses. This state holds only what the image does not say: where
//! each atom is and how much room it has, which names other objects can
//! see, and where the import slots are.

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
    pub has_weak_dylib_exports: bool,
    pub sections: Vec<SectionState>,
    pub globals: Vec<GlobalState>,
    pub imports: Vec<ImportState>,
    /// Internal names some code loads through a GOT slot of the image's.
    pub local_got: Vec<(String, u64)>,
    pub objects: Vec<ObjectState>,
}

/// An output section, by index.
pub struct SectionState {
    pub segname: String,
    pub sectname: String,
    pub flags: u32,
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
    /// The defining object, or `u32::MAX` for a linker-made definition.
    pub definer: u32,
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
}

/// A name bound to a dylib, with the image's slots for it (0 for none).
pub struct ImportState {
    pub name: String,
    pub ordinal: i64,
    pub weak: bool,
    pub stub: u64,
    pub got: u64,
    pub tlv: u64,
    pub objc_stub: u64,
}

/// An input object, by its name in the link (`path` or `archive(member)`).
pub struct ObjectState {
    pub name: String,
    pub atoms: Vec<AtomState>,
    /// The globals and imports it refers to and does not define, by name.
    pub refs: Vec<String>,
    /// Sorted names this object declares as weak undefined references.
    pub weak_refs: Vec<String>,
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
    /// It defines a name other objects may refer to, so it must stay put.
    pub pinned: bool,
    /// Another object's identical atom was folded into it: its bytes serve
    /// that object too.
    pub shared: bool,
}

const MAGIC: &[u8; 8] = b"BMOINC13";
/// The XXH3-128 of everything before it ends the file.
const CHECKSUM: usize = 16;
const HEADER: usize = 8 + 16 + 24 + 16 * (TABLES + 1);
const SECTION: usize = 72;
const GLOBAL: usize = 40;
const IMPORT: usize = 64;
const LOCAL_GOT: usize = 16;
const OBJECT: usize = 48;
const ATOM: usize = 40;
const REF: usize = 4;
const DEF: usize = 4;
const IMPORT_REF: usize = 8;
const WEAK_COPY: usize = 4;
const TABLES: usize = 11;
/// A weak copy's entry: its global's index, with this bit if it is hidden.
const HIDDEN_COPY: u32 = 1 << 31;

impl IncrState {
    /// The flat form [`StateView`] reads in place: fixed-size records,
    /// globals and imports sorted by name, and one block of names.
    pub fn encode(&self) -> Vec<u8> {
        let mut names = Vec::new();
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
            sections.extend_from_slice(&u64::from(section.flags).to_le_bytes());
            for value in [section.addr, section.offset, section.size, section.cursor] {
                sections.extend_from_slice(&value.to_le_bytes());
            }
        }
        let mut globals_sorted: Vec<&GlobalState> = self.globals.iter().collect();
        globals_sorted.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        let index_of: rustc_hash::FxHashMap<&str, u32> = (globals_sorted.iter().enumerate())
            .map(|(index, global)| (global.name.as_str(), index as u32))
            .collect();
        // How many objects refer to each global, and which each defines.
        let mut users = vec![0u32; globals_sorted.len()];
        let mut defines: Vec<Vec<u32>> = vec![Vec::new(); self.objects.len()];
        // How many objects hold a weak copy of each, and a visible one;
        // each object's copies, as entries.
        let mut copies = vec![(0u32, 0u32); globals_sorted.len()];
        let mut held: Vec<Vec<u32>> = Vec::with_capacity(self.objects.len());
        for object in &self.objects {
            for name in &object.refs {
                if let Some(&index) = index_of.get(name.as_str()) {
                    users[index as usize] += 1;
                }
            }
            held.push(
                (object.weak_copies.iter())
                    .filter_map(|(name, hidden)| {
                        let index = *index_of.get(name.as_str())?;
                        let count = &mut copies[index as usize];
                        count.0 += 1;
                        count.1 += u32::from(!hidden);
                        Some(if *hidden { index | HIDDEN_COPY } else { index })
                    })
                    .collect(),
            );
        }
        let mut globals = Vec::with_capacity(self.globals.len() * GLOBAL);
        for (index, global) in globals_sorted.iter().enumerate() {
            globals.extend_from_slice(&name(&global.name));
            globals.extend_from_slice(&global.addr.to_le_bytes());
            globals.extend_from_slice(&global.definer.to_le_bytes());
            globals.extend_from_slice(&u32::from(global.flags).to_le_bytes());
            globals.extend_from_slice(&users[index].to_le_bytes());
            globals.extend_from_slice(&copies[index].0.to_le_bytes());
            globals.extend_from_slice(&copies[index].1.to_le_bytes());
            globals.extend_from_slice(&0u32.to_le_bytes());
            if let Some(list) = defines.get_mut(global.definer as usize) {
                list.push(index as u32);
            }
        }
        let mut imports_sorted: Vec<&ImportState> = self.imports.iter().collect();
        imports_sorted.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        let import_of: rustc_hash::FxHashMap<&str, u32> = (imports_sorted.iter().enumerate())
            .map(|(index, import)| (import.name.as_str(), index as u32))
            .collect();
        let mut import_users = vec![(0u32, 0u32); imports_sorted.len()];
        for object in &self.objects {
            for name in &object.refs {
                if let Some(&index) = import_of.get(name.as_str()) {
                    let counts = &mut import_users[index as usize];
                    counts.0 += 1;
                    counts.1 += u32::from(object.weak_refs.binary_search(name).is_err());
                }
            }
        }
        let mut imports = Vec::with_capacity(self.imports.len() * IMPORT);
        for (import, users) in imports_sorted.into_iter().zip(import_users) {
            imports.extend_from_slice(&name(&import.name));
            imports.extend_from_slice(&import.ordinal.to_le_bytes());
            imports.extend_from_slice(&u64::from(import.weak).to_le_bytes());
            for value in [import.stub, import.got, import.tlv, import.objc_stub] {
                imports.extend_from_slice(&value.to_le_bytes());
            }
            imports.extend_from_slice(
                &(u64::from(users.0) | (u64::from(users.1) << 32)).to_le_bytes(),
            );
        }
        let mut local_got = Vec::with_capacity(self.local_got.len() * LOCAL_GOT);
        for (local, slot) in &self.local_got {
            local_got.extend_from_slice(&name(local));
            local_got.extend_from_slice(&slot.to_le_bytes());
        }
        let mut objects = Vec::with_capacity(self.objects.len() * OBJECT);
        let mut atoms = Vec::new();
        let mut refs = Vec::new();
        let mut defs = Vec::new();
        let mut import_refs = Vec::new();
        let mut has_weak_import_refs = false;
        let mut weak_copies = Vec::new();
        for ((object, defined), held) in self.objects.iter().zip(&defines).zip(&held) {
            objects.extend_from_slice(&name(&object.name));
            objects.extend_from_slice(&((atoms.len() / ATOM) as u32).to_le_bytes());
            objects.extend_from_slice(&(object.atoms.len() as u32).to_le_bytes());
            let known: Vec<u32> = (object.refs.iter())
                .filter_map(|name| index_of.get(name.as_str()).copied())
                .collect();
            objects.extend_from_slice(&((refs.len() / REF) as u32).to_le_bytes());
            objects.extend_from_slice(&(known.len() as u32).to_le_bytes());
            for index in known {
                refs.extend_from_slice(&index.to_le_bytes());
            }
            objects.extend_from_slice(&((defs.len() / DEF) as u32).to_le_bytes());
            objects.extend_from_slice(&(defined.len() as u32).to_le_bytes());
            for index in defined {
                defs.extend_from_slice(&index.to_le_bytes());
            }
            let used: Vec<u64> = (object.refs.iter())
                .filter_map(|name| {
                    let index = *import_of.get(name.as_str())?;
                    let weak = object.weak_refs.binary_search(name).is_ok();
                    has_weak_import_refs |= weak;
                    Some(u64::from(index) | (u64::from(weak) << 32))
                })
                .collect();
            objects.extend_from_slice(&((import_refs.len() / IMPORT_REF) as u32).to_le_bytes());
            objects.extend_from_slice(&(used.len() as u32).to_le_bytes());
            for index in used {
                import_refs.extend_from_slice(&index.to_le_bytes());
            }
            objects.extend_from_slice(&((weak_copies.len() / WEAK_COPY) as u32).to_le_bytes());
            objects.extend_from_slice(&(held.len() as u32).to_le_bytes());
            for entry in held {
                weak_copies.extend_from_slice(&entry.to_le_bytes());
            }
            for atom in &object.atoms {
                for value in [atom.key, atom.addr, atom.size, atom.slot] {
                    atoms.extend_from_slice(&value.to_le_bytes());
                }
                atoms.extend_from_slice(&atom.out_sec.to_le_bytes());
                let flags = u32::from(atom.pinned) | u32::from(atom.shared) << 1;
                atoms.extend_from_slice(&flags.to_le_bytes());
            }
        }
        let optional: Vec<u8> = self
            .optional_dylibs
            .iter()
            .flat_map(|ordinal| ordinal.to_le_bytes())
            .collect();
        let tables = [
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
        ];
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.uuid);
        out.extend_from_slice(&self.strings_used.to_le_bytes());
        out.extend_from_slice(&self.object_bytes.to_le_bytes());
        out.extend_from_slice(
            &(u64::from(has_weak_import_refs) | (u64::from(self.has_weak_dylib_exports) << 1))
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
        let checksum = twox_hash::XxHash3_128::oneshot(&out);
        out.extend_from_slice(&checksum.to_le_bytes());
        out
    }

    /// Replace the state at `path` atomically.
    pub fn save(&self, path: &std::path::Path) -> Option<()> {
        use std::io::Write as _;
        let parent = (path.parent())
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent).ok()?;
        file.write_all(&self.encode()).ok()?;
        file.persist(path).ok()?;
        Some(())
    }
}

fn fixed16(text: &str) -> [u8; 16] {
    let mut field = [0u8; 16];
    let bytes = &text.as_bytes()[..text.len().min(16)];
    field[..bytes.len()].copy_from_slice(bytes);
    field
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
    pub has_weak_import_refs: bool,
    pub has_weak_dylib_exports: bool,
    tables: [(&'a [u8], usize); TABLES],
    names: &'a [u8],
}

/// A global read from a [`StateView`].
pub struct Global<'a> {
    pub name: &'a str,
    pub addr: u64,
    pub definer: u32,
    pub flags: u8,
}

/// An import read from a [`StateView`].
pub struct Import<'a> {
    pub name: &'a str,
    pub ordinal: i64,
    pub weak: bool,
    pub stub: u64,
    pub got: u64,
    pub tlv: u64,
    pub objc_stub: u64,
}

impl<'a> StateView<'a> {
    /// `None` unless `bytes` is a complete, intact state of this version
    /// whose every run and index lies within its tables.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < HEADER + CHECKSUM || &bytes[..8] != MAGIC {
            return None;
        }
        let (bytes, checksum) = bytes.split_at(bytes.len() - CHECKSUM);
        if twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes() != checksum {
            return None;
        }
        let uuid = bytes[8..24].try_into().ok()?;
        let mut tables = [(&bytes[..0], 0); TABLES];
        let widths = [
            SECTION, GLOBAL, IMPORT, LOCAL_GOT, OBJECT, ATOM, REF, DEF, IMPORT_REF, WEAK_COPY, 4,
        ];
        for (index, width) in widths.into_iter().enumerate() {
            let at = usize::try_from(u64_at(bytes, 48 + index * 16)).ok()?;
            let count = usize::try_from(u64_at(bytes, 56 + index * 16)).ok()?;
            let end = at.checked_add(count.checked_mul(width)?)?;
            tables[index] = (bytes.get(at..end)?, count);
        }
        let at = usize::try_from(u64_at(bytes, 48 + TABLES * 16)).ok()?;
        let len = usize::try_from(u64_at(bytes, 56 + TABLES * 16)).ok()?;
        let names = bytes.get(at..at.checked_add(len)?)?;
        let view = (at + len == bytes.len()).then_some(Self {
            uuid,
            strings_used: u64_at(bytes, 24),
            object_bytes: u64_at(bytes, 32),
            has_weak_import_refs: u64_at(bytes, 40) & 1 != 0,
            has_weak_dylib_exports: u64_at(bytes, 40) & 2 != 0,
            tables,
            names,
        })?;
        view.valid().then_some(view)
    }

    /// Every object's runs lie within their tables, and every index and
    /// section number they hold names an entry: the accessors index freely.
    fn valid(&self) -> bool {
        let count = |table: usize| self.tables[table].1;
        let within = |(start, len): (usize, usize), table: usize| {
            start
                .checked_add(len)
                .is_some_and(|end| end <= count(table))
        };
        (0..self.object_count()).all(|object| {
            within(self.object_run(object, 8), 5)
                && within(self.object_run(object, 16), 6)
                && within(self.object_run(object, 24), 7)
                && within(self.object_run(object, 32), 8)
                && within(self.object_run(object, 40), 9)
        }) && (0..count(5)).all(|atom| (u32_at(self.record(5, ATOM, atom), 32) as usize) < count(0))
            && (0..count(6)).all(|at| (u32_at(self.record(6, REF, at), 0) as usize) < count(1))
            && (0..count(7)).all(|at| (u32_at(self.record(7, DEF, at), 0) as usize) < count(1))
            && (0..count(8))
                .all(|at| (u32_at(self.record(8, IMPORT_REF, at), 0) as usize) < count(2))
            && (0..count(9)).all(|at| {
                ((u32_at(self.record(9, WEAK_COPY, at), 0) & !HIDDEN_COPY) as usize) < count(1)
            })
    }

    fn record(&self, table: usize, width: usize, index: usize) -> &'a [u8] {
        &self.tables[table].0[index * width..(index + 1) * width]
    }

    fn name_bytes(&self, field: &[u8]) -> &'a [u8] {
        let (offset, len) = (u32_at(field, 0) as usize, u32_at(field, 4) as usize);
        self.names.get(offset..offset + len).unwrap_or_default()
    }

    fn name(&self, field: &[u8]) -> &'a str {
        let (offset, len) = (u32_at(field, 0) as usize, u32_at(field, 4) as usize);
        (self.names.get(offset..offset + len))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or_default()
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
            definer: u32_at(record, 16),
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

    /// The imports object `index` refers to, by index.
    pub fn import_refs(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        let (start, count) = self.object_run(index, 32);
        (start..start + count).map(|at| u32_at(self.record(8, IMPORT_REF, at), 0) as usize)
    }

    /// Each import declaration, with its object-specific weak flag.
    pub fn import_ref_strengths(&self, index: usize) -> impl Iterator<Item = (usize, bool)> + '_ {
        let (start, count) = self.object_run(index, 32);
        (start..start + count).map(|at| {
            let entry = self.record(8, IMPORT_REF, at);
            (u32_at(entry, 0) as usize, u32_at(entry, 4) != 0)
        })
    }

    pub fn strong_import_users(&self, index: usize) -> u32 {
        (u64_at(self.record(2, IMPORT, index), 56) >> 32) as u32
    }

    /// How many objects refer to import `index`.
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
        Import {
            name: self.name(record),
            ordinal: u64_at(record, 8) as i64,
            weak: u64_at(record, 16) != 0,
            stub: u64_at(record, 24),
            got: u64_at(record, 32),
            tlv: u64_at(record, 40),
            objc_stub: u64_at(record, 48),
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

    pub fn object_count(&self) -> usize {
        self.tables[4].1
    }

    /// Object `index`'s name; empty for one the state does not hold, an
    /// object a patch adds.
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
        (
            u32_at(record, field) as usize,
            u32_at(record, field + 4) as usize,
        )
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
                pinned: u32_at(record, 36) & 1 != 0,
                shared: u32_at(record, 36) & 2 != 0,
            }
        })
    }
}

/// Where the state for the relink cache at `cache` lives.
pub fn path_beside(cache: &std::path::Path) -> std::path::PathBuf {
    let mut path = cache.as_os_str().to_owned();
    path.push(".macho-incremental");
    path.into()
}

/// The key of an atom: a hash of the bytes naming it.
pub fn key(name: &[u8]) -> u64 {
    // FNV-1a: stable across builds and hosts, unlike a seeded hasher.
    name.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_round_trip_and_reject_truncation() {
        let mut state = IncrState {
            optional_dylibs: vec![1, 3],
            uuid: [3; 16],
            strings_used: 0,
            object_bytes: 0,
            has_weak_dylib_exports: true,
            sections: vec![SectionState {
                segname: "__TEXT".into(),
                sectname: "__text".into(),
                flags: 0x8000_0400,
                addr: 0x1_0000_4000,
                offset: 0x4000,
                size: 0x8000,
                cursor: 0x100,
            }],
            globals: vec![GlobalState {
                name: "_main".into(),
                addr: 0x1_0000_4000,
                definer: 0,
                flags: GlobalState::SEEN_OUTSIDE,
            }],
            imports: vec![ImportState {
                name: "_printf".into(),
                ordinal: 1,
                weak: false,
                stub: 0x1_0000_c000,
                got: 0,
                tlv: 0,
                objc_stub: 0,
            }],
            local_got: vec![("_local".into(), 0x1_0001_0000)],
            objects: vec![ObjectState {
                name: "main.o".into(),
                weak_refs: Vec::new(),
                refs: vec!["_main".into(), "_absent".into(), "_printf".into()],
                weak_copies: vec![("_main".into(), true), ("_absent".into(), false)],
                atoms: vec![AtomState {
                    key: key(b"_main"),
                    addr: 0x1_0000_4000,
                    size: 0x40,
                    slot: 0x80,
                    out_sec: 0,
                    pinned: true,
                    shared: false,
                }],
            }],
        };
        let bytes = state.encode();
        let view = StateView::parse(&bytes).unwrap();
        assert!(view.has_weak_dylib_exports);
        assert_eq!(view.optional_dylibs().collect::<Vec<_>>(), [1, 3]);
        assert_eq!(view.uuid, [3; 16]);
        assert_eq!(view.section(0).sectname, "__text");
        assert_eq!(view.section(0).cursor, 0x100);
        assert_eq!(view.global("_main").unwrap().addr, 0x1_0000_4000);
        assert!(view.global("_absent").is_none());
        assert_eq!(view.import("_printf").unwrap().stub, 0x1_0000_c000);
        assert_eq!(
            view.local_got().collect::<Vec<_>>(),
            [("_local", 0x1_0001_0000)]
        );
        assert_eq!(view.object_name(0), "main.o");
        let atom = view.atoms(0).next().unwrap();
        assert!(atom.pinned && atom.slot == 0x80 && atom.key == key(b"_main"));
        assert_eq!(
            view.refs(0).collect::<Vec<_>>(),
            [view.global_index("_main").unwrap()]
        );
        assert_eq!(view.import_refs(0).collect::<Vec<_>>(), [0]);
        assert_eq!(view.import_users(0), 1);
        assert_eq!(view.strong_import_users(0), 1);
        assert!(!view.has_weak_import_refs);
        assert_eq!(
            view.import_ref_strengths(0).collect::<Vec<_>>(),
            [(0, false)]
        );
        state.objects[0].weak_refs.push("_printf".into());
        let weak_bytes = state.encode();
        let weak_view = StateView::parse(&weak_bytes).unwrap();
        assert!(weak_view.has_weak_import_refs);
        assert!(weak_view.has_weak_dylib_exports);
        assert_eq!(weak_view.import_users(0), 1);
        assert_eq!(weak_view.strong_import_users(0), 0);
        assert_eq!(
            weak_view.import_ref_strengths(0).collect::<Vec<_>>(),
            [(0, true)]
        );
        assert_eq!(view.weak_copies(0).collect::<Vec<_>>(), [(0, true)]);
        assert_eq!(view.weak_copy_counts(0), (1, 0));
        for cut in 0..bytes.len() {
            assert!(StateView::parse(&bytes[..cut]).is_none());
        }
        // Any flipped bit is caught, not read as another state.
        for at in 0..bytes.len() {
            let mut flipped = bytes.clone();
            flipped[at] ^= 0x10;
            assert!(StateView::parse(&flipped).is_none(), "byte {at}");
        }
    }
}
