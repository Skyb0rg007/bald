//! The re-placing patch's state, recorded by a full incremental link and
//! rewritten by each patch: `<cache>.pe-incr`.
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};
use bald_pe_incr_model::{
    FIXED_RUN, ObjectDetail, ObjectState, OutputState, Pinned, Resolved, SectionState,
};

use bald_pe_incr_container::STATE_MAGIC as MAGIC;

/// `State::referenced`'s key for the entry that marks an object patches
/// laid out.
pub const PATCHED: u128 = 0;

/// A 128-bit hash of a symbol name: names are not stored, only looked up.
pub fn name_key(name: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0x5045_494e, name)
}

/// An archive member with export directives (`State::exporters`).
pub type Exporter = (u32, Vec<u128>, Option<Vec<u32>>);

pub struct State<'a> {
    pub generation: [u8; 16],
    pub revision: [u8; 16],
    /// Delta-coded exact users of names exceeding the small inline limit.
    pub overflow_users: Vec<u8>,
    pub symbol_shapes: Vec<[u8; 16]>,
    pub symtab_policy: Vec<u8>,
    pub machine: u16,
    pub image_base: u64,
    pub image_hash: [u8; 16],
    /// Entry code and private contribution addresses protected from rewrites.
    pub code: bald_pe_incr_refs::CodeReferences,
    pub outputs: Vec<OutputState>,
    /// Canonical generator tables and binding ownership, separate from configs.
    pub guard: Option<bald_pe_incr_synthetic::Guard<'a>>,
    pub tls_alignments: Vec<(u32, u16)>,
    pub dependent_load_flags: Option<u16>,
    /// Sorted by key: the full link's names, which patches leave alone.
    pub names: Vec<(u128, Resolved)>,
    /// Sorted by key: names patches have defined since.
    pub added: Vec<(u128, Resolved)>,
    /// Bit `i` set when `names[i]` is used other than by its definer: an
    /// object refers to it, or it is an entry point, export or alias.
    pub used: Vec<u64>,
    /// Sorted: the names each object patches laid out refers to now, and a
    /// `PATCHED` entry for each such object. What these objects refer to
    /// is here, not in `referencers` or `exporters`.
    pub referenced: Vec<(u128, u32)>,
    /// For names (`names[i]`) up to sixteen objects, or any number for an
    /// archive member's name or an import, refer to: (i, where its objects start). Names
    /// more objects or the entry point, an export or an alias use are not
    /// here.
    pub referencers: Vec<(u32, u32)>,
    /// The objects of `referencers`: entry `i`'s run from its start to the
    /// next entry's.
    pub referencer_objects: Vec<u32>,
    /// The objects the patch under way lays out (not recorded).
    pub in_patch: rustc_hash::FxHashSet<usize>,
    pub archives: Vec<(String, [u8; 16])>,
    /// For archives holding hot members: their imports/bitcode/provider-order digest
    /// and symbol index (`bald_pe_incr_archive::digest_and_selection`).
    pub indexes: Vec<bald_pe_write_plan::ArchiveIndex>,
    /// Which of `indexes` patches have changed since the full link.
    pub updated_indexes: Vec<usize>,
    /// Names a patch may bind to new imports (`bald_pe_incr_archive::importable`).
    pub importable: bald_pe_write_plan::Importable,
    pub objects: Vec<ObjectState>,
    /// The `.pdata` output section and the bytes of records it holds.
    pub pdata: Option<(u32, u64)>,
    /// Section names (before any `$`) a merge sent to an output section of
    /// another name, such as `.CRT` into `.rdata`.
    pub merges: Vec<(Vec<u8>, u32)>,
    /// Sorted: the groups (`group_of`) of data sections the full link
    /// placed under two or more names, such as a table's `$a` start marker,
    /// its `$m` entries and its `$z` end marker. Their entries' places
    /// between the markers are their meaning, like `fixed_position`'s.
    pub groups: Vec<Vec<u8>>,
    /// How many of `objects` have PDB modules: those the full link linked.
    /// Objects patches pulled in after them have none.
    pub modules: usize,
    /// How much of the spare initializer entries (`<incremental>`'s
    /// `.CRT$XCV`) patches have given to new static initializers.
    pub spare_used: u64,
    /// Names a patch moves from one object to another (not recorded): the
    /// object that gave them up keeps no definition there.
    pub moved: rustc_hash::FxHashMap<u128, Pinned>,
    /// The slot each name a patch moves had, in the object that gave it up
    /// (not recorded): (old address, output, offset, capacity).
    pub vacated: Vec<(u64, u32, u64, u64)>,
    /// Where `tail` starts in the encoded state (set by `decode`).
    pub rest_at: usize,
    /// Previous encoded tail size: reserve it when rewriting a patch state.
    pub rest_capacity: usize,
    /// Sorted: the COMDATs whose old copies in the image stand for another
    /// object's since their objects stopped providing them, each with the
    /// object found to provide it.
    pub stand_ins: Vec<(u128, u32)>,
    /// Sorted: (object, name key) for each weak alias an object gave a
    /// name the full link still resolved to another object, an archive
    /// member. A patch may keep these as they are.
    pub kept_aliases: Vec<(u32, u128)>,
    /// Sorted, in GNU-style links only: the names the full link resolved
    /// to a weak external's default. A strong reference makes GNU ld pull
    /// an archive member that defines one, whose definition then wins.
    pub weak_defaults: Vec<u128>,
    /// A DLL's entry point name the full link found undefined: a patch that
    /// defines it links in full, as the image's header must point at it.
    pub missing_entry: Option<u128>,
    /// Sorted, in lld-link links: (name, object) for each object the full
    /// link warned refers to a local import (`__imp_X` of a defined X,
    /// LNK4217), `u32::MAX` for each name, `u32::MAX - 1` if /IGNORE:4217.
    /// A patch adding a reference that warns links in full, which warns.
    pub local_imports: Vec<(u128, u32)>,
    /// Sorted: (name key, object, bits) for the names whose own
    /// `/ALTERNATENAME` decides, as lld-link applies them, whether another
    /// alias to them applies, and the names of each archive member defining
    /// an alias target, whose references decide whether applying the alias
    /// loads it: each object that refers to (bit 1) or defines (bit 2) one,
    /// and a `u32::MAX` entry for each name. A patch that changes these
    /// links in full.
    pub chain_names: Vec<(u128, u32, u8)>,
    /// For each archive member with export directives: (object, the names
    /// it defines, the other objects that refer to any of them). A patch
    /// after which none refers to them links in full, as a full link would
    /// no longer pull the member in, nor export what it exports. Exports
    /// make names roots, so `referencers` lacks these.
    pub exporters: Vec<Exporter>,
    /// When the image's CodeView GUID is a hash of its inputs (no fixed
    /// `--build-id`): what the hash mixes after the objects' digests.
    pub guid_imports: Option<Vec<Vec<u8>>>,
    /// The objects' contributions as sorted (start, end, object), built at
    /// first use (`owner_of`; not recorded).
    pub owners: std::sync::OnceLock<Vec<(u64, u64, u32)>>,
    /// The contributions of the objects the patch under way has laid out
    /// so far, as (start, end, object), which `owners` predates (not
    /// recorded).
    pub placed_owners: Vec<(u64, u64, u32)>,
}

fn put_names(out: &mut Vec<u8>, names: &[(u128, Resolved)]) {
    put(out, names.len());
    for &(key, resolved) in names {
        out.extend_from_slice(&key.to_le_bytes());
        let (kind, value, section) = match resolved {
            Resolved::Defined { rva, out } => (0u64, rva, u64::from(out)),
            Resolved::Absolute(value) => (1, value, 0),
            Resolved::Address(rva) => (2, rva, 0),
            Resolved::Gone => (3, 0, 0),
        };
        out.extend_from_slice(&(kind | section << 8).to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn read_names(c: &mut Cursor<'_>) -> Option<Vec<(u128, Resolved)>> {
    let count = c.count(32)?;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let key = u128::from_le_bytes(c.array::<16>()?);
        let tag = u64::from_le_bytes(c.array::<8>()?);
        let value = u64::from_le_bytes(c.array::<8>()?);
        names.push((
            key,
            match tag & 0xff {
                0 => Resolved::Defined {
                    rva: value,
                    out: u32::try_from(tag >> 8).ok()?,
                },
                1 => Resolved::Absolute(value),
                2 => Resolved::Address(value),
                3 => Resolved::Gone,
                _ => return None,
            },
        ));
    }
    Some(names)
}

fn put_indexes<'a>(
    out: &mut Vec<u8>,
    indexes: impl ExactSizeIterator<Item = &'a bald_pe_write_plan::ArchiveIndex>,
) {
    put(out, indexes.len());
    for (path, rest, index) in indexes {
        blob(out, path.as_bytes());
        out.extend_from_slice(rest);
        put(out, index.len());
        for &(member, digest) in index {
            out.extend_from_slice(&member.to_le_bytes());
            out.extend_from_slice(&digest.to_le_bytes());
        }
    }
}

fn read_indexes(c: &mut Cursor<'_>) -> Option<Vec<bald_pe_write_plan::ArchiveIndex>> {
    let count = c.count(24)?;
    let mut indexes = Vec::with_capacity(count);
    for _ in 0..count {
        let path = std::str::from_utf8(c.blob()?).ok()?.to_owned();
        let rest = c.array::<16>()?;
        let n = c.count(16)?;
        let mut index = Vec::with_capacity(n);
        for _ in 0..n {
            index.push((
                u64::from_le_bytes(c.array::<8>()?),
                u64::from_le_bytes(c.array::<8>()?),
            ));
        }
        indexes.push((path, rest, index));
    }
    Some(indexes)
}

fn put_importable(out: &mut Vec<u8>, importable: &bald_pe_write_plan::Importable) {
    put(out, importable.specs.len());
    for spec in &importable.specs {
        blob(out, spec.dll.as_bytes());
        put(out, usize::from(spec.name.is_some()));
        blob(out, spec.name.as_deref().unwrap_or("").as_bytes());
        put(out, usize::from(spec.hint));
        blob(out, spec.library.as_bytes());
    }
    put(out, importable.names.len());
    for &(key, spec) in &importable.names {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&spec.to_le_bytes());
    }
}

fn read_importable(c: &mut Cursor<'_>) -> Option<bald_pe_write_plan::Importable> {
    let mut importable = bald_pe_write_plan::Importable::default();
    for _ in 0..c.count(4)? {
        let dll = std::str::from_utf8(c.blob()?).ok()?.to_owned();
        let named = c.flag()?;
        let name = std::str::from_utf8(c.blob()?).ok()?.to_owned();
        let hint = u16::try_from(c.num()?).ok()?;
        let library = std::str::from_utf8(c.blob()?).ok()?.to_owned();
        importable.specs.push(bald_pe_write_plan::ImportSpec {
            dll,
            name: named.then_some(name),
            hint,
            library,
        });
    }
    for _ in 0..c.count(20)? {
        let key = u128::from_le_bytes(c.array::<16>()?);
        let spec = u32::from_le_bytes(c.array::<4>()?);
        if (spec >> 1) as usize >= importable.specs.len() {
            return None;
        }
        importable.names.push((key, spec));
    }
    Some(importable)
}

impl<'proof> State<'proof> {
    /// The immutable full-record generation, including bundled states.
    pub fn recorded_generation(bytes: &[u8]) -> Option<[u8; 16]> {
        let (bytes, _) = bald_pe_incr_container::payload(bytes)?;
        (bytes.get(..8)? == MAGIC).then_some(())?;
        bytes.get(16..32)?.try_into().ok()
    }

    pub fn recorded_revision(bytes: &[u8]) -> Option<[u8; 16]> {
        let (bytes, _) = bald_pe_incr_container::payload(bytes)?;
        (bytes.get(..8)? == MAGIC).then_some(())?;
        let len = usize::try_from(u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?)).ok()?;
        let at = len.checked_add(48)?;
        bytes.get(at..at.checked_add(16)?)?.try_into().ok()
    }

    /// The slot of an object's that holds `rva`: one reaching over it, else
    /// an empty one at it (an empty section and the next share an address).
    pub fn slot_of<'a>(&self, detail: &'a ObjectDetail, rva: u64) -> Option<&'a SectionState> {
        let start = |s: &SectionState| self.outputs[s.out as usize].rva + s.off;
        let sections = &detail.sections;
        sections
            .iter()
            .find(|s| (start(s)..start(s) + s.capacity).contains(&rva))
            .or_else(|| sections.iter().find(|s| s.capacity == 0 && start(s) == rva))
    }

    pub fn arm64(&self) -> bool {
        self.machine == bald_coff_types::IMAGE_FILE_MACHINE_ARM64
    }

    /// The bytes a jump from a moved function's old address takes.
    pub fn jump_len(&self) -> u64 {
        if self.arm64() { 4 } else { 5 }
    }

    /// The byte that fills unused code: `int3`, or `udf #0` on ARM64.
    pub fn trap(&self) -> u8 {
        if self.arm64() { 0 } else { 0xcc }
    }

    /// The size of an exception-table record.
    pub fn pdata_record(&self) -> usize {
        if self.arm64() { 8 } else { 12 }
    }

    /// The spare initializer entries (`<incremental>`'s `.CRT$XCV`), if
    /// the full link left some: (output, offset, length).
    pub fn spare_initializers(&self) -> Option<(u32, u64, u64)> {
        let spare = self.objects.iter().find(|o| o.name == "<incremental>")?;
        let &(out, off, len) = spare.ranges.iter().find(|r| r.0 & FIXED_RUN != 0)?;
        Some((out & !FIXED_RUN, off, len))
    }

    pub fn resolve(&self, name: &[u8]) -> Option<Resolved> {
        self.resolve_key(name_key(name))
    }

    pub fn resolve_key(&self, key: u128) -> Option<Resolved> {
        [&self.added, &self.names]
            .into_iter()
            .find_map(|names| {
                names
                    .binary_search_by_key(&key, |entry| entry.0)
                    .ok()
                    .map(|at| names[at].1)
            })
            .filter(|resolved| *resolved != Resolved::Gone)
    }

    /// Whether anything but its definer may use the name: conservatively
    /// true for names patches defined.
    pub fn is_used(&self, key: u128) -> bool {
        if self.referenced.binary_search_by_key(&key, |r| r.0).is_ok()
            || self
                .added
                .binary_search_by_key(&key, |entry| entry.0)
                .is_ok()
        {
            return true;
        }
        match self.names.binary_search_by_key(&key, |entry| entry.0) {
            Ok(at) => self
                .used
                .get(at / 64)
                .is_none_or(|word| word >> (at % 64) & 1 == 1),
            Err(_) => true,
        }
    }

    /// Record the names the patch's objects (`in_patch`) refer to, in
    /// place of what they referred to before.
    pub fn refer(&mut self, refs: impl IntoIterator<Item = (u128, u32)>) {
        let objects = &self.in_patch;
        (self.referenced).retain(|r| !objects.contains(&(r.1 as usize)));
        (self.referenced).extend(objects.iter().map(|&o| (PATCHED, o as u32)));
        self.referenced.extend(refs);
        self.referenced.sort_unstable();
        self.referenced.dedup();
    }

    /// Whether the full link resolved the name to a weak external's
    /// default, which a member GNU ld pulls would override.
    pub fn weak_default(&self, key: u128) -> bool {
        self.weak_defaults.binary_search(&key).is_ok()
            && (self.added.binary_search_by_key(&key, |entry| entry.0)).is_err()
    }

    /// Whether a patch laid the object out since the full link: what it
    /// refers to now is in `referenced`, whatever the full link recorded.
    pub fn superseded(&self, object: u32) -> bool {
        self.referenced.binary_search(&(PATCHED, object)).is_ok()
    }

    /// Whether every object that refers to the name is one the patch under
    /// way lays out again: then it need not keep its address.
    pub fn movable(&self, key: u128) -> bool {
        if !self.is_used(key) {
            return true;
        }
        let added = self
            .added
            .binary_search_by_key(&key, |entry| entry.0)
            .is_ok();
        let start = self.referenced.partition_point(|r| r.0 < key);
        let patched = self.referenced[start..]
            .iter()
            .take_while(|r| r.0 == key)
            .all(|r| self.in_patch.contains(&(r.1 as usize)));
        let Ok(at) = self.names.binary_search_by_key(&key, |entry| entry.0) else {
            // A name new since the full link: only objects patches laid out
            // refer to it, and each patch records what its objects use.
            return added && patched;
        };
        // A name the full link knew, even one a patch since moved (added
        // again), has its users in the full link's record and the patches'.
        // One nothing used then has only the patches'.
        let used_then = self
            .used
            .get(at / 64)
            .is_none_or(|word| word >> (at % 64) & 1 == 1);
        if !used_then {
            return patched;
        }
        if !patched {
            return false;
        }
        let retired =
            |&object: &u32| self.in_patch.contains(&(object as usize)) || self.superseded(object);
        let at = at as u32;
        match self.referencers.binary_search_by_key(&at, |r| r.0) {
            Ok(i) => {
                let start = self.referencers[i].1 as usize;
                let end = self
                    .referencers
                    .get(i + 1)
                    .map_or(self.referencer_objects.len(), |next| next.1 as usize);
                self.referencer_objects[start..end].iter().all(retired)
            }
            Err(_) => {
                bald_pe_incr_dependencies::users(&self.overflow_users, at, self.objects.len())
                    .is_some_and(|users| !users.rooted && users.objects.iter().all(retired))
            }
        }
    }

    /// Note where the patch under way laid an object out: `owner_of`
    /// answers by its new contributions, not its old ones.
    pub fn note_placed(&mut self, object: usize, detail: &ObjectDetail) {
        self.placed_owners.retain(|o| o.2 as usize != object);
        for s in &detail.sections {
            let start = self.outputs[(s.out & !FIXED_RUN) as usize].rva + s.off;
            (self.placed_owners).push((start, start + s.capacity.max(1), object as u32));
        }
    }

    /// The object whose contribution holds `rva` (of several starting
    /// there, the first).
    pub fn owner_of(&self, rva: u64) -> Option<usize> {
        let placed = |object: u32| self.placed_owners.iter().any(|o| o.2 == object);
        if let Some(owner) = (self.placed_owners.iter())
            .filter(|o| (o.0..o.1).contains(&rva))
            .map(|o| o.2 as usize)
            .min()
        {
            return Some(owner);
        }
        let owners = self.owners.get_or_init(|| {
            let mut owners = Vec::new();
            for (i, o) in self.objects.iter().enumerate() {
                let mut add = |out: u32, off: u64, len: u64| {
                    let start = self.outputs[(out & !FIXED_RUN) as usize].rva + off;
                    owners.push((start, start + len.max(1), i as u32));
                };
                match &o.detail {
                    Some(d) => (d.sections.iter()).for_each(|s| add(s.out, s.off, s.capacity)),
                    None => (o.ranges.iter()).for_each(|&(out, off, len)| add(out, off, len)),
                }
            }
            owners.sort_unstable();
            owners
        });
        let last = owners.partition_point(|o| o.0 <= rva).checked_sub(1)?;
        let start = owners[last].0;
        let first = owners[..last].partition_point(|o| o.0 < start);
        (owners[first..=last].iter())
            .filter(|o| rva < o.1 && !placed(o.2))
            .map(|o| o.2 as usize)
            .min()
    }

    /// Record an archive's new index.
    pub fn update_index(&mut self, at: usize, rest: [u8; 16], index: Vec<(u64, u64)>) {
        self.indexes[at].1 = rest;
        self.indexes[at].2 = index;
        if !self.updated_indexes.contains(&at) {
            self.updated_indexes.push(at);
        }
    }

    /// Record a name a patch defines, or (`Gone`) stops defining.
    pub fn add(&mut self, key: u128, resolved: Resolved) {
        let at = self.added.partition_point(|entry| entry.0 < key);
        match self.added.get(at) {
            Some(entry) if entry.0 == key => self.added[at].1 = resolved,
            _ => self.added.insert(at, (key, resolved)),
        }
    }

    /// The whole state, as a full link records it.
    pub fn encode(&self) -> Vec<u8> {
        let mut fixed = Vec::new();
        fixed.extend_from_slice(&self.generation);
        blob(&mut fixed, &self.overflow_users);
        blob(&mut fixed, &self.symtab_policy);
        put_names(&mut fixed, &self.names);
        put(&mut fixed, self.used.len());
        for word in &self.used {
            fixed.extend_from_slice(&word.to_le_bytes());
        }
        put(&mut fixed, self.referencers.len());
        for (i, (at, start)) in self.referencers.iter().enumerate() {
            let end = self
                .referencers
                .get(i + 1)
                .map_or(self.referencer_objects.len(), |next| next.1 as usize);
            fixed.extend_from_slice(&at.to_le_bytes());
            put(&mut fixed, end - *start as usize);
            for object in &self.referencer_objects[*start as usize..end] {
                fixed.extend_from_slice(&object.to_le_bytes());
            }
        }
        put_importable(&mut fixed, &self.importable);
        put_indexes(&mut fixed, self.indexes.iter());
        put(&mut fixed, self.kept_aliases.len());
        for (object, key) in &self.kept_aliases {
            fixed.extend_from_slice(&object.to_le_bytes());
            fixed.extend_from_slice(&key.to_le_bytes());
        }
        put(&mut fixed, self.weak_defaults.len());
        for key in &self.weak_defaults {
            fixed.extend_from_slice(&key.to_le_bytes());
        }
        put(&mut fixed, usize::from(self.missing_entry.is_some()));
        if let Some(key) = self.missing_entry {
            fixed.extend_from_slice(&key.to_le_bytes());
        }
        put(&mut fixed, self.local_imports.len());
        for (key, object) in &self.local_imports {
            fixed.extend_from_slice(&key.to_le_bytes());
            fixed.extend_from_slice(&object.to_le_bytes());
        }
        put(&mut fixed, self.chain_names.len());
        for (key, object, bits) in &self.chain_names {
            fixed.extend_from_slice(&key.to_le_bytes());
            fixed.extend_from_slice(&object.to_le_bytes());
            fixed.push(*bits);
        }
        put(
            &mut fixed,
            self.guid_imports.as_ref().map_or(0, |i| i.len() + 1),
        );
        for piece in self.guid_imports.iter().flatten() {
            blob(&mut fixed, piece);
        }
        put(&mut fixed, self.exporters.len());
        for (object, keys, users) in &self.exporters {
            fixed.extend_from_slice(&object.to_le_bytes());
            put(&mut fixed, keys.len());
            for key in keys {
                fixed.extend_from_slice(&key.to_le_bytes());
            }
            put(&mut fixed, users.as_ref().map_or(0, |u| u.len() + 1));
            for user in users.iter().flatten() {
                fixed.extend_from_slice(&user.to_le_bytes());
            }
        }
        blob(
            &mut fixed,
            self.guard.as_ref().map_or(&[], |guard| guard.proof.bytes()),
        );
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(fixed.len() as u64).to_le_bytes());
        out.extend_from_slice(&fixed);
        out.extend_from_slice(&self.encode_rest());
        out
    }

    /// What a patch rewrites, and where it starts in the encoded state: all
    /// but the full link's name table and importable names, which patches
    /// do not change.
    pub fn tail(&self) -> (usize, Vec<u8>) {
        (self.rest_at, self.encode_rest())
    }

    fn encode_rest(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(if self.rest_capacity == 0 {
            bald_pe_incr_model::tail_hint(&self.objects)
        } else {
            bald_pe_incr_refs::policy::tail_capacity(self.rest_capacity)
        });
        put(&mut out, usize::from(self.machine));
        put(&mut out, self.image_base as usize);
        out.extend_from_slice(&self.image_hash);
        out.extend_from_slice(&self.revision);
        put(&mut out, self.outputs.len());
        for o in &self.outputs {
            blob(&mut out, &o.name);
            for n in [
                o.chars as u64,
                o.rva,
                o.file_off,
                o.size,
                o.reserve.0,
                o.reserve.1,
                o.cursor,
            ] {
                put(&mut out, n as usize);
            }
        }
        bald_pe_incr_synthetic::Guard::encode_option(self.guard.as_ref(), &mut out);
        put(&mut out, self.tls_alignments.len());
        for (object, alignment) in &self.tls_alignments {
            out.extend_from_slice(&object.to_le_bytes());
            out.extend_from_slice(&alignment.to_le_bytes());
        }
        put(
            &mut out,
            self.dependent_load_flags
                .map_or(0, |flags| usize::from(flags) + 1),
        );
        put_names(&mut out, &self.added);
        put(&mut out, self.referenced.len());
        for (key, object) in &self.referenced {
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&object.to_le_bytes());
        }
        put(&mut out, self.archives.len());
        for (path, digest) in &self.archives {
            blob(&mut out, path.as_bytes());
            out.extend_from_slice(digest);
        }
        put_indexes(
            &mut out,
            self.updated_indexes.iter().map(|&at| &self.indexes[at]),
        );
        put(&mut out, self.objects.len());
        for object in &self.objects {
            blob(&mut out, object.name.as_bytes());
            out.extend_from_slice(&object.digest);
            out.extend_from_slice(&object.invariants.to_le_bytes());
            out.extend_from_slice(&object.discarded_comdats.to_le_bytes());
            put(&mut out, usize::from(object.has_directives));
            bald_pe_incr_refs::policy::write_flags(&mut out, &object.section_flags);
            let Some(detail) = &object.detail else {
                put(&mut out, 0);
                put(&mut out, object.ranges.len());
                for &(o, off, len) in &object.ranges {
                    put(&mut out, o as usize);
                    put(&mut out, off as usize);
                    put(&mut out, len as usize);
                }
                continue;
            };
            put(&mut out, 1);
            put(&mut out, detail.sections.len());
            for s in &detail.sections {
                blob(&mut out, &s.key);
                for n in [u64::from(s.out), s.off, s.len, s.capacity] {
                    put(&mut out, n as usize);
                }
            }
            put(&mut out, detail.pinned.len());
            for p in &detail.pinned {
                out.extend_from_slice(&p.key.to_le_bytes());
                put(&mut out, p.rva as usize);
                put(&mut out, p.thunk_room as usize);
            }
            blob(&mut out, &detail.pdb_state);
        }
        match self.pdata {
            Some((out_index, used)) => {
                put(&mut out, 1);
                put(&mut out, out_index as usize);
                put(&mut out, used as usize);
            }
            None => put(&mut out, 0),
        }
        put(&mut out, self.modules);
        put(&mut out, self.spare_used as usize);
        put(&mut out, self.merges.len());
        for (name, o) in &self.merges {
            blob(&mut out, name);
            put(&mut out, *o as usize);
        }
        put(&mut out, self.groups.len());
        for group in &self.groups {
            blob(&mut out, group);
        }
        put(&mut out, self.stand_ins.len());
        for (key, object) in &self.stand_ins {
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&object.to_le_bytes());
        }
        blob(&mut out, &self.code.encode());
        bald_pe_incr_symbol_policy::write_shapes(
            &mut out,
            &self.symtab_policy,
            &self.symbol_shapes,
        );
        out
    }

    pub fn decode(bytes: &'proof [u8]) -> Option<Self> {
        let (bytes, prefix) = bald_pe_incr_container::payload(bytes)?;
        let body = bytes.strip_prefix(MAGIC)?;
        let len = usize::try_from(u64::from_le_bytes(body.get(..8)?.try_into().ok()?)).ok()?;
        let mut fixed = Cursor::new(body.get(8..8usize.checked_add(len)?)?);
        let generation = fixed.array::<16>()?;
        let overflow_users = fixed.blob()?.to_vec();
        let symtab_policy = fixed.blob()?.to_vec();
        let names = read_names(&mut fixed)?;
        let mut used = Vec::new();
        for _ in 0..fixed.count(8)? {
            used.push(u64::from_le_bytes(fixed.array::<8>()?));
        }
        let mut referencers = Vec::new();
        let mut referencer_objects = Vec::new();
        for _ in 0..fixed.count(5)? {
            let at = u32::from_le_bytes(fixed.array::<4>()?);
            let count = fixed.count(4)?;
            referencers.push((at, u32::try_from(referencer_objects.len()).ok()?));
            for _ in 0..count {
                referencer_objects.push(u32::from_le_bytes(fixed.array::<4>()?));
            }
        }
        let importable = read_importable(&mut fixed)?;
        let mut indexes = read_indexes(&mut fixed)?;
        let mut kept_aliases = Vec::new();
        for _ in 0..fixed.count(20)? {
            let object = u32::from_le_bytes(fixed.array::<4>()?);
            kept_aliases.push((object, u128::from_le_bytes(fixed.array::<16>()?)));
        }
        let weak_defaults = (0..fixed.count(16)?)
            .map(|_| Some(u128::from_le_bytes(fixed.array::<16>()?)))
            .collect::<Option<_>>()?;
        let missing_entry = match fixed.flag()? {
            true => Some(u128::from_le_bytes(fixed.array::<16>()?)),
            false => None,
        };
        let local_imports = (0..fixed.count(20)?)
            .map(|_| {
                let key = u128::from_le_bytes(fixed.array::<16>()?);
                Some((key, u32::from_le_bytes(fixed.array::<4>()?)))
            })
            .collect::<Option<_>>()?;
        let mut chain_names = Vec::new();
        for _ in 0..fixed.count(21)? {
            let key = u128::from_le_bytes(fixed.array::<16>()?);
            let object = u32::from_le_bytes(fixed.array::<4>()?);
            chain_names.push((key, object, fixed.array::<1>()?[0]));
        }
        let guid_imports = match fixed.num()? {
            0 => None,
            n => Some(
                (1..n)
                    .map(|_| Some(fixed.blob()?.to_vec()))
                    .collect::<Option<_>>()?,
            ),
        };
        let mut exporters = Vec::new();
        for _ in 0..fixed.count(6)? {
            let object = u32::from_le_bytes(fixed.array::<4>()?);
            let keys = (0..fixed.count(16)?)
                .map(|_| Some(u128::from_le_bytes(fixed.array::<16>()?)))
                .collect::<Option<_>>()?;
            let users = match fixed.num()? {
                0 => None,
                n => Some(
                    (1..n)
                        .map(|_| Some(u32::from_le_bytes(fixed.array::<4>()?)))
                        .collect::<Option<_>>()?,
                ),
            };
            exporters.push((object, keys, users));
        }
        let guard_seed = fixed.blob()?;
        if !fixed.is_done() {
            return None;
        }
        let rest_at = MAGIC.len() + 8 + len;
        let mut c = Cursor::new(&bytes[rest_at..]);
        let num = |c: &mut Cursor<'_>| c.num().map(|n| n as u64);
        let machine = u16::try_from(c.num()?).ok()?;
        let image_base = num(&mut c)?;
        let image_hash = c.array::<16>()?;
        let revision = c.array::<16>()?;
        let count = c.count(64)?;
        let mut outputs = Vec::with_capacity(count);
        for _ in 0..count {
            let name = c.blob()?.to_vec();
            let mut v = [0u64; 7];
            for slot in &mut v {
                *slot = num(&mut c)?;
            }
            outputs.push(OutputState {
                name,
                chars: u32::try_from(v[0]).ok()?,
                rva: v[1],
                file_off: v[2],
                size: v[3],
                reserve: (v[4], v[5]),
                cursor: v[6],
            });
        }
        let guard = bald_pe_incr_synthetic::Guard::decode_option(&mut c, guard_seed)?;
        if guard.as_ref().map_or(!guard_seed.is_empty(), |g| {
            guard_seed.is_empty() && g.active & 31 != 0
        }) {
            return None;
        }
        let mut tls_alignments = Vec::new();
        for _ in 0..c.count(6)? {
            let object = u32::from_le_bytes(c.array()?);
            let alignment = u16::from_le_bytes(c.array()?);
            if !alignment.is_power_of_two() || alignment > 8192 {
                return None;
            }
            tls_alignments.push((object, alignment));
        }
        let dependent_load_flags = match c.num()? {
            0 => None,
            flags => Some(u16::try_from(flags - 1).ok()?),
        };
        let added = read_names(&mut c)?;
        let mut referenced = Vec::new();
        for _ in 0..c.count(20)? {
            referenced.push((
                u128::from_le_bytes(c.array::<16>()?),
                u32::from_le_bytes(c.array::<4>()?),
            ));
        }
        let count = c.count(24)?;
        let mut archives = Vec::with_capacity(count);
        for _ in 0..count {
            let path = std::str::from_utf8(c.blob()?).ok()?.to_owned();
            archives.push((path, c.array::<16>()?));
        }
        // Indexes patches changed replace the full link's.
        let mut updated_indexes = Vec::new();
        for entry in read_indexes(&mut c)? {
            let at = indexes
                .iter()
                .position(|e: &bald_pe_write_plan::ArchiveIndex| e.0 == entry.0)?;
            indexes[at] = entry;
            updated_indexes.push(at);
        }
        let count = c.count(32)?;
        let mut objects = Vec::with_capacity(count);
        for _ in 0..count {
            let name = std::str::from_utf8(c.blob()?).ok()?.to_owned();
            let digest = c.array::<16>()?;
            let invariants = u64::from_le_bytes(c.array::<8>()?);
            let discarded_comdats = u64::from_le_bytes(c.array::<8>()?);
            let has_directives = c.flag()?;
            let section_flags = bald_pe_incr_refs::policy::read_flags(&mut c)?;
            let detail = if c.flag()? {
                let n = c.count(40)?;
                let mut sections = Vec::with_capacity(n);
                for _ in 0..n {
                    let key = c.blob()?.to_vec();
                    sections.push(SectionState {
                        key,
                        out: u32::try_from(c.num()?).ok()?,
                        off: num(&mut c)?,
                        len: num(&mut c)?,
                        capacity: num(&mut c)?,
                    });
                }
                let n = c.count(24)?;
                let mut pinned = Vec::with_capacity(n);
                for _ in 0..n {
                    pinned.push(Pinned {
                        key: u128::from_le_bytes(c.array::<16>()?),
                        rva: num(&mut c)?,
                        thunk_room: num(&mut c)?,
                    });
                }
                let pdb_state = c.blob()?.to_vec();
                Some(ObjectDetail {
                    sections,
                    pinned,
                    pdb_state,
                })
            } else {
                None
            };
            let mut ranges = Vec::new();
            if detail.is_none() {
                for _ in 0..c.count(3)? {
                    ranges.push((u32::try_from(c.num()?).ok()?, num(&mut c)?, num(&mut c)?));
                }
            }
            objects.push(ObjectState {
                name,
                digest,
                invariants,
                discarded_comdats,
                has_directives,
                section_flags,
                detail,
                ranges,
            });
        }
        if guard.as_ref().is_some_and(|g| {
            g.origins
                .iter()
                .flatten()
                .any(|&(oi, _, out)| oi as usize >= objects.len() || out as usize >= outputs.len())
                || g.cf_owners
                    .last()
                    .is_some_and(|&oi| oi as usize >= objects.len())
                || g.pending
                    .values()
                    .any(|users| users.last().is_some_and(|&oi| oi as usize >= objects.len()))
                || g.owners.iter().any(|owners| {
                    owners
                        .last_key_value()
                        .is_some_and(|(&oi, _)| oi as usize >= objects.len())
                })
        }) {
            return None;
        }
        if tls_alignments
            .iter()
            .any(|&(oi, _)| oi as usize >= objects.len())
            || tls_alignments.windows(2).any(|rows| rows[0].0 >= rows[1].0)
        {
            return None;
        }
        let pdata = if c.flag()? {
            Some((u32::try_from(c.num()?).ok()?, num(&mut c)?))
        } else {
            None
        };
        let modules = c.num()?;
        let spare_used = num(&mut c)?;
        let mut merges = Vec::new();
        for _ in 0..c.count(2)? {
            merges.push((c.blob()?.to_vec(), u32::try_from(c.num()?).ok()?));
        }
        let mut groups = Vec::new();
        for _ in 0..c.count(8)? {
            groups.push(c.blob()?.to_vec());
        }
        let mut stand_ins = Vec::new();
        for _ in 0..c.count(20)? {
            stand_ins.push((
                u128::from_le_bytes(c.array::<16>()?),
                u32::from_le_bytes(c.array::<4>()?),
            ));
        }
        let code = bald_pe_incr_refs::CodeReferences::decode(c.blob()?)?;
        let symbol_shapes =
            bald_pe_incr_symbol_policy::read_shapes(&mut c, &symtab_policy, objects.len())?;
        c.is_done().then_some(State {
            generation,
            revision,
            overflow_users,
            symbol_shapes,
            symtab_policy,
            machine,
            image_base,
            image_hash,
            code,
            outputs,
            guard,
            tls_alignments,
            dependent_load_flags,
            names,
            added,
            used,
            referenced,
            referencers,
            referencer_objects,
            in_patch: Default::default(),
            archives,
            indexes,
            updated_indexes,
            importable,
            objects,
            pdata,
            merges,
            groups,
            modules,
            spare_used,
            moved: Default::default(),
            vacated: Vec::new(),
            rest_at: rest_at + prefix,
            rest_capacity: bytes.len() - rest_at,
            stand_ins,
            kept_aliases,
            weak_defaults,
            missing_entry,
            local_imports,
            chain_names,
            exporters,
            guid_imports,
            owners: Default::default(),
            placed_owners: Vec::new(),
        })
    }
}

#[cfg(test)]
#[path = "../tests/support/state_tests.rs"]
mod tests;
