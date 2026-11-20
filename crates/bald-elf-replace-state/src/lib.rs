//! What a re-placing patch leaves for the next one (`<cache>.elf-replace`):
//! its segments, the tables it moved, and where each object it re-placed is.
pub mod calls;

/// The debug sections whose old contributions a patch empties: the state
/// records where each object's are.
pub const EMPTIED: [&[u8]; 7] = [
    b".debug_info",
    b".debug_aranges",
    b".debug_frame",
    b".debug_gnu_pubnames",
    b".debug_gnu_pubtypes",
    b".debug_pubnames",
    b".debug_pubtypes",
];

/// A patch segment: where it loads, where its bytes are, how much of it
/// patches use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Area {
    pub vaddr: u64,
    pub offset: u64,
    pub used: u64,
    pub capacity: u64,
}

impl Area {
    pub fn end(self) -> u64 {
        self.vaddr + self.capacity
    }
}

/// A table a patch moved to the end of the file, with room to grow.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Region {
    pub name: Vec<u8>,
    pub offset: u64,
    pub size: u64,
    pub capacity: u64,
    /// Where the section was in the full link's file, and its size there:
    /// the cache's placements index that copy.
    pub origin: u64,
    pub origin_size: u64,
}

/// A name an object defines, its address and the room there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    pub name: Vec<u8>,
    pub address: u64,
    pub room: u64,
    pub function: bool,
    pub weak: bool,
    /// The definition's visibility (`st_other & 3`).
    pub visibility: u8,
    /// Its address is other sections' too (identical code folding).
    pub shared: bool,
    /// Where `.symtab` names it: the body of a function a patch moved,
    /// whose `address` then holds a jump there.
    pub body: u64,
}

/// An object a patch re-placed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Object {
    /// Its cache key, with a codegen unit's session name dropped.
    pub key: String,
    /// A hash of its bytes as placed.
    pub hash: u64,
    /// Its loaded sections: address, size, executable.
    pub ranges: Vec<(u64, u64, bool)>,
    pub tls: Vec<(u64, u64)>,
    pub locals: Vec<Vec<u8>>,
    pub names: Vec<Name>,
    /// Undefined names in this placed revision, for archive selection checks.
    pub undefined: Vec<Vec<u8>>,
    /// The subset of undefined names that did not demand archive extraction.
    pub weak_undefined: Vec<Vec<u8>>,
    /// The global names its sections a patch laid out refer to, of those a
    /// full link would keep too, where the link collects unused sections:
    /// for an object patches only added sections to, those of the added.
    pub used: Vec<Vec<u8>>,
    /// The global names it defines in sections no patch laid out: another
    /// object's copy of each is the image's (an inline function's).
    pub spare: Vec<Vec<u8>>,
    /// Distinct global call targets, keyed by this cache's name identities.
    pub gnu_calls: Option<Box<Vec<(u32, u64, u64)>>>,
    /// The first `.symtab` entry of its local symbols in the full link's
    /// table, which tells it in that link's records; `u32::MAX` if none.
    pub owner: u32,
    /// Its debug contributions: section, offset in it, size.
    pub debug: Vec<(Vec<u8>, u64, u64)>,
    /// For an object no relink changed, which patches only added sections
    /// to: where each of its sections the image has is (index, address).
    pub present: Option<Vec<(u64, u64)>>,
    /// A hash of its thread-local sections' types, sizes and alignments
    /// (`bald_input_fingerprint::tls_shape`): what it adds to the block each
    /// thread gets.
    pub tls_shape: u64,
    /// A hash of its accesses to thread-locals through the loader
    /// (`bald_elf_replace_tls::uses`): the slots a shared library's link
    /// made for it. 0 where nothing told them.
    pub tls_uses: u64,
    /// The accesses themselves (`bald_elf_replace_tls::used`): which of
    /// them are by a name the loader binds is the image's to say.
    pub tls_read: Vec<(u8, (u32, u64, u64))>,
    /// A hash of its loaded note sections (`bald_input_fingerprint::notes`).
    pub notes: u64,
    /// For an object a patch laid out again: what an edit that only
    /// changes bytes of its code and data leaves the same
    /// (`bald_elf_replace_quiet::signature`; 0 if it has none), and where
    /// each of its sections such an edit rewrites is (index, address).
    pub quiet: u64,
    pub placed: Vec<(u32, u64)>,
}

/// Retain reference order and the weak subset in one input-symbol walk.
pub fn undefined_names<'a>(names: impl Iterator<Item = (&'a [u8], bool)>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut all, mut weak) = (Vec::new(), Vec::new());
    for (name, is_weak) in names {
        all.push(name.to_vec());
        if is_weak {
            weak.push(name.to_vec());
        }
    }
    (all, weak)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The cache generation of the full link the image came from.
    pub generation: [u8; 16],
    /// The patched output's size: a state for another output is not used.
    pub output_size: u64,
    pub code: Area,
    pub rodata: Area,
    pub data: Area,
    /// Room the full link left inside the range the loader makes read-only
    /// after relocation, for what a patch must keep so: none (no capacity)
    /// where the link left none.
    pub relro: Area,
    /// The moved `.eh_frame`, `.eh_frame_hdr` and `.rela.dyn`, in `rodata`.
    pub eh_frame: Area,
    pub eh_frame_hdr: Area,
    pub rela_dyn: Area,
    /// `.relr.dyn`, the packed relative relocations: where the link left
    /// room after it, or moved to `rodata`; no capacity where none is.
    pub relr: Area,
    /// Room in `rodata` for `.dynsym`, `.dynstr`, `.gnu.hash`,
    /// `.gnu.version` and `.gnu.version_r`, each of which moves there
    /// (`used` is then not zero) once a patch changes it: what the image
    /// exports and imports, and the symbol versions it requires.
    pub dynamic: [Area; 5],
    /// Non-loaded tables moved to the end of the file.
    pub regions: Vec<Region>,
    /// The full link's `.symtab` (offset, size, first global) and `.strtab`
    /// (offset, size), still in the file: the cache's symbol slots of the
    /// objects no patch re-placed index it.
    pub original_symbols: [u64; 5],
    /// The offset in the moved `.debug_abbrev` of the table emptied units
    /// use, once a patch added it.
    pub empty_abbreviations: Option<u64>,
    /// No object the image holds uses one of the image's bound symbols
    /// (`_end`, `_edata` and the like), as of the patch that left this
    /// state: the next one need not read every input's symbols to tell.
    pub bounds_unused: bool,
    /// The imports patches added that the image still has. Each is bound
    /// through a slot of the patch's own, with no entry in the image's
    /// procedure linkage table: a later patch can take it out again.
    pub imports: Vec<Vec<u8>>,
    /// A prior patch let a pinned definition cross object ownership.
    pub shared_ownership: bool,
    pub objects: Vec<Object>,
    /// Archive members a patch found to hold the bytes the image has, by
    /// key, with a hash of those bytes: rustc rewrites an rlib whole.
    pub unchanged: Vec<(String, u64)>,
}

/// A state being read ([`State::fetch`]).
pub struct Fetching(std::sync::Mutex<Option<Wait>>);
type Wait = Box<dyn FnOnce() -> Result<Option<State>, String> + Send>;
impl Fetching {
    /// What was read, once.
    pub fn take(&self) -> Result<Option<State>, String> {
        let read = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        read.ok_or("the re-placement state was taken already")?()
    }
}
impl State {
    /// The end of the file data the segments and regions take.
    pub fn end(&self) -> u64 {
        let segments = [self.code, self.rodata, self.data].map(|a| a.offset + a.capacity);
        (self.regions.iter()).map(|r| r.offset + r.capacity).chain(segments).max().unwrap_or(0)
    }

    /// Room for `size` bytes of region `name`: where it is while it fits,
    /// else at the end of the file with room to grow, keeping its origin.
    /// Returns its file offset and whether it moved.
    pub fn make_room(&mut self, name: &[u8], size: u64, slack: u64) -> (u64, bool) {
        let at = self.regions.iter().position(|r| r.name == name);
        if let Some(region) = at.map(|i| &mut self.regions[i])
            && region.capacity >= size
        {
            region.size = size;
            return (region.offset, false);
        }
        let offset = self.end().div_ceil(8) * 8;
        let (origin, origin_size) = at.map_or((0, 0), |i| {
            let old = self.regions.remove(i);
            (old.origin, old.origin_size)
        });
        self.regions.push(Region {
            name: name.to_vec(),
            offset,
            size,
            capacity: size + size / 4 + slack,
            origin,
            origin_size,
        });
        (offset, true)
    }
}

const MAGIC: &[u8; 8] = b"BALDERP\x1d";
/// The encoding ends with a checksum of all that precedes it: a patch
/// calls and loads through the addresses the state names, so one damaged
/// on disk (a zeroed byte moved a function 256 KiB) takes a full link.
const CHECK: usize = 4;

/// Where the state of the output that the cache at `cache` records is kept.
pub fn beside(cache: &std::path::Path) -> std::path::PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-replace")
}

struct Writer(Vec<u8>);

impl Writer {
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.u64(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }
    fn area(&mut self, area: Area) {
        for value in [area.vaddr, area.offset, area.used, area.capacity] {
            self.u64(value);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u64(&mut self) -> Option<u64> {
        let (head, tail) = self.0.split_at_checked(8)?;
        self.0 = tail;
        Some(u64::from_le_bytes(head.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u64()?).ok()?;
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }
    fn count(&mut self) -> Option<usize> {
        let count = usize::try_from(self.u64()?).ok()?;
        // Every counted record takes at least eight bytes.
        (count <= self.0.len() / 8).then_some(count)
    }
    fn area(&mut self) -> Option<Area> {
        Some(Area { vaddr: self.u64()?, offset: self.u64()?, used: self.u64()?, capacity: self.u64()? })
    }
}

impl State {
    /// Write the state beside its place by `cache`'s side, for `staged` to
    /// put there: a patch of a large image writes its 15 MB while it
    /// writes the output.
    pub fn stage(&self, cache: &std::path::Path) -> bool {
        // The last state goes first: the file system writes a file out
        // before it lets it take another's name, 40 ms of the 15 MB, and
        // takes a name no file has at once. A patch that stops between
        // leaves no state, as one that stops before its first is saved.
        let _ = std::fs::remove_file(bald_input_cache_io::side_file(cache, ".elf-replace"));
        std::fs::write(bald_input_cache_io::side_file(cache, ".elf-replace.tmp"), self.encode()).is_ok()
    }
    /// Put the state `stage` wrote (`written`) in its place; with none
    /// written, or no putting it there, no state is left, nor the proof
    /// of hidden calls that went with the last.
    pub fn staged(cache: &std::path::Path, written: bool) -> bool {
        let saved = bald_input_cache_io::side_file(cache, ".elf-replace");
        let temporary = bald_input_cache_io::side_file(cache, ".elf-replace.tmp");
        if written && std::fs::rename(&temporary, &saved).is_ok() {
            return true;
        }
        let _ = (std::fs::remove_file(&temporary), std::fs::remove_file(&saved));
        let _ = calls::invalidate(cache);
        false
    }
    /// Add `verified` to the members the state knows unchanged; a member a
    /// patch placed is its record's.
    pub fn remember(&mut self, verified: Vec<(String, u64)>) {
        let placed: std::collections::HashSet<&str> = self.objects.iter().map(|o| o.key.as_str()).collect();
        // (In the order of their keys.)
        let known: std::collections::BTreeMap<String, u64> = (std::mem::take(&mut self.unchanged).into_iter())
            .chain(verified)
            .filter(|(key, _)| !placed.contains(key.as_str()))
            .collect();
        self.unchanged = known.into_iter().collect();
    }
    pub fn save(&self, cache: &std::path::Path) -> bool {
        Self::staged(cache, self.stage(cache))
    }
    /// Recognize an output's state header without accepting its format version.
    pub fn identifies(bytes: &[u8], generation: &[u8; 16], output_size: u64) -> bool {
        bytes.starts_with(&MAGIC[..7])
            && bytes.get(8..24) == Some(generation.as_slice())
            && bytes.get(24..32) == Some(output_size.to_le_bytes().as_slice())
    }
    /// A bounded header probe excludes owned or unreadable state from in-place edits.
    pub fn blocks_in_place(path: &std::path::Path, generation: &[u8; 16], output_size: u64) -> bool {
        use std::io::Read as _;
        let mut header = [0; 32];
        match std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut header)) {
            Ok(()) => !header.starts_with(&MAGIC[..7]) || Self::identifies(&header, generation, output_size),
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    }
    /// [`Self::read_matching`], on a thread of its own: the state of a
    /// large program takes 15 ms to take apart, and what reads it first
    /// waits as long for the changed inputs to be told.
    pub fn fetch(path: std::path::PathBuf, generation: [u8; 16], output_size: u64) -> Fetching {
        let read = move || Self::read_matching(&path, &generation, output_size);
        let unread = "the re-placement state is unreadable";
        // Read here, if no thread can be had.
        let wait: Wait = match std::thread::Builder::new().spawn(read.clone()) {
            Ok(worker) => Box::new(move || worker.join().map_err(|_| unread)?),
            Err(_) => Box::new(read),
        };
        Fetching(std::sync::Mutex::new(Some(wait)))
    }
    /// Ignore unrelated state; a matching old or malformed body requires a full link.
    pub fn read_matching(
        path: &std::path::Path,
        generation: &[u8; 16],
        output_size: u64,
    ) -> Result<Option<Self>, String> {
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("the re-placement state is unreadable".into()),
        };
        // Mapped, not read: a large program's is 15 MB, and reading it into
        // memory to take it apart again was 35 ms of each of its patches.
        // SAFETY: the file is written whole beside its place and renamed
        // there; no writer changes the bytes of the one that is open.
        let bytes = unsafe { memmap2::Mmap::map(&file) }.map_err(|_| "the re-placement state is unreadable")?;
        if bytes.len() < 32 || !bytes.starts_with(&MAGIC[..7]) {
            return Err("the re-placement state header is unreadable".into());
        }
        if !Self::identifies(&bytes, generation, output_size) {
            return Ok(None);
        }
        Self::decode(&bytes)
            .map(Some)
            .ok_or_else(|| "the matching re-placement state has an old or unreadable format".into())
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(MAGIC.to_vec());
        w.0.extend_from_slice(&self.generation);
        w.u64(self.output_size);
        let fixed = [self.code, self.rodata, self.data, self.relro, self.eh_frame, self.eh_frame_hdr, self.rela_dyn];
        for area in fixed.into_iter().chain([self.relr]).chain(self.dynamic) {
            w.area(area);
        }
        for value in self.original_symbols {
            w.u64(value);
        }
        w.u64(self.empty_abbreviations.unwrap_or(u64::MAX));
        w.u64(u64::from(self.bounds_unused));
        w.u64(u64::from(self.shared_ownership));
        w.u64(self.imports.len() as u64);
        for name in &self.imports {
            w.bytes(name);
        }
        w.u64(self.regions.len() as u64);
        for region in &self.regions {
            w.bytes(&region.name);
            w.u64(region.offset);
            w.u64(region.size);
            w.u64(region.capacity);
            w.u64(region.origin);
            w.u64(region.origin_size);
        }
        w.u64(self.objects.len() as u64);
        for object in &self.objects {
            w.bytes(object.key.as_bytes());
            w.u64(object.hash);
            w.u64(object.ranges.len() as u64);
            for &(address, size, executable) in &object.ranges {
                w.u64(address);
                w.u64(size);
                w.u64(u64::from(executable));
            }
            w.u64(object.tls.len() as u64);
            for &(at, size) in &object.tls {
                w.u64(at);
                w.u64(size);
            }
            w.u64(object.locals.len() as u64);
            for name in &object.locals {
                w.bytes(name);
            }
            w.u64(object.names.len() as u64);
            for name in &object.names {
                w.bytes(&name.name);
                w.u64(name.address);
                w.u64(name.room);
                w.u64(
                    u64::from(name.function)
                        | u64::from(name.weak) << 1
                        | u64::from(name.visibility & 3) << 2
                        | u64::from(name.shared) << 4,
                );
                w.u64(name.body);
            }
            for names in [&object.undefined, &object.weak_undefined, &object.used, &object.spare] {
                w.u64(names.len() as u64);
                names.iter().for_each(|name| w.bytes(name));
            }
            let calls = object.gnu_calls.as_deref().map(Vec::as_slice).unwrap_or_default();
            w.u64(object.gnu_calls.as_ref().map_or(0, |calls| calls.len() as u64 + 1));
            for &(len, hash, confirm) in calls {
                w.u64(u64::from(len));
                w.u64(hash);
                w.u64(confirm);
            }
            w.u64(u64::from(object.owner));
            w.u64(object.debug.len() as u64);
            for (section, offset, size) in &object.debug {
                w.bytes(section);
                w.u64(*offset);
                w.u64(*size);
            }
            match &object.present {
                Some(present) => {
                    w.u64(present.len() as u64);
                    for &(index, address) in present {
                        w.u64(index);
                        w.u64(address);
                    }
                }
                None => w.u64(u64::MAX),
            }
            w.u64(object.tls_shape);
            w.u64(object.tls_uses);
            w.u64(object.tls_read.len() as u64);
            for &(kind, (len, hash, check)) in &object.tls_read {
                [u64::from(kind), u64::from(len), hash, check].into_iter().for_each(|word| w.u64(word));
            }
            w.u64(object.quiet);
            w.u64(object.placed.len() as u64);
            for &(index, address) in &object.placed {
                w.u64(u64::from(index));
                w.u64(address);
            }
            w.u64(object.notes);
        }
        w.u64(self.unchanged.len() as u64);
        for (key, hash) in &self.unchanged {
            w.bytes(key.as_bytes());
            w.u64(*hash);
        }
        let check = bald_input_cache_check::blob_check(&w.0);
        w.0.extend_from_slice(&check.to_le_bytes());
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (bytes, check) = bytes.split_at_checked(bytes.len().checked_sub(CHECK)?)?;
        if bald_input_cache_check::blob_check(bytes).to_le_bytes() != *check {
            return None;
        }
        let rest = bytes.strip_prefix(MAGIC)?;
        let (generation, rest) = rest.split_at_checked(16)?;
        let mut r = Reader(rest);
        let mut state = State {
            generation: generation.try_into().ok()?,
            output_size: r.u64()?,
            code: r.area()?,
            rodata: r.area()?,
            data: r.area()?,
            relro: r.area()?,
            eh_frame: r.area()?,
            eh_frame_hdr: r.area()?,
            rela_dyn: r.area()?,
            relr: r.area()?,
            dynamic: [r.area()?, r.area()?, r.area()?, r.area()?, r.area()?],
            original_symbols: [r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?],
            empty_abbreviations: Some(r.u64()?).filter(|&at| at != u64::MAX),
            bounds_unused: r.u64()? == 1,
            shared_ownership: r.u64()? == 1,
            ..State::default()
        };
        for _ in 0..r.count()? {
            state.imports.push(r.bytes()?.to_vec());
        }
        for _ in 0..r.count()? {
            state.regions.push(Region {
                name: r.bytes()?.to_vec(),
                offset: r.u64()?,
                size: r.u64()?,
                capacity: r.u64()?,
                origin: r.u64()?,
                origin_size: r.u64()?,
            });
        }
        for _ in 0..r.count()? {
            let key = String::from_utf8(r.bytes()?.to_vec()).ok()?;
            let hash = r.u64()?;
            let mut object = Object { key, hash, ..Object::default() };
            for _ in 0..r.count()? {
                object.ranges.push((r.u64()?, r.u64()?, r.u64()? != 0));
            }
            for _ in 0..r.count()? {
                object.tls.push((r.u64()?, r.u64()?));
            }
            for _ in 0..r.count()? {
                object.locals.push(r.bytes()?.to_vec());
            }
            for _ in 0..r.count()? {
                let (name, address, room, kind) = (r.bytes()?.to_vec(), r.u64()?, r.u64()?, r.u64()?);
                let (function, weak, body) = (kind & 1 != 0, kind & 2 != 0, r.u64()?);
                let (visibility, shared) = ((kind >> 2) as u8 & 3, kind & 16 != 0);
                object.names.push(Name { name, address, room, function, weak, visibility, shared, body });
            }
            for _ in 0..r.count()? {
                object.undefined.push(r.bytes()?.to_vec());
            }
            for _ in 0..r.count()? {
                object.weak_undefined.push(r.bytes()?.to_vec());
            }
            for _ in 0..r.count()? {
                object.used.push(r.bytes()?.to_vec());
            }
            for _ in 0..r.count()? {
                object.spare.push(r.bytes()?.to_vec());
            }
            let call_count = r.count()?;
            if call_count != 0 {
                let mut calls = Vec::new();
                for _ in 1..call_count {
                    calls.push((u32::try_from(r.u64()?).ok()?, r.u64()?, r.u64()?));
                }
                object.gnu_calls = Some(Box::new(calls));
            }
            object.owner = u32::try_from(r.u64()?).ok()?;
            for _ in 0..r.count()? {
                object.debug.push((r.bytes()?.to_vec(), r.u64()?, r.u64()?));
            }
            let present = r.u64()?;
            if present != u64::MAX {
                let mut entries = Vec::new();
                for _ in 0..present {
                    entries.push((r.u64()?, r.u64()?));
                }
                object.present = Some(entries);
            }
            object.tls_shape = r.u64()?;
            object.tls_uses = r.u64()?;
            for _ in 0..r.count()? {
                let (kind, len) = (u8::try_from(r.u64()?).ok()?, u32::try_from(r.u64()?).ok()?);
                object.tls_read.push((kind, (len, r.u64()?, r.u64()?)));
            }
            object.quiet = r.u64()?;
            for _ in 0..r.count()? {
                object.placed.push((u32::try_from(r.u64()?).ok()?, r.u64()?));
            }
            object.notes = r.u64()?;
            state.objects.push(object);
        }
        for _ in 0..r.count()? {
            let key = String::from_utf8(r.bytes()?.to_vec()).ok()?;
            state.unchanged.push((key, r.u64()?));
        }
        r.0.is_empty().then_some(state)
    }

    pub fn region(&self, name: &[u8]) -> Option<&Region> {
        self.regions.iter().find(|r| r.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_legacy_and_unreadable_states_require_a_full_link() {
        let state = State { generation: [17; 16], output_size: 12345, ..State::default() };
        let directory = std::env::temp_dir().join(format!(
            "bald-replace-state-admission-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("state");
        let load = || State::read_matching(&path, &state.generation, state.output_size);
        let blocked = || State::blocks_in_place(&path, &state.generation, state.output_size);
        assert_eq!(load(), Ok(None));
        assert!(!blocked());
        let current = state.encode();
        std::fs::write(&path, &current).unwrap();
        assert!(blocked());
        assert_eq!(load(), Ok(Some(state.clone())));
        let mut invalid = Vec::new();
        for version in 9..=12 {
            let mut legacy = current.clone();
            legacy[7] = version;
            invalid.push(legacy);
        }
        let mut trailing = current.clone();
        trailing.push(0);
        invalid.extend([current[..32].to_vec(), trailing]);
        for bytes in invalid {
            std::fs::write(&path, &bytes).unwrap();
            assert!(State::identifies(&bytes, &state.generation, state.output_size));
            assert!(blocked());
            assert!(load().is_err());
            assert!(!State::blocks_in_place(&path, &[18; 16], state.output_size));
            assert_eq!(State::read_matching(&path, &[18; 16], state.output_size), Ok(None));
            assert!(!State::blocks_in_place(&path, &state.generation, state.output_size + 1));
        }
        for bytes in [b"short".to_vec(), vec![0; 32]] {
            std::fs::write(&path, bytes).unwrap();
            assert!(blocked());
            assert!(load().is_err());
        }
        assert!(State::blocks_in_place(&directory, &state.generation, state.output_size));
        assert!(State::read_matching(&directory, &state.generation, state.output_size).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn states_round_trip() {
        let state = State {
            generation: [7; 16],
            output_size: 12345,
            original_symbols: [1, 2, 3, 4, 5],
            code: Area { vaddr: 0x10_0000, offset: 0x2000, used: 64, capacity: 4096 },
            regions: vec![Region {
                name: b".symtab".to_vec(),
                offset: 1,
                size: 2,
                capacity: 3,
                origin: 4,
                origin_size: 5,
            }],
            objects: vec![Object {
                key: "lib.a(x.o)".into(),
                hash: 9,
                ranges: vec![(0x1000, 16, true)],
                tls: vec![(0x8000, 4)],
                locals: vec![b"old_helper".to_vec()],
                names: vec![Name {
                    name: b"f".to_vec(),
                    address: 0x1000,
                    room: 16,
                    function: true,
                    weak: true,
                    visibility: 2,
                    shared: true,
                    body: 0x9000,
                }],
                undefined: vec![b"archive_function".to_vec(), b"optional".to_vec()],
                weak_undefined: vec![b"optional".to_vec()],
                spare: vec![b"inline_copy".to_vec()],
                used: vec![b"called".to_vec()],
                gnu_calls: Some(Box::new(vec![(3, 17, 29), (7, 41, 53)])),
                owner: 7,
                debug: vec![(b".debug_info".to_vec(), 6, 7)],
                present: Some(vec![(3, 0x9000)]),
                tls_shape: 7,
                tls_uses: 8,
                tls_read: vec![(1, (5, 6, 7)), (0x42, (0, 3, 0))],
                quiet: 11,
                placed: vec![(4, 0x9100)],
                notes: 9,
            }],
            empty_abbreviations: Some(8),
            dynamic: [Area { vaddr: 0x100, offset: 0x200, used: 0x10, capacity: 0x100 }; 5],
            bounds_unused: true,
            shared_ownership: true,
            unchanged: vec![("lib.rlib(a.o)".into(), 9)],
            ..State::default()
        };
        let mut previous = state.encode();
        previous[7] = 9;
        assert!(State::decode(&previous).is_none());
        assert_eq!(State::decode(&state.encode()), Some(state.clone()));
        // A byte damaged on disk leaves a state that still takes apart,
        // with another address in it: none is read.
        let whole = state.encode();
        for at in 0..whole.len() {
            for damage in [0, whole[at] ^ 1, whole[at] ^ 0x80] {
                let mut damaged = whole.clone();
                damaged[at] = damage;
                assert!(damaged == whole || State::decode(&damaged).is_none(), "byte {at} as {damage:#x}");
            }
        }
        assert!(State::decode(&whole[..whole.len() - 1]).is_none());
        let mut empty = state;
        empty.objects[0].gnu_calls = Some(Box::default());
        assert_eq!(State::decode(&empty.encode()), Some(empty.clone()));
        empty.objects[0].gnu_calls = None;
        assert_eq!(State::decode(&empty.encode()), Some(empty));
        assert_eq!(State::decode(b"BALDERP\x03"), None);
    }
}
