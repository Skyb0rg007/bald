//! What a re-placing WebAssembly patch needs of the link before it: where
//! each object's symbols and debug contributions went, by the object's
//! stable name (rustc renames its codegen units on every build, and deletes
//! the old ones, whose symbols a patch must still find).
//!
//! Kept beside the relink cache as `<cache>.wasm-replace`, apart from the
//! patch snapshot, which a rename rewrites.

/// A defined function: its name, whether it is local, and its body's
/// position among CODE's bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub local: bool,
    pub body: u32,
}

/// A defined data symbol at a memory address, and whether a read-only
/// segment holds it (only those may be matched by their bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    pub name: String,
    pub local: bool,
    pub address: u64,
    pub size: u64,
    pub read_only: bool,
}

/// An object's contribution to a custom section, by the section's name:
/// its offset in the section's contents, and its length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Custom {
    pub section: String,
    pub offset: u64,
    pub len: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Object {
    /// The object's stable name (`bald_input_name::stable_input_name`).
    pub name: String,
    pub functions: Vec<Function>,
    pub data: Vec<Data>,
    pub customs: Vec<Custom>,
    /// The global names it defines that the link left out as unused: a
    /// patch that comes to use one places it from this object. Not kept
    /// for an archive's members, whose archive says what each defines.
    pub dead: Vec<String>,
    /// Its code and data chunks the link left out, by their indices in the
    /// object: what a patch may place anew (`dead` names some of them).
    pub unplaced: (Vec<u32>, Vec<u32>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The output's size and modification time when this was written.
    pub output: (u64, u64),
    /// Memory a patch may place new data in: from the first free address
    /// to where the heap starts.
    pub memory: (u64, u64),
    /// Whether a re-placing patch wrote the output since its full link: it
    /// no longer is the image a full link writes.
    pub replaced: bool,
    pub objects: Vec<Object>,
}

const MAGIC: &[u8; 8] = b"BWAREPLC";

fn word(out: &mut Vec<u8>, value: u64) {
    out.extend(value.to_le_bytes());
}

fn string(out: &mut Vec<u8>, value: &str) {
    word(out, value.len() as u64);
    out.extend(value.as_bytes());
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = (self.0.len() >= n).then(|| self.0.split_at(n))?;
        self.0 = rest;
        Some(head)
    }
    fn word(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<String> {
        let len = usize::try_from(self.word()?).ok()?;
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }
    /// A count of items each at least `least` bytes long, checked against
    /// what is left before anything is allocated for them.
    fn count(&mut self, least: usize) -> Option<usize> {
        let count = usize::try_from(self.word()?).ok()?;
        (count.checked_mul(least)? <= self.0.len()).then_some(count)
    }
}

impl State {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        word(&mut out, self.output.0);
        word(&mut out, self.output.1);
        word(&mut out, self.memory.0);
        word(&mut out, self.memory.1);
        word(&mut out, u64::from(self.replaced));
        word(&mut out, self.objects.len() as u64);
        for object in &self.objects {
            string(&mut out, &object.name);
            word(&mut out, object.functions.len() as u64);
            for f in &object.functions {
                string(&mut out, &f.name);
                word(&mut out, u64::from(f.local) | u64::from(f.body) << 1);
            }
            word(&mut out, object.data.len() as u64);
            for d in &object.data {
                string(&mut out, &d.name);
                word(&mut out, u64::from(d.local) | u64::from(d.read_only) << 1);
                word(&mut out, d.address);
                word(&mut out, d.size);
            }
            word(&mut out, object.customs.len() as u64);
            for c in &object.customs {
                string(&mut out, &c.section);
                word(&mut out, c.offset);
                word(&mut out, c.len);
            }
            word(&mut out, object.dead.len() as u64);
            for name in &object.dead {
                string(&mut out, name);
            }
            for chunks in [&object.unplaced.0, &object.unplaced.1] {
                word(&mut out, chunks.len() as u64);
                chunks.iter().for_each(|&c| word(&mut out, u64::from(c)));
            }
        }
        out
    }

    /// `None` for anything but a complete state of this version.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut input = Cursor(bytes.strip_prefix(MAGIC.as_slice())?);
        let output = (input.word()?, input.word()?);
        let memory = (input.word()?, input.word()?);
        let replaced = input.word()? != 0;
        let mut objects = Vec::with_capacity(input.count(32)?);
        for _ in 0..objects.capacity() {
            let name = input.string()?;
            let mut functions = Vec::with_capacity(input.count(16)?);
            for _ in 0..functions.capacity() {
                let name = input.string()?;
                let flags = input.word()?;
                functions.push(Function { name, local: flags & 1 != 0, body: u32::try_from(flags >> 1).ok()? });
            }
            let mut data = Vec::with_capacity(input.count(32)?);
            for _ in 0..data.capacity() {
                let name = input.string()?;
                let flags = input.word()?;
                let (address, size) = (input.word()?, input.word()?);
                data.push(Data { name, local: flags & 1 != 0, read_only: flags & 2 != 0, address, size });
            }
            let mut customs = Vec::with_capacity(input.count(24)?);
            for _ in 0..customs.capacity() {
                customs.push(Custom { section: input.string()?, offset: input.word()?, len: input.word()? });
            }
            let mut dead = Vec::with_capacity(input.count(8)?);
            for _ in 0..dead.capacity() {
                dead.push(input.string()?);
            }
            let mut unplaced = (Vec::new(), Vec::new());
            for chunks in [&mut unplaced.0, &mut unplaced.1] {
                for _ in 0..input.count(8)? {
                    chunks.push(u32::try_from(input.word()?).ok()?);
                }
            }
            objects.push(Object { name, functions, data, customs, dead, unplaced });
        }
        input.0.is_empty().then_some(Self { output, memory, replaced, objects })
    }

    /// Where the state of the link whose cache is at `cache` is kept.
    pub fn path(cache: &std::path::Path) -> std::path::PathBuf {
        bald_input_cache_io::side_file(cache, ".wasm-replace")
    }

    pub fn load(cache: &std::path::Path) -> Option<Self> {
        Self::decode(&bald_input_cache_io::read_regular(&Self::path(cache)).ok()?)
    }

    /// Replace the state beside `cache` atomically, or remove it.
    pub fn save(&self, cache: &std::path::Path) {
        if bald_atomic_write::replace(&Self::path(cache), &self.encode()).is_err() {
            let _ = std::fs::remove_file(Self::path(cache));
        }
    }
}

/// Keep the state of the link that wrote `output`, whose objects are
/// `objects` by input name, beside `cache`; with none, drop any older one,
/// which describes another output.
/// The memory room of an image whose data starts at `global_base`, or after
/// a stack of `stack_first` bytes, or at 1024, and ends at `data_end`
/// (`bald_wasm_room::memory_end`).
pub fn memory_room(global_base: Option<u64>, stack_first: Option<u64>, data_end: u64) -> (u64, u64) {
    let start = global_base.unwrap_or(stack_first.unwrap_or(1024));
    (data_end, bald_wasm_room::memory_end(start, data_end))
}

pub fn record(
    output: &std::path::Path,
    cache: &std::path::Path,
    objects: Option<Vec<(String, Object)>>,
    (global_base, stack_first, data_end): (Option<u64>, Option<u64>, Option<u64>),
) {
    let memory = data_end.map_or((0, 0), |end| memory_room(global_base, stack_first, end));
    let stamp = bald_input_cache_io::stat_path(output).map(|(_, identity)| (identity.size, identity.mtime_ns));
    match objects.zip(stamp) {
        Some((objects, output)) => {
            let objects = (objects.into_iter())
                .map(|(name, object)| Object { name: bald_input_name::stable_input_name(&name).into_owned(), ..object })
                .collect();
            State { output, memory, replaced: false, objects }.save(cache);
        }
        None => {
            let _ = std::fs::remove_file(State::path(cache));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Custom, Data, Function, Object, State};

    #[test]
    fn states_round_trip_and_reject_truncation() {
        let state = State {
            output: (69_000_000, 1234),
            memory: (1 << 20, 3 << 20),
            replaced: true,
            objects: vec![Object {
                name: "rg.abc.rcgu.o".into(),
                functions: vec![Function { name: "_RNvCs1_2rg6search".into(), local: false, body: 7 }],
                data: vec![Data {
                    name: ".L__unnamed_3".into(),
                    local: true,
                    address: 4096,
                    size: 12,
                    read_only: true,
                }],
                customs: vec![Custom { section: ".debug_info".into(), offset: 100, len: 40 }],
                dead: vec!["_RNvCs1_2rg6unused".into()],
                unplaced: (vec![3], vec![0, 2]),
            }],
        };
        let bytes = state.encode();
        assert_eq!(State::decode(&bytes), Some(state));
        for cut in [1, 9, bytes.len() / 2, bytes.len() - 1] {
            assert!(State::decode(&bytes[..cut]).is_none(), "{cut}");
        }
    }
}
