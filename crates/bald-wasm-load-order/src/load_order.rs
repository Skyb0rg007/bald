//! Replay current wasm-ld's one-pass symbol processing to find the order in
//! which it parses and lists objects, and which lazy members it extracts.
//!
//! wasm-ld adds the inputs in command-line order. A file's symbols are
//! processed in symbol order: a definition defines its name, and a strong
//! reference to a name a lazy member provides extracts that member at once.
//! An archive member (or `--start-lib` file) offers its definitions at its own
//! position; a name already strongly referenced extracts it there, and
//! otherwise the first member to offer a name provides it. An extracted member
//! is parsed, and its own extractions resolved, before the file that needed it
//! continues, and objects are listed when their parse finishes. Bitcode files
//! take part in this but are not listed. After the inputs, `-u`, `--export`
//! (in its string set's order), the entry and wrapping references extract
//! members, then LTO objects follow.

//
//! The replay does not offer every member's names. The first member to offer
//! a name is its first provider, so a reference extracts that provider when
//! it has been offered, and otherwise marks it to check its names when it is.

/// What the replay knows of a name so far.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    /// Neither defined nor strongly referenced yet.
    Absent,
    /// Strongly referenced but not defined.
    Undefined,
    /// Defined by a shared library or a member this link does not select,
    /// not by a replayed file.
    Provided,
    /// Defined first by this replayed file (an object, or a bitcode file
    /// after the objects).
    Defined(u32),
}
impl Name {
    fn defined(self) -> bool {
        match self {
            Self::Absent | Self::Undefined => false,
            Self::Provided | Self::Defined(_) => true,
        }
    }
    /// Defined without a replayed file, unless a file already defined it.
    fn provide(&mut self) {
        if !matches!(self, Self::Defined(_)) {
            *self = Self::Provided;
        }
    }
}

/// A global symbol: its name ID, its index in its file and whether it is a
/// definition (otherwise a strong reference).
#[derive(Clone, Copy, serde::Serialize)]
pub struct Symbol {
    pub id: u32,
    pub index: u32,
    pub definition: bool,
    pub(crate) weak: bool,
}
impl Symbol {
    pub fn with_weak(mut self, weak: bool) -> Self {
        self.weak = weak;
        self
    }
    pub fn new(id: usize, index: usize, definition: bool) -> Self {
        Self { id: id as u32, index: index as u32, definition, weak: false }
    }
}

/// Files' global symbols in one allocation.
#[derive(Default, serde::Serialize)]
pub struct Symbols {
    symbols: Vec<Symbol>,
    ranges: Vec<(u32, u32)>,
}
impl Symbols {
    pub(crate) fn file_count(&self) -> usize {
        self.ranges.len()
    }
    /// Start recording `file`'s symbols again, discarding earlier ones.
    pub fn start(&mut self, file: usize) -> FileSymbols<'_> {
        if self.ranges.len() <= file {
            self.ranges.resize(file + 1, (0, 0));
        }
        let start = self.symbols.len() as u32;
        self.ranges[file] = (start, start);
        FileSymbols { symbols: self, file }
    }
    /// A file's symbols; files never started have none.
    pub fn get(&self, file: usize) -> &[Symbol] {
        let (start, end) = self.ranges.get(file).copied().unwrap_or((0, 0));
        &self.symbols[start as usize..end as usize]
    }
    /// Every recorded symbol, including ones of files started again.
    pub fn all(&self) -> &[Symbol] {
        &self.symbols
    }
}

/// Records one file's symbols, which stay contiguous because no other
/// file can be recorded meanwhile.
pub struct FileSymbols<'s> {
    symbols: &'s mut Symbols,
    file: usize,
}
impl FileSymbols<'_> {
    pub fn push(&mut self, symbol: Symbol) {
        self.symbols.symbols.push(symbol);
        self.symbols.ranges[self.file].1 = self.symbols.symbols.len() as u32;
    }
}

pub struct Input<'x> {
    pub trace: bool,
    /// The command-line objects, which lead the object list in their order.
    pub eager: usize,
    /// For each lazy member, how many command-line objects precede it.
    pub positions: &'x [usize],
    /// Each lazy member's definition IDs in symbol order.
    pub definitions: &'x [&'x [usize]],
    /// The first lazy member defining a name.
    pub provider: &'x dyn Fn(usize) -> Option<usize>,
    /// The object each loaded lazy member became.
    pub members: &'x [Option<usize>],
    /// Each object's global symbols in symbol order.
    pub symbols: &'x Symbols,
    /// The same for each bitcode file.
    pub bitcode: &'x Symbols,
    /// For each command-line bitcode file, which lead the bitcode files, how
    /// many command-line objects and lazy members precede it.
    pub bitcode_positions: &'x [(usize, usize)],
    /// The bitcode file each loaded lazy member became.
    pub bitcode_members: &'x [Option<usize>],
    /// The name each selected lazy member was selected for.
    pub selected_for: &'x [Option<usize>],
    /// Name IDs referenced after the inputs, in wasm-ld's order.
    pub roots: &'x [usize],
    /// LTO objects, parsed after the roots.
    pub generated: &'x [usize],
    pub active: &'x [bool],
    pub names: usize,
    /// Each shared library, in input order.
    pub libraries: &'x [Library],
}

/// How many command-line objects, lazy members and command-line bitcode
/// files precede a shared library, and the names it defines there. A strong
/// reference after it extracts nothing for them.
pub type Library = ((usize, usize, usize), Vec<usize>);

/// Object indices in wasm-ld's parse order, which selects COMDATs, and in its
/// object list order, which lays out the output.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Order {
    #[serde(default)]
    pub symbol_ranks: Vec<usize>,
    #[serde(default)]
    pub object_end_ranks: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace: Vec<Trace>,
    /// Lazy offers (None) and extractions (Some triggering name) in replay order.
    pub extractions: Vec<(usize, Option<usize>)>,
    pub parse: Vec<usize>,
    pub list: Vec<usize>,
    /// Definitions that wasm-ld met first although their object is listed
    /// after another definition of the name: the name and the defining
    /// object, which was still being parsed when a member it extracted
    /// defined the name again. Between equally strong definitions, wasm-ld
    /// keeps the one it met first.
    pub first_definitions: Vec<(usize, usize)>,
    /// Names defined again after a definition in a bitcode file, or in a
    /// bitcode file after another definition: the name and the file that
    /// defined it first (an object, or the bitcode file after the objects).
    pub contested: Vec<(usize, usize)>,
    pub shared_weak: Vec<(usize, usize)>,
    pub bitcode_parse: Vec<usize>,
    /// Native and bitcode files in their joint parse chronology (LTO only).
    #[serde(default)]
    pub file_parse: Vec<usize>,
    /// Native and bitcode parse starts, recorded only for mixed LTO links.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) mixed_parse: Vec<usize>,
    /// Lazy members wasm-ld extracts that the link has not selected, in the
    /// order it extracts them, each with the name that extracts it. A link
    /// selects members once nothing defines a referenced name, so it misses
    /// one whose name another file defines only after the reference.
    pub unselected: Vec<(usize, usize)>,
    /// Selected members that wasm-ld does not extract although another file
    /// defines the name they were selected for: a member it extracts earlier,
    /// which the link had missed, defines it. A member selected for a name
    /// nothing replayed defines, such as a runtime call of LTO code, stays.
    pub unreached: Vec<usize>,
}

/// Trace input symbols before following their archive extractions. File IDs
/// are native objects followed by bitcode inputs; ranges include weak symbols
/// that do not participate in archive selection.
#[derive(serde::Serialize, serde::Deserialize)]
pub enum Trace {
    File(usize),
    Symbols(usize, usize),
    End(usize),
    Lazy(usize),
}

/// Where an object is in its replayed parse.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Parse {
    Unplaced,
    /// Begun, with symbols left to process.
    Open,
    /// Finished and listed.
    Listed,
}

struct Replay<'x, const TRACE: bool> {
    input: &'x Input<'x>,
    state: Vec<Name>,
    extracted: Vec<bool>,
    /// Members offered so far, which are those before this index.
    offered: usize,
    /// Members whose names were strongly referenced before their offer.
    pending: Vec<bool>,
    /// Open parses: a file (objects, then bitcode files) and its next symbol.
    stack: Vec<(usize, usize)>,
    /// Each object's parse.
    progress: Vec<Parse>,
    /// Names in Order::contested.
    contested: Vec<bool>,
    next_symbol_rank: usize,
    order: Order,
}

impl<const TRACE: bool> Replay<'_, TRACE> {
    fn note_symbol(&mut self, id: usize) {
        if self.order.symbol_ranks[id] == usize::MAX {
            self.order.symbol_ranks[id] = self.next_symbol_rank;
            self.next_symbol_rank += 1;
        }
    }

    /// Parse an object; a selected member's even when it is not active.
    fn begin(&mut self, object: usize, member: bool) {
        if (member || self.input.active[object]) && self.progress[object] == Parse::Unplaced {
            self.progress[object] = Parse::Open;
            self.order.parse.push(object);
            if self.input.bitcode.file_count() != 0 {
                self.order.file_parse.push(object);
                self.order.mixed_parse.push(object);
            }
            if TRACE {
                self.order.trace.push(Trace::File(object));
            }
            self.stack.push((object, 0));
        }
    }

    fn begin_bitcode(&mut self, file: usize) {
        self.order.bitcode_parse.push(file);
        self.order.file_parse.push(self.input.active.len() + file);
        self.order.mixed_parse.push(self.input.active.len() + file);
        if TRACE {
            self.order.trace.push(Trace::File(self.input.active.len() + file));
        }
        self.stack.push((self.input.active.len() + file, 0));
    }

    /// Finish the open parses, innermost first, extracting as they go.
    fn drain(&mut self) {
        let objects = self.input.active.len();
        while let Some((file, next)) = self.stack.last_mut() {
            let symbols = match file.checked_sub(objects) {
                None => self.input.symbols.get(*file),
                Some(bitcode) => self.input.bitcode.get(bitcode),
            };
            let Some(&Symbol { id, index, definition, weak }) = symbols.get(*next) else {
                if TRACE {
                    self.order.trace.push(Trace::End(*file));
                }
                if *file < objects {
                    self.order.object_end_ranks[*file] = self.next_symbol_rank;
                    self.order.list.push(*file);
                    self.progress[*file] = Parse::Listed;
                }
                self.stack.pop();
                continue;
            };
            *next += 1;
            let file = *file;
            if TRACE {
                self.order.trace.push(Trace::Symbols(file, index as usize + 1));
            }
            self.note_symbol(id as usize);
            if definition {
                let id = id as usize;
                if weak && self.state[id] == Name::Provided {
                    self.order.shared_weak.push((file, index as usize));
                    continue;
                }
                if let Name::Defined(first) = self.state[id] {
                    let first = first as usize;
                    if self.progress.get(first) == Some(&Parse::Open) {
                        self.order.first_definitions.push((id, first));
                    }
                    if (file >= objects || (objects..u32::MAX as usize).contains(&first))
                        && !std::mem::replace(&mut self.contested[id], true)
                    {
                        self.order.contested.push((id, first));
                    }
                } else {
                    self.state[id] = Name::Defined(file as u32);
                }
            } else if !weak {
                self.reference(id as usize);
            }
        }
    }

    fn reference(&mut self, id: usize) {
        if self.state[id].defined() {
            return;
        }
        self.state[id] = Name::Undefined;
        if let Some(member) = (self.input.provider)(id)
            && !self.extracted[member]
        {
            if member < self.offered {
                self.extract(member, id);
            } else {
                self.pending[member] = true;
            }
        }
    }

    fn extract(&mut self, member: usize, id: usize) {
        if std::mem::replace(&mut self.extracted[member], true) {
            return;
        }
        self.order.extractions.push((member, Some(id)));
        if let Some(object) = self.input.members[member] {
            self.begin(object, true);
        } else if let Some(file) = self.input.bitcode_members[member] {
            self.begin_bitcode(file);
        } else {
            // A member this link does not select still defines its names.
            self.order.unselected.push((member, id));
            for &id in self.input.definitions[member] {
                self.state[id].provide();
            }
        }
    }

    fn offer(&mut self, member: usize) {
        self.offered = member + 1;
        let trigger = self.pending[member]
            .then(|| self.input.definitions[member].iter().position(|&id| self.state[id] == Name::Undefined))
            .flatten();
        for (index, &id) in self.input.definitions[member].iter().enumerate() {
            self.note_symbol(id);
            if trigger == Some(index) {
                self.extract(member, id);
                self.drain();
            }
        }
        if trigger.is_none() {
            self.order.extractions.push((member, None));
            if TRACE {
                self.order.trace.push(Trace::Lazy(member));
            }
        }
    }
}

pub fn order(input: &Input<'_>) -> Order {
    if input.trace { order_impl::<true>(input) } else { order_impl::<false>(input) }
}
fn order_impl<const TRACE: bool>(input: &Input<'_>) -> Order {
    let objects = input.active.len();
    let mut replay = Replay::<TRACE> {
        input,
        state: vec![Name::Absent; input.names],
        extracted: vec![false; input.positions.len()],
        offered: 0,
        pending: vec![false; input.positions.len()],
        stack: Vec::new(),
        progress: vec![Parse::Unplaced; objects],
        contested: vec![false; input.names],
        next_symbol_rank: 0,
        order: Order {
            symbol_ranks: vec![usize::MAX; input.names],
            object_end_ranks: vec![usize::MAX; objects],
            trace: Vec::new(),
            extractions: Vec::new(),
            parse: Vec::with_capacity(objects),
            list: Vec::with_capacity(objects),
            first_definitions: Vec::new(),
            contested: Vec::new(),
            shared_weak: Vec::new(),
            bitcode_parse: Vec::new(),
            file_parse: Vec::new(),
            mixed_parse: Vec::new(),
            unselected: Vec::new(),
            unreached: Vec::new(),
        },
    };
    let mut members = 0;
    let mut bitcode = 0;
    let mut libraries = input.libraries.iter().peekable();
    for object in 0..=input.eager {
        // Lazy members, bitcode files and libraries before this object, in
        // their order.
        loop {
            while let Some((_, names)) = libraries
                .next_if(|((objects, lazy, files), _)| *objects <= object && *lazy <= members && *files <= bitcode)
            {
                for &id in names {
                    replay.state[id].provide();
                }
            }
            let member = (members < input.positions.len() && input.positions[members] <= object).then_some(members);
            let file = input.bitcode_positions.get(bitcode).filter(|&&(objects, _)| objects <= object);
            match (member, file) {
                (Some(_), Some(&(_, lazy))) if lazy <= members => {}
                (Some(member), _) => {
                    replay.offer(member);
                    members += 1;
                    continue;
                }
                (None, Some(_)) => {}
                (None, None) => break,
            }
            replay.begin_bitcode(bitcode);
            replay.drain();
            bitcode += 1;
        }
        if object < input.eager {
            replay.begin(object, false);
            replay.drain();
        }
    }
    for &id in input.roots {
        if !replay.state[id].defined()
            && let Some(member) = (input.provider)(id)
        {
            replay.extract(member, id);
            replay.drain();
        }
    }
    for &object in input.generated {
        replay.begin(object, false);
        replay.drain();
    }
    replay.order.unreached = unreached(input, &replay.extracted, &replay.state);
    // Objects the replay did not reach keep their relative order.
    for object in 0..objects {
        if replay.progress[object] == Parse::Unplaced {
            replay.order.parse.push(object);
            if input.bitcode.file_count() != 0 {
                replay.order.file_parse.push(object);
            }
            replay.order.list.push(object);
        }
    }
    // Runtime providers are selected before LTO can expose their references.
    // Keep those the replay did not reach in their original input order,
    // after the files whose chronology it established.
    if replay.order.bitcode_parse.len() < input.bitcode.file_count() {
        let mut parsed = vec![false; input.bitcode.file_count()];
        for &file in &replay.order.bitcode_parse {
            parsed[file] = true;
        }
        for (file, _) in parsed.into_iter().enumerate().filter(|&(_, parsed)| !parsed) {
            replay.order.bitcode_parse.push(file);
            replay.order.file_parse.push(objects + file);
        }
    }
    replay.order
}

/// Selected members wasm-ld does not extract: those selected for a name
/// another file defines, and then those selected for a name only such
/// members refer to, as the members they extract in turn.
fn unreached(input: &Input<'_>, extracted: &[bool], state: &[Name]) -> Vec<usize> {
    use std::collections::HashMap;
    let objects = input.active.len();
    // Each loaded member's file: an object, or a bitcode file after them.
    let file = |member: usize| (input.members[member]).or_else(|| input.bitcode_members[member].map(|f| objects + f));
    let loaded = |member: usize| !extracted[member] && file(member).is_some();
    let mut unreached: Vec<bool> = (0..input.positions.len())
        .map(|m| loaded(m) && input.selected_for[m].is_some_and(|id| state[id].defined()))
        .collect();
    // Members selected for a name no replayed file refers to; usually none.
    let mut waiting: HashMap<usize, Vec<usize>> = HashMap::new();
    for member in (0..unreached.len()).filter(|&m| loaded(m) && !unreached[m]) {
        if let Some(id) = input.selected_for[member].filter(|&id| state[id] == Name::Absent) {
            waiting.entry(id).or_default().push(member);
        }
    }
    if !waiting.is_empty() {
        // How many files that refer to each waiting name are not yet
        // unreached members, and the names each such file refers to. A
        // file that is not a member keeps its names' members.
        let mut members = vec![usize::MAX; objects + input.bitcode_members.len()];
        for member in 0..unreached.len() {
            if let Some(file) = file(member).filter(|&file| file < members.len()) {
                members[file] = member;
            }
        }
        let mut live: HashMap<usize, usize> = HashMap::new();
        let mut pinned = std::collections::HashSet::new();
        let mut refers: HashMap<usize, Vec<usize>> = HashMap::new();
        for (file, &member) in members.iter().enumerate() {
            let symbols = match file.checked_sub(objects) {
                None => input.symbols.get(file),
                Some(bitcode) => input.bitcode.get(bitcode),
            };
            for symbol in symbols.iter().filter(|s| !s.definition && !s.weak) {
                let id = symbol.id as usize;
                if !waiting.contains_key(&id) {
                } else if member == usize::MAX {
                    pinned.insert(id);
                } else {
                    *live.entry(id).or_default() += 1;
                    refers.entry(file).or_default().push(id);
                }
            }
        }
        let mut gone: Vec<usize> = (0..unreached.len()).filter(|&m| unreached[m]).collect();
        while let Some(member) = gone.pop() {
            for &id in file(member).and_then(|file| refers.get(&file)).into_iter().flatten() {
                let count = live.get_mut(&id).expect("counted referrer");
                *count -= 1;
                if *count == 0 && !pinned.contains(&id) {
                    for &waiting in &waiting[&id] {
                        if !std::mem::replace(&mut unreached[waiting], true) {
                            gone.push(waiting);
                        }
                    }
                }
            }
        }
    }
    (0..unreached.len()).filter(|&m| unreached[m]).collect()
}

/// The iteration order of an LLVM `StringSet` built by inserting `keys` in
/// order: buckets indexed by the low 32 bits of the XXH3 hash, linear
/// probing, starting at 16 buckets and doubling when more than 3/4 full.
pub fn string_set_order<'s>(keys: impl IntoIterator<Item = &'s str>) -> Vec<&'s str> {
    fn place<'s>(buckets: &mut [Option<(u32, &'s str)>], hash: u32, key: &'s str) -> bool {
        let mask = buckets.len() - 1;
        let mut bucket = hash as usize & mask;
        loop {
            match buckets[bucket] {
                None => {
                    buckets[bucket] = Some((hash, key));
                    return true;
                }
                Some((h, k)) if h == hash && k == key => return false,
                _ => bucket = (bucket + 1) & mask,
            }
        }
    }
    let mut buckets: Vec<Option<(u32, &str)>> = vec![None; 16];
    let mut items = 0;
    for key in keys {
        let hash = twox_hash::XxHash3_64::oneshot(key.as_bytes()) as u32;
        if place(&mut buckets, hash, key) {
            items += 1;
            if items * 4 > buckets.len() * 3 {
                let mut grown = vec![None; buckets.len() * 2];
                for &(hash, key) in buckets.iter().flatten() {
                    place(&mut grown, hash, key);
                }
                buckets = grown;
            }
        }
    }
    buckets.into_iter().flatten().map(|(_, key)| key).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(files: &[&[(usize, bool)]]) -> Symbols {
        let mut symbols = Symbols::default();
        for (file, list) in files.iter().enumerate() {
            let mut file = symbols.start(file);
            for &(id, definition) in *list {
                file.push(Symbol::new(id, 0, definition));
            }
        }
        symbols
    }

    #[test]
    fn extracted_members_precede_the_file_that_needs_them() {
        // Names: 0 a, 1 c, 2 d, 3 b. Object 0 defines a and needs c; member 0
        // (object 2) defines d; member 1 (object 3) defines c and needs d;
        // object 1 defines b and follows the archive.
        let symbols = table(&[&[(0, true), (1, false)], &[(3, true)], &[(2, true)], &[(1, true), (2, false)]]);
        let definitions: [&[usize]; 2] = [&[2], &[1]];
        let input = Input {
            trace: false,
            eager: 2,
            positions: &[1, 1],
            definitions: &definitions,
            provider: &|id| [None, Some(1), Some(0), None][id],
            members: &[Some(2), Some(3)],
            symbols: &symbols,
            bitcode: &Symbols::default(),
            bitcode_positions: &[],
            bitcode_members: &[None, None],
            selected_for: &[Some(2), Some(1)],
            roots: &[],
            generated: &[],
            active: &[true; 4],
            names: 4,
            libraries: &[],
        };
        let order = order(&input);
        assert_eq!(order.parse, [0, 3, 2, 1]);
        assert_eq!(order.list, [0, 2, 3, 1]);
        // An implicit table inserted after an object's parse belongs at
        // this cursor, before the next name, even across nested extraction.
        assert_eq!(order.object_end_ranks, [2, 4, 3, 3]);
    }

    #[test]
    fn a_reference_extracts_before_a_later_definition() {
        // The archive's member 0, not selected, defines name 0; object 0
        // needs it and object 1 defines it after.
        let symbols = table(&[&[(0, false)], &[(0, true)]]);
        let definitions: [&[usize]; 1] = [&[0]];
        let input = Input {
            trace: false,
            eager: 2,
            positions: &[0],
            definitions: &definitions,
            provider: &|_| Some(0),
            members: &[None],
            symbols: &symbols,
            bitcode: &Symbols::default(),
            bitcode_positions: &[],
            bitcode_members: &[None],
            selected_for: &[None],
            roots: &[],
            generated: &[],
            active: &[true; 2],
            names: 1,
            libraries: &[],
        };
        assert_eq!(order(&input).unselected, [(0, 0)]);
    }

    #[test]
    fn members_another_member_supersedes_are_unreached() {
        // Names: 0 x, 1 y. Object 0 needs y, then x. Member 0 (object 1),
        // selected for x, defines x; member 1 (object 2) defines y and x.
        let symbols = table(&[&[(1, false), (0, false)], &[(0, true)], &[(1, true), (0, true)]]);
        let definitions: [&[usize]; 2] = [&[0], &[1, 0]];
        let input = Input {
            trace: false,
            eager: 1,
            positions: &[0, 0],
            definitions: &definitions,
            provider: &|id| Some(id),
            members: &[Some(1), Some(2)],
            symbols: &symbols,
            bitcode: &Symbols::default(),
            bitcode_positions: &[],
            bitcode_members: &[None, None],
            selected_for: &[Some(0), Some(1)],
            roots: &[],
            generated: &[],
            active: &[true; 3],
            names: 2,
            libraries: &[],
        };
        let order = order(&input);
        assert_eq!(order.unreached, [0]);
        assert_eq!(order.list, [2, 0, 1]);
    }

    #[test]
    fn members_only_unreached_members_need_are_unreached() {
        // Names: 0 f, 1 g, 2 h, 3 x. Object 0 needs f; -u g follows. The
        // link selected member 0 (object 1) for g, member 1 (object 2) for
        // the h it needs and member 2 (object 3) for f, which defines g
        // too. wasm-ld extracts only member 2; member 3 (object 4), selected
        // for a name nothing refers to, such as an LTO runtime call, stays.
        let symbols = table(&[
            &[(0, false)],
            &[(1, true), (2, false)],
            &[(2, true), (3, true)],
            &[(0, true), (1, true), (3, true)],
            &[(4, true)],
        ]);
        let definitions: [&[usize]; 4] = [&[1], &[2, 3], &[0, 1, 3], &[4]];
        let input = Input {
            trace: false,
            eager: 1,
            positions: &[1, 1, 1, 1],
            definitions: &definitions,
            provider: &|id| [Some(2), Some(0), Some(1), Some(1), Some(3)][id],
            members: &[Some(1), Some(2), Some(3), Some(4)],
            symbols: &symbols,
            bitcode: &Symbols::default(),
            bitcode_positions: &[],
            bitcode_members: &[None; 4],
            selected_for: &[Some(1), Some(2), Some(0), Some(4)],
            roots: &[1],
            generated: &[],
            active: &[true; 5],
            names: 5,
            libraries: &[],
        };
        assert_eq!(order(&input).unreached, [0, 1]);
    }

    #[test]
    fn bitcode_references_extract_where_the_bitcode_file_is() {
        // A bitcode file before the archive needs c; member 0 (object 1)
        // defines c, and object 0 follows the archive.
        let symbols = table(&[&[(1, true)], &[(0, true)]]);
        let definitions: [&[usize]; 1] = [&[0]];
        let input = Input {
            trace: false,
            eager: 1,
            positions: &[0],
            definitions: &definitions,
            provider: &|id| (id == 0).then_some(0),
            members: &[Some(1)],
            symbols: &symbols,
            bitcode: &table(&[&[(0, false)]]),
            bitcode_positions: &[(0, 0)],
            bitcode_members: &[None],
            selected_for: &[Some(0)],
            roots: &[],
            generated: &[],
            active: &[true; 2],
            names: 2,
            libraries: &[],
        };
        assert_eq!(order(&input).list, [1, 0]);
    }

    #[test]
    fn a_library_defines_its_names_where_it_is() {
        // Object 0 needs name 0, which member 0 (not selected) and a shared
        // library define. A reference before the library extracts the
        // member, with the archive before or after the reference; one after
        // it does not.
        let symbols = table(&[&[(0, false)]]);
        let definitions: [&[usize]; 1] = [&[0]];
        let unselected = |position: usize, library: (usize, usize, usize)| {
            order(&Input {
                trace: false,
                eager: 1,
                positions: &[position],
                definitions: &definitions,
                provider: &|id| (id == 0).then_some(0),
                members: &[None],
                symbols: &symbols,
                bitcode: &Symbols::default(),
                bitcode_positions: &[],
                bitcode_members: &[None],
                selected_for: &[None],
                roots: &[],
                generated: &[],
                active: &[true],
                names: 1,
                libraries: &[(library, vec![0])],
            })
            .unselected
        };
        // object, archive, library; archive, object, library.
        assert_eq!(unselected(1, (1, 1, 0)), [(0, 0)]);
        assert_eq!(unselected(0, (1, 1, 0)), [(0, 0)]);
        // object, library, archive; library, object, archive.
        assert_eq!(unselected(1, (1, 0, 0)), []);
        assert_eq!(unselected(1, (0, 0, 0)), []);
    }

    #[test]
    fn string_set_order_is_deterministic_and_deduplicated() {
        let keys: Vec<String> = (0..100).map(|i| format!("symbol{i}")).collect();
        let order = string_set_order(keys.iter().map(String::as_str).chain(["symbol3"]));
        assert_eq!(order.len(), 100);
        let mut sorted = order.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 100);
        assert_eq!(string_set_order(["only"]), ["only"]);
    }
}
