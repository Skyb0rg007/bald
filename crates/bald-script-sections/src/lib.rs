use bald_script_decls::{AddressOverrides, Insert, MemoryRegion, PhdrDecl};
use bald_script_expr::{Assign, Expr};
use bald_symbol_pattern::Pattern;

bald_id::define_u32_id! {
    /// Document-order identity of an input-section specification.
    pub struct InputSpecId;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortKind {
    /// Input order (command line, then section index).
    #[default]
    None,
    /// `SORT` / `SORT_BY_NAME`: by input section name.
    ByName,
    /// `SORT_BY_ALIGNMENT`: strictest alignment first.
    ByAlignment,
    /// `SORT_BY_INIT_PRIORITY`: by the numeric `.init_array.NNN` priority.
    ByInitPriority,
    /// `SORT_BY_NAME(SORT_BY_ALIGNMENT(...))`: by name, then descending alignment.
    ByNameThenAlignment,
    /// `SORT_BY_ALIGNMENT(SORT_BY_NAME(...))`: descending alignment, then name.
    ByAlignmentThenName,
    /// `REVERSE(...)`, alone or around `SORT_BY_NAME`: by name, descending.
    ByNameReverse,
    /// `SORT_BY_INIT_PRIORITY(REVERSE(...))`: highest priority number first.
    ByInitPriorityReverse,
}

/// `SORT(*)(...)` and `REVERSE(*)(...)` order files before ordering their sections.
/// Without one, sections sort across every file at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileSort {
    #[default]
    None,
    /// By archive (or file) name, then by member name.
    ByName,
    ByNameReverse,
}

/// One `*(...)` input section description.
#[derive(Clone, Debug)]
pub struct InputSpec {
    /// Position of this spec in the whole script, in document order: the
    /// sort key that makes `*(.text.hot) *(.text)` place every hot section
    /// before every cold one, across all input files.
    pub rank: InputSpecId,
    /// The file the sections must come from (`*` for any).
    pub file: Pattern,
    /// `EXCLUDE_FILE(...)`: files this spec skips.
    pub exclude: Vec<Pattern>,
    pub sections: Vec<Pattern>,
    /// `*(COMMON)`: this spec also claims allocated common symbols.
    pub common: bool,
    /// `KEEP(...)`: the sections it matches survive `--gc-sections`.
    pub keep: bool,
    /// `SORT...(...)`: how the matched sections are ordered.
    pub sort: SortKind,
    /// `SORT(file)(...)`: how the files they come from are ordered.
    pub file_sort: FileSort,
    /// `INPUT_SECTION_FLAGS(...)`: flags an input section must have, and
    /// flags it must not (the `!` forms).
    pub want_flags: u64,
    pub reject_flags: u64,
}

impl InputSpec {
    fn matches(&self, file: &str, section: &[u8], flags: u64) -> bool {
        self.matches_flags(flags) && self.matches_section(section) && self.matches_file(file)
    }

    fn matches_file(&self, file: &str) -> bool {
        if self.exclude.iter().any(|p| file_match(p, file)) {
            return false;
        }
        file_match(&self.file, file)
    }

    fn matches_flags(&self, flags: u64) -> bool {
        flags & self.want_flags == self.want_flags && flags & self.reject_flags == 0
    }

    fn matches_section(&self, sec: &[u8]) -> bool {
        self.sections.iter().any(|p| p.matches(sec))
    }
}

/// Where one input spec lives in the script: the command that holds it and
/// its position in that command's body. Document order — which is what
/// decides which spec claims a section — is the order of this pair.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct SpecAt {
    cmd_index: usize,
    item_index: usize,
}

/// An index from a section name to the specs that could match it.
///
/// Matching a section against a script means finding the FIRST spec in
/// document order whose pattern matches. Scanning every spec per section is
/// what that costs naively — on a 27k-section link with GNU ld's own script
/// (some 200 specs) it was the largest single cost in the link. Nearly every
/// pattern is a literal or a `prefix*`, and section names are dotted, so two
/// bytes past the leading dot separate `.text*` from `.rodata*` from
/// `.data*`: bucket the specs on those two bytes and a section looks at only
/// the handful that could possibly claim it. Patterns too short to key on,
/// and the ones with no literal prefix at all, are candidates for
/// everything.
#[derive(Clone, Debug, Default)]
struct SpecIndex {
    buckets: rustc_hash::FxHashMap<u16, Vec<SpecAt>>,
    always: Vec<SpecAt>,
}

/// The two bytes past a leading dot, as one key. Names shorter than that
/// have no key and take the always-list path.
fn bucket_key(name: &[u8]) -> Option<u16> {
    let head = name.strip_prefix(b".").unwrap_or(name);
    match (head.first(), head.get(1)) {
        (Some(&a), Some(&b)) => Some(((a as u16) << 8) | b as u16),
        _ => None,
    }
}

/// The literal bytes a pattern's matches must start with.
fn literal_prefix(p: &Pattern) -> &[u8] {
    // A suffix or a bare `*` says nothing about the start of a name.
    if matches!(p, Pattern::Any | Pattern::Suffix(_)) {
        return &[];
    }
    let text = p.text().as_bytes();
    let literal = text
        .iter()
        .position(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
        .unwrap_or(text.len());
    &text[..literal]
}

impl SpecIndex {
    fn build(commands: &[Command]) -> SpecIndex {
        let mut idx = SpecIndex::default();
        let mut add = |at: SpecAt, spec: &InputSpec| {
            for p in &spec.sections {
                let prefix = literal_prefix(p);
                match bucket_key(prefix) {
                    Some(k) if prefix.len() >= 3 => idx.buckets.entry(k).or_default().push(at),
                    // A pattern that keys on nothing could match any name.
                    _ => idx.always.push(at),
                }
            }
        };
        for (ci, cmd) in commands.iter().enumerate() {
            match cmd {
                Command::Discard(specs) => {
                    for (ii, spec) in specs.iter().enumerate() {
                        add(
                            SpecAt {
                                cmd_index: ci,
                                item_index: ii,
                            },
                            spec,
                        );
                    }
                }
                Command::Output(os) => {
                    for (ii, c) in os.body.iter().enumerate() {
                        if let SecCommand::Input(spec) = c {
                            add(
                                SpecAt {
                                    cmd_index: ci,
                                    item_index: ii,
                                },
                                spec,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        // Document order within each bucket, and no duplicates: one spec can
        // list several patterns that key the same way.
        for v in idx.buckets.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        idx.always.sort_unstable();
        idx.always.dedup();
        idx
    }

    /// The specs that could claim this name, in document order.
    fn candidates(&self, name: &[u8]) -> impl Iterator<Item = SpecAt> + '_ {
        let bucket = bucket_key(name)
            .and_then(|k| self.buckets.get(&k))
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        // Two ordered lists, merged: `always` is empty for almost every real
        // script, and then this is just the bucket.
        let (mut i, mut j) = (0usize, 0usize);
        std::iter::from_fn(move || {
            let take_bucket = match (bucket.get(i), self.always.get(j)) {
                (Some(a), Some(b)) => a <= b,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => return None,
            };
            if take_bucket {
                i += 1;
                Some(bucket[i - 1])
            } else {
                j += 1;
                Some(self.always[j - 1])
            }
        })
    }
}

/// A 64-bit filter over what a set of section patterns can match. The bit
/// comes from the first few bytes of a pattern's literal prefix, so a
/// section whose bit is missing cannot match any of them and the whole
/// scan is skipped — which is what keeps a 200-spec script (ld's own is
/// that big) from costing 200 comparisons per input section.
fn name_bit(name: &[u8]) -> u64 {
    // Three bytes distinguish `.te`xt from `.ro`data from `.da`ta; fewer
    // would put every dotted name in one bucket.
    let n = name.len().min(3);
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in &name[..n] {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    1u64 << (h >> 58)
}

/// The bit a pattern can match, or all of them when it starts with a
/// wildcard and could match anything.
fn pattern_bits(p: &Pattern) -> u64 {
    let prefix = literal_prefix(p);
    if prefix.len() < 3 {
        return u64::MAX;
    }
    name_bit(prefix)
}

/// Match a file pattern the way GNU ld does: against the name as the linker
/// knows it, and — when the pattern names no directory — against the base
/// name too, so `*(crtbegin.o)` catches `/usr/lib/gcc/../crtbegin.o`. Archive
/// members are spelled `libfoo.a(bar.o)`; both halves are offered separately
/// so `libfoo.a` and `bar.o` each match.
fn file_match(pat: &Pattern, file: &str) -> bool {
    if pat.matches(file.as_bytes()) {
        return true;
    }
    let mut candidates: Vec<&str> = Vec::new();
    if let Some((archive, member)) = file.split_once('(') {
        candidates.push(archive);
        candidates.push(member.trim_end_matches(')'));
    }
    let mut extra: Vec<&str> = Vec::new();
    for c in std::iter::once(file).chain(candidates.iter().copied()) {
        if let Some(base) = c.rsplit('/').next()
            && base != c
        {
            extra.push(base);
        }
    }
    candidates
        .iter()
        .chain(extra.iter())
        .any(|c| pat.matches(c.as_bytes()))
}

/// A command inside an output section's body.
#[derive(Clone, Debug)]
pub enum SecCommand {
    Assign(Assign),
    Input(InputSpec),
    /// `BYTE(e)` / `SHORT(e)` / `LONG(e)` / `QUAD(e)`: bytes the script
    /// itself contributes, written little-endian at the current `.` and
    /// aligned to nothing, exactly as GNU ld emits them.
    Data(DataCommand),
    /// `FILL(e)`: the pattern padding takes from here on.
    Fill(Fill),
}

/// One `BYTE`/`SHORT`/`LONG`/`QUAD` command.
#[derive(Clone, Debug)]
pub struct DataCommand {
    /// Position among the script's data commands, in document order:
    /// binning records where each one lands, layout evaluates it there.
    pub id: bald_script_expr::DataCommandId,
    pub size: u8,
    pub expr: Expr,
}

/// A fill pattern: the bytes padding is made of. GNU ld takes the width from
/// how the value was written — `=0x90` is one byte, `=0x90909090` four — and
/// repeats it, most significant byte first.
#[derive(Debug, Clone)]
pub struct Fill {
    pub bytes: Vec<u8>,
}

/// `.name ADDR : ALIGN(n) { ... }`
#[derive(Clone, Debug, Default)]
pub struct OutputSection {
    pub name: String,
    /// Explicit start address (`.text 0x1000 : { ... }`).
    pub addr: Option<Expr>,
    /// `: ALIGN(n)` — the section's alignment, overriding the inputs' max.
    pub align: Option<Expr>,
    /// `: SUBALIGN(n)` — the alignment forced on every input section in it.
    pub subalign: Option<Expr>,
    /// `(NOLOAD)`: occupies address space, no file contents.
    pub noload: bool,
    /// `> region`: the memory region the section's addresses come from.
    pub region: Option<String>,
    /// `AT > region`: the region its LOAD address comes from.
    pub lma_region: Option<String>,
    /// `AT(expr)`: an explicit load address.
    pub at: Option<Expr>,
    /// `ALIGN_WITH_INPUT`: the load address takes the same alignment padding
    /// as the address, so the two keep their distance.
    pub align_with_input: bool,
    /// `=fill`: what padding inside this section is made of.
    pub fill: Option<Fill>,
    /// `:name`: the declared segments this section belongs to. Empty means
    /// "the same ones as the section before it", which is ld's rule.
    pub phdrs: Vec<String>,
    /// `ONLY_IF_RO` / `ONLY_IF_RW`: the description accepts only read-only
    /// (false) or only writable (true) input sections. ld's own script
    /// declares `.eh_frame` twice this way, once in each segment.
    pub only_if_write: Option<bool>,
    /// Membership in an `OVERLAY` group: every section in one group runs at
    /// the same address and is stored at a different one, so a program can
    /// swap them in and out of the same memory.
    pub overlay: Option<u32>,
    /// `SPECIAL`: one of ppc32's per-PLT-ABI `.got`/`.plt` descriptions.
    pub special: bool,
    pub body: Vec<SecCommand>,
}

impl OutputSection {
    /// The alignment an address expression of the form `.name ALIGN(n) :`
    /// asks for. That spelling only rounds `.` up, so it is an alignment
    /// rather than a placement, and a layout that does not own addresses can
    /// still honor it.
    fn addr_align(&self) -> Option<&Expr> {
        match self.addr.as_ref()? {
            Expr::Align(None, a) => Some(a),
            Expr::Align(Some(v), a) if **v == Expr::Dot => Some(a),
            _ => None,
        }
    }

    /// Does the section ask to start at a particular address?
    pub fn has_fixed_addr(&self) -> bool {
        self.addr.is_some() && self.addr_align().is_none()
    }

    /// Every alignment the description asks for: `: ALIGN(n)` and the
    /// `.name ALIGN(n) :` spelling both.
    pub fn alignments(&self) -> impl Iterator<Item = &Expr> {
        self.align.iter().chain(self.addr_align())
    }
}

#[derive(Clone, Debug)]
pub enum Command {
    Assign(Assign),
    Output(Box<OutputSection>),
    /// `/DISCARD/ : { ... }`
    Discard(Vec<InputSpec>),
    /// `ASSERT(cond, "message");` between output sections.
    Assert(Expr, String),
}

impl Sections {
    /// The symbol assignments, when they are all this holds: no output
    /// section, `MEMORY`, `PHDRS` or `.` assignment. GNU ld adds such an
    /// implicit script's symbols to the link.
    pub fn only_assignments(&self) -> Option<Vec<&Assign>> {
        if !self.regions.is_empty() || !self.phdrs.is_empty() {
            return None;
        }
        self.commands
            .iter()
            .map(|command| match command {
                Command::Assign(a) if !a.is_dot() => Some(a),
                _ => None,
            })
            .collect()
    }

    /// The files input specs name literally (`crt0.o(.text)`), in script
    /// order. ld loads each when its statement walk reaches the spec, so
    /// one named by a script ahead of it on the command line loads first.
    pub fn named_files(&self) -> Vec<&str> {
        let specs = self.commands.iter().flat_map(|cmd| -> Vec<&InputSpec> {
            match cmd {
                Command::Discard(specs) => specs.iter().collect(),
                Command::Output(os) => os
                    .body
                    .iter()
                    .filter_map(|c| match c {
                        SecCommand::Input(spec) => Some(spec),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            }
        });
        // `archive:member` paths are matched, not loaded, as in ld.
        specs
            .filter_map(|spec| match &spec.file {
                Pattern::Exact(name) if !name.contains(':') => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }
}

/// The filter for one command: what its input specs can match.
fn command_bloom(cmd: &Command) -> u64 {
    let specs: Vec<&InputSpec> = match cmd {
        Command::Discard(specs) => specs.iter().collect(),
        Command::Output(os) => os
            .body
            .iter()
            .filter_map(|c| match c {
                SecCommand::Input(spec) => Some(spec),
                _ => None,
            })
            .collect(),
        _ => return 0,
    };
    specs
        .iter()
        .flat_map(|spec| spec.sections.iter())
        .fold(0, |acc, p| acc | pattern_bits(p))
}

/// The `SECTIONS` command.
#[derive(Clone, Debug, Default)]
pub struct Sections {
    pub commands: Vec<Command>,
    /// Per-rank flags, indexed by `InputSpec::rank`: (keep, section order,
    /// file order).
    spec_flags: Vec<(bool, SortKind, FileSort)>,
    /// `INSERT AFTER|BEFORE <section>`: with one, the script's output
    /// sections join the linker's own layout at that point; without one, the
    /// script *is* the layout.
    pub insert: Option<Insert>,
    /// `MEMORY { ... }` regions, in declaration order.
    regions: Vec<MemoryRegion>,
    /// `REGION_ALIAS("alias", "region")`: another name for one of them —
    /// the same region, not a copy, so both names spend one cursor.
    aliases: Vec<(String, String)>,
    /// `PHDRS { ... }`: when the script declares the program headers, they
    /// are exactly what the image carries — order, types and all.
    phdrs: Vec<PhdrDecl>,
    /// `--orphan-handling=discard`: a section no description claims is
    /// dropped rather than placed. Set from the command line, not the
    /// script, and answered here so the walks that ask `place` need no
    /// second question.
    discard_orphans: bool,
    /// `LD_FEATURE("SANE_EXPR")`.
    sane_expr: bool,
    /// `-z common-page-size`: what `CONSTANT(COMMONPAGESIZE)` and
    /// `DATA_SEGMENT_ALIGN` read.
    common_page_size: u64,
    /// What any spec in the script could match, so `place` can reject a
    /// section against the whole script with one AND.
    bloom: u64,
    /// Section name -> the specs that could claim it.
    index: SpecIndex,
    /// Whether any description is `ONLY_IF_RO` or `ONLY_IF_RW`.
    constrained: bool,
    /// `-Ttext=`, `-Ttext-segment=` and the like.
    overrides: AddressOverrides,
    /// Per command, whether the link dropped it for its constraint; unset
    /// until [`Sections::decide_constraints`] has seen every input.
    dropped: std::sync::OnceLock<Vec<bool>>,
}

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

/// The sections the linker makes itself, in the order ld's internal input
/// holds them, with the flags they carry: a script's patterns claim them as
/// they claim any input section.
pub const LINKER_MADE: &[(&[u8], u64)] = &[
    (b".interp", SHF_ALLOC),
    (b".note.gnu.property", SHF_ALLOC),
    (b".note.gnu.build-id", SHF_ALLOC),
    (b".note.package", SHF_ALLOC),
    (b".note.android.memtag", SHF_ALLOC),
    (b".hash", SHF_ALLOC),
    (b".gnu.hash", SHF_ALLOC),
    (b".dynsym", SHF_ALLOC),
    (b".dynstr", SHF_ALLOC),
    (b".gnu.version", SHF_ALLOC),
    (b".gnu.version_d", SHF_ALLOC),
    (b".gnu.version_r", SHF_ALLOC),
    (b".rela.dyn", SHF_ALLOC),
    (b".rel.dyn", SHF_ALLOC),
    (b".relr.dyn", SHF_ALLOC),
    (b".rela.plt", SHF_ALLOC),
    (b".rel.plt", SHF_ALLOC),
    // A static image's IRELATIVE records, which ld's scripts place inside
    // `.rela.plt` (or `.rela.dyn`) between `__rela_iplt_start`/`end`.
    (b".rela.iplt", SHF_ALLOC),
    (b".rel.iplt", SHF_ALLOC),
    (b".plt", SHF_ALLOC | SHF_EXECINSTR),
    (b".iplt", SHF_ALLOC | SHF_EXECINSTR),
    // ppc64's PLT code; its `.plt` is the slot table.
    (b".glink", SHF_ALLOC | SHF_EXECINSTR),
    (b".eh_frame_hdr", SHF_ALLOC),
    (b".eh_frame", SHF_ALLOC),
    (b".dynamic", SHF_ALLOC | SHF_WRITE),
    (b".got", SHF_ALLOC | SHF_WRITE),
    (b".got.plt", SHF_ALLOC | SHF_WRITE),
    (b".igot", SHF_ALLOC | SHF_WRITE),
    (b".igot.plt", SHF_ALLOC | SHF_WRITE),
];

/// Where the script says an input section goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// `/DISCARD/`: drop the section entirely.
    Discard,
    /// Into this output section, as the `rank`th input spec of the script.
    Into {
        name: &'a [u8],
        rank: InputSpecId,
        sort: SortKind,
        keep: bool,
    },
}

impl Sections {
    #[doc(hidden)]
    pub fn from_parsed(
        commands: Vec<Command>,
        spec_flags: Vec<(bool, SortKind, FileSort)>,
        insert: Option<Insert>,
        regions: Vec<MemoryRegion>,
        aliases: Vec<(String, String)>,
        phdrs: Vec<PhdrDecl>,
    ) -> Self {
        let bloom = commands.iter().map(command_bloom).fold(0, |a, b| a | b);
        let index = SpecIndex::build(&commands);
        let constrained = commands
            .iter()
            .any(|c| matches!(c, Command::Output(os) if os.only_if_write.is_some()));
        Self {
            commands,
            spec_flags,
            insert,
            regions,
            aliases,
            phdrs,
            discard_orphans: false,
            sane_expr: false,
            common_page_size: 0x1000,
            bloom,
            index,
            constrained,
            overrides: AddressOverrides::default(),
            dropped: std::sync::OnceLock::new(),
        }
    }

    /// Which output section an input section belongs to, or None when the
    /// script names nothing that matches it (an orphan, placed by the
    /// linker's own rules).
    pub fn place(&self, file: &str, section: &[u8], flags: u64) -> Option<Place<'_>> {
        self.claim(file, section, flags)
            .or_else(|| self.unclaimed())
    }

    /// Where a section the linker makes itself goes when a pattern of this
    /// (replacing) script claims it for another output section or for
    /// `/DISCARD/`, as ld's patterns claim the sections of its internal input.
    /// None when nothing claims it, or a description of its own name does.
    pub fn claim_linker_made(&self, name: &[u8]) -> Option<Place<'_>> {
        if self.insert.is_some() {
            return None;
        }
        let &(_, flags) = LINKER_MADE.iter().find(|(n, _)| *n == name)?;
        match self.claim("", name, flags)? {
            Place::Into { name: out, .. } if out == name => None,
            place => Some(place),
        }
    }

    /// The description whose pattern claims a section, if any.
    fn claim(&self, file: &str, section: &[u8], flags: u64) -> Option<Place<'_>> {
        // Nothing in the script names anything like this section.
        if self.bloom & name_bit(section) == 0 {
            return None;
        }
        let writable = flags & SHF_WRITE != 0;
        let dropped = self.dropped.get();
        for at in self.index.candidates(section) {
            let Some((spec, os)) = self.spec_at(at) else {
                continue;
            };
            let place = match os {
                None => Place::Discard,
                Some(os) => {
                    // Until the link decides the description as a whole,
                    // each section answers for itself.
                    let skip = match dropped {
                        Some(dropped) => dropped[at.cmd_index],
                        None => os.only_if_write.is_some_and(|w| w != writable),
                    };
                    if skip {
                        continue;
                    }
                    Place::Into {
                        name: os.name.as_bytes(),
                        rank: spec.rank,
                        sort: spec.sort,
                        keep: spec.keep,
                    }
                }
            };
            // Candidates arrive in document order, so the first spec that
            // really matches is the one that claims the section.
            if spec.matches(file, section, flags) {
                return Some(place);
            }
        }
        None
    }

    /// The input spec a candidate names, and its output section description
    /// (None for `/DISCARD/`).
    fn spec_at(&self, at: SpecAt) -> Option<(&InputSpec, Option<&OutputSection>)> {
        match &self.commands[at.cmd_index] {
            Command::Discard(specs) => Some((&specs[at.item_index], None)),
            Command::Output(os) => match &os.body[at.item_index] {
                SecCommand::Input(spec) => Some((spec, Some(os))),
                _ => None,
            },
            _ => None,
        }
    }

    /// The `ONLY_IF_RO`/`ONLY_IF_RW` descriptions an input section meets,
    /// in document order, before the description that claims it whatever
    /// its flags; None for a section that meets none. Feed every input's
    /// answer to [`Self::decide_constraints`].
    pub fn constrained_matches(&self, file: &str, section: &[u8], flags: u64) -> Option<Vec<u32>> {
        if !self.constrained || self.bloom & name_bit(section) == 0 {
            return None;
        }
        let mut met: Vec<u32> = Vec::new();
        for at in self.index.candidates(section) {
            let Some((spec, os)) = self.spec_at(at) else {
                continue;
            };
            if !spec.matches(file, section, flags) {
                continue;
            }
            match os {
                Some(os) if os.only_if_write.is_some() => {
                    let index = at.cmd_index as u32;
                    if met.last() != Some(&index) {
                        met.push(index);
                    }
                }
                _ => break,
            }
        }
        (!met.is_empty()).then_some(met)
    }

    /// Keep or drop each `ONLY_IF_RO`/`ONLY_IF_RW` description as ld does,
    /// for the description as a whole: one writable input among those it
    /// would take drops an `ONLY_IF_RO`, and none drops an `ONLY_IF_RW`.
    /// A dropped description's inputs fall to the descriptions after it,
    /// or become orphans. `met` holds, for each input section that meets a
    /// constrained description, whether it is writable and the answer of
    /// [`Self::constrained_matches`].
    pub fn decide_constraints(&self, met: &[(bool, Vec<u32>)]) {
        let mut dropped = vec![false; self.commands.len()];
        for (index, command) in self.commands.iter().enumerate() {
            let Command::Output(os) = command else {
                continue;
            };
            let Some(want_write) = os.only_if_write else {
                continue;
            };
            // An input counts if every constrained description before this
            // one that could have taken it was dropped.
            let any_writable = met.iter().any(|(writable, descriptions)| {
                *writable
                    && descriptions
                        .iter()
                        .take_while(|&&d| d as usize != index)
                        .all(|&d| dropped[d as usize])
                    && descriptions.contains(&(index as u32))
            });
            dropped[index] = any_writable != want_write;
        }
        let _ = self.dropped.set(dropped);
    }

    /// Whether the link dropped this command, an `ONLY_IF_RO`/`ONLY_IF_RW`
    /// description whose inputs did not qualify: ld then acts as though
    /// the script never had it.
    pub fn dropped(&self, command: usize) -> bool {
        self.dropped.get().is_some_and(|dropped| dropped[command])
    }

    /// The addresses the command line imposes on the layout.
    pub fn overrides(&self) -> &AddressOverrides {
        &self.overrides
    }

    pub fn set_overrides(&mut self, overrides: AddressOverrides) {
        self.overrides = overrides;
    }

    /// What happens to a section no description named: nothing, or — under
    /// `--orphan-handling=discard` — the same as `/DISCARD/`.
    #[inline]
    fn unclaimed(&self) -> Option<Place<'_>> {
        self.discard_orphans.then_some(Place::Discard)
    }

    /// `LD_FEATURE("SANE_EXPR")`: numbers outside sections are plain
    /// numbers rather than absolute addresses.
    pub fn sane_expr(&self) -> bool {
        self.sane_expr
    }

    pub fn set_sane_expr(&mut self) {
        self.sane_expr = true;
    }

    pub fn common_page_size(&self) -> u64 {
        self.common_page_size
    }

    pub fn set_common_page_size(&mut self, size: u64) {
        self.common_page_size = size;
    }

    /// `--orphan-handling=discard`: drop what no description claims.
    pub fn set_discard_orphans(&mut self) {
        self.discard_orphans = true;
    }

    /// Route COMMON. Output filters see zero flags; discard filters are ignored.
    pub fn common_place(&self) -> Option<Place<'_>> {
        let common = |s: &InputSpec| s.common && s.matches_flags(0);
        for (ci, cmd) in self.commands.iter().enumerate() {
            match cmd {
                Command::Discard(specs)
                    if specs.iter().any(|s| {
                        s.common && matches!(s.file, Pattern::Any) && s.exclude.is_empty()
                    }) =>
                {
                    return Some(Place::Discard);
                }
                Command::Output(os) if !self.dropped(ci) => {
                    if let Some(spec) = os.body.iter().find_map(|c| match c {
                        SecCommand::Input(s) if common(s) => Some(s),
                        _ => None,
                    }) {
                        return Some(Place::Into {
                            name: os.name.as_bytes(),
                            rank: spec.rank,
                            sort: SortKind::None,
                            keep: true,
                        });
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.commands.iter().filter_map(|c| match c {
            Command::Output(os) => Some(os.name.as_bytes()),
            _ => None,
        })
    }

    /// Every symbol assignment (not `.`), top level and inside output
    /// sections, in document order.
    fn symbol_assignments(&self) -> impl Iterator<Item = &Assign> {
        self.commands
            .iter()
            .enumerate()
            .flat_map(|(ci, cmd)| {
                let (top, body): (Option<&Assign>, &[SecCommand]) = match cmd {
                    Command::Assign(a) => (Some(a), &[]),
                    Command::Output(os) if !self.dropped(ci) => (None, &os.body),
                    _ => (None, &[]),
                };
                top.into_iter().chain(body.iter().filter_map(|c| match c {
                    SecCommand::Assign(a) => Some(a),
                    _ => None,
                }))
            })
            .filter(|a| !a.is_dot())
    }

    /// Symbols whose value is not tied to a place: an `ABSOLUTE()` the
    /// script asked for, and an assignment whose expression names no
    /// section, symbol or location counter. Both come out `SHN_ABS`.
    pub fn absolute_symbols(&self) -> Vec<&str> {
        self.symbol_assignments()
            .filter(|a| a.expr.has_absolute() || !a.expr.is_place_relative())
            .map(|a| a.name.as_str())
            .collect()
    }

    /// Every symbol the script assigns, with its `PROVIDE` and `HIDDEN`
    /// flags. Resolution needs the names before any value exists, so
    /// references from objects bind to them.
    pub fn symbols(&self) -> Vec<(&str, bool, bool)> {
        self.symbol_assignments()
            .map(|a| (a.name.as_str(), a.provide, a.hidden))
            .collect()
    }

    /// Does the script mark where the RELRO region ends? Without the mark
    /// there is nothing to build a PT_GNU_RELRO from: the linker may not
    /// round the region up itself when the addresses are the script's.
    pub fn marks_relro_end(&self) -> bool {
        self.commands.iter().any(|cmd| match cmd {
            Command::Assign(a) => a.expr.marks_relro_end(),
            Command::Assert(e, _) => e.marks_relro_end(),
            Command::Output(os) => os.body.iter().any(|c| match c {
                SecCommand::Assign(a) => a.expr.marks_relro_end(),
                _ => false,
            }),
            Command::Discard(_) => false,
        })
    }

    /// Does the script read `SIZEOF_HEADERS`? ld then loads the headers.
    pub fn reads_headers_size(&self) -> bool {
        let reads =
            |e: &Expr, out: &mut Vec<&str>| out.extend(e.reads_headers_size().then_some(""));
        !self.refs(reads).is_empty()
    }

    /// Every symbol name the script's expressions read. The values come from
    /// the link — an object's `_start` is as good a name in a script as one
    /// the script assigned itself.
    pub fn symbol_refs(&self) -> Vec<&str> {
        self.refs(Expr::symbol_refs)
    }

    /// [`Self::symbol_refs`] without the names only `DEFINED()` asks about
    /// (see [`Expr::value_refs`]).
    pub fn value_refs(&self) -> Vec<&str> {
        self.refs(Expr::value_refs)
    }

    fn refs<'a>(&'a self, f: impl Fn(&'a Expr, &mut Vec<&'a str>) + Copy) -> Vec<&'a str> {
        let mut out = Vec::new();
        for cmd in &self.commands {
            match cmd {
                Command::Assign(a) => f(&a.expr, &mut out),
                Command::Assert(e, _) => f(e, &mut out),
                Command::Output(os) => {
                    for e in os.addr.iter().chain(&os.align).chain(&os.at) {
                        f(e, &mut out);
                    }
                    for c in &os.body {
                        match c {
                            SecCommand::Assign(a) => f(&a.expr, &mut out),
                            SecCommand::Data(d) => f(&d.expr, &mut out),
                            _ => {}
                        }
                    }
                }
                Command::Discard(_) => {}
            }
        }
        out
    }

    /// `INSERT AFTER|BEFORE`, when the script only adds to the layout.
    pub fn insert(&self) -> Option<&Insert> {
        self.insert.as_ref()
    }

    /// The `MEMORY` regions the script declares.
    pub fn regions(&self) -> &[MemoryRegion] {
        &self.regions
    }

    /// The first `MEMORY` region whose attribute filter accepts an output
    /// section that did not use `>region`. A region without `(attrs)` is only
    /// selected explicitly.
    pub fn implicit_region(
        &self,
        writable: bool,
        allocatable: bool,
        executable: bool,
        initialized: bool,
    ) -> Option<&str> {
        self.regions.iter().find_map(|region| {
            region
                .attributes
                .filter(|attributes| {
                    attributes.matches(writable, allocatable, executable, initialized)
                })
                .map(|_| region.name.as_str())
        })
    }

    /// Whether `MEMORY` declared an attribute-based placement policy. When
    /// it did, an allocated section with no matching region is an error; it
    /// must not quietly inherit the previous region.
    pub fn has_implicit_regions(&self) -> bool {
        self.regions
            .iter()
            .any(|region| region.attributes.is_some())
    }

    /// The region a name refers to, following `REGION_ALIAS`.
    pub fn region_of<'a>(&'a self, name: &'a str) -> &'a str {
        let mut name = name;
        // Aliases of aliases are legal; the chain is a handful long at most.
        for _ in 0..8 {
            match self.aliases.iter().find(|(a, _)| a == name) {
                Some((_, target)) => name = target,
                None => break,
            }
        }
        name
    }

    /// The `PHDRS` declarations, empty when the script leaves the program
    /// headers to the linker.
    pub fn phdrs(&self) -> &[PhdrDecl] {
        &self.phdrs
    }

    /// How many input specs the script has; their ranks are 0..this.
    pub fn spec_count(&self) -> usize {
        self.spec_flags.len()
    }

    /// How the sections matched by this spec rank are ordered.
    /// Reorder a spec's sections (`--sort-section`).
    pub fn set_sort_kind(&mut self, rank: InputSpecId, kind: SortKind) {
        if let Some(flags) = self.spec_flags.get_mut(rank.index()) {
            flags.1 = kind;
        }
    }

    pub fn sort_kind(&self, rank: InputSpecId) -> SortKind {
        self.spec_flags
            .get(rank.index())
            .map(|f| f.1)
            .unwrap_or_default()
    }

    /// How the files this spec rank draws from are ordered.
    pub fn file_sort(&self, rank: InputSpecId) -> FileSort {
        self.spec_flags
            .get(rank.index())
            .map(|f| f.2)
            .unwrap_or_default()
    }

    /// The output section description of this name, if the script has one
    /// the link kept.
    pub fn output(&self, name: &[u8]) -> Option<&OutputSection> {
        self.commands
            .iter()
            .enumerate()
            .find_map(|(ci, c)| match c {
                Command::Output(os) if os.name.as_bytes() == name && !self.dropped(ci) => {
                    Some(os.as_ref())
                }
                _ => None,
            })
    }

    /// Does any spec in the script use KEEP? (Lets gc skip the whole check.)
    pub fn has_keep(&self) -> bool {
        self.spec_flags.iter().any(|f| f.0)
    }
}
