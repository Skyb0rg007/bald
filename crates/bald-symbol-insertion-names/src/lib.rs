//! The names lld inserts into its symbol table, collected at parse time
//! before extraction and wrapping rewrite file maps.
pub mod deferred;
use bald_dynamic::DsoRefKind;
use bald_input_types::{FileRef, GsymMeta, LazySym, RawInput};
use rustc_hash::FxHashSet;
/// How an input inserts a name into lld's symbol table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Insertion {
    Defined = 0,
    /// An archive member's definition, available to extract.
    Lazy = 1,
    StrongUndef = 2,
    WeakUndef = 3,
}
impl Insertion {
    /// The steering bit this insertion sets on its name (see `Slot`).
    pub fn steering(self) -> u8 {
        match self {
            Self::Lazy => AVAILABLE,
            Self::StrongUndef => DEMANDED,
            Self::Defined | Self::WeakUndef => 0,
        }
    }
}
/// Steering bits: a name loads its first defining member once it is both
/// available lazily and demanded by a strong reference.
pub const AVAILABLE: u8 = 1;
pub const DEMANDED: u8 = 2;
pub const LOADS: u8 = AVAILABLE | DEMANDED;
pub fn kind(undefined: bool, weak: bool) -> Insertion {
    if !undefined {
        Insertion::Defined
    } else if weak {
        Insertion::WeakUndef
    } else {
        Insertion::StrongUndef
    }
}
/// (input position, name, insertion kind, the name's parse-time hashes);
/// a 32-bit position keeps millions of these at 32 bytes.
pub type Name<'a> = (u32, &'a [u8], Insertion, Option<&'a GsymMeta>);

/// The names lld inserts, in input order. An input object's names are its
/// own global symbols, which resolution maps to globals already: those stay
/// unmaterialized (`Part::Object`) until `plan` reads their globals.
#[derive(Default)]
pub struct Insertions<'a> {
    pub names: Vec<Name<'a>>,
    pub parts: Vec<Part<'a>>,
    pub alias_only: bool,
    deferred: Vec<deferred::Source<'a>>,
}

#[derive(Clone)]
pub enum Part<'a> {
    /// A run of `Insertions::names`, and the address of the metadata rows
    /// their `GsymMeta`s point into when they are one member's (else 0).
    Names(std::ops::Range<usize>, usize),
    /// An input object at this position.
    Object(u32, FileRef<'a>),
}

/// Runs longer than this are split: one indexed archive can name hundreds
/// of thousands of symbols, each looked up in a parallel pass by part.
pub const NAMES_PER_PART: usize = 1 << 13;

/// Append `range` of the names as parts of at most `NAMES_PER_PART`.
pub fn push_names(parts: &mut Vec<Part<'_>>, range: std::ops::Range<usize>, rows: usize) {
    parts.extend(
        (range.clone().step_by(NAMES_PER_PART))
            .map(|start| Part::Names(start..(start + NAMES_PER_PART).min(range.end), rows)),
    );
}

impl<'a> Part<'a> {
    pub fn len(&self) -> usize {
        match self {
            Part::Names(range, _) => range.len(),
            Part::Object(_, file) => file.symbols.len() - file.first_global,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<'a> Insertions<'a> {
    /// Names already materialized, in input order.
    pub fn from_names(names: Vec<Name<'a>>) -> Self {
        let mut parts = Vec::new();
        push_names(&mut parts, 0..names.len(), 0);
        Self { names, parts, ..Default::default() }
    }
}

pub fn names<'a>(storage: &'a bald_input_storage::LinkStorage, raw: &[RawInput<'a>]) -> Insertions<'a> {
    use rayon::prelude::*;
    // Only the first member of an indexed archive contributes, with the
    // whole index: decide that in input order, then collect in parallel.
    enum Source<'a> {
        Skip,
        /// The archive whose recorded index this member stands for; its
        /// names are split out in the parallel pass.
        Index(&'a str),
        Own,
    }
    let mut archives = FxHashSet::default();
    let mut direct_objects = raw.len() <= NAMES_PER_PART;
    let sources: Vec<Source<'a>> = (raw.iter())
        .map(|unit| {
            let member = match unit {
                RawInput::Object(_) => return Source::Own,
                RawInput::Member(member) => member,
                RawInput::Lto(_) | RawInput::Dso(_) => {
                    direct_objects = false;
                    return Source::Own;
                }
            };
            direct_objects = false;
            let archive = &member.name[..member.archive_name_len as usize];
            if archive.is_empty() {
                return Source::Own;
            }
            if archives.contains(archive) {
                return Source::Skip;
            }
            if storage.has_archive_symbols(archive) {
                archives.insert(archive);
                Source::Index(archive)
            } else {
                Source::Own
            }
        })
        .collect();
    // Direct objects already carry their lazy name view; small homogeneous
    // input sets need no archive counting or name-materialization passes.
    if direct_objects {
        let parts = raw
            .iter()
            .enumerate()
            .filter_map(|(position, unit)| match unit {
                RawInput::Object(file) if file.symbols.len() > file.first_global => {
                    Some(Part::Object(u32::try_from(position).expect("fewer than 2^32 inputs"), file))
                }
                RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
            })
            .collect();
        return Insertions { names: Vec::new(), parts, ..Default::default() };
    }
    // Count each other input's names first, then write them straight into
    // its own slice of the result, in parallel. Indexed archives, few and
    // costly to split, are materialized while counting.
    enum Pending<'a> {
        Counted(usize),
        Names(Vec<Name<'a>>),
        Object,
    }
    impl Pending<'_> {
        fn len(&self) -> usize {
            match self {
                Pending::Counted(count) => *count,
                Pending::Names(names) => names.len(),
                Pending::Object => 0,
            }
        }
    }
    let defines = |s: &LazySym<'_>| matches!(s, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_));
    let counts: Vec<Pending<'a>> = (raw.par_iter().zip(&sources).enumerate())
        .map(|(position, (unit, source))| match (unit, source) {
            (_, Source::Skip) | (RawInput::Lto(_), Source::Own) => Pending::Counted(0),
            (_, Source::Index(archive)) => {
                let position = u32::try_from(position).expect("fewer than 2^32 inputs");
                Pending::Names(
                    (storage.archive_symbols(archive).into_iter().flatten())
                        .map(|name| (position, name, Insertion::Lazy, None))
                        .collect(),
                )
            }
            (RawInput::Object(_), Source::Own) => Pending::Object,
            (RawInput::Member(member), Source::Own) => {
                Pending::Counted(member.syms.iter().filter(|s| defines(s)).count())
            }
            (RawInput::Dso(dso), Source::Own) => {
                Pending::Counted(dso.defs.len() + dso.refs.iter().filter(|r| r.kind != DsoRefKind::Needed).count())
            }
        })
        .collect();
    let total: usize = counts.iter().map(Pending::len).sum();
    let mut out: Vec<Name<'a>> = Vec::with_capacity(total);
    let mut rest = &mut out.spare_capacity_mut()[..total];
    let mut slots = Vec::with_capacity(counts.len());
    let mut parts = Vec::new();
    let mut at = 0;
    for (position, (count, unit)) in counts.iter().zip(raw).enumerate() {
        let len = count.len();
        let (head, tail) = std::mem::take(&mut rest).split_at_mut(len);
        slots.push(head);
        rest = tail;
        match (count, unit) {
            (Pending::Object, RawInput::Object(file)) => {
                let position = u32::try_from(position).expect("fewer than 2^32 inputs");
                if file.symbols.len() > file.first_global {
                    parts.push(Part::Object(position, file));
                }
            }
            // A member's definitions carry its own metadata rows.
            (Pending::Counted(_), RawInput::Member(member)) if len != 0 && member.meta.len() == member.syms.len() => {
                push_names(&mut parts, at..at + len, member.meta.as_ptr() as usize);
            }
            _ if len != 0 => push_names(&mut parts, at..at + len, 0),
            _ => {}
        }
        at += len;
    }
    (slots.into_par_iter().zip(counts).zip(raw.par_iter().zip(sources)).enumerate()).for_each(
        |(position, ((slot, count), (unit, source)))| {
            let position = u32::try_from(position).expect("fewer than 2^32 inputs");
            let mut written = 0;
            let mut put = |name: Name<'a>| {
                slot[written].write(name);
                written += 1;
            };
            match (count, unit, source) {
                (Pending::Names(names), _, _) => names.into_iter().for_each(&mut put),
                (Pending::Counted(_), RawInput::Member(member), Source::Own) => {
                    let meta = |at: usize| member.meta.get(at).filter(|_| member.meta.len() == member.syms.len());
                    for (at, s) in member.syms.iter().enumerate() {
                        if let LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) = s {
                            put((position, *n, Insertion::Lazy, meta(at)));
                        }
                    }
                }
                (Pending::Counted(_), RawInput::Dso(dso), Source::Own) => {
                    let mut symbols: Vec<_> = dso
                        .defs
                        .iter()
                        .map(|(&name, symbol)| (dso.definition_index(symbol), name, Insertion::Defined))
                        .chain(
                            dso.refs
                                .iter()
                                .filter(|r| r.kind != DsoRefKind::Needed)
                                .map(|r| (r.symbol_index, r.name, kind(true, r.kind == DsoRefKind::Weak))),
                        )
                        .collect();
                    symbols.sort_unstable_by_key(|symbol| symbol.0);
                    symbols.into_iter().for_each(|(_, name, kind)| put((position, name, kind, None)));
                }
                (Pending::Object, _, _)
                | (Pending::Counted(_), RawInput::Object(_) | RawInput::Lto(_), _)
                | (Pending::Counted(_), _, Source::Skip | Source::Index(_)) => {}
            }
            assert_eq!(written, slot.len(), "an input's LLD insertion names changed while written");
        },
    );
    // SAFETY: every slot partitions `out`'s first `total` elements and was
    // fully written, as each assertion above checked.
    unsafe { out.set_len(total) };
    Insertions { names: out, parts, ..Default::default() }
}
