//! State which a local contribution rewrite cannot regenerate.
use bald_cache_codec::{Cursor, write_blob};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SYM_ABSOLUTE,
    IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL, SymbolId,
};

type Directive<'a> = (&'a [u8], Option<&'a [u8]>);

/// Directives and non-section bindings remain fixed even when bodies move.
/// Symbol coordinates are excluded: weak fallbacks prove their actual names.
/// An empty object has digest zero, including objects added by a patch.
pub struct Invariants {
    pub digest: u64,
    pub private_weak: bool,
    pub public_boundary: bool,
}
/// Capture optional weak-source presence during the existing invariant walk.
pub fn invariants(object: &CoffObject<'_>) -> Invariants {
    invariant_fields::<true, false>(object, |_, _| true, None)
}
/// Cold root capture shares this existing symbol walk; warm invariant checks
/// do not pay for boundary discovery.
pub fn invariants_and_roots(object: &CoffObject<'_>) -> Invariants {
    invariant_fields::<true, true>(object, |_, _| true, None)
}
pub fn invariants_digest(object: &CoffObject<'_>) -> u64 {
    invariants(object).digest
}
/// Exclude only bindings whose exact owner and replacement are independently proved.
pub fn invariants_keeping(object: &CoffObject<'_>, keep: impl Fn(&bald_coff_types::Symbol, &[u8]) -> bool) -> u64 {
    invariant_fields::<true, false>(object, keep, None).digest
}
pub fn invariants_scoped(
    object: &CoffObject<'_>,
    keep: impl Fn(&bald_coff_types::Symbol, &[u8]) -> bool,
    directives: &[Directive<'_>],
) -> u64 {
    invariant_fields::<true, false>(object, keep, Some(directives)).digest
}
/// Exclude only object-qualified private ABS weak values, whose complete
/// election and current users are proved by the optional weak forest.
pub fn weak_fixed_invariants(object: &CoffObject<'_>) -> u64 {
    invariant_fields::<false, false>(object, |_, _| true, None).digest
}
fn invariant_fields<const PRIVATE_VALUES: bool, const ROOTS: bool>(
    object: &CoffObject<'_>,
    keep: impl Fn(&bald_coff_types::Symbol, &[u8]) -> bool,
    directives: Option<&[Directive<'_>]>,
) -> Invariants {
    let mut bytes = Vec::new();
    let mut private_weak = false;
    let mut public_boundary = false;
    if let Some(directives) = directives {
        for &(name, value) in directives {
            bytes.push(0);
            write_blob(&mut bytes, &name.to_ascii_lowercase());
            bytes.push(u8::from(value.is_some()));
            if let Some(value) = value {
                write_blob(&mut bytes, value);
            }
        }
    } else {
        // Every directive of every section, as parsed, except
        // /FAILIFMISMATCH: it changes nothing in the image, and a patch
        // admits only pairs the image already agrees on (`place`). Sections
        // count among `.drectve`s alone: an edit that adds code before one
        // renumbers it.
        let (mut section, mut ordinal) = (None, 0u32);
        for directive in object.directive_sources() {
            if section.replace(directive.source_section()).is_some_and(|last| last != directive.source_section()) {
                ordinal += 1;
            }
            let (name, value) = directive.value();
            if name.eq_ignore_ascii_case(b"failifmismatch") {
                continue;
            }
            bytes.push(0);
            bytes.extend_from_slice(&ordinal.to_le_bytes());
            bytes.push(u8::from(directive.gnu_export()));
            write_blob(&mut bytes, &name.to_ascii_lowercase());
            bytes.push(u8::from(value.is_some()));
            if let Some(value) = value {
                write_blob(&mut bytes, value);
            }
        }
    }
    // NULL ends a GNU list. Its contribution geometry cannot change in a
    // patch: clearing a removed entry would hide every following callback.
    for (si, header) in object.sections.iter().enumerate() {
        let name = object.section_name_at(si);
        if matches!(name, b".ctors" | b".dtors") || name.starts_with(b".ctors.") || name.starts_with(b".dtors.") {
            write_blob(&mut bytes, name);
            bytes.extend_from_slice(&header.size_of_raw_data.to_le_bytes());
        }
    }
    // A re-placing patch retires exception records by code ownership. Raw
    // or externally owned begin RVAs lack that proof; any edit of their input
    // must rebuild. Normal compiler tables keep their existing body-edit route.
    if object.sections.iter().enumerate().any(|(si, _)| {
        let name = object.section_name_at(si);
        (name == b".pdata" || name.starts_with(b".pdata$") || name.starts_with(b".pdata."))
            && crate::exception::opaque(object, si)
    }) {
        bytes.push(3);
        write_blob(&mut bytes, object.data);
    }
    for (index, symbol) in object.symbols.iter().enumerate() {
        if ROOTS && !public_boundary && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0 {
            public_boundary = object.sections.get(symbol.section_number as usize - 1).is_some_and(|section| {
                let size = section.size_of_raw_data.max(section.virtual_size);
                size == 0 || symbol.value == size
            });
        }
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && (symbol.section_number == IMAGE_SYM_ABSOLUTE || symbol.section_number == 0 && symbol.value != 0)
        {
            if !keep(symbol, object.symbol_name(symbol)) {
                continue;
            }
            bytes.push(1);
            write_blob(&mut bytes, object.symbol_name(symbol));
            bytes.extend_from_slice(&symbol.section_number.to_le_bytes());
            bytes.extend_from_slice(&symbol.value.to_le_bytes());
            bytes.extend_from_slice(&symbol.sym_type.to_le_bytes());
        } else if symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            bytes.push(2);
            write_blob(&mut bytes, object.symbol_name(symbol));
            if let Some(aux) = object.first_aux_record(index) {
                // Characteristics select alias/library fallback policy. The
                // first word is an input symbol index, proved by name below.
                write_blob(&mut bytes, &aux[4..8]);
            }
            if let Some(target) = object.weak_fallback_index(SymbolId::from_usize_unchecked(index)) {
                let Some(fallback) = object.symbols.get(target.index()) else {
                    // A full resolver diagnoses malformed weak targets. Their
                    // raw coordinates still cannot certify a changed binding.
                    bytes.extend_from_slice(&u64::from(target.get()).to_le_bytes());
                    continue;
                };
                private_weak |= fallback.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                    && (fallback.section_number > 0 || fallback.section_number == IMAGE_SYM_ABSOLUTE);
                write_blob(&mut bytes, object.symbol_name(fallback));
                // Definition ordinals and section-relative offsets can move
                // while placement preserves the named definition's entry.
                bytes.extend_from_slice(&fallback.section_number.min(1).to_le_bytes());
                if fallback.section_number <= 0 {
                    // A losing private zero may become the global weak
                    // winner. Its value stays fixed until an election proof
                    // authenticates every provider and replays actual users.
                    bytes.push(fallback.storage_class);
                    if PRIVATE_VALUES
                        || fallback.section_number != IMAGE_SYM_ABSOLUTE
                        || fallback.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                    {
                        bytes.extend_from_slice(&fallback.value.to_le_bytes());
                    }
                }
            }
        }
    }
    Invariants {
        digest: if bytes.is_empty() { 0 } else { (twox_hash::XxHash3_128::oneshot(&bytes) as u64).max(1) },
        private_weak,
        public_boundary,
    }
}

/// Whether an object's symbol refers to a name another object may define:
/// an undefined one, or a COMDAT definition, which may select another
/// object's copy.
pub fn refers(object: &bald_coff::CoffObject<'_>, symbol: &bald_coff_types::Symbol) -> bool {
    use bald_coff_types::{IMAGE_SCN_LNK_COMDAT, IMAGE_SYM_CLASS_EXTERNAL};
    match symbol.section_number {
        0 => matches!(symbol.storage_class, IMAGE_SYM_CLASS_EXTERNAL | bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL),
        n if n > 0 => {
            symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && object.sections.get(n as usize - 1).is_some_and(|h| h.characteristics & IMAGE_SCN_LNK_COMDAT != 0)
        }
        _ => false,
    }
}

/// Selection facts for rejected COMDATs, without their bodies or geometry.
/// A new collision can change the winner, archive closure, or diagnostics.
/// Comparing only rejected definitions lets independent additions still patch.
pub fn discarded_comdats_digest(
    object: &CoffObject<'_>,
    roles: &[Option<bald_pe_comdat::Comdat<'_>>],
    dropped: impl Fn(usize) -> bool,
    resolved: impl Fn(&[u8]) -> bool,
) -> u64 {
    let mut leaders: Vec<_> = roles
        .iter()
        .enumerate()
        .filter_map(|(si, role)| match role {
            Some(bald_pe_comdat::Comdat::Leader { key, selection }) if dropped(si) && resolved(key) => {
                Some((*key, *selection))
            }
            _ => None,
        })
        .collect();
    if leaders.is_empty() {
        return 0;
    }
    leaders.sort_unstable();
    let mut bytes = Vec::new();
    for &(key, selection) in &leaders {
        bytes.push(selection);
        write_blob(&mut bytes, key);
    }
    let mut names: Vec<_> = object
        .symbols
        .iter()
        .filter(|symbol| {
            symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && symbol.section_number > 0
                && dropped(symbol.section_number as usize - 1)
                && discarded_leader(roles, symbol.section_number as usize - 1)
                    .is_some_and(|key| leaders.binary_search_by_key(&key, |&(name, _)| name).is_ok())
        })
        .map(|symbol| object.symbol_name(symbol))
        .collect();
    names.sort_unstable();
    bytes.push(0);
    for name in names {
        write_blob(&mut bytes, name);
    }
    (twox_hash::XxHash3_128::oneshot(&bytes) as u64).max(1)
}

// Associated definitions follow the rejected leader, even if GC also
// removed unrelated sections in this object.
fn discarded_leader<'a>(roles: &[Option<bald_pe_comdat::Comdat<'a>>], mut si: usize) -> Option<&'a [u8]> {
    for _ in 0..roles.len() {
        match roles[si] {
            Some(bald_pe_comdat::Comdat::Leader { key, .. }) => return Some(key),
            Some(
                bald_pe_comdat::Comdat::Associative { parent }
                | bald_pe_comdat::Comdat::LocalOnlyAssociative { parent },
            ) => si = parent.index(),
            _ => return None,
        }
    }
    None
}

// The same input bits which section discovery contributes to the image.
const OUTPUT_FLAGS: u32 =
    0xFF00_0000 | IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA;

/// Most objects contribute to at most four output sections. Keep those
/// summaries inline so decoding a large replacement state adds no allocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionFlags {
    Inline { words: [u64; 4], len: u8 },
    Heap(Vec<u64>),
}
impl Default for SectionFlags {
    fn default() -> Self {
        Self::Inline { words: [0; 4], len: 0 }
    }
}
impl SectionFlags {
    pub fn as_slice(&self) -> &[u64] {
        match self {
            Self::Inline { words, len } => &words[..usize::from(*len)],
            Self::Heap(words) => words,
        }
    }
    fn as_mut_slice(&mut self) -> &mut [u64] {
        match self {
            Self::Inline { words, len } => &mut words[..usize::from(*len)],
            Self::Heap(words) => words,
        }
    }
    fn include(&mut self, word: u64) {
        if let Some(old) = self.as_mut_slice().iter_mut().find(|old| **old >> 32 == word >> 32) {
            *old |= word;
            return;
        }
        match self {
            Self::Inline { words, len } if usize::from(*len) < words.len() => {
                words[usize::from(*len)] = word;
                *len += 1;
            }
            Self::Inline { words, .. } => {
                let mut heap = Vec::with_capacity(8);
                heap.extend_from_slice(words);
                heap.push(word);
                *self = Self::Heap(heap);
            }
            Self::Heap(words) => words.push(word),
        }
    }
}

/// Coalesce flags by stable output index, ignoring section count and geometry.
pub fn section_flags(sections: impl Iterator<Item = (u32, u32)>) -> SectionFlags {
    let mut flags = SectionFlags::default();
    for (out, chars) in sections {
        flags.include((u64::from(out) << 32) | u64::from(chars & OUTPUT_FLAGS));
    }
    flags.as_mut_slice().sort_unstable();
    flags
}

pub fn write_flags(bytes: &mut Vec<u8>, flags: &SectionFlags) {
    let flags = flags.as_slice();
    bald_cache_codec::write_usize(bytes, flags.len());
    for word in flags {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
}
pub fn read_flags(cursor: &mut Cursor<'_>) -> Option<SectionFlags> {
    let len = cursor.count(8)?;
    if len <= 4 {
        let mut words = [0; 4];
        for word in &mut words[..len] {
            *word = u64::from_le_bytes(cursor.array::<8>()?);
        }
        Some(SectionFlags::Inline { words, len: len as u8 })
    } else {
        let words = (0..len).map(|_| Some(u64::from_le_bytes(cursor.array::<8>()?))).collect::<Option<_>>()?;
        Some(SectionFlags::Heap(words))
    }
}

/// Total input flags are needed only after an object's summary changes.
pub fn combined_flags<'a>(summaries: impl Iterator<Item = &'a [u64]>) -> SectionFlags {
    section_flags(summaries.flatten().map(|&word| ((word >> 32) as u32, word as u32)))
}

/// Required flags may be added only when the image already supplies them.
/// Losing flags while other input contributions remain changes their policy.
/// An output with no remaining inputs can keep its retired storage, just as
/// re-placing patches retain unused code and their enclosing output sections.
pub fn flags_preserved(before: &[u64], after: &[u64], output: impl Fn(u32) -> Option<u32>) -> bool {
    let mut previous = before.iter().copied().peekable();
    for &word in after {
        let out = (word >> 32) as u32;
        while previous.peek().is_some_and(|&old| old >> 32 < u64::from(out)) {
            previous.next();
        }
        let now = word as u32;
        let lost = previous.peek().is_some_and(|&old| old >> 32 == u64::from(out) && old as u32 & !now != 0);
        if lost || output(out).is_none_or(|chars| now & !chars != 0) {
            return false;
        }
    }
    true
}

/// A first patch adds bookkeeping to the old tail. Leave growth room so an
/// exact-size reservation does not immediately copy the whole tail again.
pub fn tail_capacity(previous: usize) -> usize {
    if previous == 0 { 0 } else { previous.saturating_add(previous / 16).saturating_add(4096) }
}

/// Sections that may never move: their order between bracketing symbols
/// is their meaning (initializer tables, RTC tables, TLS templates, and
/// GNU-style constructor and destructor lists, with or without a
/// priority suffix).
#[inline]
pub fn fixed_position(name: &[u8]) -> bool {
    let list = match name.get(1) {
        Some(b'C') => return name.starts_with(b".CRT$"),
        Some(b'r') => return name.starts_with(b".rtc$"),
        Some(b't') => return name.starts_with(b".tls$"),
        Some(b'c') => b".ctors".as_slice(),
        Some(b'd') => b".dtors".as_slice(),
        Some(b'i') => b".init_array".as_slice(),
        Some(b'f') => b".fini_array".as_slice(),
        _ => return false,
    };
    name.strip_prefix(list).is_some_and(|rest| rest.is_empty() || rest[0] == b'.')
}

/// A grouped section's group: its name before its last `$`, if it has one.
pub fn group_of(name: &[u8]) -> Option<&[u8]> {
    let at = name.iter().rposition(|&b| b == b'$')?;
    Some(&name[..at])
}

/// An absent empty input section needs no output when it defines no address
/// and no other contribution relocates to its section symbol.
pub fn unanchored_empty(object: &CoffObject<'_>, si: usize) -> bool {
    let header = &object.sections[si];
    if header.size_of_raw_data.max(header.virtual_size) != 0 || header.number_of_relocations != 0 {
        return false;
    }
    let number = si as i32 + 1;
    if object.symbols.iter().any(|s| {
        s.section_number == number
            && !(s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_STATIC
                && s.value == 0
                && s.aux_count != 0
                && object.symbol_name(s) == object.section_name_at(si))
    }) {
        return false;
    }
    !(0..object.sections.len()).any(|section| {
        object.relocs(section).any(|r| object.symbols.get(r.symbol.index()).is_some_and(|s| s.section_number == number))
    })
}
