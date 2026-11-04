//! Pure Rust GNU CTF dictionary and archive decoder.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use bald_ctf_types::{
    Binding, Container, Dictionary, Endian, Entry, Kind, Label, Limits, ReadContext, Symbol, SymbolKind, Type, TypeId,
};
use bald_ctf_wire::{
    ARCHIVE_MAGIC, Cursor, Header, Strings, copy_bytes, nul_string, offset, range, read_id, read_types, type_id, vector,
};

/// Decode without resolving references across dictionaries. Call
/// `bald_ctf_validate::validate` before using the resulting graph.
///
/// Limits cover aggregate expanded dictionary bytes, copied strings, types and
/// references. Unsupported versions and unavailable external metadata are errors.
pub fn read(bytes: &[u8], context: ReadContext<'_>, limits: Limits) -> Result<Container> {
    read_with_usage(bytes, context, limits).map(|(container, _)| container)
}

/// Resources consumed by decoding, including discarded symbol padding and
/// unused inflated string bytes. Counts describe the parser's budgets, rather
/// than just the resulting semantic graph. `references` includes enumerators.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadUsage {
    /// Dictionary headers and expanded payloads plus archive framing/padding.
    pub expanded_bytes: usize,
    pub copied_strings: usize,
    pub types: usize,
    pub references: usize,
    pub dictionaries: usize,
}

/// Decode with exact resource accounting so callers can share budgets across
/// multiple separately encoded CTF sections. Unused inflated bytes count toward
/// `expanded_bytes` even when no graph node refers to them.
pub fn read_with_usage(bytes: &[u8], context: ReadContext<'_>, limits: Limits) -> Result<(Container, ReadUsage)> {
    ensure!(bytes.len() <= limits.max_bytes, "CTF input byte limit exceeded");
    let mut state = State {
        limits,
        context,
        bytes_left: limits.max_bytes,
        types_left: limits.max_types,
        refs_left: limits.max_references,
        strings_left: limits.max_strings,
        dictionaries_left: limits.max_dictionaries,
    };
    let container = if bytes.get(..8) == Some(&ARCHIVE_MAGIC.to_le_bytes()) {
        state.archive(bytes)?
    } else {
        state.strings_left = state.strings_left.checked_sub(4).context("CTF string limit exceeded")?;
        let dictionary = state.dictionary(bytes)?;
        Container { model: 0, entries: vec![Entry { name: b".ctf".to_vec(), dictionary }] }
    };
    let usage = ReadUsage {
        expanded_bytes: limits.max_bytes - state.bytes_left,
        copied_strings: limits.max_strings - state.strings_left,
        types: limits.max_types - state.types_left,
        references: limits.max_references - state.refs_left,
        dictionaries: limits.max_dictionaries - state.dictionaries_left,
    };
    Ok((container, usage))
}

struct State<'a> {
    limits: Limits,
    context: ReadContext<'a>,
    bytes_left: usize,
    types_left: usize,
    refs_left: usize,
    strings_left: usize,
    dictionaries_left: usize,
}

impl State<'_> {
    fn archive(&mut self, bytes: &[u8]) -> Result<Container> {
        let mut c = Cursor::new(bytes, Endian::Little);
        c.u64()?;
        let model = c.u64()?;
        let n = offset(c.u64()?)?;
        let names = offset(c.u64()?)?;
        let dictionaries = offset(c.u64()?)?;
        ensure!(n <= self.dictionaries_left, "CTF archive dictionary limit exceeded");
        let directory_len = n.checked_mul(16).context("CTF archive directory overflow")?;
        let directory_end = 40_usize.checked_add(directory_len).context("CTF archive directory overflow")?;
        let mut directory = Cursor::new(range(bytes, 40, directory_len)?, Endian::Little);
        ensure!(names >= directory_end && names <= bytes.len(), "invalid CTF archive names offset");
        ensure!(
            dictionaries >= directory_end && dictionaries <= bytes.len() && dictionaries % 8 == 0,
            "invalid CTF archive dictionaries offset"
        );
        // GNU archives keep the directory at byte 40. The two header offsets
        // identify the string/data bases; per-entry offsets are relative to them.
        // The published texinfo archive prose incorrectly describes these fields.
        let mut intervals = vector(n)?;
        let mut name_ranges = vector(n)?;
        let mut members = vector(n)?;
        let mut dictionary_bytes = 0_usize;
        for _ in 0..n {
            let name_offset = offset(directory.u64()?)?;
            let dictionary_offset = offset(directory.u64()?)?;
            let name_start = names.checked_add(name_offset).context("CTF archive name overflow")?;
            let name = nul_string(bytes, name_start)?;
            name_ranges.push((name_start, name_start + name.len() + 1));
            self.strings_left = self.strings_left.checked_sub(name.len()).context("CTF string limit exceeded")?;
            let start = dictionaries.checked_add(dictionary_offset).context("CTF archive member offset overflow")?;
            ensure!(start % 8 == 0 && start >= directory_end, "misaligned CTF archive member");
            let mut prefix = Cursor::new(range(bytes, start, 8)?, Endian::Little);
            let size = offset(prefix.u64()?)?;
            ensure!(size >= 8, "CTF archive member size omits length prefix");
            let end = start.checked_add(size).context("CTF archive member end overflow")?;
            ensure!(end <= bytes.len(), "CTF archive member exceeds archive");
            ensure!(names < start || names >= end, "CTF archive member overlaps names table");
            intervals.push((start, end));
            dictionary_bytes = dictionary_bytes.checked_add(size - 8).context("CTF archive size overflow")?;
            members.push((name, start + 8, size - 8));
        }
        intervals.sort_unstable();
        ensure!(intervals.windows(2).all(|w| w[0].1 <= w[1].0), "overlapping CTF archive members");
        for (name_start, name_end) in name_ranges {
            let i = intervals.partition_point(|&(start, _)| start < name_end);
            ensure!(i == 0 || intervals[i - 1].1 <= name_start, "CTF archive name overlaps a dictionary");
        }
        // Reserve every archive byte outside encoded dictionaries before
        // expanding any member. This includes length prefixes and unused
        // string-table bytes or alignment padding.
        let framing = bytes.len().checked_sub(dictionary_bytes).context("CTF archive size overflow")?;
        self.bytes_left = self.bytes_left.checked_sub(framing).context("CTF expanded archive byte limit exceeded")?;
        let mut entries = vector(n)?;
        for (name, start, size) in members {
            let dictionary = self.dictionary(range(bytes, start, size)?).with_context(|| {
                format!("CTF archive member {}", String::from_utf8_lossy(&name[..name.len().min(128)]))
            })?;
            entries.push(Entry { name: copy_bytes(name)?, dictionary });
        }
        Ok(Container { model, entries })
    }

    fn dictionary(&mut self, bytes: &[u8]) -> Result<Dictionary> {
        self.dictionaries_left = self.dictionaries_left.checked_sub(1).context("CTF dictionary limit exceeded")?;
        let h = Header::read(bytes, Limits { max_bytes: self.bytes_left, ..self.limits })?;
        let header_len = if h.version == 4 { 52 } else { 40 };
        self.bytes_left = self
            .bytes_left
            .checked_sub(h.payload.len() + header_len)
            .context("CTF aggregate expanded byte limit exceeded")?;
        let external = if h.flags & 8 != 0 { self.context.dynamic_strings } else { self.context.strings };
        let symbols = if h.flags & 8 != 0 { self.context.dynamic_symbols } else { self.context.symbols };
        let mut strings = Strings::new(h.section(7)?, external, self.strings_left)?;
        let parent = if h.parent_name == 0 { None } else { Some(strings.get(h.parent_name)?) };
        let parent_label = strings.get(h.parent_label)?;
        let cu_name = strings.get(h.cu_name)?;
        let mut types =
            read_types(h.section(6)?, h.endian, h.version, &mut strings, self.types_left, &mut self.refs_left)?;
        self.types_left -= types.len();
        let labels = self
            .pairs(h.section(0)?, &h, &mut strings)?
            .into_iter()
            .map(|b| Label { name: b.name, last_type: b.ty })
            .collect();
        let variables = self.pairs(h.section(5)?, &h, &mut strings)?;
        let objects = self.bindings(h.section(1)?, h.section(3)?, SymbolKind::Object, symbols, &h, &mut strings)?;
        let functions = if h.flags & 2 != 0 {
            self.bindings(h.section(2)?, h.section(4)?, SymbolKind::Function, symbols, &h, &mut strings)?
        } else {
            self.legacy_functions(&h, symbols, &mut strings, &mut types, parent.is_some())?
        };
        self.strings_left = strings.remaining();
        Ok(Dictionary { endian: h.endian, parent, parent_label, cu_name, types, objects, functions, variables, labels })
    }

    fn legacy_functions(
        &mut self,
        h: &Header<'_>,
        symbols: &[Symbol<'_>],
        strings: &mut Strings<'_>,
        types: &mut Vec<Type>,
        child: bool,
    ) -> Result<Vec<Binding>> {
        let mut c = Cursor::new(h.section(2)?, h.endian);
        let mut ids = Vec::new();
        while c.remaining() != 0 {
            self.refs_left = self.refs_left.checked_sub(1).context("CTF reference limit exceeded")?;
            ids.try_reserve(1).context("allocating CTF legacy function table")?;
            let info = if h.version == 1 { u32::from(c.u16()?) } else { c.u32()? };
            let (kind, n) = if h.version == 1 {
                (info >> 11, (info & 0x3ff) as usize)
            } else {
                (info >> 26, (info & 0x01ff_ffff) as usize)
            };
            if info == 0 {
                ids.push(TypeId(0));
                continue;
            }
            ensure!(kind == 5, "invalid legacy CTF function info kind {kind}");
            self.refs_left = self.refs_left.checked_sub(n + 1).context("CTF reference limit exceeded")?;
            let width = if h.version == 1 { 2 } else { 4 };
            let needed = (n + 1).checked_mul(width).context("CTF legacy function length overflow")?;
            ensure!(needed <= c.remaining(), "truncated legacy CTF function info");
            let returns = read_id(&mut c, h.version)?;
            let mut args = vector(n)?;
            for _ in 0..n {
                args.push(read_id(&mut c, h.version)?);
            }
            // Legacy function records align to four bytes. Version 1 stores
            // 16-bit words; later versions already use 32-bit words.
            if h.version == 1 && n % 2 != 0 {
                c.take(2)?;
            }
            let variadic = args.last().is_some_and(|x| x.0 == 0);
            if variadic {
                args.pop();
            }
            ensure!(self.types_left != 0, "CTF synthetic function type limit exceeded");
            self.types_left -= 1;
            let index = u32::try_from(types.len() + 1).context("CTF synthetic function ID overflow")?;
            ensure!(index < 0x8000_0000, "CTF synthetic function ID overflow");
            ids.push(TypeId(index | if child { 0x8000_0000 } else { 0 }));
            types.try_reserve(1).context("allocating CTF synthetic function types")?;
            types.push(Type { name: Vec::new(), root: false, kind: Kind::Function { returns, args, variadic } });
        }
        let index = h.section(4)?;
        let mut names = Cursor::new(index, h.endian);
        ensure!(
            index.is_empty()
                || index.len() == ids.len().checked_mul(4).context("CTF legacy function index overflow")?,
            "CTF legacy function index length mismatch"
        );
        let mut eligible = symbols.iter().filter(|s| eligible_symbol(s, SymbolKind::Function));
        let mut bindings = vector(ids.len())?;
        let id_count = ids.len();
        for (position, ty) in ids.into_iter().enumerate() {
            let name = if index.is_empty() {
                let Some(symbol) = eligible.next() else {
                    // An odd number of 16-bit unknown-function entries can
                    // require one final zero word before aligned tables.
                    ensure!(
                        h.version == 1
                            && position + 1 == id_count
                            && ty.0 == 0
                            && h.section(2)?.len().is_multiple_of(4),
                        "CTF legacy function table requires matching ELF symbols"
                    );
                    break;
                };
                strings.copy(symbol.name)?
            } else {
                strings.get(names.u32()?)?
            };
            if ty.0 != 0 {
                bindings.push(Binding { name, ty });
            }
        }
        Ok(bindings)
    }

    fn pairs(&mut self, bytes: &[u8], h: &Header<'_>, strings: &mut Strings<'_>) -> Result<Vec<Binding>> {
        ensure!(bytes.len().is_multiple_of(8), "misaligned CTF name/type table");
        let n = bytes.len() / 8;
        self.refs_left = self.refs_left.checked_sub(n).context("CTF reference limit exceeded")?;
        let mut c = Cursor::new(bytes, h.endian);
        let mut result = vector(n)?;
        for _ in 0..n {
            let name = strings.get(c.u32()?)?;
            let raw = c.u32()?;
            ensure!(h.version != 1 || raw <= u32::from(u16::MAX), "CTF v1 label type ID exceeds 16 bits");
            result.push(Binding { name, ty: type_id(raw, h.version) });
        }
        Ok(result)
    }

    fn bindings(
        &mut self,
        bytes: &[u8],
        index: &[u8],
        kind: SymbolKind,
        symbols: &[Symbol<'_>],
        h: &Header<'_>,
        strings: &mut Strings<'_>,
    ) -> Result<Vec<Binding>> {
        let width = if h.version == 1 { 2 } else { 4 };
        ensure!(bytes.len().is_multiple_of(width), "misaligned CTF symbol type table");
        let n = bytes.len() / width;
        self.refs_left = self.refs_left.checked_sub(n).context("CTF reference limit exceeded")?;
        let mut ids = Cursor::new(bytes, h.endian);
        let mut result = vector(n)?;
        if !index.is_empty() {
            ensure!(index.len() / 4 == n && index.len().is_multiple_of(4), "CTF symbol index length mismatch");
            let mut names = Cursor::new(index, h.endian);
            for _ in 0..n {
                let ty = read_id(&mut ids, h.version)?;
                let name = strings.get(names.u32()?)?;
                // Zero entries are deliberate symbol-table padding.
                if ty.0 != 0 {
                    result.push(Binding { name, ty });
                }
            }
        } else {
            let mut eligible = symbols.iter().filter(|s| eligible_symbol(s, kind));
            for position in 0..n {
                let ty = read_id(&mut ids, h.version)?;
                let Some(symbol) = eligible.next() else {
                    // A v1 object table has 16-bit IDs. Its final zero word
                    // may align the next naturally 32-bit table; it does not
                    // require a nonexistent second ELF symbol.
                    ensure!(
                        h.version == 1 && position + 1 == n && ty.0 == 0 && bytes.len().is_multiple_of(4),
                        "CTF unindexed symbol table requires matching ELF symbols"
                    );
                    break;
                };
                if ty != TypeId(0) {
                    result.push(Binding { name: strings.copy(symbol.name)?, ty });
                }
            }
        }
        Ok(result)
    }
}

fn eligible_symbol(s: &Symbol<'_>, kind: SymbolKind) -> bool {
    s.kind == kind && s.defined && s.value != 0 && !s.name.is_empty() && s.name != b"_START_" && s.name != b"_END_"
}
