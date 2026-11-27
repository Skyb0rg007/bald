//! Lay a changed object out again: each section in its old slot if it
//! fits, else at its output section's reserve, with every external
//! definition other objects may reference kept at its old address.
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SYM_CLASS_EXTERNAL, align_of_characteristics,
};
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::{ObjectDetail, Pinned, Resolved, SectionState};
use bald_pe_incr_state::state::State;
use bald_pe_write_plan::NO_RVA;
use rustc_hash::FxHashMap;

/// A placed section of the changed object.
pub struct Placed {
    pub section: usize,
    pub out: u32,
    pub off: u64,
    pub capacity: u64,
    pub code: bool,
}

pub struct Layout {
    /// Current @feat.00 bits, collected by the existing symbol pass.
    pub features: u32,
    pub placed: Vec<Placed>,
    /// Contributions with external definitions that can be retained as COMDATs.
    pub shared: Vec<bool>,
    /// `.pdata` sections, relocated into the image's sorted table.
    pub pdata: Vec<usize>,
    /// Each input section's output section, if placed.
    pub outs: Vec<Option<u32>>,
    /// Each symbol's address in the new layout, or NO_RVA.
    pub actual: Vec<u64>,
    /// The address other code uses: a pinned definition's old one.
    pub public: Vec<u64>,
    /// A jump at each moved pinned function's old address: (old, new).
    pub thunks: Vec<(u64, u64)>,
    /// Old slots no section reuses: (output, offset, capacity, code).
    pub freed: Vec<(u32, u64, u64, bool)>,
    /// Every old slot, as sorted RVA ranges.
    pub old_ranges: Vec<(u64, u64)>,
    pub detail: ObjectDetail,
    /// External definitions new to the image, or moved because nothing
    /// else used them: (name, RVA, output, function type).
    pub new_names: Vec<(Vec<u8>, u64, u32, bool)>,
    /// Names the object stopped defining that nothing else used.
    pub gone_names: Vec<u128>,
}

/// The output section a new section joins: the one named like it, `$`
/// suffix removed.
pub fn output_named(state: &State, name: &[u8]) -> Option<u32> {
    bald_pe_incr_model::output_named(&state.outputs, &state.merges, name)
}

/// A weak alias of the object's for a name another object's archive member
/// defines. A full link pulls no member for a name a loose object already
/// aliases, so the alias may now win over the member the image holds. An
/// alias the full link saw lose to the member stands.
fn alias_over_member<'o>(state: &State, oi: usize, object: &'o CoffObject<'_>) -> Option<&'o [u8]> {
    let key = bald_pe_incr_state::state::name_key;
    (0..object.symbols.len()).find_map(|index| {
        object.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index))?;
        let name = object.symbol_name(&object.symbols[index]);
        let Some(bald_pe_incr_model::Resolved::Defined { rva, .. }) = state.resolve(name) else {
            return None;
        };
        if (state.kept_aliases).binary_search(&(oi as u32, key(name))).is_ok() {
            return None;
        }
        let definer = state.owner_of(rva)?;
        (definer != oi && state.objects[definer].name.ends_with(')')).then_some(name)
    })
}

/// A name of `State::chain_names` the object now refers to or defines other
/// than as before: lld-link may now apply, or no longer apply, an alias to it.
fn chain_change(state: &State, oi: usize, object: &CoffObject<'_>) -> Option<String> {
    if state.chain_names.is_empty() {
        return None;
    }
    let key = bald_pe_incr_state::state::name_key;
    let old = |k: u128| {
        (state.chain_names)
            .binary_search_by(|&(n, o, _)| (n, o).cmp(&(k, oi as u32)))
            .map_or(0, |i| state.chain_names[i].2)
    };
    let mut now: FxHashMap<u128, (&[u8], u8)> = FxHashMap::default();
    for symbol in &object.symbols {
        let name = object.symbol_name(symbol);
        let k = key(name);
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && (state.chain_names).binary_search_by(|&(n, o, _)| (n, o).cmp(&(k, u32::MAX))).is_ok()
        {
            now.entry(k).or_insert((name, 0)).1 |= if symbol.section_number > 0 { 2 } else { 1 };
        }
    }
    if let Some((_, &(name, _))) = now.iter().find(|&(&k, &(_, bits))| old(k) != bits) {
        return Some(format!("`{}`", String::from_utf8_lossy(name)));
    }
    // A name the old object mentioned and the new one does not.
    (state.chain_names.iter())
        .find(|&&(k, o, _)| o == oi as u32 && !now.contains_key(&k))
        .map(|_| "a name it no longer mentions".to_string())
}

fn aligned_offset(base: u64, offset: u64, align: u64) -> u64 {
    (base + offset).next_multiple_of(align) - base
}

/// One exception-table record of the image.
pub struct Unwind {
    /// Its function's start.
    pub begin: u64,
    /// Where its unwind data lies, none when packed into the record.
    pub data: Option<u64>,
    /// Whether that data stands alone: no handler or language data, no chain.
    pub alone: bool,
}

/// The image's exception-table records for functions starting in
/// `start..end`, or none when the table cannot be read.
pub type Unwinds<'a> = &'a dyn Fn(u64, u64) -> Option<Vec<Unwind>>;

pub fn place(
    state: &mut State,
    oi: usize,
    object: &CoffObject<'_>,
    invariants: Option<u64>,
    unwinds: Unwinds<'_>,
) -> Result<Layout, crate::refusal::Refusal> {
    if object.header.machine != state.machine {
        return Err(format!("{} changes COFF machine", object.name).into());
    }
    let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
    let keys = bald_pe_incr_model::keys::section_keys(object, &roles);
    let detail = state.objects[oi].detail.as_ref().ok_or_else(|| format!("{} has no patch record yet", object.name))?;
    // A patch leaves kept DWARF out (`CoffObject::keep_dwarf` is the full
    // link's): it would clear the object's units, leaving holes in `.debug_*`.
    let dwarf = |name: &[u8]| bald_coff_types::section_family::is_dwarf(name);
    if detail.sections.iter().any(|s| dwarf(&state.outputs[s.out as usize].name))
        || state.outputs.iter().any(|o| dwarf(&o.name))
            && (0..object.sections.len()).any(|si| dwarf(object.section_name_at(si)))
    {
        return Err(format!("{} has DWARF sections a patch would not rewrite", object.name).into());
    }
    // The C runtime's control-flow guard pointers (`.00cfg`, merged into
    // `.rdata`), which the load config names and the loader writes, change
    // only in a full link. No object an edit loop changes contributes any.
    let guard = |name: &[u8]| {
        let name = name.split(|&b| b == 0).next().unwrap_or_default();
        bald_pe_write_plan::canonical(name) == b".00cfg"
    };
    if detail.sections.iter().any(|s| guard(&s.key))
        || (0..object.sections.len()).any(|si| guard(object.section_name_at(si)))
    {
        return Err(format!("{} contributes to .00cfg, the loader's guard pointers", object.name).into());
    }
    // A link without /ENTRY infers its entry point and subsystem from which
    // of these the image defines (`main_definitions`); a patch keeps both.
    let mains: [&[u8]; 4] = if state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
        [b"_main", b"_wmain", b"_WinMain@16", b"_wWinMain@16"]
    } else {
        [b"main", b"wmain", b"WinMain", b"wWinMain"]
    };
    let mut defined = [false; 4];
    for s in &object.symbols {
        if s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0 {
            let name = object.symbol_name(s);
            (mains.iter().zip(&mut defined)).for_each(|(m, d)| *d |= *m == name);
        }
    }
    for (name, now) in mains.into_iter().zip(defined) {
        let before = matches!(state.resolve(name), Some(Resolved::Defined { rva, .. })
            if state.owner_of(rva) == Some(oi));
        if now != before {
            return Err(format!(
                "{} {} `{}`, which can choose the entry point and subsystem",
                object.name,
                if now { "now defines" } else { "no longer defines" },
                String::from_utf8_lossy(name)
            )
            .into());
        }
    }
    let old: FxHashMap<&[u8], &SectionState> = detail.sections.iter().map(|s| (s.key.as_slice(), s)).collect();
    // Only definitions something else uses keep their addresses.
    // Pinned definitions by their names' keys.
    let key = bald_pe_incr_state::state::name_key;
    // Keeping a usable public entry avoids dirtying loader-table pages for
    // an ordinary code edit. Data and incompatible entries still move.
    let mut code_roots: FxHashMap<_, _> = detail
        .pinned
        .iter()
        .filter(|p| {
            p.thunk_room >= state.jump_len()
                && state.code.entry.is_empty()
                && state.roots.as_ref().is_some_and(|r| r.address_cell(p.key))
        })
        .map(|p| (p.key, p.rva))
        .collect();
    if !code_roots.is_empty() {
        let current: rustc_hash::FxHashSet<_> = object
            .symbols
            .iter()
            .filter_map(|symbol| {
                if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
                    return None;
                }
                let section = &object.sections[symbol.section_number as usize - 1];
                if section.characteristics & IMAGE_SCN_CNT_CODE == 0 {
                    return None;
                }
                let key = key(object.symbol_name(symbol));
                let &rva = code_roots.get(&key)?;
                (symbol.value != 0 || rva.is_multiple_of(align_of_characteristics(section.characteristics)))
                    .then_some(key)
            })
            .collect();
        code_roots.retain(|key, _| current.contains(key));
    }
    let unused_names: rustc_hash::FxHashSet<u128> = detail
        .pinned
        .iter()
        .filter(|p| !code_roots.contains_key(&p.key) && state.movable(p.key))
        .map(|p| p.key)
        .collect();
    let unused = |key: u128| unused_names.contains(&key);
    let pinned: FxHashMap<u128, &Pinned> =
        detail.pinned.iter().filter(|p| !unused(p.key)).map(|p| (p.key, p)).collect();
    let own: rustc_hash::FxHashSet<u128> = detail.pinned.iter().map(|p| p.key).collect();
    if let Some(name) = chain_change(state, oi, object) {
        return Err(format!(
            "{} changes whether {name}, which an /ALTERNATENAME names, is referenced or defined",
            object.name,
        )
        .into());
    }
    if let Some(name) = alias_over_member(state, oi, object) {
        return Err(format!(
            "{} gives `{}` a weak alias, which an archive member defines",
            object.name,
            String::from_utf8_lossy(name)
        )
        .into());
    }
    // Exports, aliases and other directives are the full link's to apply.
    if invariants.unwrap_or_else(|| bald_pe_incr_refs::policy::invariants_digest(object))
        != state.objects[oi].invariants
    {
        return Err(format!("{}'s fixed bindings or directives changed", object.name).into());
    }
    // The invariants leave /FAILIFMISMATCH out: an object may keep, drop or
    // add one only where the image already agrees on that key and value.
    for argument in object.directive_values(bald_coff_directive_option::DirectiveOption::FailIfMismatch) {
        let agreed = argument.iter().position(|&byte| byte == b'=').is_some_and(|equal| {
            let pair = (argument[..equal].to_vec(), argument[equal + 1..].to_vec());
            state.fail_if_mismatch.as_ref().is_some_and(|pairs| pairs.binary_search(&pair).is_ok())
        });
        if !agreed {
            return Err(format!(
                "{} requires /FAILIFMISMATCH:{}, which the image does not already agree on",
                object.name,
                String::from_utf8_lossy(argument)
            )
            .into());
        }
    }
    if let Some(name) = (object.symbols.iter()).find_map(|s| {
        let name = object.symbol_name(s);
        let k = key(name);
        (s.section_number == 0
            && s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && (state.local_imports).binary_search(&(k, u32::MAX)).is_ok()
            && (state.local_imports).binary_search(&(k, u32::MAX - 1)).is_err()
            && (state.local_imports).binary_search(&(k, oi as u32)).is_err())
        .then_some(name)
    }) {
        return Err(format!(
            "{} newly refers to `{}`, a local import a full link warns of (LNK4217)",
            object.name,
            String::from_utf8_lossy(name)
        )
        .into());
    }
    if let Some(entry) = state.missing_entry
        && (object.symbols.iter()).any(|s| {
            s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0 && key(object.symbol_name(s)) == entry
        })
    {
        return Err(format!("{} defines the entry point the image lacks", object.name).into());
    }
    // A COMDAT kept by comparing contents might now select another copy.
    if roles.iter().any(|role| {
        matches!(role, Some(Comdat::Leader { selection, .. })
            if !matches!(*selection, bald_coff_types::IMAGE_COMDAT_SELECT_ANY | bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES))
    }) {
        return Err(format!("{} has a COMDAT selected by its contents", object.name).into());
    }
    let keep = bald_pe_incr_select::selection(object, &roles, &keys, &old, &own, state)?;
    if bald_pe_incr_refs::policy::discarded_comdats_digest(object, &roles, |si| keep[si] == Some(false), |_| true)
        != state.objects[oi].discarded_comdats
    {
        return Err(format!("{} changes discarded COMDAT definitions", object.name).into());
    }
    if state.symtab_policy.first().copied().unwrap_or(0) & 8 != 0 {
        // GNU's script bounds cover the exact CRT input extent. Preserve native
        // body edits, but replay the script if entries appear, disappear or resize.
        for (si, header) in object.sections.iter().enumerate() {
            if keep[si] != Some(true) || !object.section_name_at(si).starts_with(b".CRT$") {
                continue;
            }
            let len = if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                header.size_of_raw_data.max(header.virtual_size)
            } else {
                header.size_of_raw_data
            };
            if old.get(keys[si].as_slice()).is_none_or(|slot| slot.capacity != u64::from(len)) {
                return Err("GNU CRT geometry changed its linker-script bounds".into());
            }
        }
        let runtime_row = |key: &[u8], slot: &SectionState| {
            key.starts_with(b".CRT$")
                || key.len() == 19 && key[0] == 0 && key[2] == 1 && state.outputs[slot.out as usize].name == b".rdata"
        };
        if old.iter().any(|(key, slot)| runtime_row(key, slot)) {
            let kept: rustc_hash::FxHashSet<_> = keys
                .iter()
                .enumerate()
                .filter(|(si, _)| keep[*si] == Some(true))
                .map(|(_, key)| key.as_slice())
                .collect();
            if old.iter().any(|(key, slot)| runtime_row(key, slot) && !kept.contains(*key)) {
                return Err("GNU CRT geometry changed its linker-script bounds".into());
            }
        }
    }
    let jump_len = state.jump_len();
    let spare = state.spare_initializers();
    let mut spare_used = state.spare_used;
    let guard_name: &[u8] =
        if state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 { b"___guard_flags" } else { b"__guard_flags" };
    let guard = matches!(
        state.resolve(guard_name),
        Some(bald_pe_incr_model::Resolved::Absolute(flags)) if flags & 0x400 != 0
    );

    // Each section's pinned definitions: (offset in the section, old address).
    let mut section_pins: FxHashMap<usize, Vec<(u64, u64)>> = FxHashMap::default();
    for symbol in &object.symbols {
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && symbol.section_number > 0
            && let Some(pin) = pinned.get(&key(object.symbol_name(symbol)))
        {
            section_pins
                .entry(symbol.section_number as usize - 1)
                .or_default()
                .push((u64::from(symbol.value), pin.rva));
        }
    }
    let mut placed = Vec::new();
    let mut pdata = Vec::new();
    let mut reused = rustc_hash::FxHashSet::default();
    let mut sections = Vec::new();
    let mut cursors: Vec<u64> = state.outputs.iter().map(|o| o.cursor).collect();
    for si in 0..object.sections.len() {
        if keep[si] != Some(true) {
            continue;
        }
        let header = &object.sections[si];
        let name = object.section_name_at(si);
        // GNU-style `.pdata.*` joins `.pdata` too (`bald-pe-section-discovery`).
        if bald_coff_types::section_family::is_pdata(name) {
            pdata.push(si);
            continue;
        }
        let len = u64::from(header.size_of_raw_data);
        // /GUARD:CF aligns code to 16 bytes, as a full link does.
        let align = align_of_characteristics(header.characteristics)
            .max(if guard && header.characteristics & bald_coff_types::IMAGE_SCN_MEM_EXECUTE != 0 { 16 } else { 1 });
        let bss = header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0;
        // Its old self, unless that lies in another output section than the
        // one its name goes to: a slot there cannot hold it.
        let named = bald_pe_incr_model::output_for(&state.outputs, &state.merges, name, header.characteristics);
        if named.is_none() && bald_pe_incr_refs::policy::unanchored_empty(object, si) {
            continue;
        }
        let previous =
            old.get(keys[si].as_slice()).copied().filter(|previous| named.is_none_or(|named| named == previous.out));
        let out = match previous {
            Some(previous) => previous.out,
            None => named.ok_or_else(|| {
                format!("{} has no output section for {}", object.name, String::from_utf8_lossy(name))
            })?,
        };
        let size = if bss { u64::from(header.virtual_size).max(len) } else { len };
        // An output section no input filled in the full link is not in the
        // image: it has no address, so only empty sections may join it.
        if size != 0 && state.outputs[out as usize].rva == 0 {
            return Err(format!("{} has no output section for {}", object.name, String::from_utf8_lossy(name)).into());
        }
        // A section stays put only if its pinned definitions do: a jump at an
        // old address cannot share a slot with the code that replaced it.
        // Pinned addresses outside the slot are jumps an earlier patch left,
        // which follow the code wherever it goes.
        let pins_hold = |p: &SectionState| {
            let start = state.outputs[p.out as usize].rva + p.off;
            section_pins.get(&si).is_none_or(|pins| {
                pins.iter()
                    .all(|&(value, rva)| rva == start + value || !(start..start + p.capacity.max(1)).contains(&rva))
            })
        };
        let code = header.characteristics & IMAGE_SCN_CNT_CODE != 0;
        // An entry of a table between markers keeps its place in the table.
        let fixed = bald_pe_incr_refs::policy::fixed_position(name)
            || (!code
                && bald_pe_incr_refs::policy::group_of(name)
                    .is_some_and(|group| state.groups.binary_search_by(|g| g.as_slice().cmp(group)).is_ok()));
        // Data holding a name another object gave up keeps the name's
        // address in that object's old slot, if it fits there.
        let adopted = section_pins.get(&si).into_iter().flatten().find_map(|&(value, rva)| {
            let &(_, _, slot_off, slot_capacity) = state.vacated.iter().find(|v| v.0 == rva && v.1 == out)?;
            let off = rva.checked_sub(state.outputs[out as usize].rva)?.checked_sub(value)?;
            let fits = off >= slot_off
                && off + size <= slot_off + slot_capacity
                && (state.outputs[out as usize].rva + off).is_multiple_of(align);
            let capacity = slot_off + slot_capacity - off;
            let start = state.outputs[out as usize].rva + off;
            let holds = section_pins[&si]
                .iter()
                .all(|&(value, rva)| rva == start + value || !(start..start + capacity).contains(&rva));
            (!code && !fixed && fits && holds).then_some((off, capacity))
        });
        let projected = state
            .ordered
            .as_ref()
            .and_then(|g| g.projected.iter().find(|r| r.owner as usize == oi && r.key == keys[si]));
        let (off, capacity) = match previous {
            _ if projected.is_some() => {
                let row = projected.unwrap();
                if row.output != out {
                    return Err("ordered contribution changed output section".into());
                }
                if previous.is_some_and(|p| p.off == row.offset && p.capacity == row.len) {
                    reused.insert(keys[si].clone());
                }
                (row.offset, row.len)
            }
            // An empty section needs only an address.
            _ if size == 0 => previous.map_or((0, 0), |p| (p.off, 0)),
            Some(p)
                if p.out == out
                    && size <= p.capacity
                    && (state.outputs[out as usize].rva + p.off).is_multiple_of(align)
                    && pins_hold(p) =>
            {
                reused.insert(keys[si].clone());
                (p.off, p.capacity)
            }
            _ if adopted.is_some() => adopted.unwrap(),
            // A new static initializer takes a spare entry.
            _ if name.starts_with(b".CRT$XCU")
                && spare.is_some_and(|(spare_out, off, len)| {
                    let base = state.outputs[spare_out as usize].rva + off;
                    spare_out == out && aligned_offset(base, spare_used, align) + size <= len
                }) =>
            {
                let (spare_out, off, _) = spare.unwrap();
                let at = aligned_offset(state.outputs[spare_out as usize].rva + off, spare_used, align);
                spare_used = at + size;
                (off + at, size)
            }
            _ if fixed => {
                return Err(format!(
                    "{} would move its {} entry, which must keep its place in its table",
                    object.name,
                    String::from_utf8_lossy(name)
                )
                .into());
            }
            _ => {
                let output = &state.outputs[out as usize];
                if output.reserve.1 == 0 {
                    return Err(bald_relink_reason::Decline::new(
                        bald_relink_reason::Kind::Capacity,
                        format!(
                            "{} outgrew its place in {}, which has no reserve ({}: {size} bytes, {})",
                            object.name,
                            String::from_utf8_lossy(&output.name),
                            String::from_utf8_lossy(name),
                            previous.map_or("no old slot".into(), |p| format!("{} before at {:#x}", p.capacity, p.off)),
                        ),
                    )
                    .into());
                }
                let at = aligned_offset(output.rva, cursors[out as usize], align);
                // Room to grow in the reserve: the slot ladder's half again
                // for small sections, a sixteenth for large ones, which a
                // file's first edit moves whole.
                let capacity = match size {
                    0 => 0,
                    65536.. => size + (size / 16).max(4096),
                    _ => bald_input_types::incremental_slot_of(size),
                };
                if at + capacity > output.reserve.1 {
                    return Err(bald_relink_reason::Decline::reserve_full(
                        &output.name,
                        format!(
                            "the reserve of {} is full ({:#x} of {:#x} used, {} needs {capacity:#x})",
                            String::from_utf8_lossy(&output.name),
                            at - output.reserve.0,
                            output.reserve.1 - output.reserve.0,
                            String::from_utf8_lossy(name),
                        ),
                    )
                    .into());
                }
                cursors[out as usize] = at + capacity;
                (at, capacity)
            }
        };
        // The loader zero-fills a section past its file bytes: initialized
        // contents there, such as a `.bss` slot whose input gained an
        // initializer, would read as zero.
        if !bss && size != 0 && off + size > state.outputs[out as usize].raw {
            return Err(bald_relink_reason::Decline::new(
                bald_relink_reason::Kind::Capacity,
                format!(
                    "{}'s initialized {} would lie in the zero-filled tail of {}",
                    object.name,
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(&state.outputs[out as usize].name)
                ),
            )
            .into());
        }
        sections.push(SectionState { key: keys[si].clone(), out, off, len, capacity });
        placed.push(Placed { section: si, out, off, capacity, code: header.characteristics & IMAGE_SCN_CNT_CODE != 0 });
    }
    for (output, cursor) in state.outputs.iter_mut().zip(cursors) {
        output.cursor = cursor;
    }
    state.spare_used = spare_used;

    let at: FxHashMap<usize, &Placed> = placed.iter().map(|p| (p.section, p)).collect();
    let mut actual = vec![NO_RVA; object.symbols.len()];
    let mut features = 0;
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE && object.symbol_name(symbol) == b"@feat.00" {
            features |= symbol.value;
        }
        if symbol.section_number > 0
            && let Some(p) = at.get(&(symbol.section_number as usize - 1))
        {
            actual[i] = state.outputs[p.out as usize].rva + p.off + u64::from(symbol.value);
        }
    }
    // Section symbols can carry an interior displacement too. Preserve the
    // whole old contribution if any recorded target lies inside it.
    let mut blocked: Vec<(u64, u64)> = if state.code.entry.is_empty() {
        Vec::new()
    } else {
        detail
            .sections
            .iter()
            .filter_map(|slot| {
                let base = state.outputs[slot.out as usize].rva + slot.off;
                let at = state.code.entry.partition_point(|&rva| rva < base);
                state
                    .code
                    .entry
                    .get(at)
                    .filter(|&&rva| rva - base < slot.capacity)
                    .map(|_| (base, base + slot.capacity))
            })
            .collect()
    };
    blocked.sort_unstable();
    let mut public = actual.clone();
    let mut thunks = Vec::new();
    let mut new_names = Vec::new();
    let mut defined = rustc_hash::FxHashSet::default();
    // (section, actual, symbol, old pin if any)
    let mut externals = Vec::new();
    let mut shared = vec![false; object.sections.len()];
    let mut implicit = None;
    // Every external that would move, with the first one's name for the reason.
    let mut moving: Vec<u128> = Vec::new();
    let mut first_moving = None;
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || actual[i] == NO_RVA {
            continue;
        }
        let name = object.symbol_name(symbol);
        let name_key = key(name);
        let si = symbol.section_number as usize - 1;
        defined.insert(name_key);
        shared[si] = bald_pe_incr_model::keys::shared(&keys[si]);
        match pinned.get(&name_key) {
            Some(pin) => {
                if pin.rva != actual[i] {
                    if !at[&si].code
                        || pin.thunk_room < jump_len
                        || symbol.value == 0
                            && !pin.rva.is_multiple_of(align_of_characteristics(object.sections[si].characteristics))
                        || state.code.entry.binary_search(&pin.rva).is_ok()
                        || implicit.get_or_insert_with(|| (0..object.sections.len()).map(|_| None).collect::<Vec<_>>())
                            [si]
                            .get_or_insert_with(|| bald_pe_incr_refs::implicit::captures(object, si))
                            .names(symbol.value as usize)
                        || blocked
                            .partition_point(|range| range.0 <= pin.rva)
                            .checked_sub(1)
                            .is_some_and(|at| pin.rva < blocked[at].1)
                    {
                        first_moving.get_or_insert(name);
                        moving.push(name_key);
                        continue;
                    }
                    thunks.push((pin.rva, actual[i]));
                }
                public[i] = pin.rva;
            }
            None => {
                // A full link would export it; the patch writes no exports.
                if state.exports_all && state.resolve_key(name_key).is_none() {
                    return Err(format!(
                        "{} defines `{}`, which a link exporting every symbol would export",
                        object.name,
                        String::from_utf8_lossy(name)
                    )
                    .into());
                }
                if state.resolve_key(name_key).is_some() && !own.contains(&name_key) {
                    return Err(format!(
                        "{} now defines `{}`, which another object defines",
                        object.name,
                        String::from_utf8_lossy(name)
                    )
                    .into());
                }
                new_names.push((
                    name.to_vec(),
                    actual[i],
                    at[&si].out,
                    bald_coff_types::is_function_type(symbol.sym_type),
                ));
            }
        }
        externals.push((si, actual[i], i, pinned.get(&name_key).copied()));
    }
    if let Some(name) = first_moving {
        let others = match moving.len() - 1 {
            0 => String::new(),
            1 => " and 1 other symbol".to_owned(),
            n => format!(" and {n} other symbols"),
        };
        return Err(crate::refusal::Refusal::bindings(
            moving,
            format!(
                "{} would move `{}`{others}, which other objects may reference",
                object.name,
                String::from_utf8_lossy(name)
            ),
        ));
    }
    // A COMDAT the object no longer provides stays where it is: another
    // object may share it. Anything else it stops defining links in full.
    let slot_of = |rva: u64| state.slot_of(detail, rva);
    let mut retained: Vec<SectionState> = Vec::new();
    let mut kept_pins = Vec::new();
    let mut gone_names = Vec::new();
    for gone in detail.pinned.iter().filter(|p| !defined.contains(&p.key)) {
        if unused(gone.key) {
            gone_names.push(gone.key);
            continue;
        }
        // Another object defines it now; its old address will be a jump
        // there, so the slot must not be reused.
        if state.moved.contains_key(&gone.key) {
            if slot_of(gone.rva).is_some_and(|s| reused.contains(&s.key)) {
                return Err(
                    format!("{} reuses the place a name it gave up had, at {:#x}", object.name, gone.rva).into()
                );
            }
            continue;
        }
        match slot_of(gone.rva) {
            Some(s) if bald_pe_incr_model::keys::shared(&s.key) && !reused.contains(&s.key) => {
                if !retained.contains(s) {
                    retained.push(s.clone());
                }
                kept_pins.push(gone.clone());
            }
            _ => {
                return Err(format!(
                    "{} no longer defines the name it had at {:#x}, which something else uses",
                    object.name, gone.rva
                )
                .into());
            }
        }
    }
    // A kept COMDAT's unwind data stays with it. Data with a handler's
    // records or a chain can name what the object gave up, as can an
    // initializer or TLS contribution, which the ordered tables rebuild
    // from the objects themselves: those link in full.
    let given_up = |s: &&SectionState| !reused.contains(&s.key) && bald_pe_incr_model::keys::shared(&s.key);
    if !retained.is_empty()
        && detail.sections.iter().filter(given_up).any(|s| bald_pe_incr_model::keys::fixed_position(&s.key))
    {
        return Err(
            format!("{} retains a COMDAT beside initializer or TLS contributions it gave up", object.name).into()
        );
    }
    for at in 0..retained.len() {
        let start = state.outputs[retained[at].out as usize].rva + retained[at].off;
        if state.outputs[retained[at].out as usize].chars & IMAGE_SCN_CNT_CODE == 0 {
            continue;
        }
        let records = unwinds(start, start + retained[at].capacity).ok_or("the exception table is unreadable")?;
        for record in records {
            let Some(data) = record.data else { continue };
            match slot_of(data) {
                Some(s) if record.alone && !reused.contains(&s.key) => {
                    if !retained.contains(s) {
                        retained.push(s.clone());
                    }
                }
                _ => {
                    return Err(format!(
                        "{} retains a COMDAT at {:#x} whose unwind data cannot stay with it",
                        object.name, record.begin
                    )
                    .into());
                }
            }
        }
    }
    if !retained.is_empty()
        && (state.code.data_objects.binary_search(&(oi as u64)).is_ok()
            || detail.sections.iter().any(|slot| {
                let base = state.outputs[slot.out as usize].rva + slot.off;
                let at = state.code.retained.partition_point(|&rva| rva < base);
                state.code.retained.get(at).is_some_and(|&rva| rva - base < slot.capacity)
            }))
    {
        return Err(format!("{} retains a COMDAT with private contribution dependencies", object.name).into());
    }
    externals.sort_unstable_by_key(|e| (e.0, e.1));
    let mut new_pinned: Vec<Pinned> = externals
        .iter()
        .enumerate()
        .map(|(n, &(si, rva, i, pin))| {
            let p = at[&si];
            let thunk_room = match pin {
                Some(pin) if pin.rva != rva => pin.thunk_room,
                _ if !p.code => 0,
                _ => {
                    let end = state.outputs[p.out as usize].rva + p.off + p.capacity;
                    let next = externals.get(n + 1).filter(|next| next.0 == si).map_or(end, |next| next.1);
                    next.min(end).saturating_sub(rva)
                }
            };
            Pinned { key: key(object.symbol_name(&object.symbols[i])), rva: public[i], thunk_room }
        })
        .collect();
    new_pinned.extend(kept_pins);

    let mut freed = Vec::new();
    let mut old_ranges = Vec::new();
    for s in detail.sections.iter().filter(|s| !retained.contains(s)) {
        let output = &state.outputs[s.out as usize];
        old_ranges.push((output.rva + s.off, output.rva + s.off + s.capacity));
        if !reused.contains(&s.key) {
            let code = output.chars & IMAGE_SCN_CNT_CODE != 0;
            freed.push((s.out, s.off, s.capacity, code));
        }
    }
    old_ranges.sort_unstable();
    let freed_ranges: Vec<(u64, u64)> = freed
        .iter()
        .map(|&(out, off, capacity, _)| {
            let rva = state.outputs[out as usize].rva + off;
            (rva, rva + capacity)
        })
        .collect();
    // A jump goes in a freed slot, or where an earlier patch left one.
    let within = |ranges: &[(u64, u64)], old: u64| ranges.iter().any(|r| r.0 <= old && old < r.1);
    if let Some(&(old, _)) = thunks.iter().find(|&&(old, _)| {
        within(&old_ranges, old) && !freed_ranges.iter().any(|r| r.0 <= old && old + jump_len <= r.1)
    }) {
        return Err(format!("{} has no room for a jump at {old:#x}", object.name).into());
    }
    let mut outs = vec![None; object.sections.len()];
    for p in &placed {
        outs[p.section] = Some(p.out);
    }
    Ok(Layout {
        features,
        shared,
        outs,
        placed,
        pdata,
        actual,
        public,
        thunks,
        freed,
        old_ranges,
        detail: ObjectDetail {
            sections: sections.into_iter().chain(retained).collect(),
            pinned: new_pinned,
            // The PDB step advances it when the module is rebuilt.
            pdb_state: detail.pdb_state.clone(),
        },
        new_names,
        gone_names,
    })
}
