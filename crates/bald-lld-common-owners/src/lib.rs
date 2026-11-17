//! Original LLD COMMON owners, before codegen can reorder their definitions.
use bald_dynamic::SharedObject;
use bald_elf_types::STB_WEAK;
use bald_input_origin::archive_member_is_excluded;
use bald_input_types::{FileId, FileRef, GlobalId, InputSymbolId, RawInput, SymbolId};
use bald_lto_abi::{LDPK_COMMON, LDPK_WEAKDEF};
use bald_lto_resolution::ClaimedFile;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
enum Event<T> {
    Shared(u64),
    Weak,
    Common(T, u64),
}

/// The first COMMON inherits the previous SharedSymbol's size. Increasing
/// alignment or tying that size does not change its original file owner.
struct State<T> {
    size: u64,
    shared: bool,
    weak: bool,
    owner: Option<T>,
}
impl<T: Copy> State<T> {
    fn new() -> Self {
        Self { size: 0, shared: false, weak: false, owner: None }
    }
    fn read(&mut self, event: Event<T>) {
        match event {
            Event::Shared(size) => {
                if self.owner.is_some() {
                    self.size = self.size.max(size);
                } else if !self.shared && !self.weak {
                    self.size = size;
                    self.shared = true;
                }
            }
            Event::Weak if self.owner.is_none() => {
                self.size = 0;
                self.shared = false;
                self.weak = true;
            }
            Event::Weak => {}
            Event::Common(owner, size) => {
                if self.owner.is_none() || size > self.size {
                    self.owner = Some(owner);
                }
                self.size = self.size.max(size);
                self.shared = false;
                self.weak = false;
            }
        }
    }
}
fn selected<T: Copy>(events: &mut [(usize, Event<T>)]) -> Option<T> {
    events.sort_by_key(|&(at, _)| at);
    let mut state = State::new();
    for &(_, event) in events.iter() {
        state.read(event);
    }
    state.owner
}

/// Archive exclusion uses LLD's selected original COMMON file, including a
/// preceding shared definition's size threshold. GNU storage owners are separate.
pub fn owners(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    dsos: &[SharedObject<'_>],
    file_positions: &[usize],
    dso_positions: &[usize],
    discarded: &[Option<Vec<bool>>],
) -> FxHashMap<GlobalId, InputSymbolId> {
    let mut events: FxHashMap<GlobalId, Vec<(usize, Event<InputSymbolId>)>> = FxHashMap::default();
    for (file_index, file) in files.iter().enumerate() {
        for (local, &id) in resolution.file_globals[file_index].iter().enumerate() {
            let symbol = &file.symbols[file.first_global + local];
            if !matches!(resolution.globals[id.index()].def, Definition::Common { .. }) {
                continue;
            }
            let event = if symbol.is_common() {
                Event::Common(
                    InputSymbolId::new(
                        FileId::from_usize_unchecked(file_index),
                        SymbolId::from_usize_unchecked(file.first_global + local),
                    ),
                    symbol.st_size,
                )
            } else if !symbol.is_undef()
                && symbol.binding() == STB_WEAK
                && file
                    .sym_real_section(file.first_global + local)
                    .is_none_or(|section| !discarded[file_index].as_ref().is_some_and(|mask| mask[section.index()]))
            {
                Event::Weak
            } else {
                continue;
            };
            events.entry(id).or_default().push((file_positions[file_index], event));
        }
    }
    for (&id, rows) in &mut events {
        for (index, dso) in dsos.iter().enumerate() {
            if let Some(symbol) = dso.definition(resolution.globals[id.index()].name()) {
                rows.push((dso_positions[index], Event::Shared(symbol.size)));
            }
        }
    }
    events.into_iter().filter_map(|(id, mut rows)| selected(&mut rows).map(|owner| (id, owner))).collect()
}

/// Capture only COMMON names present in IR on excluded-library links. The
/// boolean records exclusion of the original owner, including a native owner;
/// generated COMMON order and the plugin's prevailing IR answer cannot recover it.
pub fn exclusions(
    inputs: &[RawInput<'_>],
    positions: &[usize],
    ranks: Option<&[usize]>,
    claimed: &[ClaimedFile<'_>],
    libraries: &[String],
    overrides: impl Fn(&[u8]) -> bool,
) -> Vec<(Vec<u8>, bool)> {
    if libraries.is_empty() {
        return Vec::new();
    }
    let mut events: FxHashMap<&[u8], Vec<(usize, Event<bool>)>> = FxHashMap::default();
    for symbol in claimed.iter().filter(|file| !file.probed).flat_map(|file| &file.symbols) {
        if symbol.kind == LDPK_COMMON {
            events.entry(&symbol.name).or_default();
        }
    }
    if events.is_empty() {
        return Vec::new();
    }
    for file in claimed.iter().filter(|file| !file.probed) {
        for symbol in &file.symbols {
            let Some(rows) = events.get_mut(symbol.name.as_slice()) else { continue };
            let event = match symbol.kind {
                LDPK_COMMON => Event::Common(
                    file.excluded && (symbol.name.contains(&b'@') || !overrides(&symbol.name)),
                    symbol.size,
                ),
                LDPK_WEAKDEF => Event::Weak,
                _ => continue,
            };
            rows.push((file.position.index, event));
        }
    }
    for (index, input) in inputs.iter().enumerate() {
        let at = ranks.map_or(positions[index], |ranks| ranks[positions[index]]);
        match input {
            RawInput::Object(file) => {
                let excluded = archive_member_is_excluded(file.name, file.origin.archive_name_len(), libraries, true);
                for symbol in &file.symbols[file.first_global..] {
                    let Some(rows) = events.get_mut(file.sym_name(symbol)) else { continue };
                    let event = if symbol.is_common() {
                        Event::Common(excluded, symbol.st_size)
                    } else if !symbol.is_undef() && symbol.binding() == STB_WEAK {
                        Event::Weak
                    } else {
                        continue;
                    };
                    rows.push((at, event));
                }
            }
            RawInput::Dso(dso) => {
                for (&name, rows) in &mut events {
                    if let Some(symbol) = dso.definition(name) {
                        rows.push((at, Event::Shared(symbol.size)));
                    }
                }
            }
            RawInput::Lto(_) | RawInput::Member(_) => {}
        }
    }
    events
        .into_iter()
        .filter_map(|(name, mut rows)| selected(&mut rows).map(|excluded| (name.to_vec(), excluded)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Event, selected};
    #[test]
    fn shared_size_is_a_strict_common_owner_threshold() {
        assert_eq!(
            selected(&mut [(0, Event::Shared(32)), (1, Event::Common(true, 8)), (2, Event::Common(false, 16))]),
            Some(true)
        );
        assert_eq!(
            selected(&mut [(0, Event::Shared(32)), (1, Event::Common(false, 8)), (2, Event::Common(true, 32))]),
            Some(false)
        );
        assert_eq!(
            selected(&mut [(0, Event::Shared(32)), (1, Event::Common(true, 8)), (2, Event::Common(false, 64))]),
            Some(false)
        );
    }
    #[test]
    fn a_later_shared_size_changes_the_threshold_without_taking_ownership() {
        assert_eq!(
            selected(&mut [(0, Event::Common(true, 8)), (1, Event::Shared(32)), (2, Event::Common(false, 16))]),
            Some(true)
        );
    }
    #[test]
    fn weak_definition_interrupts_the_shared_size() {
        assert_eq!(
            selected(&mut [
                (0, Event::Shared(32)),
                (1, Event::Weak),
                (2, Event::Common(true, 8)),
                (3, Event::Common(false, 16))
            ]),
            Some(false)
        );
    }
    #[test]
    fn original_order_breaks_equal_sizes_independent_of_collection_order() {
        assert_eq!(selected(&mut [(9, Event::Common(true, 32)), (3, Event::Common(false, 32))]), Some(false));
    }
    #[test]
    fn ir_owner_uses_original_load_positions_and_common_sizes() {
        use bald_lto_abi::{LDPK_COMMON, PluginSym};
        use bald_lto_resolution::ClaimedFile;
        let file = |position, excluded, size| {
            let mut file = ClaimedFile {
                handle: position,
                probed: false,
                plugin: 0,
                name: "input.bc",
                position: Default::default(),
                symbols: vec![PluginSym {
                    name: b"s0".to_vec(),
                    kind: LDPK_COMMON,
                    visibility: 0,
                    size,
                    has_comdat: false,
                }],
                excluded,
            };
            file.position.index = position;
            file
        };
        let libraries = ["ALL".to_string()];
        let claims = [file(9, true, 32), file(3, false, 32)];
        assert_eq!(super::exclusions(&[], &[], None, &claims, &libraries, |_| false), vec![(b"s0".to_vec(), false)]);
        let claims = [file(3, true, 8), file(9, false, 16)];
        assert_eq!(super::exclusions(&[], &[], None, &claims, &libraries, |_| false), vec![(b"s0".to_vec(), false)]);
        let claims = [file(3, true, 32)];
        assert_eq!(super::exclusions(&[], &[], None, &claims, &libraries, |_| true), vec![(b"s0".to_vec(), false)]);
    }
}
