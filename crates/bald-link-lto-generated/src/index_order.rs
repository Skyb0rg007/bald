//! Public ThinLTO input order follows loading, independently of resolution positions.
use bald_input_types::{LtoUnit, RawInput};
use bald_resolve_scan_order::ScanOrder;
use rustc_hash::FxHashMap;

pub fn ranks(
    raw: &[RawInput<'_>],
    deferred: &[(usize, usize)],
    members: &[usize],
    load_order: Option<&[u32]>,
) -> Vec<usize> {
    if let Some(ranks) = load_order {
        return ranks.iter().map(|&rank| rank as usize).collect();
    }
    let scan = ScanOrder::new(raw);
    let mut loaded: Vec<_> = (0..raw.len()).map(|i| scan.archive_start(i)).collect();
    let mut extracted = vec![0usize; raw.len()];
    for &(member, at) in deferred {
        loaded[member] = loaded[member].max(at);
    }
    for (sequence, &member) in members.iter().enumerate() {
        extracted[member] = sequence + 1;
    }
    let mut inputs: Vec<_> = (0..raw.len()).collect();
    inputs.sort_by_key(|&i| (loaded[i], extracted[i]));
    let mut positions = vec![0; raw.len()];
    for (position, input) in inputs.into_iter().enumerate() {
        positions[input] = position;
    }
    positions
}

/// GNU's replacement point ignores members claimed only to inspect a COMMON.
pub fn ordinary_position(claimed: &[bald_lto_resolution::ClaimedFile<'_>]) -> usize {
    claimed.iter().find(|file| !file.probed).map_or(usize::MAX, |file| file.position.index)
}

pub enum Inputs<'link> {
    Physical { position: usize, inputs: std::vec::IntoIter<RawInput<'link>> },
    Indexed(std::vec::IntoIter<(usize, RawInput<'link>)>),
}
impl<'link> Iterator for Inputs<'link> {
    type Item = (usize, RawInput<'link>);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Physical { position, inputs } => {
                let unit = inputs.next()?;
                let index = *position;
                *position += 1;
                Some((index, unit))
            }
            Self::Indexed(inputs) => inputs.next(),
        }
    }
}
pub fn inputs<'link>(raw: Vec<RawInput<'link>>, ranks: Option<&[usize]>) -> Inputs<'link> {
    match ranks {
        None => Inputs::Physical { position: 0, inputs: raw.into_iter() },
        Some(ranks) => {
            let mut inputs: Vec<_> = raw.into_iter().enumerate().collect();
            inputs.sort_by_key(|&(index, _)| ranks[index]);
            Inputs::Indexed(inputs.into_iter())
        }
    }
}

impl<'link> Inputs<'link> {
    /// Borrow the next contiguous IR run without copying or consuming inputs.
    pub fn lto_prefix(&self) -> Vec<&'link LtoUnit<'link>> {
        let mut units = Vec::new();
        let mut push = |input: &RawInput<'link>| {
            if let RawInput::Lto(unit) = input {
                units.push(*unit);
                true
            } else {
                false
            }
        };
        match self {
            Self::Physical { inputs, .. } => {
                for input in inputs.as_slice() {
                    if !push(input) {
                        break;
                    }
                }
            }
            Self::Indexed(inputs) => {
                for (_, input) in inputs.as_slice() {
                    if !push(input) {
                        break;
                    }
                }
            }
        }
        units
    }
}

pub fn next_claim_name<'link>(
    unit: &bald_input_types::LtoUnit<'link>,
    names: &mut FxHashMap<std::borrow::Cow<'link, str>, usize>,
    lld: bool,
    index_options: Option<(&[String], bool)>,
) -> String {
    let mut base = bald_link_lto_plugin::module_name(unit.name, unit.archive_name_len, unit.archive_offset, lld);
    if let Some((options, plain)) = index_options
        && (plain || unit.archive_name_len != 0)
        && let Some(replaced) = bald_lto_index::skipped::replace_object_suffix(&base, options)
    {
        base = std::borrow::Cow::Owned(replaced);
    }
    let seen = names.entry(base.clone()).or_default();
    *seen += 1;
    if *seen == 1 { base.into_owned() } else { format!("{base}#{seen}") }
}
