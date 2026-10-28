//! Public ThinLTO input order follows loading, independently of resolution positions.
use bald_input_types::RawInput;
use bald_resolve_scan_order::ScanOrder;

pub fn ranks(
    raw: &[RawInput<'_>],
    deferred: &[(usize, usize)],
    members: &[usize],
    arrivals: Option<&[usize]>,
) -> Vec<usize> {
    if let Some(arrivals) = arrivals {
        let mut positions = vec![usize::MAX; raw.len()];
        for (position, &input) in arrivals.iter().enumerate() {
            positions[input] = position;
        }
        return positions;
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

pub enum Inputs<'link> {
    Physical(std::iter::Enumerate<std::vec::IntoIter<RawInput<'link>>>),
    Indexed(std::vec::IntoIter<(usize, RawInput<'link>)>),
}
impl<'link> Iterator for Inputs<'link> {
    type Item = (usize, RawInput<'link>);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Physical(inputs) => inputs.next(),
            Self::Indexed(inputs) => inputs.next(),
        }
    }
}
pub fn inputs<'link>(raw: Vec<RawInput<'link>>, ranks: Option<&[usize]>) -> Inputs<'link> {
    let inputs = raw.into_iter().enumerate();
    match ranks {
        None => Inputs::Physical(inputs),
        Some(ranks) => {
            let mut inputs: Vec<_> = inputs.collect();
            inputs.sort_by_key(|&(index, _)| ranks[index]);
            Inputs::Indexed(inputs.into_iter())
        }
    }
}
