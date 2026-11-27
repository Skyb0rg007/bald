//! Stream simple Mach-O call paths without building a general symbol graph.
#![forbid(unsafe_code)]
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;

pub fn present(objects: &[MachoObject]) -> bool {
    objects.iter().any(|o| {
        o.sections.iter().any(|s| {
            s.segment() == bald_macho_types::Segment::Llvm
                && s.section_kind() == bald_macho_types::SectionKind::CgProfile
        })
    })
}

/// Where an atom stands in the profile's call paths.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Atom {
    /// Not a code atom being ordered: edges to it are ignored.
    Excluded,
    /// A code atom being ordered, on no path yet.
    Candidate,
    /// On an accepted path, so placed by it.
    OnPath,
}

/// C3 necessarily merges each equal-sized monotone path fitting the cap.
/// Forward, non-overlapping input indices also preserve profile discovery
/// order for head-density ties. Other inputs return before changing `visit`.
pub fn order(object: &MachoObject<'_>, visit: &mut [AtomId], prefix: usize, cap: u64) -> Option<()> {
    let mut profiles = object.sections.iter().filter(|s| {
        s.segment() == bald_macho_types::Segment::Llvm && s.section_kind() == bald_macho_types::SectionKind::CgProfile
    });
    let profile = profiles.next()?;
    if profiles.next().is_some() {
        return None;
    }
    let data = object.section_bytes(profile);
    if !data.len().is_multiple_of(16) {
        return None;
    }
    let mut state = vec![Atom::Excluded; object.sections.len()];
    for atom in &visit[prefix..] {
        if atom.object().index() != 0 {
            return None;
        }
        let code = object.sections[atom.section().index()].is_code();
        state[atom.section().index()] = if code { Atom::Candidate } else { Atom::Excluded };
    }
    let mut nodes = Vec::with_capacity(data.len() / 16 + 1);
    let mut paths = Vec::new();
    let (mut tail, mut start, mut size, mut sum, mut previous) = (None, 0, 0u64, 0u64, 0);
    for record in data.as_chunks::<16>().0 {
        let from = target(object, u32::from_le_bytes(record[..4].try_into().unwrap()))?;
        let to = target(object, u32::from_le_bytes(record[4..8].try_into().unwrap()))?;
        if state[from] == Atom::Excluded || state[to] == Atom::Excluded {
            continue;
        }
        let weight = u64::from_le_bytes(record[8..].try_into().unwrap());
        if weight == 0 || to <= from {
            return None;
        }
        if tail != Some(from) {
            if tail.is_some_and(|last| from <= last) {
                return None;
            }
            if let Some(last) = tail {
                paths.push((sum as f64 / ((nodes.len() - start) as u64 * size) as f64, last, start..nodes.len()));
            }
            start = nodes.len();
            size = object.sections[from].size;
            if size == 0 {
                return None;
            }
            sum = 0;
            previous = 0;
            nodes.push(AtomId::from_indices_unchecked(0, from));
        }
        if object.sections[to].size != size || weight < previous {
            return None;
        }
        if (nodes.len() - start + 1) as u64 > cap / size {
            return None;
        }
        sum = sum.checked_add(weight)?;
        previous = weight;
        nodes.push(AtomId::from_indices_unchecked(0, to));
        state[from] = Atom::OnPath;
        state[to] = Atom::OnPath;
        tail = Some(to);
    }
    let last = tail?;
    paths.push((sum as f64 / ((nodes.len() - start) as u64 * size) as f64, last, start..nodes.len()));
    // Path order by tail equals head order because accepted paths are disjoint
    // and forward. This is the same discovery-index tie used by general C3.
    paths.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    let fallback: Vec<_> =
        visit[prefix..].iter().copied().filter(|atom| state[atom.section().index()] != Atom::OnPath).collect();
    let mut at = prefix;
    for (_, _, range) in paths {
        visit[at..at + range.len()].copy_from_slice(&nodes[range.clone()]);
        at += range.len();
    }
    visit[at..].copy_from_slice(&fallback);
    Some(())
}
fn target(object: &MachoObject<'_>, index: u32) -> Option<usize> {
    let symbol = object.symbols.get(index as usize)?;
    if !symbol.is_defined_sect() || symbol.is_weak_def() {
        return None;
    }
    Some(object.sym_sect[index as usize].index())
}
