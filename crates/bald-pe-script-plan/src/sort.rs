use bald_coff::CoffObject;
use bald_script_sort_kind::{FileSort, SortKind};
pub fn inputs(
    objects: &[CoffObject<'_>],
    inputs: &mut [(usize, usize)],
    kind: SortKind,
    file: FileSort,
) {
    inputs.sort_by(|&(oa, sa), &(ob, sb)| {
        let a = objects[oa].section_name_at(sa);
        let b = objects[ob].section_name_at(sb);
        let aa = objects[oa].sections[sa].characteristics >> 20 & 15;
        let ab = objects[ob].sections[sb].characteristics >> 20 & 15;
        let files = match file {
            FileSort::None => std::cmp::Ordering::Equal,
            FileSort::ByName => objects[oa].name.cmp(&objects[ob].name),
            FileSort::ByNameReverse => objects[ob].name.cmp(&objects[oa].name),
        };
        files.then_with(|| match kind {
            SortKind::None => std::cmp::Ordering::Equal,
            SortKind::ByName => a.cmp(b),
            SortKind::ByAlignment | SortKind::ByAlignmentWithReverse => ab.cmp(&aa),
            SortKind::ByNameThenAlignment => a.cmp(b).then(ab.cmp(&aa)),
            SortKind::ByAlignmentThenName => ab.cmp(&aa).then(a.cmp(b)),
            SortKind::ByNameReverse => b.cmp(a),
            SortKind::ByNameReverseThenAlignment => b.cmp(a).then(ab.cmp(&aa)),
            SortKind::ByAlignmentThenNameReverse => ab.cmp(&aa).then(b.cmp(a)),
            SortKind::ByInitPriority => priority(a).cmp(&priority(b)),
            SortKind::ByInitPriorityReverse => priority(b).cmp(&priority(a)),
            SortKind::Lld { .. } => a.cmp(b),
        })
    });
}
fn priority(name: &[u8]) -> u32 {
    std::str::from_utf8(name.rsplit(|&c| c == b'.').next().unwrap_or(name))
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(65535)
}
