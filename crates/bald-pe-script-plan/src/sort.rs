use bald_coff::CoffObject;
use bald_script_sections::InputSpec;
use bald_script_sort_kind::FileSort;

pub fn statement(objects: &[CoffObject<'_>], inputs: &mut [(usize, usize)], spec: &InputSpec) {
    inputs.sort_by_key(|&(oi, si)| (objects[oi].origin.rank(), oi, si));
    if spec.file_sort == FileSort::None
        && spec.sort == bald_script_sort_kind::SortKind::None
        && spec
            .pattern_sorts
            .iter()
            .all(|&(kind, _)| kind == bald_script_sort_kind::SortKind::None)
    {
        return;
    }
    let order = bald_script_pattern_order::gnu_tree::order(
        spec,
        inputs.len(),
        spec.file_sort != FileSort::None,
        |index| {
            let (oi, si) = inputs[index];
            (
                objects[oi].origin.source(&objects[oi].name),
                objects[oi].section_name_at(si),
            )
        },
        |kind, a, b| {
            let (oa, sa) = inputs[a];
            let (ob, sb) = inputs[b];
            let files = match spec.file_sort {
                FileSort::None => std::cmp::Ordering::Equal,
                FileSort::ByName => objects[oa].name.cmp(&objects[ob].name),
                FileSort::ByNameReverse => objects[ob].name.cmp(&objects[oa].name),
            };
            files.then_with(|| {
                bald_layout_script_input_order::compare_sections(
                    kind,
                    (
                        objects[oa].section_name_at(sa),
                        bald_coff_types::align_of_characteristics(
                            objects[oa].sections[sa].characteristics,
                        ),
                    ),
                    (
                        objects[ob].section_name_at(sb),
                        bald_coff_types::align_of_characteristics(
                            objects[ob].sections[sb].characteristics,
                        ),
                    ),
                )
            })
        },
    );
    let old = inputs.to_vec();
    for (to, from) in order.into_iter().enumerate() {
        inputs[to] = old[from];
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn priority_keys_are_shared_with_elf() {
        use bald_layout_script_input_order::compare_sections;
        use bald_script_sort_kind::SortKind;
        use std::cmp::Ordering;
        for prefix in [".ctors", ".dtors"] {
            let a = format!("{prefix}.65434");
            let b = format!("{prefix}.65335");
            assert_eq!(
                compare_sections(
                    SortKind::ByInitPriority,
                    (a.as_bytes(), 1),
                    (b.as_bytes(), 1)
                ),
                Ordering::Less
            );
            assert_eq!(
                compare_sections(
                    SortKind::ByInitPriorityReverse,
                    (a.as_bytes(), 1),
                    (b.as_bytes(), 1)
                ),
                Ordering::Greater
            );
        }
    }
}
