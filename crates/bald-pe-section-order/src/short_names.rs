//! Precompute numeric import-group order for fixed-width section names.
use bald_coff::CoffObject;
use bald_pe_section_plan::Contribution;

pub(super) fn sort(
    contributions: &mut Vec<Contribution>,
    objects: &[CoffObject<'_>],
    groups: &[Option<Vec<u8>>],
    roles: &[u8],
) -> bool {
    if contributions.len() < 64
        || !contributions.iter().all(|&(input, _, _)| {
            objects[input.object().index()]
                .section_name_at(input.section().index())
                .len()
                <= 8
        })
    {
        return false;
    }
    // None sorts before every named group. Deduplication preserves bytewise
    // group order without comparing each DLL name again on every sort edge.
    let mut names: Vec<_> = groups.iter().filter_map(Option::as_deref).collect();
    names.sort_unstable();
    names.dedup();
    let order: Vec<_> = groups
        .iter()
        .zip(roles)
        .map(|(group, role)| {
            let rank = group.as_deref().map_or(0, |name| {
                1 + names.binary_search(&name).expect("every group was indexed")
            });
            rank * 3 + usize::from(*role)
        })
        .collect();
    let group = |&(_, _, key): &Contribution, object: usize| {
        if matches!(
            key,
            super::IDATA_2_KEY | super::IDATA_4_KEY | super::IDATA_5_KEY
        ) {
            order[object]
        } else {
            0
        }
    };
    let group_key = |value: &Contribution| group(value, value.0.object().index());
    let first = group_key(&contributions[0]);
    let difference = contributions[1..]
        .iter()
        .fold(0, |diff, value| diff | (group_key(value) ^ first));
    let mut scratch = vec![contributions[0]; contributions.len()];
    for shift in (0..usize::BITS).step_by(8) {
        if (difference >> shift) as u8 != 0 {
            super::radix_pass(contributions, &mut scratch, |value| {
                (group_key(value) >> shift) as u8
            });
            std::mem::swap(contributions, &mut scratch);
        }
    }
    super::stable_radix_sort_reusing(contributions, &mut scratch);
    true
}

#[cfg(test)]
mod tests {
    use super::sort;
    use bald_coff::CoffObject;
    use bald_pe_write_types::{InputSectionRef, OutputSectionId};
    fn object_bytes(names: &[&[u8]]) -> Vec<u8> {
        let table = 20 + 40 * names.len();
        let mut data = vec![0; table];
        data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[2..4].copy_from_slice(&(names.len() as u16).to_le_bytes());
        data[8..12].copy_from_slice(&(table as u32).to_le_bytes());
        let mut strings = vec![0; 4];
        for (index, name) in names.iter().enumerate() {
            let at = 20 + index * 40;
            if name.len() <= 8 {
                data[at..at + name.len()].copy_from_slice(name);
            } else {
                let spelling = format!("/{}", strings.len());
                data[at..at + spelling.len()].copy_from_slice(spelling.as_bytes());
                strings.extend_from_slice(name);
                strings.push(0);
            }
        }
        let size = strings.len() as u32;
        strings[..4].copy_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&strings);
        data
    }
    #[test]
    fn cached_order_matches_full_names_groups_roles_and_stable_ties() {
        let data = object_bytes(&[b".idata$4", b".idata$5", b".text", b".rdata"]);
        let objects: Vec<_> = (0..300)
            .map(|i| CoffObject::parse(i.to_string(), &data).unwrap())
            .collect();
        let groups: Vec<_> = (0..300)
            .map(|i| (i % 17 != 0).then(|| format!("{:03}.dll", i / 2).into_bytes()))
            .collect();
        let roles: Vec<_> = (0..300).map(|i| (i % 3) as u8).collect();
        let mut actual: Vec<_> = (0..1200)
            .map(|i| {
                let object = i % 300;
                let section = (i / 300) % 4;
                let name = objects[object].section_name_at(section);
                (
                    InputSectionRef::from_indices_unchecked(object, section),
                    OutputSectionId::from_u32((i % 3) as u32),
                    if i % 11 == 0 {
                        1
                    } else {
                        crate::name_key(name)
                    },
                )
            })
            .collect();
        let mut expected = actual.clone();
        expected.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| {
                    crate::key_order(a.2, b.2, || {
                        (
                            objects[a.0.object().index()].section_name_at(a.0.section().index()),
                            objects[b.0.object().index()].section_name_at(b.0.section().index()),
                        )
                    })
                })
                .then_with(|| {
                    if matches!(
                        a.2,
                        crate::IDATA_2_KEY | crate::IDATA_4_KEY | crate::IDATA_5_KEY
                    ) {
                        groups[a.0.object().index()]
                            .cmp(&groups[b.0.object().index()])
                            .then_with(|| {
                                roles[a.0.object().index()].cmp(&roles[b.0.object().index()])
                            })
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
        });
        assert!(sort(&mut actual, &objects, &groups, &roles));
        assert_eq!(actual, expected);
        let long = object_bytes(&[b".idata$4-long"]);
        let objects = [CoffObject::parse("long", &long).unwrap()];
        let mut contributions = vec![
            (
                InputSectionRef::from_indices_unchecked(0, 0),
                OutputSectionId::from_u32(0),
                crate::IDATA_4_KEY
            );
            64
        ];
        let unchanged = contributions.clone();
        assert!(!sort(&mut contributions, &objects, &[None], &[1]));
        assert_eq!(contributions, unchanged);
    }
}
