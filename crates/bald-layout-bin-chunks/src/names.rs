//! Bounded file-local output-name indexing for the classification stream.
use bald_layout_bin_script::ContribRank;
use rustc_hash::FxHashMap;
/// Files almost always contribute to fewer than this many output names, where
/// pointer-first linear lookup is cheaper than allocating a table. Exotic
/// objects with thousands of orphan/custom sections must not turn the two
/// per-file classification passes into quadratic name walks, however.
const HASHED_NAME_LOOKUP_THRESHOLD: usize = 32;
pub const PACKED_PLACE_MAX: u8 = 250;
const PLACE_OVERFLOW: u8 = u8::MAX;
pub type NameKey<'link> = (&'link [u8], ContribRank);

#[derive(Default)]
pub struct NameLookup<'link> {
    hashed: Option<FxHashMap<NameKey<'link>, usize>>,
}

impl<'link> NameLookup<'link> {
    #[inline(always)]
    pub fn intern(
        &mut self,
        names: &mut Vec<NameKey<'link>>,
        name: &'link [u8],
        rank: ContribRank,
    ) -> usize {
        let key = (name, rank);
        if let Some(hashed) = &mut self.hashed {
            if let Some(&index) = hashed.get(&key) {
                return index;
            }
            let index = names.len();
            // Only the packed Place indices can be read by pack_file. Other
            // names are recomputed there, so do not retain unusable entries.
            if index > PACKED_PLACE_MAX as usize {
                return PLACE_OVERFLOW as usize;
            }
            names.push(key);
            hashed.insert(key, index);
            return index;
        }
        if let Some(index) = names.iter().position(|candidate| {
            (std::ptr::eq(candidate.0, name) || candidate.0 == name) && candidate.1 == rank
        }) {
            return index;
        }
        let index = names.len();
        names.push(key);
        if names.len() == HASHED_NAME_LOOKUP_THRESHOLD {
            self.hashed = Some(
                names
                    .iter()
                    .copied()
                    .enumerate()
                    .map(|(index, key)| (key, index))
                    .collect(),
            );
        }
        index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn distinct_names(count: usize) -> Vec<&'static [u8]> {
        (0..count)
            .map(|index| {
                let name: &'static mut [u8] =
                    Box::leak(format!(".custom.{index}").into_bytes().into_boxed_slice());
                &*name
            })
            .collect()
    }

    #[test]
    fn name_lookup_switches_to_hashing_without_changing_first_use_order() {
        let names = distinct_names(HASHED_NAME_LOOKUP_THRESHOLD + 4);
        let mut entries = Vec::new();
        let mut lookup = NameLookup::default();
        for (index, &name) in names.iter().enumerate() {
            assert_eq!(
                lookup.intern(&mut entries, name, ContribRank::ORPHAN),
                index
            );
        }
        assert!(lookup.hashed.is_some());
        let equal_but_distinct: &'static [u8] = Box::leak(names[7].to_vec().into_boxed_slice());
        assert_eq!(
            lookup.intern(&mut entries, equal_but_distinct, ContribRank::ORPHAN),
            7
        );
        assert_eq!(entries.len(), names.len());
    }

    #[test]
    fn overflow_names_do_not_displace_the_packed_cache() {
        let names = distinct_names(300);
        let mut entries = Vec::new();
        let mut lookup = NameLookup::default();
        for (index, &name) in names.iter().enumerate() {
            let expected = if index <= PACKED_PLACE_MAX as usize {
                index
            } else {
                PLACE_OVERFLOW as usize
            };
            assert_eq!(
                lookup.intern(&mut entries, name, ContribRank::ORPHAN),
                expected
            );
        }
        assert_eq!(entries.len(), PACKED_PLACE_MAX as usize + 1);
        for (index, &name) in names[..entries.len()].iter().enumerate().rev() {
            assert_eq!(
                lookup.intern(&mut entries, name, ContribRank::ORPHAN),
                index
            );
        }
        let rank = ContribRank::named(bald_script_sections::InputSpecId::from_u32(0)).unwrap();
        assert_eq!(
            lookup.intern(&mut entries, names[0], rank),
            PLACE_OVERFLOW as usize
        );
        assert_eq!(entries.len(), lookup.hashed.as_ref().unwrap().len());
    }
}
