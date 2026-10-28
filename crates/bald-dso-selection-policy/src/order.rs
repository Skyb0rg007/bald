//! Exact native input arrival order, materialized once for dynamic selection.
#[derive(Clone, Copy)]
pub struct InputOrder<'a> {
    pub positional: bool,
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
    /// Native command-line index to actual read/extraction ordinal. Physical
    /// indices remain untouched for reports, module IDs and archive metadata.
    pub arrivals: Option<&'a [u32]>,
}
impl InputOrder<'_> {
    pub fn materialize(self) -> Option<(Vec<usize>, Vec<usize>)> {
        let arrivals = self.arrivals.filter(|_| self.positional)?;
        let positions = |indices: &[usize]| {
            indices
                .iter()
                .map(|&index| {
                    arrivals
                        .get(index)
                        .copied()
                        .filter(|&at| at != 0)
                        .map_or(usize::MAX, |at| at as usize)
                })
                .collect()
        };
        Some((
            positions(self.file_positions),
            positions(self.dso_positions),
        ))
    }
    pub fn materialized<'a>(
        &'a self,
        positions: &'a Option<(Vec<usize>, Vec<usize>)>,
    ) -> InputOrder<'a> {
        InputOrder {
            positional: self.positional,
            file_positions: positions.as_ref().map_or(self.file_positions, |p| &p.0),
            dso_positions: positions.as_ref().map_or(self.dso_positions, |p| &p.1),
            arrivals: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::InputOrder;

    #[test]
    fn materializes_both_domains_without_changing_physical_indices() {
        let files = [0, 2, 5];
        let dsos = [1, 3];
        let order = InputOrder {
            positional: true,
            file_positions: &files,
            dso_positions: &dsos,
            arrivals: Some(&[1, 2, 5, 3, 0, 4]),
        };
        let owned = order.materialize();
        let actual = order.materialized(&owned);
        assert_eq!(actual.file_positions, [1, 5, 4]);
        assert_eq!(actual.dso_positions, [2, 3]);
        assert_eq!(files, [0, 2, 5]);
        assert_eq!(dsos, [1, 3]);
        assert!(actual.arrivals.is_none());
    }

    #[test]
    fn ordinary_and_nonpositional_orders_do_not_allocate() {
        for (positional, arrivals) in [(true, None), (false, Some(&[2, 1][..]))] {
            let order = InputOrder {
                positional,
                file_positions: &[0],
                dso_positions: &[1],
                arrivals,
            };
            let owned = order.materialize();
            assert!(owned.is_none());
            let actual = order.materialized(&owned);
            assert_eq!(actual.file_positions, [0]);
            assert_eq!(actual.dso_positions, [1]);
        }
    }
}
