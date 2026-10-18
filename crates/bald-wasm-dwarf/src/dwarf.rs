//! Code growth is safe for unrelated compilation units: their relocated bases
//! move, but their internal instruction distances do not. Until we rewrite
//! DWARF ranges and line programs, protect both debug-owning inputs and inputs
//! referenced by their function-offset relocations (including external symbols).
//! Prefer width-preserving segment assignments so these inputs need not grow.
use bald_wasm_binary::binary::Reader;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use hashbrown::HashMap;

#[derive(Default)]
pub struct SegmentLimits {
    data: HashMap<(usize, usize), u32>,
    elements: HashMap<(usize, usize), u32>,
}

impl SegmentLimits {
    pub fn new(
        objects: &[Object],
        functions: &[(usize, usize)],
        protected: &[bool],
    ) -> anyhow::Result<Self> {
        let mut limits = Self::default();
        for &(oi, ci) in functions {
            if !protected[oi] {
                continue;
            }
            for (refs, bounds) in [
                (objects[oi].code_data_refs.get(ci), &mut limits.data),
                (objects[oi].code_element_refs.get(ci), &mut limits.elements),
            ] {
                for &(offset, index) in refs.into_iter().flatten() {
                    let mut reader = Reader::new(&objects[oi].code[ci].bytes[offset..]);
                    reader.u32()?;
                    let max = ((1u64 << (7 * reader.pos)) - 1).min(u64::from(u32::MAX)) as u32;
                    bounds
                        .entry((oi, index))
                        .and_modify(|old| *old = (*old).min(max))
                        .or_insert(max);
                }
            }
        }
        Ok(limits)
    }

    /// Assign passive element IDs in the same width-preserving order for
    /// both relocatable and final output.
    pub fn assign_elements<T>(
        &self,
        elements: &mut [(usize, usize, T)],
    ) -> HashMap<(usize, usize), u32> {
        order_segments(elements, |&(oi, ei, _)| self.element(&(oi, ei)));
        elements
            .iter()
            .enumerate()
            .map(|(index, &(oi, ei, _))| ((oi, ei), index as u32))
            .collect()
    }

    pub fn data(&self, key: &(usize, usize)) -> u32 {
        self.data.get(key).copied().unwrap_or(u32::MAX)
    }

    pub fn element(&self, key: &(usize, usize)) -> u32 {
        self.elements.get(key).copied().unwrap_or(u32::MAX)
    }
}

/// Earliest-deadline ordering finds a width-preserving assignment whenever one
/// exists. Preserve input order when it already fits, and break ties stably.
/// If the limits are infeasible, the code-growth guard still rejects the link.
pub fn order_segments<T>(items: &mut [T], limit: impl Fn(&T) -> u32) {
    if items
        .iter()
        .enumerate()
        .any(|(i, item)| i as u64 > u64::from(limit(item)))
    {
        items.sort_by_key(limit);
    }
}

pub fn protected_objects(
    opts: &Options,
    objects: &[Object],
    active: impl IntoIterator<Item = usize>,
    resolve: impl Fn((usize, usize)) -> (usize, usize),
) -> Vec<bool> {
    let mut protected = vec![false; objects.len()];
    for oi in active {
        for custom in &objects[oi].custom {
            if custom.chunk.discarded
                || !custom.name.starts_with(".debug_")
                || !opts.keep_custom(&custom.name)
            {
                continue;
            }
            protected[oi] = true;
            for reloc in objects[oi].relocs(&custom.chunk) {
                if matches!(reloc.kind, 8 | 22) {
                    protected[resolve((oi, reloc.index())).0] = true;
                }
            }
        }
    }
    protected
}

#[cfg(test)]
mod tests {
    use super::order_segments;

    #[test]
    fn segment_order_preserves_feasible_input_order() {
        let mut items = [(0, 2), (1, 1), (2, u32::MAX)];
        order_segments(&mut items, |item| item.1);
        assert_eq!(items.map(|item| item.0), [0, 1, 2]);
    }

    #[test]
    fn segment_order_handles_mixed_limits_and_stable_ties() {
        let mut items = [(0, u32::MAX), (1, 3), (2, 1), (3, 1), (4, 3)];
        order_segments(&mut items, |item| item.1);
        assert_eq!(items.map(|item| item.0), [2, 3, 1, 4, 0]);
        assert!(
            items
                .iter()
                .enumerate()
                .all(|(i, item)| i <= item.1 as usize)
        );
    }
}
