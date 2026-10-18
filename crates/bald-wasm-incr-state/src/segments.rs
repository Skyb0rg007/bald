//! Saved runtime segment bindings; coordinates are always input-relative.
use anyhow::{Context as _, Result, ensure};
use bald_wasm_compress::compress::Location;
use bald_wasm_object::object::Object;
use std::borrow::Cow;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Plan(pub Vec<(bool, u32, u32)>);
impl Plan {
    pub fn record(
        object: &Object<'_>,
        live: impl Fn(usize) -> bool,
        mut index: impl FnMut(bool, usize) -> Option<u32>,
    ) -> Option<Self> {
        let mut keys: Vec<_> = [
            (false, &object.code_data_refs),
            (true, &object.code_element_refs),
        ]
        .into_iter()
        .flat_map(|(element, bodies)| {
            bodies
                .iter()
                .enumerate()
                .filter(|(ci, refs)| !refs.is_empty() && live(*ci))
                .flat_map(move |(_, refs)| refs.iter().map(move |&(_, i)| (element, i)))
        })
        .collect();
        keys.sort_unstable();
        keys.dedup();
        keys.into_iter()
            .map(|(element, i)| Some((element, i.try_into().ok()?, index(element, i)?)))
            .collect::<Option<Vec<_>>>()
            .map(Self)
    }
    pub fn rewrite<'b>(
        &self,
        object: &Object<'_>,
        ci: usize,
        bytes: &'b [u8],
    ) -> Result<(Cow<'b, [u8]>, Location)> {
        if object.code_data_refs.get(ci).is_none_or(Vec::is_empty)
            && object.code_element_refs.get(ci).is_none_or(Vec::is_empty)
        {
            return Ok((Cow::Borrowed(bytes), Location::default()));
        }
        let mut missing = false;
        let mut index = |element, i| {
            self.0
                .binary_search_by_key(&(element, i as u32), |&(e, i, _)| (e, i))
                .map(|at| self.0[at].2)
                .unwrap_or_else(|_| {
                    missing = true;
                    0
                })
        };
        // Prevalidate before using two resolver closures; no new binding can
        // be guessed from a formerly unrelated output operand.
        for (element, refs) in [
            (false, object.code_data_refs.get(ci)),
            (true, object.code_element_refs.get(ci)),
        ] {
            for &(_, i) in refs.into_iter().flatten() {
                index(element, i);
            }
        }
        ensure!(!missing, "a runtime segment binding changed");
        let lookup = |element, i: usize| {
            self.0
                .binary_search_by_key(&(element, i as u32), |&(e, i, _)| (e, i))
                .map(|at| self.0[at].2)
                .expect("segment binding checked")
        };
        bald_wasm_segments::segments::rewrite_code(
            object,
            ci,
            bytes,
            |i| lookup(false, i),
            |i| lookup(true, i),
            false,
        )
        .context("rewriting saved segment indices")
    }
}

/// File-backed segment placement, for active data and passive templates.
pub fn data_position(
    address: Option<u64>,
    segments: &[bald_wasm_segments::segments::Output<'_>],
) -> Option<(u32, u64)> {
    let address = address?;
    let at = segments
        .partition_point(|s| s.runtime.address <= address)
        .checked_sub(1)?;
    let segment = &segments[at];
    let relative = address - segment.runtime.address;
    (relative < segment.bytes.len() as u64).then_some((segment.runtime.index?, relative))
}
