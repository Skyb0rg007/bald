//! Materialize only proved COMMON storage, then expose selected native values.
use crate::{Prepared, prepare};
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRead;
use bald_pe_incr_common::{Change, Span};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::{Resolved, output_named};
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::Headers;
use bald_relink_reason::Decline;
use std::borrow::Cow;

pub(crate) struct Request {
    pub key: u128,
    pub name: Vec<u8>,
    pub size: u64,
    pub alignment: u64,
    pub before: Option<Span>,
}
pub struct Plan {
    pub headers: Option<Headers>,
    pub invariants: Vec<u64>,
    pub bindings: Prepared,
}
#[inline(always)]
pub fn build(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    cache: CacheRead<'_>,
    image: &mut Image<'_>,
    headers: &Headers,
) -> Result<Plan, Decline> {
    if state.pseudo.is_none() {
        return Ok(Plan {
            headers: None,
            invariants: Vec::new(),
            bindings: Prepared::default(),
        });
    }
    build_present(state, objects, cache, image, headers)
}
#[inline(never)]
fn build_present(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    cache: CacheRead<'_>,
    image: &mut Image<'_>,
    headers: &Headers,
) -> Result<Plan, Decline> {
    let invariants = if state
        .pseudo
        .as_deref()
        .and_then(bald_pe_incr_pseudo_state::View::parse)
        .is_some_and(|view| view.aliases().rows().len() != 0)
    {
        objects
            .iter()
            .map(|(_, object)| bald_pe_incr_refs::policy::invariants_digest(object))
            .collect()
    } else {
        Vec::new()
    };
    let mut bindings = prepare(state, objects, &invariants, cache)?;
    let headers = bindings.materialize(state, image, headers)?;
    bindings.values.sort_unstable_by_key(|row| row.0);
    bindings.replay = bindings
        .values
        .iter()
        .filter_map(|&(key, value)| (state.resolve_key(key) != Some(value)).then_some(key))
        .collect();
    Ok(Plan {
        headers,
        invariants,
        bindings,
    })
}
impl Prepared {
    /// A coalescing change may leave the selected address and class intact.
    pub fn value_is_unchanged(&self, key: u128) -> bool {
        self.values.binary_search_by_key(&key, |row| row.0).is_ok()
            && self.replay.binary_search(&key).is_err()
    }
    fn materialize(
        &mut self,
        state: &mut State<'_>,
        image: &mut Image<'_>,
        headers: &Headers,
    ) -> Result<Option<Headers>, Decline> {
        if self.common.is_empty() {
            return Ok(None);
        }
        let exists = output_named(&state.outputs, &state.merges, b".bss")
            .is_some_and(|out| state.outputs[out as usize].rva != 0);
        let changed = if exists {
            None
        } else {
            if state.merges.iter().any(|(name, _)| name == b".bss") {
                return Err("a merged COMMON output has no materialized storage".into());
            }
            let size = self.common.iter().map(|r| r.size).max().unwrap();
            let alignment = self.common.iter().map(|r| r.alignment).max().unwrap();
            bald_pe_incr_sections::common(
                state,
                image,
                headers,
                u32::try_from(size).map_err(|_| "COMMON size exceeds PE limits")?,
                alignment,
            )?
        };
        let headers = changed.as_ref().unwrap_or(headers);
        let out =
            output_named(&state.outputs, &state.merges, b".bss").ok_or("a COMMON has no output")?;
        let session = self
            .pending
            .as_ref()
            .ok_or("COMMON selection lacks publication facts")?
            .session();
        for request in std::mem::take(&mut self.common) {
            let prior = bald_pe_incr_common::load(&session, state.generation, request.key);
            let allocation = bald_pe_incr_common::allocate(
                out,
                &mut state.outputs[out as usize],
                prior,
                request.size,
                request.alignment,
            )?;
            bald_pe_incr_common::storage::clear(
                &state.outputs[out as usize],
                headers,
                image,
                allocation,
                request.before,
            )?;
            // A COMMON is direct data storage even when merged into code.
            // Its owned address cannot be replaced by an entry thunk: displaced
            // data consumers were proved and are replayed at this actual RVA.
            if state.outputs[out as usize].chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0
                && let Err(at) = state.code.entry.binary_search(&allocation.rva)
            {
                state.code.entry.insert(at, allocation.rva);
            }
            let after = Span {
                rva: allocation.rva,
                output: out,
                size: request.size,
            };
            self.pending.as_mut().unwrap().push((
                bald_pe_incr_common::key(state.generation, request.key),
                bald_pe_incr_common::codec::encode(allocation.arena)
                    .ok_or("invalid COMMON arena")?,
            ));
            self.values.push((
                request.key,
                Resolved::Defined {
                    rva: allocation.rva,
                    out,
                },
            ));
            self.publics.push((request.name, allocation.rva, out));
            self.common_changes.push(Change {
                before: request.before,
                after: Some(after),
            });
        }
        Ok(changed)
    }
    /// Borrow the ordinary list; allocation is limited to changed COMMONs.
    #[inline(always)]
    pub fn debug_bindings<'a>(
        &self,
        imports: &'a [(Vec<u8>, u64, u32)],
    ) -> Cow<'a, [(Vec<u8>, u64, u32)]> {
        if self.publics.is_empty() {
            return Cow::Borrowed(imports);
        }
        Cow::Owned(self.debug_bindings_present(imports))
    }
    #[inline(never)]
    fn debug_bindings_present(&self, imports: &[(Vec<u8>, u64, u32)]) -> Vec<(Vec<u8>, u64, u32)> {
        let mut values = imports.to_vec();
        values.extend(self.publics.iter().cloned());
        values
    }
}
