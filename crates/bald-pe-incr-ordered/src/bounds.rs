//! Exact owned group bounds, including unchanged unrelated contributions.
use bald_pe_incr_model::FIXED_RUN;
use bald_pe_incr_ordered_state::Row;
use bald_pe_incr_state::state::State;

pub fn limit(state: &State, output: u32, rows: &[&Row]) -> (u64, bool) {
    // The native TLS namespace admits only `.tls`/`.tls$` contributors.
    // Stable merge policy proves this without visiting unrelated objects.
    if state.outputs[output as usize].name == b".tls"
        && !state
            .merges
            .iter()
            .any(|(source, target)| *target == output && source != b".tls")
    {
        return (u64::MAX, true);
    }
    let start = rows.iter().map(|r| r.offset).min().unwrap_or(0);
    let end = rows.iter().map(|r| r.offset + r.len).max().unwrap_or(start);
    let keys: std::collections::BTreeSet<_> =
        rows.iter().map(|r| (r.owner, r.key.as_slice())).collect();
    let mut limit = u64::MAX;
    let mut pure = true;
    let mut other = |at: u64, len: u64| {
        pure = false;
        if at >= start {
            limit = limit.min(at);
        } else if at.saturating_add(len) > start {
            limit = limit.min(start);
        }
    };
    for (oi, object) in state.objects.iter().enumerate() {
        if let Some(detail) = &object.detail {
            for slot in detail.sections.iter().filter(|s| s.out == output) {
                if keys.contains(&(oi as u32, slot.key.as_slice())) {
                    continue;
                }
                if slot.key.starts_with(b"\0cold\0")
                    && slot.off >= start
                    && slot.off.saturating_add(slot.capacity) <= end
                {
                    continue;
                }
                other(slot.off, slot.capacity);
            }
        } else {
            for &(out, at, len) in &object.ranges {
                if out & !FIXED_RUN == output {
                    other(at, len);
                }
            }
        }
    }
    (limit, pure)
}
