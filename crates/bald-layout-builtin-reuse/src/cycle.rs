//! A RELRO base that an INSERT reflow keeps moving back and forth.
//!
//! GNU ld sizes the RELRO region once (`lang_size_relro_segment`): it packs
//! the region back from its page end with a first pass's sizes, evaluates
//! the script again from that base, and keeps the result even where the
//! region now ends short of the page. A fixed-point reflow instead
//! alternates when what a section holds depends on where it starts (an
//! empty section's `. = ALIGN(64)`): packed with the larger size, the base
//! is low enough for the smaller one, and packed with the smaller, high
//! enough for the larger. Pinning the base to the lower of the two ends the
//! cycle where GNU's single adjustment does, with everything still below
//! the page end.

/// The geometry of the last two passes and the RELRO start of the last.
pub struct RelroCycle<G> {
    older: Option<G>,
    previous: Option<(G, Option<u64>)>,
    pin: Option<u64>,
}

impl<G> Default for RelroCycle<G> {
    fn default() -> Self {
        Self { older: None, previous: None, pin: None }
    }
}

impl<G: PartialEq> RelroCycle<G> {
    /// The base the RELRO region starts at or below, once it alternated.
    pub fn pin(&self) -> Option<u64> {
        self.pin
    }

    /// Note a pass's geometry and RELRO start.
    pub fn observe(&mut self, geometry: G, relro: Option<u64>) {
        if self.pin.is_none()
            && self.older.as_ref() == Some(&geometry)
            && let (Some(now), Some((_, Some(before)))) = (relro, &self.previous)
            && now != *before
        {
            self.pin = Some(now.min(*before));
        }
        self.older = self.previous.take().map(|(geometry, _)| geometry);
        self.previous = Some((geometry, relro));
    }
}

#[cfg(test)]
mod tests {
    use super::RelroCycle;

    #[test]
    fn only_an_alternating_base_is_pinned_and_to_the_lower_start() {
        let mut cycle = RelroCycle::default();
        for (geometry, relro) in [(1, Some(0x1d90)), (2, Some(0x1d70)), (3, Some(0x1d90)), (3, Some(0x1d90))] {
            cycle.observe(geometry, relro);
            assert_eq!(cycle.pin(), None, "settling or changing passes do not pin");
        }
        for (geometry, relro) in [(1, Some(0x1d90)), (2, Some(0x1d70)), (1, Some(0x1d90))] {
            cycle.observe(geometry, relro);
        }
        assert_eq!(cycle.pin(), Some(0x1d70));
        cycle.observe(2, Some(0x1d60));
        assert_eq!(cycle.pin(), Some(0x1d70), "the first pin holds");
        let mut unrelated = RelroCycle::default();
        for (geometry, relro) in [(1, None), (2, Some(0x1000)), (1, None)] {
            unrelated.observe(geometry, relro);
        }
        assert_eq!(unrelated.pin(), None, "no RELRO start to compare");
    }
}
