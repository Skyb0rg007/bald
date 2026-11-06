//! Bind generated stub geometry only when a PPC call can read it.
use bald_elf_ppc64::{
    R_PPC64_REL14, R_PPC64_REL14_BRNTAKEN, R_PPC64_REL14_BRTAKEN, R_PPC64_REL24, R_PPC64_REL24_NOTOC,
    R_PPC64_REL24_P9NOTOC,
};
use bald_relink_reuse::Key;

/// `pending` is false on other architectures and when no IFUNC code exists.
/// Both getters stay cold until this section actually calls through an IFUNC.
#[inline(always)]
pub(super) fn bind_ifunc_call(
    key: &mut Key,
    pending: &mut bool,
    kind: u32,
    reads_stubs: impl FnOnce() -> Option<bool>,
    generated: impl FnOnce() -> (u64, u64, u64),
) -> Option<()> {
    if *pending
        && matches!(
            kind,
            R_PPC64_REL14
                | R_PPC64_REL14_BRTAKEN
                | R_PPC64_REL14_BRNTAKEN
                | R_PPC64_REL24
                | R_PPC64_REL24_NOTOC
                | R_PPC64_REL24_P9NOTOC
        )
        && reads_stubs()?
    {
        let (code, count, slots) = generated();
        for word in [code, count, slots] {
            key.word(word);
        }
        *pending = false;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn proof(active: bool, kind: u32, ifunc: bool, geometry: (u64, u64, u64)) -> ([u8; 16], usize, usize) {
        let mut key = Key::default();
        key.bytes(b"unchanged ordinary state");
        let mut pending = active;
        let lookups = Cell::new(0);
        let reads = Cell::new(0);
        for _ in 0..2 {
            bind_ifunc_call(
                &mut key,
                &mut pending,
                kind,
                || {
                    lookups.set(lookups.get() + 1);
                    Some(ifunc)
                },
                || {
                    reads.set(reads.get() + 1);
                    geometry
                },
            )
            .unwrap();
        }
        (key.finish(), lookups.get(), reads.get())
    }

    #[test]
    fn observed_ifunc_call_invalidates_for_each_generated_coordinate() {
        for kind in [
            R_PPC64_REL14,
            R_PPC64_REL14_BRTAKEN,
            R_PPC64_REL14_BRNTAKEN,
            R_PPC64_REL24,
            R_PPC64_REL24_NOTOC,
            R_PPC64_REL24_P9NOTOC,
        ] {
            let original = proof(true, kind, true, (0x630, 1, 0x2000));
            assert_eq!((original.1, original.2), (1, 1), "bind only once per section");
            for changed in [(0x730, 1, 0x2000), (0x630, 2, 0x2000), (0x630, 1, 0x3000)] {
                assert_ne!(original.0, proof(true, kind, true, changed).0);
            }
            assert_eq!(original, proof(true, kind, true, (0x630, 1, 0x2000)));
        }
    }

    #[test]
    fn unobserved_stub_changes_preserve_keys_and_skip_geometry_reads() {
        let baseline = proof(false, R_PPC64_REL24, true, (0x630, 1, 0x2000));
        assert_eq!((baseline.1, baseline.2), (0, 0));
        for (active, kind, ifunc) in
            [(false, R_PPC64_REL24, true), (true, bald_elf_ppc64::R_PPC64_REL32, true), (true, R_PPC64_REL24, false)]
        {
            for geometry in [(0x630, 1, 0x2000), (0x730, 2, 0x3000)] {
                let actual = proof(active, kind, ifunc, geometry);
                assert_eq!(actual.0, baseline.0);
                assert_eq!(actual.2, 0);
                assert_eq!(actual.1, if active && kind == R_PPC64_REL24 { 2 } else { 0 });
            }
        }
    }
}
