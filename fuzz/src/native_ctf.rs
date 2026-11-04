//! Bounded CTF decode, graph merge, and canonical serialization contracts.

use bald_ctf_link::{Input, merge};
use bald_ctf_read::read;
use bald_ctf_types::{Container, Limits, ReadContext};
use bald_ctf_validate::validate;
use bald_ctf_write::write;

pub(crate) const LIMITS: Limits = Limits {
    max_bytes: 1024 * 1024,
    max_types: 4096,
    max_references: 16 * 1024,
    max_strings: 256 * 1024,
    max_dictionaries: 64,
};

/// Return the number of completed round trips (one input and duplicate inputs).
/// Malformed input and resource-limit rejections are ordinary fuzz outcomes.
pub fn exercise(data: &[u8]) -> usize {
    exercise_with_context(data, ReadContext::default())
}

/// Exercise legacy unindexed symbol tables or externally stored string names.
/// The caller supplies bounded, borrowed ELF metadata separately from the wire.
pub fn exercise_with_context(data: &[u8], context: ReadContext<'_>) -> usize {
    let Ok(container) = read(data, context, LIMITS) else {
        return 0;
    };
    if validate(&container, LIMITS).is_err() {
        return 0;
    }
    let mut completed = 0;
    for duplicate in [false, true] {
        let mut inputs = vec![Input { name: b"fuzz-a".to_vec(), container: container.clone() }];
        if duplicate {
            inputs.push(Input { name: b"fuzz-b".to_vec(), container: container.clone() });
        }
        // Duplication and private parent closures can exceed the shared budget.
        if let Ok(merged) = merge(inputs, LIMITS) {
            assert!(validate(&merged, LIMITS).is_ok());
            completed += usize::from(round_trip(&merged));
        }
    }
    completed
}

pub(crate) fn round_trip(container: &Container) -> bool {
    let Ok(bytes) = write(container, LIMITS) else {
        // Encoded archive framing can exceed the semantic graph's byte budget.
        return false;
    };
    assert_eq!(bytes, write(container, LIMITS).expect("same graph must serialize twice"));
    // The reader counts enumerators as parser reference events; validation counts
    // only graph edges. Each output enumerator occupies at least eight bytes.
    // Both budgets remain small and the original wire-byte ceiling still applies.
    let reader_limits = Limits { max_references: LIMITS.max_references + LIMITS.max_bytes / 8, ..LIMITS };
    let reread = read(&bytes, ReadContext::default(), reader_limits)
        .expect("native writer output must decode without external metadata");
    validate(&reread, LIMITS).expect("native writer output must retain a valid graph");
    assert_eq!(bytes, write(&reread, LIMITS).expect("decoded canonical graph must serialize"));
    true
}
