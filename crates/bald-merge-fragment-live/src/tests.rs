use super::FragLive;
use std::sync::atomic::Ordering;

fn check(counts: &[(usize, bool)]) {
    let live = FragLive::new(counts.iter().copied());
    let total: usize = counts.iter().map(|&(count, _)| count).sum();
    assert_eq!(live.words.len(), total.div_ceil(64));
    assert_eq!(live.words.capacity(), live.words.len());
    let check_padding = || {
        if !total.is_multiple_of(64) {
            assert_eq!(
                live.words.last().unwrap().load(Ordering::Relaxed) >> (total % 64),
                0
            );
        }
    };
    check_padding();
    for (si, &(count, all)) in counts.iter().enumerate() {
        for fi in 0..count {
            assert_eq!(live.get(si, fi), all, "section={si}, fragment={fi}");
        }
    }
    // Marking a formerly dead occurrence must preserve all its neighbors.
    for (si, &(count, _)) in counts.iter().enumerate() {
        for fi in (0..count).step_by(3) {
            live.mark(si, fi);
        }
    }
    for (si, &(count, all)) in counts.iter().enumerate() {
        for fi in 0..count {
            assert_eq!(live.get(si, fi), all || fi % 3 == 0);
        }
    }
    check_padding();
}

#[test]
fn initialization_and_marks_preserve_partial_word_neighbors() {
    check(&[]);
    for first in 0..=65 {
        for middle in 0..=129 {
            for flags in 0..8 {
                check(&[
                    (first, flags & 1 != 0),
                    (middle, flags & 2 != 0),
                    (129 - middle, flags & 4 != 0),
                ]);
            }
        }
    }
}

#[test]
fn large_and_irregular_sections_match_individual_bits() {
    let mut state = 0x123456789abcdef0u64;
    let counts: Vec<_> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state as usize % 4096, state & (1 << 32) != 0)
        })
        .collect();
    check(&counts);
    check(&[(1, false), (1 << 20, true), (65, false), (0, true)]);
}

#[test]
fn concurrent_marks_share_words_without_lost_updates() {
    let counts = [(33, true), (1025, false), (0, true), (65537, false)];
    let live = FragLive::new(counts.into_iter());
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for worker in 0..8 {
            let live = &live;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                for (si, &(count, _)) in counts.iter().enumerate() {
                    for fi in (worker..count).step_by(8) {
                        live.mark(si, fi);
                        live.mark(si, fi);
                        if fi + 1 < count {
                            live.mark(si, fi + 1);
                        }
                    }
                }
            });
        }
    });
    for (si, &(count, _)) in counts.iter().enumerate() {
        for fi in 0..count {
            assert!(live.get(si, fi));
        }
    }
}
