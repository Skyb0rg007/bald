mod reference;

use bald_elf_relr::encode_relr_words;

#[test]
fn exact_words_match_the_original_for_both_elf_classes_and_fallback() {
    let mut seed = 0x12345678u64;
    for word in [2, 4, 8] {
        for case in 0..240 {
            let mut input = Vec::new();
            let mut address = 0x10000;
            for _ in 0..case * 5 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                address += word
                    * match seed % 5 {
                        0 => 0,
                        1 => 1,
                        2 => word * 8 - 1,
                        3 => word * 8,
                        _ => (seed >> 32) % 1024,
                    };
                input.push(address);
            }
            // Include unsorted input, repeats, gaps and exact bitmap boundaries.
            for i in (1..input.len()).rev() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                input.swap(i, seed as usize % (i + 1));
            }
            let mut expected_input = input.clone();
            let expected = reference::encode_relr_words(&mut expected_input, word);
            assert_eq!(
                encode_relr_words(&mut input, word),
                expected,
                "word={word}, case={case}"
            );
            assert_eq!(input, expected_input);
        }
    }
}
