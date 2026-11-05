use bald_dwarf_read::locations::preserve_live_rows;

fn integer(bytes: &mut Vec<u8>, value: u64, width: usize, big: bool) {
    let encoded = if big { value.to_be_bytes() } else { value.to_le_bytes() };
    bytes.extend_from_slice(if big { &encoded[8 - width..] } else { &encoded[..width] });
}

fn row(bytes: &mut Vec<u8>, word: usize, big: bool, low: u64, high: u64, expression: &[u8]) {
    integer(bytes, low, word, big);
    integer(bytes, high, word, big);
    integer(bytes, expression.len() as u64, 2, big);
    bytes.extend_from_slice(expression);
}

fn end(bytes: &mut Vec<u8>, word: usize) {
    bytes.resize(bytes.len() + 2 * word, 0);
}

#[test]
fn dead_prefix_preserves_the_following_live_expression_on_both_word_sizes_and_byte_orders() {
    for word in [4, 8] {
        for big in [false, true] {
            let mut source = Vec::new();
            row(&mut source, word, big, 0, 1, &[0x50]);
            let live = source.len();
            row(&mut source, word, big, 0, 1, &[0x51, 0x9f]);
            end(&mut source, word);
            let mut output = source.clone();
            output[..2 * word].fill(0);
            let offsets = [0, word as u64, live as u64, (live + word) as u64];
            let mut expected = Vec::new();
            row(&mut expected, word, big, 1, 1, &[0x50]);
            row(&mut expected, word, big, 0, 1, &[0x51, 0x9f]);
            end(&mut expected, word);
            assert_eq!(preserve_live_rows(&source, &mut output, word, big, offsets.into_iter()), Some(1));
            assert_eq!(output, expected);
        }
    }
}

#[test]
fn wholly_dead_list_keeps_gnu_termination_even_when_another_list_is_live() {
    let mut source = Vec::new();
    row(&mut source, 8, false, 0, 1, &[0x50]);
    end(&mut source, 8);
    let live = source.len();
    row(&mut source, 8, false, 0, 1, &[0x51]);
    end(&mut source, 8);
    let mut output = source.clone();
    output[..16].fill(0);
    let original = output.clone();
    assert_eq!(preserve_live_rows(&source, &mut output, 8, false, [0, 8, live as u64].into_iter()), Some(0));
    assert_eq!(output, original);
}

#[test]
fn dead_suffix_can_terminate_without_erasing_a_preceding_live_row() {
    let mut source = Vec::new();
    row(&mut source, 8, false, 0, 1, &[0x50]);
    let dead = source.len();
    row(&mut source, 8, false, 0, 1, &[0x51]);
    end(&mut source, 8);
    let mut output = source.clone();
    output[dead..dead + 16].fill(0);
    let original = output.clone();
    assert_eq!(preserve_live_rows(&source, &mut output, 8, false, [0, 8, dead as u64].into_iter()), Some(0));
    assert_eq!(output, original);
}

#[test]
fn base_selection_is_not_an_expression_or_a_live_row() {
    let mut source = Vec::new();
    row(&mut source, 8, false, 0, 1, &[0x50]);
    let base = source.len();
    integer(&mut source, u64::MAX, 8, false);
    integer(&mut source, 0x400000, 8, false);
    let live = source.len();
    row(&mut source, 8, false, 1, 2, &[0x51]);
    end(&mut source, 8);
    let mut output = source.clone();
    output[..16].fill(0);
    assert_eq!(
        preserve_live_rows(&source, &mut output, 8, false, [0, 8, (base + 8) as u64, live as u64].into_iter()),
        Some(1)
    );
    assert_eq!(&output[base..live], &source[base..live]);
    assert_eq!(&output[live..], &source[live..]);
}

#[test]
fn unsorted_relocations_work_and_malformed_suffix_cannot_partially_rewrite() {
    let mut source = Vec::new();
    row(&mut source, 8, false, 0, 1, &[0x50]);
    let live = source.len();
    row(&mut source, 8, false, 0, 1, &[0x51]);
    end(&mut source, 8);
    let offsets = [live as u64, 8, 0];
    let mut output = source.clone();
    output[..16].fill(0);
    assert_eq!(preserve_live_rows(&source, &mut output, 8, false, offsets.into_iter()), Some(1));
    source.push(7);
    output = source.clone();
    output[..16].fill(0);
    let original = output.clone();
    assert_eq!(preserve_live_rows(&source, &mut output, 8, false, offsets.into_iter()), None);
    assert_eq!(output, original);
}

#[test]
fn a_zero_relocated_base_does_not_make_dead_relative_rows_look_live() {
    let mut source = Vec::new();
    row(&mut source, 8, false, 0, 1, &[0x50]);
    let base = source.len();
    integer(&mut source, u64::MAX, 8, false);
    integer(&mut source, 0, 8, false);
    row(&mut source, 8, false, 1, 2, &[0x51]);
    end(&mut source, 8);
    let mut output = source.clone();
    output[..16].fill(0);
    let original = output.clone();
    assert_eq!(preserve_live_rows(&source, &mut output, 8, false, [0, 8, (base + 8) as u64].into_iter()), None);
    assert_eq!(output, original);
}

#[test]
fn unterminated_complete_rows_are_not_rewritten() {
    for live_after_dead in [false, true] {
        let mut source = Vec::new();
        row(&mut source, 8, false, 0, 1, &[0x50]);
        let mut offsets = vec![0, 8];
        if live_after_dead {
            let live = source.len() as u64;
            row(&mut source, 8, false, 0, 1, &[0x51]);
            offsets.extend([live, live + 8]);
        }
        let mut output = source.clone();
        output[..16].fill(0);
        let original = output.clone();
        assert_eq!(preserve_live_rows(&source, &mut output, 8, false, offsets.into_iter()), None);
        assert_eq!(output, original);
    }
}

#[test]
fn a_real_terminator_allows_short_zero_alignment_padding() {
    let mut source = Vec::new();
    row(&mut source, 8, false, 0, 1, &[0x50]);
    let live = source.len() as u64;
    row(&mut source, 8, false, 0, 1, &[0x51]);
    end(&mut source, 8);
    source.extend([0, 0, 0]);
    let mut output = source.clone();
    output[..16].fill(0);
    assert_eq!(preserve_live_rows(&source, &mut output, 8, false, [0, 8, live, live + 8].into_iter()), Some(1));
    assert_eq!(&output[output.len() - 19..], &[0; 19]);
}
