use super::*;

fn spans(copies: &[GapCopy]) -> Vec<(usize, usize, usize)> {
    let span = |c: &GapCopy| (c.input_start, c.input_end, c.output_start);
    copies.iter().map(span).collect()
}

#[test]
fn gaps_move_past_deletions_inside_windows() {
    let windows = [
        PatchWindow { start: 4, end: 12 },
        PatchWindow { start: 20, end: 40 },
    ];
    // A relaxed call's jalr, then ALIGN padding cut to 6 bytes.
    let copies = gap_copies(&windows, &[(8, 4), (26, 14)], 48).unwrap();
    assert_eq!(spans(&copies), [(0, 4, 0), (12, 20, 8), (40, 48, 22)]);
    assert_eq!(
        spans(&gap_copies(&windows[..1], &[], 12).unwrap()),
        [(0, 4, 0)]
    );
}

#[test]
fn deletions_outside_a_window_refuse_the_patch() {
    let windows = [PatchWindow { start: 4, end: 12 }];
    assert!(gap_copies(&windows, &[(14, 2)], 32).is_none());
    assert!(gap_copies(&windows, &[(10, 4)], 32).is_none());
}
