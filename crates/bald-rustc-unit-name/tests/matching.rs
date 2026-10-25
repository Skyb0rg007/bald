use bald_rustc_unit_name::{match_units, unit_name};

/// The first unused equal unit, found by scanning rather than keeping queues.
fn model(recorded: &[String], current: &[String]) -> Vec<Option<usize>> {
    let recorded: Vec<_> = recorded.iter().map(|s| unit_name(s)).collect();
    let mut used = vec![false; recorded.len()];
    current
        .iter()
        .map(|name| {
            let name = unit_name(name);
            let index = recorded
                .iter()
                .enumerate()
                .position(|(index, old)| !used[index] && *old == name)?;
            used[index] = true;
            Some(index)
        })
        .collect()
}

#[test]
fn duplicate_ranges_and_gaps_are_consumed_in_encounter_order() {
    let recorded = ["a", "a", "b", "a", "a", "c", "a", "b", "a"];
    let current = ["a", "a", "a", "a", "a", "a", "a", "b", "b", "b", "c", "c"];
    let expected = [
        Some(0),
        Some(1),
        Some(3),
        Some(4),
        Some(6),
        Some(8),
        None,
        Some(2),
        Some(7),
        None,
        Some(5),
        None,
    ];
    assert_eq!(match_units(recorded, current), expected);
    assert_eq!(
        match_units(recorded.into_iter().filter(|_| true), current),
        expected
    );
}

fn name(id: usize, current: bool) -> String {
    let session = if current { "new0001" } else { "old0001" };
    match id % 9 {
        0 => format!("plain-{id}.o"),
        1 => format!("crate-{id}.unit{id}.{session}.rcgu.o"),
        2 => format!("crate.a.0123456789abcdef-cgu.{id}.rcgu.o"),
        3 => String::new(),
        4 => format!("archive\0成员\t{id}.o"),
        5 => format!("编译/λ-{id}.unit{id}.{session}.rcgu.o"),
        6 => format!("crate-{id}.unit{id}.UPPERCA.rcgu.o"),
        7 => format!("crate-{id}.unit{id}.short.rcgu.o"),
        _ => format!("crate-{id}.unit{id}.rcgu.o"),
    }
}

fn random(seed: &mut u64) -> usize {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    (*seed >> 32) as usize
}

#[test]
fn exact_and_filtered_iterators_match_the_first_unused_unit_model() {
    let mut seed = 0x927c5914u64;
    for case in 0..240 {
        let recorded: Vec<_> = (0..random(&mut seed) % 192)
            .map(|_| name(random(&mut seed) % 64, false))
            .collect();
        let current: Vec<_> = (0..random(&mut seed) % 256)
            .map(|_| name(random(&mut seed) % 80, true))
            .collect();
        let expected = model(&recorded, &current);
        assert_eq!(
            match_units(
                recorded.iter().map(String::as_str),
                current.iter().map(String::as_str)
            ),
            expected,
            "exact case {case}"
        );
        assert_eq!(
            match_units(
                recorded.iter().filter(|_| true).map(String::as_str),
                current.iter().filter(|_| true).map(String::as_str)
            ),
            expected,
            "unknown case {case}"
        );
        let filtered: Vec<_> = recorded
            .iter()
            .enumerate()
            .filter(|(index, _)| index % 3 != 0)
            .map(|(_, name)| name.clone())
            .collect();
        assert_eq!(
            match_units(
                recorded
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| index % 3 != 0)
                    .map(|(_, name)| name.as_str()),
                current.iter().map(String::as_str)
            ),
            model(&filtered, &current),
            "sparse case {case}"
        );
    }
}

#[test]
fn exhausted_and_empty_recordings_still_consume_current_inputs() {
    let mut visited = 0;
    let output = match_units([], ["a", "b", "c"].into_iter().inspect(|_| visited += 1));
    assert_eq!(output, [None, None, None]);
    assert_eq!(visited, 3);
    let mut recorded_index = 0;
    let recorded = std::iter::from_fn(|| {
        let name = ["a", "b", "a"].get(recorded_index).copied();
        recorded_index += 1;
        name
    });
    assert_eq!(
        match_units(recorded, ["a", "a", "a", "b", "b"]),
        [Some(0), Some(2), None, Some(1), None]
    );
    assert_eq!(recorded_index, 4);
}
