use bald_rustc_unit_name::{match_units, unit_name};
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
};

/// Independent component-based spelling model, without borrowed key encoding.
fn normalized(file: &str) -> String {
    let mut parts: Vec<_> = file.split('.').collect();
    let count = parts.len();
    if count >= 5
        && parts[count - 2..] == ["rcgu", "o"]
        && parts[count - 3].len() == 7
        && parts[count - 3]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        parts.remove(count - 3);
        parts.join(".")
    } else {
        file.into()
    }
}

fn pool() -> Vec<String> {
    let prefixes = [
        "",
        ".",
        "..",
        "a",
        "a.",
        "a.b",
        "a.b.",
        "a.b.abcdefg",
        "x.rcgu.o",
        "编译.λ",
        "\0.\t",
        "path/name.a",
        "path\\name.a",
    ];
    let sessions = [
        "", "a", "abcdef", "abcdefg", "ab0cd12", "1234567", "12345678", "UPPERCA", "abc_def",
        "λabcde", "ÿabcdé", "abc\n123", "0000000",
    ];
    let suffixes = ["", ".o", ".rcgu.o", ".rcgu.o.more", ".rcgu.o.rcgu.o"];
    let mut names = Vec::new();
    for prefix in prefixes {
        for suffix in suffixes {
            names.push(format!("{prefix}{suffix}"));
            for session in sessions {
                names.push(format!("{prefix}.{session}{suffix}"));
            }
        }
    }
    names.extend(names.clone().iter().map(|s| normalized(s)));
    names
}

#[test]
fn public_normalization_matches_the_component_model_and_keeps_borrowing() {
    for file in pool() {
        let expected = normalized(&file);
        let actual = unit_name(&file);
        assert_eq!(actual, expected, "{file:?}");
        assert_eq!(
            matches!(actual, Cow::Borrowed(_)),
            file == expected,
            "{file:?}"
        );
    }
}

fn expected(recorded: &[String], current: &[String]) -> Vec<Option<usize>> {
    let mut queues: HashMap<String, VecDeque<usize>> = HashMap::new();
    for (index, file) in recorded.iter().enumerate() {
        queues.entry(normalized(file)).or_default().push_back(index);
    }
    current
        .iter()
        .map(|file| queues.get_mut(&normalized(file))?.pop_front())
        .collect()
}

#[test]
fn borrowed_keys_keep_suffixes_and_exactly_one_normalization_step() {
    let recorded = [
        "",
        ".rcgu.o",
        "a.b",
        "a.b.rcgu.o",
        "a.b.abcdefg.hijklmn.rcgu.o",
        "a.b.abcdefg.rcgu.o",
        "a.b.0123456.rcgu.o",
        "a.b.UPPERCA.rcgu.o",
    ];
    let current = [
        "a.b",
        "a.b.rcgu.o",
        "a.b.new0001.rcgu.o",
        "a.b.abcdefg.new0001.rcgu.o",
        ".rcgu.o",
        "",
        "a.b.UPPERCA.rcgu.o",
        "a.b.abcdefg.rcgu.o",
    ];
    assert_eq!(
        match_units(recorded, current),
        [
            Some(2),
            Some(3),
            Some(5),
            Some(4),
            Some(1),
            Some(0),
            Some(7),
            Some(6)
        ]
    );
}

#[test]
fn mixed_spelling_forms_and_collapsed_keys_match_owned_fifo_queues() {
    let recorded = pool();
    let mut current = recorded.clone();
    let mut seed = 0x1273ab91u64;
    for round in 0..12 {
        for i in 0..current.len() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let other = (seed >> 32) as usize % current.len();
            current.swap(i, other);
        }
        current.push(format!("missing-{round}"));
        let expected = expected(&recorded, &current);
        assert_eq!(
            match_units(
                recorded.iter().map(String::as_str),
                current.iter().map(String::as_str)
            ),
            expected,
            "exact round {round}"
        );
        assert_eq!(
            match_units(
                recorded.iter().filter(|_| true).map(String::as_str),
                current.iter().filter(|_| true).map(String::as_str)
            ),
            expected,
            "unknown round {round}"
        );
    }
}
