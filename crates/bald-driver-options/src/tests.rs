use super::{Driver, GNU, Matched, lookup, matched};

fn rows(source: &str) -> Vec<(&str, u8)> {
    source
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (kind, name) = line.split_once(' ').unwrap();
            (name, kind.parse().unwrap())
        })
        .collect()
}

// The original prefix/arity matcher is intentionally independent of trie
// construction. Exercise the entire pinned vocabulary, not selected flags.
fn reference(rows: &[(&str, u8)], arg: &str, coff: bool) -> Option<Matched> {
    let exact = |token: &str| {
        rows.iter()
            .find(|(name, _)| if coff { name.eq_ignore_ascii_case(token) } else { *name == token })
            .map(|(_, kind)| *kind)
    };
    if exact(arg).is_some() {
        return Some(Matched { short_joined: false });
    }
    if let Some(at) = arg.find(if coff && !arg.starts_with("--") { ':' } else { '=' })
        && (exact(&arg[..=at]).is_some_and(|kind| matches!(kind, 2 | 3))
            || arg.starts_with("--") && exact(&arg[..at]).is_some_and(|kind| matches!(kind, 1 | 3)))
    {
        return Some(Matched { short_joined: false });
    }
    rows.iter()
        .filter(|(name, kind)| {
            matches!(kind, 2 | 3)
                && !name.ends_with(['=', ':'])
                && arg.get(..name.len()).is_some_and(
                    |head| {
                        if coff { name.eq_ignore_ascii_case(head) } else { *name == head }
                    },
                )
        })
        .max_by_key(|(name, _)| name.len())
        .map(|(name, _)| Matched { short_joined: name.len() == 2 && arg.len() > 2 })
}

#[test]
fn packed_tables_preserve_every_option_prefix_and_arity() {
    let tables = [
        (Driver::Elf, rows(include_str!("elf.txt"))),
        (Driver::Macho, rows(include_str!("macho.txt"))),
        (Driver::Coff, rows(include_str!("coff.txt"))),
        (Driver::Mingw, rows(include_str!("mingw.txt"))),
    ];
    for (driver, rows) in &tables {
        for &(name, _) in rows {
            let mut cases = vec![
                name.to_owned(),
                format!("{name}x"),
                format!("{name}=x"),
                format!("{name}:x"),
                format!("{name}é"),
                name.to_ascii_uppercase(),
                name.trim_end_matches(['=', ':']).to_owned(),
                format!("-{}", name.trim_start_matches('-')),
                format!("--{}", name.trim_start_matches('-')),
                name[..name.len().min(3)].to_owned(),
            ];
            if name.len() > 2 {
                let mut wrong = name.as_bytes().to_vec();
                wrong[2] = b'~';
                cases.push(String::from_utf8(wrong).unwrap());
            }
            for arg in cases {
                assert_eq!(matched(*driver, &arg), reference(rows, &arg, *driver == Driver::Coff), "{driver:?}: {arg}");
                let (mask, short) = lookup(GNU, &arg, false);
                for (bit, (_, rows)) in [1, 2, 4].into_iter().zip([&tables[0], &tables[1], &tables[3]]) {
                    let old = reference(rows, &arg, false);
                    assert_eq!(mask & bit != 0, old.is_some(), "union: {arg}");
                    assert_eq!(short & bit != 0, old.is_some_and(|m| m.short_joined), "joined union: {arg}");
                }
            }
        }
    }
}

#[test]
fn gnu_obsolete_architecture_short_option() {
    for driver in [Driver::Gnu, Driver::GnuPe, Driver::Native] {
        for arg in ["-A", "-Ai386:x86-64"] {
            assert!(super::validate(driver, arg).is_some());
        }
    }
    for arg in ["-A", "-Ai386:x86-64"] {
        assert!(super::validate(Driver::Elf, arg).is_none());
    }
}

#[test]
fn control_scans_skip_every_declared_operand() {
    assert_eq!(std::mem::size_of::<super::Node>(), 8, "the trie must retain its packed size");
    for (driver, source) in [
        (Driver::Elf, include_str!("elf.txt")),
        (Driver::Macho, include_str!("macho.txt")),
        (Driver::Coff, include_str!("coff.txt")),
        (Driver::Mingw, include_str!("mingw.txt")),
        (Driver::Native, include_str!("native.txt")),
        (Driver::Gnu, include_str!("native.txt")),
        (Driver::GnuPe, include_str!("native.txt")),
    ] {
        for (name, kind) in rows(source) {
            let count = match kind {
                1 | 3 => 1,
                6..=8 => usize::from(kind - 4),
                _ => 0,
            };
            let mut args = vec![name];
            args.extend(std::iter::repeat_n("--personality=invalid", count));
            args.push("--personality=gnu");
            let mut options = super::scan::Options::new(&args, driver);
            let (flag, values) = options.next().unwrap();
            assert_eq!(flag, name);
            assert_eq!(values.len(), count, "{driver:?} {name}");
            assert_eq!(options.next().unwrap().0, "--personality=gnu", "{driver:?} {name}");
        }
    }
}

#[test]
fn warning_controls_ignore_operands_and_literal_inputs() {
    use super::scan::warning_controls;
    for driver in [Driver::Native, Driver::Elf] {
        assert_eq!(warning_controls(&["-o", "--fatal-warnings"], driver, true), (None, false));
        assert_eq!(
            warning_controls(&["--fatal-warnings", "-o", "--no-fatal-warnings"], driver, true),
            (Some(true), false)
        );
        assert_eq!(warning_controls(&["--", "--fatal-warnings", "--no-warnings"], driver, true), (None, false));
        assert_eq!(warning_controls(&["-o", "--", "--fatal-warnings"], driver, true), (Some(true), false));
        assert_eq!(warning_controls(&["-o", "--no-warnings"], driver, true), (None, false));
        assert_eq!(warning_controls(&["--no-warnings"], driver, true), (None, true));
    }
    assert_eq!(warning_controls(&["--fatal-warnings", "--no-warnings"], Driver::Gnu, false), (None, false));
    assert_eq!(warning_controls(&["--no-warnings"], Driver::Coff, false), (None, false));
    assert_eq!(warning_controls(&["-fatal_warnings", "-w"], Driver::Macho, false), (Some(true), false));
    for wx in ["/WX", "/?wX", "-?WX"] {
        assert_eq!(warning_controls(&[wx], Driver::Coff, false), (Some(true), false));
        assert_eq!(warning_controls(&["/WX:no", "--lto-library", wx], Driver::Coff, false), (Some(false), false));
    }
}
