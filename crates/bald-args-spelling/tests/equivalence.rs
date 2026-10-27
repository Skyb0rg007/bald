//! Differential language coverage against the frozen linear-table adapter.

mod frozen;

use bald_args_spelling::{
    JoinedValues, canonical_option, short_with_one_dash, splits_joined_value,
};
use std::collections::BTreeSet;

fn quoted_names(source: &str) -> impl Iterator<Item = &str> {
    source.split('"').skip(1).step_by(2).filter(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    })
}

#[test]
fn frozen_option_language_and_nearby_nonmembers_agree() {
    let mut names = BTreeSet::new();
    names.extend(quoted_names(include_str!("frozen/mod.rs")).map(str::to_owned));
    names.extend(
        quoted_names(include_str!(concat!(env!("OUT_DIR"), "/long_options.rs"))).map(str::to_owned),
    );
    names.extend(["", "é", "☃", "--", "a=b"].map(str::to_owned));
    for byte in 0..=127_u8 {
        names.insert(char::from(byte).to_string());
    }
    let base: Vec<_> = names.iter().cloned().collect();
    for name in base {
        names.insert(format!("{name}-unknown"));
        names.insert(format!("unknown-{name}"));
        names.insert(name.to_uppercase());
        if !name.is_empty() {
            let last = name.char_indices().last().unwrap().0;
            names.insert(name[..last].to_owned());
        }
    }
    for name in names {
        assert_eq!(
            short_with_one_dash(&name),
            frozen::short_with_one_dash(&name)
        );
        for lld in [false, true] {
            assert_eq!(
                splits_joined_value(&name, !lld),
                frozen::splits_joined_value(&name, !lld),
                "name={name:?}, lld={lld}"
            );
            for prefix in ["", "-", "--", "---"] {
                for suffix in ["", "=", "=value", "=value=tail"] {
                    let arg = format!("{prefix}{name}{suffix}");
                    assert_eq!(
                        canonical_option(&arg, lld),
                        frozen::canonical_option(&arg, lld),
                        "arg={arg:?}, lld={lld}"
                    );
                }
            }
        }
    }
}

#[test]
fn joined_values_preserve_gnu_short_clusters_and_lld_long_values() {
    for (lld, argument, expected) in [
        (false, "--output=x", &["--output", "x"][..]),
        (true, "--output=x", &["--output", "x"][..]),
        (false, "-output=x", &["-output=x"][..]),
        (true, "-output=x", &["-output", "x"][..]),
        (false, "--plugin=a=b", &["--plugin", "a=b"][..]),
        (true, "-plugin=a=b", &["-plugin", "a=b"][..]),
        (false, "--threads=1", &["--threads=1"][..]),
        (false, "-o=x", &["-o=x"][..]),
    ] {
        let mut rest = ["sentinel.o"].into_iter();
        let mut joined = JoinedValues::new(&mut rest, lld);
        let option = joined.split(argument);
        let mut actual = vec![option];
        actual.extend(joined);
        let mut wanted = expected.to_vec();
        wanted.push("sentinel.o");
        assert_eq!(actual, wanted, "lld={lld}, argument={argument}");
    }
}
