use bald_args_spelling::{JoinedValues, canonical_option, short_with_one_dash, splits_joined_value};

#[test]
fn options_fold_to_the_dash_count_of_their_arm() {
    for (arg, gnu, lld) in [
        ("--Bstatic", Some("-Bstatic"), Some("-Bstatic")),
        ("--Ttext=0x1000", Some("-Ttext=0x1000"), Some("-Ttext=0x1000")),
        ("--hash-style=gnu", Some("-hash-style=gnu"), Some("-hash-style=gnu")),
        ("-whole-archive", Some("--whole-archive"), Some("--whole-archive")),
        ("-defsym=a=1", Some("--defsym=a=1"), Some("--defsym=a=1")),
        ("-eh-frame-hdr", Some("--eh-frame-hdr"), Some("--eh-frame-hdr")),
        ("-output=x", None, Some("--output=x")),
        ("-library=b", None, Some("--library=b")),
        // ld64 has its own `-demangle`; `demangle_option` reads the GNU forms.
        ("-demangle", None, None),
        ("--whole-archive", None, None),
        ("--Bstatic=x", None, None),
        ("-Bstatic", None, None),
        ("-o", None, None),
        ("-", None, None),
        ("-unknown-option", None, None),
        ("whole-archive", None, None),
    ] {
        assert_eq!(canonical_option(arg, false).as_deref(), gnu, "{arg:?}");
        assert_eq!(canonical_option(arg, true).as_deref(), lld, "{arg:?}, lld");
    }
}

#[test]
fn one_dash_short_clusters_and_separated_values() {
    for name in ["l", "lfoo", "library", "output", "omagic", "export-dynamic-symbol"] {
        assert!(short_with_one_dash(name), "{name:?}");
    }
    for name in ["", "o", "Bstatic", "whole-archive", "Map"] {
        assert!(!short_with_one_dash(name), "{name:?}");
    }
    for (name, one_dash, two_dashes) in [
        ("output", false, true),
        ("library", false, true),
        ("Map", true, true),
        ("plugin", true, true),
        ("threads", false, false),
        ("Bstatic", false, false),
        ("", false, false),
    ] {
        assert_eq!(splits_joined_value(name, true), one_dash, "-{name}");
        assert_eq!(splits_joined_value(name, false), two_dashes, "--{name}");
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
