fn parse(
    args: &[&str],
    lifetime: bool,
) -> anyhow::Result<Option<(bald_wasm_options::Options, bald_args_diagnostics::Diagnostics)>> {
    let args: Vec<_> = ["-o", "test.wasm"].into_iter().chain(args.iter().copied()).collect();
    bald_wasm_args::parse(&args, lifetime)
}
fn static_inputs(args: &[&str]) -> Vec<usize> {
    let (opts, _) = parse(args, false).unwrap().unwrap();
    let mut inputs: Vec<_> = opts.static_inputs.into_iter().collect();
    inputs.sort_unstable();
    inputs
}

#[test]
fn fork_flags_take_the_last_value_and_leave_operands_in_the_relink_key() {
    let args = ["-o", "--no-fork", "--fork", "-no-fork", "--", "--fork"];
    let (opts, _) = bald_wasm_args::parse(&args, true).unwrap().unwrap();
    assert!(!opts.fork);
    assert_eq!(&*opts.relink_args(&args), &["-o", "--no-fork", "--", "--fork"]);
    assert!(parse(&["input.o"], true).unwrap().unwrap().0.fork);
    assert!(parse(&["--no-fork", "-fork", "input.o"], true).unwrap().unwrap().0.fork);
    assert!(parse(&["--no-fork=true", "input.o"], true).is_err());
}

#[test]
fn explicit_lto_paths_cannot_be_empty() {
    for key in ["--lto-adapter", "--lto-library", "--lto-backend"] {
        for args in [vec![format!("{key}="), "input.o".into()], vec![key.into(), String::new(), "input.o".into()]] {
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            let error = parse(&args, false).err().expect("empty override was accepted");
            assert!(error.to_string().contains("path is empty"), "{error}");
        }
    }
}

#[test]
fn lto_optimization_uses_the_last_spelling() {
    for (flags, level) in [(["--lto-O3", "-mllvm", "-O0", "a.o"], 0), (["-mllvm", "-O0", "--lto-O3", "a.o"], 3)] {
        let (opts, _) = parse(&flags, false).unwrap().unwrap();
        assert_eq!(opts.lto_optimization, Some(level));
        assert!(opts.llvm_args.is_empty());
    }
}

#[test]
fn link_mode_applies_to_later_inputs() {
    let shared = ["--shared", "-Bstatic", "a.o", "-Bdynamic", "b.o", "-dn", "--", "c.o"];
    assert_eq!(static_inputs(&shared), [0, 2]);
    assert!(static_inputs(&["--pie", "a.o", "-static"]).is_empty());
    // Without --shared or --pie, inputs are static until -Bdynamic.
    assert_eq!(static_inputs(&["a.o", "-Bdynamic", "b.o"]), [0]);
    assert!(static_inputs(&["b.o", "--shared"]).is_empty());
}
#[test]
fn stack_size_takes_a_radix_prefix_like_wasm_ld() {
    let stack = |value: &str| {
        parse(&["-z", &format!("stack-size={value}"), "a.o"], false).map(|parsed| parsed.unwrap().0.stack_size).ok()
    };
    for (value, expected) in [
        ("65536", Some(65536)),
        ("0x10000", Some(65536)),
        ("0X20", Some(32)),
        ("010", Some(8)),
        ("0b11", Some(3)),
        ("0o17", Some(15)),
        ("0", Some(0)),
        ("0x", None),
        ("09", None),
        ("+5", None),
    ] {
        assert_eq!(stack(value), expected, "{value}");
    }
}

/// wasm-ld 23 keeps the count in 32 bits: 4294967296 is 0 and refused,
/// -1 is 4294967295 (which bald caps rather than allocate for).
#[test]
fn lto_partitions_are_read_as_wasm_ld_reads_them() {
    let partitions = |value: &str| {
        parse(&[&format!("--lto-partitions={value}"), "a.o"], false)
            .map(|parsed| parsed.unwrap().0.lto_adapter.partitions)
            .ok()
    };
    for (value, expected) in [
        ("08", Some(Some(8))),
        ("4294967297", Some(Some(1))),
        ("-1", Some(Some(1024))),
        ("0", None),
        ("4294967296", None),
        ("0x10", None),
    ] {
        assert_eq!(partitions(value), expected, "{value}");
    }
}
/// Like wasm-ld 23, -v and -V print the version and then link; only
/// --version, or -v without input files, stops before linking.
#[test]
fn short_version_flags_still_link() {
    for flag in ["-v", "-V"] {
        assert!(parse(&[flag, "a.o"], false).unwrap().is_some(), "{flag}");
        assert!(parse(&[flag], false).unwrap().is_none(), "{flag}");
        assert!(parse(&[flag, "-lc"], false).unwrap().is_none(), "{flag}");
    }
    assert!(parse(&["--version", "a.o"], false).unwrap().is_none());
}

/// The relink key covers the `--allow-undefined-file` contents this
/// parse read, not just the file's name.
#[test]
fn allow_undefined_file_contents_reach_the_relink_key() {
    let path = std::env::temp_dir().join(format!("bald-undef-{}.txt", std::process::id()));
    let path_text = path.to_str().unwrap();
    let hash = |contents: &str| {
        std::fs::write(&path, contents).unwrap();
        let arg = format!("--allow-undefined-file={path_text}");
        parse(&[&arg, "a.o"], false).unwrap().unwrap().0.aux_hash
    };
    let (first, again, edited) = (hash("imp\n"), hash("imp\n"), hash("imp\nfoo\n"));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(first, again);
    assert_ne!(first, edited);
    assert_ne!(parse(&["a.o"], false).unwrap().unwrap().0.aux_hash, first);
}
