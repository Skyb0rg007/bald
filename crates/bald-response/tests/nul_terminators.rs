//! Exercise the real process loader and its expanded-token handoff.
use bald_response::Arguments;
use std::process::Command;

fn check(args: &[&str], expected: &[&str]) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(args)
        .env("BALD_RESPONSE_NUL_CHILD", "1")
        .env_remove("LINK")
        .env_remove("_LINK_")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), format!("{expected:?}"), "{args:?}");
}

/// A path as a response file names it: forward slashes, which Windows
/// accepts and POSIX quoting does not take as escapes.
fn named(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn main() {
    if std::env::var_os("BALD_RESPONSE_NUL_CHILD").is_some() {
        let arguments = Arguments::load().unwrap();
        let actual: Vec<_> = arguments.iter().collect();
        let bytes = actual.iter().flat_map(|arg| arg.bytes().chain([0])).collect();
        let restored = Arguments::from_expanded(arguments.program().map(ToOwned::to_owned), bytes).unwrap();
        assert_eq!(actual, restored.iter().collect::<Vec<_>>());
        assert!(actual.iter().all(|s| !s.contains('\0')));
        println!("{actual:?}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bald-nul-rsp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let inner = dir.join("inner.rsp");
    let outer = dir.join("outer.rsp");
    std::fs::write(&outer, format!("@{}", named(&inner))).unwrap();
    for (payload, gnu, posix, windows) in [
        ("entry\0extra", vec!["entry"], vec!["entry"], vec!["entry", "extra"]),
        ("entry\0 extra", vec!["entry"], vec!["entry", "extra"], vec!["entry", "extra"]),
        ("\"entry\0suffix\" extra", vec!["entry"], vec!["entry", "extra"], vec!["entry", "extra"]),
        ("entry extra", vec!["entry", "extra"], vec!["entry", "extra"], vec!["entry", "extra"]),
        ("\0 extra", vec![], vec!["", "extra"], vec!["extra"]),
        ("entry\0", vec!["entry"], vec!["entry"], vec!["entry"]),
        ("\0", vec![], vec![""], vec![]),
        ("\"\0\" extra", vec![""], vec!["", "extra"], vec!["", "extra"]),
    ] {
        for encoding in ["utf8", "utf16le", "utf16be"] {
            let bytes = match encoding {
                "utf16le" => [vec![0xff, 0xfe], payload.encode_utf16().flat_map(u16::to_le_bytes).collect()].concat(),
                "utf16be" => [vec![0xfe, 0xff], payload.encode_utf16().flat_map(u16::to_be_bytes).collect()].concat(),
                _ => payload.as_bytes().to_vec(),
            };
            std::fs::write(&inner, bytes).unwrap();
            for path in [&inner, &outer] {
                let response = format!("@{}", path.display());
                // Like lld, the default quoting is the host's: Windows there.
                check(&[&response], if cfg!(windows) { &windows } else { &gnu });
                for (mode, expected) in [("posix", &posix), ("windows", &windows)] {
                    let flag = format!("--rsp-quoting={mode}");
                    let mut expected = expected.clone();
                    expected.insert(0, &flag);
                    check(&["-flavor", "gnu", &flag, &response], &expected);
                }
            }
        }
    }
    for trigger in ["/out:", "/OUT:", "-out:"] {
        for in_response in [true, false] {
            let primary = format!("{trigger}loader\\lib");
            let payload = if in_response { format!("--rpath {primary}") } else { "--rpath secondary\\lib".to_owned() };
            std::fs::write(&inner, payload).unwrap();
            let response = format!("@{}", outer.display());
            let mut args = vec!["-flavor", "gnu"];
            if !in_response {
                args.extend(["--rpath", &primary]);
            }
            args.push(&response);
            // GNU quoting drops a lone backslash; Windows quoting, the host
            // default there, keeps it.
            let decoded = match (in_response, cfg!(windows)) {
                (true, false) => format!("{trigger}loaderlib"),
                (false, false) => "secondarylib".to_owned(),
                (true, true) => primary.clone(),
                (false, true) => "secondary\\lib".to_owned(),
            };
            let mut expected = vec![];
            if !in_response {
                expected.extend(["--rpath", &primary]);
            }
            expected.extend(["--rpath", &decoded]);
            check(&args, &expected);
        }
    }
    // Non-UTF-8 bytes: Unix hosts carry them as native arguments; Windows
    // arguments are UTF-16, so bald-response-bytes rejects them there.
    if cfg!(unix) {
        for payload in [b"entry\0\xff".as_slice(), b"entry\0 \xff", b"\"entry\0\xff\" extra"] {
            std::fs::write(&inner, payload).unwrap();
            for path in [&inner, &outer] {
                check(&[&format!("@{}", path.display())], &["entry"]);
            }
        }
        // Native tokens share process argv's typed transport, including when
        // a response file selected the quoting. Bytes after GNU's NUL remain ignored.
        for (payload, flags, expected) in [
            (
                b"'dir\\entry\xff.o' \"dir\\entry\xff.o\"".as_slice(),
                vec![],
                vec![
                    "--bald-internal-native-argv",
                    "--bald-internal-native-file=6469725c656e747279ff2e6f",
                    "--bald-internal-native-file=6469725c656e747279ff2e6f",
                ],
            ),
            (
                b"entry\xff\0".as_slice(),
                vec![],
                vec!["--bald-internal-native-argv", "--bald-internal-native-file=656e747279ff"],
            ),
            (
                b"/out:bad entry\0\xff".as_slice(),
                vec![],
                vec!["--bald-internal-native-argv", "/out:bad", "entry", "--bald-internal-native-file=ff"],
            ),
            (b"entry\0\xff".as_slice(), vec!["-flavor", "gnu"], vec!["--bald-internal-native-argv", "entry"]),
            (
                b"entry\0\xff".as_slice(),
                vec!["--rsp-quoting=windows"],
                vec!["--bald-internal-native-argv", "--rsp-quoting=windows", "entry", "--bald-internal-native-file=ff"],
            ),
            (
                b"entry\0\xff".as_slice(),
                vec!["/out:bad"],
                vec!["--bald-internal-native-argv", "/out:bad", "entry", "--bald-internal-native-file=ff"],
            ),
        ] {
            std::fs::write(&inner, payload).unwrap();
            let response = format!("@{}", inner.display());
            let mut arguments = flags;
            arguments.push(&response);
            check(&arguments, &expected);
        }
    }

    let leaf = dir.join("depth-0.rsp");
    std::fs::write(&leaf, "-rpath @loader_path/no-such-bald-response-depth-test").unwrap();
    let mut previous = leaf.clone();
    for depth in 1..64 {
        let next = dir.join(format!("depth-{depth}.rsp"));
        std::fs::write(&next, format!("@{}", named(&previous))).unwrap();
        previous = next;
    }
    let top = format!("@{}", previous.display());
    check(&[&top], &["-rpath", "@loader_path/no-such-bald-response-depth-test"]);
    std::fs::write(&leaf, format!("@{}", named(&inner))).unwrap();
    let failure =
        Command::new(std::env::current_exe().unwrap()).arg(&top).env("BALD_RESPONSE_NUL_CHILD", "1").output().unwrap();
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("nesting exceeds"));
    std::fs::remove_dir_all(dir).unwrap();
}
