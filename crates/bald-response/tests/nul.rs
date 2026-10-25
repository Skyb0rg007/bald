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
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("{expected:?}"),
        "{args:?}"
    );
}

fn main() {
    if std::env::var_os("BALD_RESPONSE_NUL_CHILD").is_some() {
        let arguments = Arguments::load().unwrap();
        let actual: Vec<_> = arguments.iter().collect();
        let bytes = actual
            .iter()
            .flat_map(|arg| arg.bytes().chain([0]))
            .collect();
        let restored =
            Arguments::from_expanded(arguments.program().map(ToOwned::to_owned), bytes).unwrap();
        assert_eq!(actual, restored.iter().collect::<Vec<_>>());
        assert!(actual.iter().all(|s| !s.contains('\0')));
        println!("{actual:?}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bald-nul-rsp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let inner = dir.join("inner.rsp");
    let outer = dir.join("outer.rsp");
    std::fs::write(&outer, format!("@{}", inner.display())).unwrap();
    for (payload, gnu, posix, windows) in [
        (
            "entry\0extra",
            vec!["entry"],
            vec!["entry"],
            vec!["entry", "extra"],
        ),
        (
            "entry\0 extra",
            vec!["entry"],
            vec!["entry", "extra"],
            vec!["entry", "extra"],
        ),
        (
            "\"entry\0suffix\" extra",
            vec!["entry"],
            vec!["entry", "extra"],
            vec!["entry", "extra"],
        ),
        (
            "entry extra",
            vec!["entry", "extra"],
            vec!["entry", "extra"],
            vec!["entry", "extra"],
        ),
        ("\0 extra", vec![], vec!["", "extra"], vec!["extra"]),
        ("entry\0", vec!["entry"], vec!["entry"], vec!["entry"]),
        ("\0", vec![], vec![""], vec![]),
        (
            "\"\0\" extra",
            vec![""],
            vec!["", "extra"],
            vec!["", "extra"],
        ),
    ] {
        for encoding in ["utf8", "utf16le", "utf16be"] {
            let bytes = match encoding {
                "utf16le" => [
                    vec![0xff, 0xfe],
                    payload.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                ]
                .concat(),
                "utf16be" => [
                    vec![0xfe, 0xff],
                    payload.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                ]
                .concat(),
                _ => payload.as_bytes().to_vec(),
            };
            std::fs::write(&inner, bytes).unwrap();
            for path in [&inner, &outer] {
                let response = format!("@{}", path.display());
                check(&[&response], &gnu);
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
            let payload = if in_response {
                format!("--rpath {primary}")
            } else {
                "--rpath secondary\\lib".to_owned()
            };
            std::fs::write(&inner, payload).unwrap();
            let response = format!("@{}", outer.display());
            let mut args = vec!["-flavor", "gnu"];
            if !in_response {
                args.extend(["--rpath", &primary]);
            }
            args.push(&response);
            let decoded = if in_response {
                format!("{trigger}loaderlib")
            } else {
                "secondarylib".to_owned()
            };
            let mut expected = vec![];
            if !in_response {
                expected.extend(["--rpath", &primary]);
            }
            expected.extend(["--rpath", &decoded]);
            check(&args, &expected);
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
