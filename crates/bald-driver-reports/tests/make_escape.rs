use bald_driver_reports::make_escape;

/// Make reads a backslash literally unless it precedes a space, a `#` or
/// another such backslash: only those are escaped.
#[test]
fn make_escape_matches_how_make_reads_names() {
    assert_eq!(make_escape("plain/a.o"), "plain/a.o");
    assert_eq!(make_escape(r"a\b.o"), r"a\b.o");
    assert_eq!(make_escape(r"C:\dir\a.obj"), r"C\:\dir\a.obj");
    assert_eq!(make_escape(r"a\:b.o"), r"a\\\:b.o");
    assert_eq!(make_escape("c d.o"), r"c\ d.o");
    assert_eq!(make_escape("h#i.o"), r"h\#i.o");
    assert_eq!(make_escape("d$e.o"), "d$$e.o");
    assert_eq!(make_escape(r"p\ q.o"), r"p\\\ q.o");
    assert_eq!(make_escape(r"x\#y.o"), r"x\\\#y.o");
    assert_eq!(make_escape(r"tail\"), r"tail\");
}

#[test]
fn dependency_paths_roundtrip_through_gnu_make() {
    use bald_driver_reports::write_dependency_file;
    use bald_output_io::OutputTransaction;
    use std::process::Command;

    let make = std::env::var_os("MAKE").unwrap_or_else(|| {
        if Command::new("gmake").arg("--version").output().is_ok() {
            "gmake".into()
        } else {
            "make".into()
        }
    });
    let version = Command::new(&make).arg("--version").output().unwrap();
    if String::from_utf8_lossy(&version.stdout).starts_with("GNU Make 3.") {
        eprintln!(
            "skipping: GNU Make 3 does not unquote colons in prerequisites; install GNU Make 4 (gmake)"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let names = [
        "a:b.o",
        r"a\:b.o",
        r"C:\dir\a.obj",
        "space name.o",
        "hash#name.o",
        "dollar$name.o",
        r"back\slash.o",
        "tab\tname.o",
        r"tail\",
        r"tail\\",
        "percent%.o",
        "slash\\\tname.o",
        r"slash\%.o",
    ];
    let auxiliary = dir.path().join("auxiliary.o");
    std::fs::write(&auxiliary, b"aux").unwrap();
    for name in names {
        for output_name in names {
            for reverse in [false, true] {
                let input = dir.path().join(name);
                std::fs::write(&input, b"input").unwrap();
                let output = dir.path().join(format!("out{output_name}"));
                let depfile = dir.path().join("deps.mk");
                let transaction = OutputTransaction::default();
                let dependencies = if reverse {
                    vec![auxiliary.clone(), input]
                } else {
                    vec![input, auxiliary.clone()]
                };
                write_dependency_file(&depfile, &output, &dependencies, &[], &transaction).unwrap();
                transaction.commit().unwrap();
                let result = Command::new(&make)
                    .args(["-rR", "--no-print-directory", "-f"])
                    .arg(&depfile)
                    .arg("-n")
                    .arg(&output)
                    .output()
                    .unwrap();
                assert!(
                    result.status.success(),
                    "{name}: {}",
                    String::from_utf8_lossy(&result.stderr)
                );

                // A successful parse alone could hide a split prerequisite behind
                // the depfile's empty fallback rules. Check the actual file identity.
                let input = dir.path().join(name);
                std::fs::write(&output, b"output").unwrap();
                let stamp = |path: &std::path::Path, seconds| {
                    std::fs::File::open(path)
                        .unwrap()
                        .set_times(std::fs::FileTimes::new().set_modified(
                            std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
                        ))
                        .unwrap();
                };
                stamp(&input, 1);
                stamp(&auxiliary, 1);
                stamp(&output, 2);
                let mut text = std::fs::read_to_string(&depfile).unwrap();
                let end_of_rule = text.find("\n\n").unwrap() + 1;
                text.insert_str(end_of_rule, "\t@true\n");
                std::fs::write(&depfile, text).unwrap();
                let query = || {
                    Command::new(&make)
                        .args(["-rR", "-q", "-f"])
                        .arg(&depfile)
                        .arg(&output)
                        .output()
                        .unwrap()
                };
                assert_eq!(query().status.code(), Some(0), "{name}: current output");
                stamp(&input, 3);
                assert_eq!(query().status.code(), Some(1), "{name}: changed input");
            }
        }
    }
}
