//! Moving a thin archive changes the base of its relative member paths.
use bald_test_support_base::bald_executable;
use std::process::Command;

fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn moved_thin_archives_use_the_current_directory() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("fresh")).unwrap();
    std::fs::write(
        dir.join("entry.c"),
        "extern int answer(void); int entry(void){return answer();}",
    )
    .unwrap();
    checked(
        Command::new("clang")
            .current_dir(dir)
            .args(["-target", "wasm32", "-c", "entry.c", "-o", "entry.o"]),
    );
    for (name, value) in [("old", 42), ("new", 43)] {
        let path = dir.join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::write(
            path.join("member.c"),
            format!("int answer(void){{return {value};}}"),
        )
        .unwrap();
        checked(
            Command::new("clang")
                .current_dir(&path)
                .args(["-target", "wasm32", "-c", "member.c", "-o", "member.o"]),
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(&path)
                .args(["rcsT", "libthin.a", "member.o"]),
        );
    }
    assert_eq!(
        std::fs::read(dir.join("old/libthin.a")).unwrap(),
        std::fs::read(dir.join("new/libthin.a")).unwrap()
    );
    for archive in ["old/libthin.a", "new/libthin.a", "old/libthin.a"] {
        for fresh in [false, true] {
            checked(
                Command::new(bald_executable())
                    .current_dir(dir)
                    .args([
                        "--wasm",
                        "--stats",
                        "--no-entry",
                        "--export=entry",
                        "entry.o",
                        archive,
                        "-o",
                        if fresh { "fresh/out" } else { "out" },
                    ])
                    .env(
                        "BALD_CACHE",
                        if fresh {
                            "0".into()
                        } else {
                            dir.join("cache").into_os_string()
                        },
                    ),
            );
        }
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("fresh/out")).unwrap()
        );
    }
}
