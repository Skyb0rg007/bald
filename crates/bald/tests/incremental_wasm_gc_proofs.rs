//! Whole GC closures survive edits outside their ordered reachability graph.
use std::path::Path;
use std::process::Command;
fn checked(command: &mut Command) -> String {
    let output = command.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn compile(dir: &Path, wide: bool, name: &str, source: &str, c: bool) {
    let input = format!("{name}.{}", if c { "c" } else { "s" });
    std::fs::write(dir.join(&input), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        if wide { "wasm64" } else { "wasm32" },
        "-O1",
        "-c",
        &input,
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, fresh: bool, partial: bool) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command.current_dir(dir).args([
        "--wasm",
        "--threads=1",
        "--incremental",
        "--stats",
        "--no-entry",
        "--export=run",
    ]);
    if partial {
        command.arg("-r");
    }
    checked(
        command
            .args([
                "fixed.o",
                "edit.o",
                "-o",
                if fresh { "scratch/out" } else { "out" },
            ])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            ),
    )
}
fn data_geometry(wide: bool, partial: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        wide,
        "fixed",
        "extern int values[]; int run(void){return values[0];}",
        true,
    );
    for (step, size) in [2, 32, 64, 2].into_iter().enumerate() {
        compile(
            dir,
            wide,
            "edit",
            &format!("int values[{size}]={{7,9}};"),
            true,
        );
        let log = link(dir, false, partial);
        if step > 0 && !partial {
            assert!(
                log.contains("incremental gc: reused 1 groups, rebuilt 0 groups"),
                "wide={wide}, partial={partial}: {log}"
            );
        }
        link(dir, true, partial);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
#[test]
fn wasm32_data_growth_retains_the_gc_closure() {
    data_geometry(false, false);
}
#[test]
fn wasm64_data_growth_retains_the_gc_closure() {
    data_geometry(true, false);
}
#[test]
fn wasm32_partial_data_growth_remains_fresh_equivalent() {
    data_geometry(false, true);
}
#[test]
fn wasm64_partial_data_growth_remains_fresh_equivalent() {
    data_geometry(true, true);
}
fn relocated_edges(wide: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        wide,
        "fixed",
        "int target(void){return 7;} int spare(void){return 9;}",
        true,
    );
    for (step, (padding, target)) in [
        (0, "target"),
        (128, "target"),
        (128, "spare"),
        (0, "target"),
    ]
    .into_iter()
    .enumerate()
    {
        compile(
            dir,
            wide,
            "edit",
            &format!(
                ".functype target () -> (i32)\n.functype spare () -> (i32)\n.functype run () -> (i32)\n.section .text.run,\"\",@\n.globl run\nrun:\n.functype run () -> (i32)\n.rept {padding}\nnop\n.endr\ncall {target}\nend_function\n"
            ),
            false,
        );
        // Removing only the image asks for a fresh plan with independently
        // proven retained planning results, rather than the CODE patch path.
        if step > 0 {
            std::fs::remove_file(dir.join("out")).unwrap();
        }
        let log = link(dir, false, false);
        if step == 1 || step == 3 {
            assert!(
                log.contains("incremental gc: reused 1 groups, rebuilt 0 groups"),
                "{log}"
            );
        }
        if step == 2 {
            assert!(
                log.contains("incremental gc: reused 0 groups, rebuilt 1 groups"),
                "changed edge must invalidate whole closure: {log}"
            );
        }
        link(dir, true, false);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
#[test]
fn wasm32_moved_relocations_retain_gc_but_new_targets_invalidate_it() {
    relocated_edges(false);
}
#[test]
fn wasm64_moved_relocations_retain_gc_but_new_targets_invalidate_it() {
    relocated_edges(true);
}
