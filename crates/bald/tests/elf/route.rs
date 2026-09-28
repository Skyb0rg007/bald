#![cfg(not(windows))]

//! ELF end-to-end tests: route.

use bald_test_support_base::elf_core::*;
use std::path::PathBuf;
use std::process::Command;

/// Link `inputs` with workload recording into `records`, run the result
/// expecting `exit_code`, and return the one record written.
fn link_and_record(
    t: &TestDir,
    name: &str,
    args: &[&str],
    inputs: &[PathBuf],
    exit_code: i32,
) -> (PathBuf, String) {
    let exe = t.path(&format!("{name}-out"));
    let records = t.path(&format!("{name}-records"));
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("--no-fork")
            .args(args)
            .arg("-o")
            .arg(&exe)
            .args(inputs)
            .env("BALD_CACHE", "0")
            .env("BALD_ROUTE_DIR", &records)
            .env("BALD_ROUTE_WORKLOAD_ID", format!("integration-{name}")),
        "bald with workload recording",
    );
    assert_eq!(run(&exe).status.code(), Some(exit_code));
    let entries: Vec<_> = std::fs::read_dir(&records)
        .expect("record directory")
        .map(|entry| entry.expect("record entry").path())
        .collect();
    assert!(!entries.is_empty(), "no workload record");
    let body = std::fs::read_to_string(&entries[0]).expect("read workload record");
    (records, body)
}

#[test]
fn workload_shape_record_is_opt_in_atomic_and_path_free() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "route.s",
        ".globl _start\n_start:\n mov $7, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let (records, body) = link_and_record(&t, "route", &["--threads=2"], &t.objects, 7);
    let entries: Vec<_> = std::fs::read_dir(&records)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "unexpected record files: {entries:?}");
    assert_eq!(
        entries[0].extension().and_then(|s| s.to_str()),
        Some("json")
    );
    assert!(body.ends_with("}\n"));
    assert!(body.contains("\"schema\":\"bald.workload-shape\""));
    assert!(!body.contains("\"version\":"));
    assert!(body.contains(
        "\"measurement\":{\"wall_scope\":\"main-entry-through-output-completion-and-plugin-cleanup\",\"cpu_scope\":\"link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot\",\"minor_fault_scope\":\"link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot\",\"excluded_work\":[\"route-observation-probes\",\"route-record-serialization\",\"success-notification\",\"post-notify-teardown\"],\"excluded_resources\":[\"fork-coordinator-after-prefork-snapshot\",\"unreaped-descendants\"]}"
    ));
    assert!(body.contains("\"child_cpu_ns\":"));
    assert!(body.contains("\"child_minor_faults\":"));
    assert!(body.contains("\"workload_id\":\"integration-route\""));
    assert!(body.contains(
        "\"requested_threads\":2,\"pool_lifecycle\":\"single\",\"bootstrap_workers\":2,\"intermediate_workers\":null,\"workers\":2,\"refinement_phase\":null"
    ));
    assert!(!body.contains("\"speculative_workers\""));
    assert!(body.contains("\"name\":\"startup\""));
    assert!(body.contains("\"name\":\"expand\""));
    assert!(body.contains("\"name\":\"write\""));
    assert!(body.contains("\"output_bytes\":"));
    assert!(
        !body.contains(&t.dir.path().to_string_lossy().to_string()),
        "record leaked a corpus path"
    );
}

#[test]
fn automatic_route_keeps_moderate_leaf_at_eight_after_expansion() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if std::thread::available_parallelism().map_or(1, |n| n.get()) < 16 {
        eprintln!("skipping: automatic route requires at least 16 available CPUs");
        return;
    }

    let mut t = TestDir::new();
    let start = t.compile(
        "adaptive-start.s",
        ".globl _start\n_start:\n mov $9, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let empty = t.obj("adaptive-empty.s", ".text\n", &[]);
    let members = vec![empty.as_path(); 725];
    // Exactly 300 command inputs keep the cheap estimate in the moderate
    // band; expansion then yields 1,023 or 1,024 units, either side of the
    // old boundary, and both must keep eight workers.
    let inputs = |archive: PathBuf| {
        let mut inputs = Vec::with_capacity(300);
        inputs.push(start.clone());
        inputs.extend((0..298).map(|_| empty.clone()));
        inputs.push(archive);
        assert_eq!(inputs.len(), 300);
        inputs
    };
    let below_archive = t.archive("libadaptive-below.a", &members[..724], "qc");
    let archive = t.archive("libadaptive.a", &members, "qc");
    let eight_workers = "\"pool_lifecycle\":\"precreated\",\"bootstrap_workers\":8,\"intermediate_workers\":null,\"workers\":8,\"refinement_phase\":null";

    let (_, below) = link_and_record(&t, "adaptive-route-below", &[], &inputs(below_archive), 9);
    assert!(below.contains(eight_workers));
    assert!(below.contains("\"expanded\":{\"units\":1023"));

    let (_, body) = link_and_record(&t, "adaptive-route", &[], &inputs(archive), 9);
    assert!(!body.contains("\"version\":"));
    assert!(body.contains(eight_workers));
    assert!(body.contains("\"expanded\":{\"units\":1024"));
}
