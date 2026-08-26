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
    let exe = t.path("route-out");
    let records = t.path("route-records");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--threads=2"])
        .arg("-o")
        .arg(&exe)
        .args(&t.objects)
        .env("BALD_CACHE", "0")
        .env("BALD_NULL", "0")
        .env("BALD_ROUTE_DIR", &records)
        .env("BALD_ROUTE_WORKLOAD_ID", "integration-route")
        .env("BALD_ROUTE_BOOTSTRAP_THREADS", "1")
        .output()
        .expect("run bald with workload recording");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(7));

    let entries: Vec<_> = std::fs::read_dir(&records)
        .expect("record directory")
        .map(|entry| entry.expect("record entry").path())
        .collect();
    assert_eq!(entries.len(), 1, "unexpected record files: {entries:?}");
    assert_eq!(
        entries[0].extension().and_then(|s| s.to_str()),
        Some("json")
    );
    let body = std::fs::read_to_string(&entries[0]).expect("read workload record");
    assert!(body.ends_with("}\n"));
    assert!(body.contains("\"schema\":\"bald.workload-shape\""));
    assert!(body.contains("\"version\":7"));
    assert!(body.contains(
        "\"measurement\":{\"wall_scope\":\"main-entry-through-output-completion-and-plugin-cleanup\",\"cpu_scope\":\"link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot\",\"minor_fault_scope\":\"link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot\",\"excluded_work\":[\"route-observation-probes\",\"route-record-serialization\",\"success-notification\",\"post-notify-teardown\"],\"excluded_resources\":[\"fork-coordinator-after-prefork-snapshot\",\"unreaped-descendants\"]}"
    ));
    assert!(body.contains("\"child_cpu_ns\":"));
    assert!(body.contains("\"child_minor_faults\":"));
    assert!(body.contains("\"workload_id\":\"integration-route\""));
    assert!(body.contains(
        "\"requested_threads\":2,\"pool_lifecycle\":\"fresh\",\"bootstrap_workers\":1,\"intermediate_workers\":null,\"workers\":2,\"refinement_phase\":null"
    ));
    assert!(!body.contains("\"speculative_workers\""));
    assert!(body.contains("\"name\":\"bootstrap-pool\""));
    assert!(body.contains("\"name\":\"expand-work\""));
    assert!(body.contains("\"name\":\"route-pool\""));
    assert!(body.contains("\"name\":\"write\""));
    assert!(body.contains("\"output_bytes\":"));
    assert!(
        !body.contains(&t.dir.path().to_string_lossy().to_string()),
        "record leaked a corpus path"
    );

    let precreated_exe = t.path("route-out-precreated");
    let precreated_records = t.path("route-records-precreated");
    let precreated = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--threads=2"])
        .arg("-o")
        .arg(&precreated_exe)
        .args(&t.objects)
        .env("BALD_CACHE", "0")
        .env("BALD_NULL", "0")
        .env("BALD_ROUTE_DIR", &precreated_records)
        .env("BALD_ROUTE_BOOTSTRAP_THREADS", "1")
        .env("BALD_ROUTE_POOL_LIFECYCLE", "precreated")
        .output()
        .expect("run bald with a precreated post pool");
    assert!(
        precreated.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&precreated.stderr)
    );
    assert_eq!(run(&precreated_exe).status.code(), Some(7));
    let precreated_record = std::fs::read_dir(&precreated_records)
        .expect("precreated record directory")
        .next()
        .expect("precreated record")
        .expect("precreated record entry")
        .path();
    let precreated_body =
        std::fs::read_to_string(precreated_record).expect("read precreated workload record");
    assert!(precreated_body.contains("\"pool_lifecycle\":\"precreated\""));
    assert!(precreated_body.contains("\"name\":\"route-pool\""));

    let prewarmed_exe = t.path("route-out-prewarmed");
    let prewarmed_records = t.path("route-records-prewarmed");
    let prewarmed = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--threads=2"])
        .arg("-o")
        .arg(&prewarmed_exe)
        .args(&t.objects)
        .env("BALD_CACHE", "0")
        .env("BALD_NULL", "0")
        .env("BALD_ROUTE_DIR", &prewarmed_records)
        .env("BALD_ROUTE_BOOTSTRAP_THREADS", "1")
        .env("BALD_ROUTE_POOL_LIFECYCLE", "prewarmed")
        .output()
        .expect("run bald with the prewarmed placebo lifecycle");
    assert!(
        prewarmed.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&prewarmed.stderr)
    );
    assert_eq!(run(&prewarmed_exe).status.code(), Some(7));
    let prewarmed_record = std::fs::read_dir(&prewarmed_records)
        .expect("prewarmed record directory")
        .next()
        .expect("prewarmed record")
        .expect("prewarmed record entry")
        .path();
    let prewarmed_body =
        std::fs::read_to_string(prewarmed_record).expect("read prewarmed workload record");
    assert!(prewarmed_body.contains("\"pool_lifecycle\":\"prewarmed\""));

    let invalid = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--threads=2"])
        .arg("-o")
        .arg(t.path("route-out-invalid"))
        .args(&t.objects)
        .env("BALD_CACHE", "0")
        .env("BALD_NULL", "0")
        .env("BALD_ROUTE_DIR", t.path("route-records-invalid"))
        .env("BALD_ROUTE_BOOTSTRAP_THREADS", "1")
        .env("BALD_ROUTE_POOL_LIFECYCLE", "invalid")
        .output()
        .expect("run bald with an invalid pool lifecycle");
    assert!(!invalid.status.success());
    assert!(
        String::from_utf8_lossy(&invalid.stderr)
            .contains("BALD_ROUTE_POOL_LIFECYCLE must be 'fresh', 'prewarmed', or 'precreated'")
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
    let below_archive = t.archive("libadaptive-below.a", &members[..724], "qc");
    let archive = t.archive("libadaptive.a", &members, "qc");

    let mut below_inputs = Vec::with_capacity(300);
    below_inputs.push(start.clone());
    below_inputs.extend((0..298).map(|_| empty.clone()));
    below_inputs.push(below_archive);
    assert_eq!(below_inputs.len(), 300);

    let below_exe = t.path("adaptive-route-below-out");
    let below_records = t.path("adaptive-route-below-records");
    let below = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&below_exe)
        .args(&below_inputs)
        .env("BALD_CACHE", "0")
        .env("BALD_NULL", "0")
        .env("BALD_PCORE", "0")
        .env("BALD_ROUTE_DIR", &below_records)
        .env("BALD_ROUTE_WORKLOAD_ID", "integration-adaptive-route-below")
        .output()
        .expect("run bald below the historical expansion boundary");
    assert!(
        below.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&below.stderr)
    );
    assert_eq!(run(&below_exe).status.code(), Some(9));
    let below_record = std::fs::read_dir(&below_records)
        .expect("below-boundary record directory")
        .next()
        .expect("below-boundary record")
        .expect("below-boundary record entry")
        .path();
    let below_body =
        std::fs::read_to_string(below_record).expect("read below-boundary workload record");
    assert!(below_body.contains(
        "\"pool_lifecycle\":\"precreated\",\"bootstrap_workers\":4,\"intermediate_workers\":null,\"workers\":8,\"refinement_phase\":null"
    ));
    assert!(below_body.contains("\"expanded\":{\"units\":1023"));

    // Exactly 300 command inputs keep the cheap estimate in the measured
    // moderate band. Expansion turns the 299 direct objects plus 725 archive
    // members into 1,024 units. The rejected late candidates must not alter
    // the established eight-worker action on either side of that old edge.
    let mut inputs = Vec::with_capacity(300);
    inputs.push(start);
    inputs.extend((0..298).map(|_| empty.clone()));
    inputs.push(archive);
    assert_eq!(inputs.len(), 300);

    let exe = t.path("adaptive-route-out");
    let records = t.path("adaptive-route-records");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&exe)
        .args(&inputs)
        .env("BALD_CACHE", "0")
        .env("BALD_NULL", "0")
        .env("BALD_PCORE", "0")
        .env("BALD_ROUTE_DIR", &records)
        .env("BALD_ROUTE_WORKLOAD_ID", "integration-adaptive-route")
        .output()
        .expect("run bald above the historical expansion boundary");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(9));

    let record = std::fs::read_dir(&records)
        .expect("adaptive record directory")
        .next()
        .expect("adaptive record")
        .expect("adaptive record entry")
        .path();
    let body = std::fs::read_to_string(record).expect("read adaptive workload record");
    assert!(body.contains("\"version\":7"));
    assert!(body.contains(
        "\"pool_lifecycle\":\"precreated\",\"bootstrap_workers\":4,\"intermediate_workers\":null,\"workers\":8,\"refinement_phase\":null"
    ));
    assert!(body.contains("\"expanded\":{\"units\":1024"));
}

