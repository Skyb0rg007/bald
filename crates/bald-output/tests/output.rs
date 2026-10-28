use bald_output_binary::binary_image_span;
#[cfg(windows)]
use bald_output_io::OutputTransaction;
#[cfg(windows)]
use bald_output_io::open_output;

#[test]
#[cfg(target_os = "linux")]
fn streaming_writer_respects_the_selected_pool_budget() {
    let plan = bald_layout_merge_types::MergeWritePlan::default();
    for workers in [1, 4, 16] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        pool.install(|| {
            assert_eq!(
                bald_output::streaming_write_workers(2 << 30, &plan, true),
                Some(workers)
            );
            assert_eq!(
                bald_output::streaming_write_workers(2 << 30, &plan, false),
                None
            );
        });
    }
}

#[test]
fn binary_image_span_rejects_wrapped_lma() {
    assert_eq!(
        binary_image_span(&[(0x1000, 0, 4), (0x2000, 4, 8)]).unwrap(),
        (0x1000, 0x1008)
    );
    assert!(binary_image_span(&[(u64::MAX, 0, 2)]).is_err());
}

#[test]
#[cfg(windows)]
fn output_hard_link_is_replaced_without_truncating_its_peer() {
    use std::io::Write;

    let nonce = std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bald-output-hardlink-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let peer = dir.join("peer.exe");
    let output = dir.join("output.exe");
    std::fs::write(&peer, b"peer must survive").unwrap();
    std::fs::hard_link(&peer, &output).unwrap();

    let output_transaction = OutputTransaction::default();
    let (mut file, reused) = open_output(&output, &output_transaction).unwrap();
    assert!(!reused);
    file.write_all(b"new output").unwrap();
    drop(file);
    output_transaction.commit().unwrap();
    assert_eq!(std::fs::read(&peer).unwrap(), b"peer must survive");
    assert_eq!(std::fs::read(&output).unwrap(), b"new output");

    for aside in output_transaction.take_superseded() {
        drop(std::fs::remove_file(aside));
    }
    drop(std::fs::remove_file(output));
    drop(std::fs::remove_file(peer));
    drop(std::fs::remove_dir(dir));
}
