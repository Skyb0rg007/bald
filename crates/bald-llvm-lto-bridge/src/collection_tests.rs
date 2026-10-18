use super::*;
#[test]
fn task_order_is_independent_of_completion_order_and_buffers_are_copied() {
    let mut output = Output::default();
    for (task, bytes) in [
        (9, b"cached".as_slice()),
        (2, b"generated"),
        (9, b""),
        (0, b"first"),
    ] {
        let mut temporary = bytes.to_vec();
        unsafe {
            emit_object(
                output.context(),
                task,
                temporary.as_ptr().cast(),
                temporary.len(),
            )
        };
        temporary.fill(0);
    }
    assert_eq!(
        output.tasks.into_values().collect::<Vec<_>>(),
        vec![b"first".to_vec(), b"generated".to_vec(), b"cached".to_vec()]
    );
}

#[test]
fn linked_list_callbacks_write_in_order_and_surface_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("linked.txt");
    let mut output = Output {
        linked: outputs::linked_file(path.to_str().unwrap().as_bytes()).unwrap(),
        ..Default::default()
    };
    for bytes in [b"one.o\n".as_slice(), b"two.o\n"] {
        unsafe { emit(output.context(), 7, bytes.as_ptr().cast(), bytes.len()) };
    }
    output.check(0).unwrap();
    drop(output.linked.take());
    assert_eq!(std::fs::read(path).unwrap(), b"one.o\ntwo.o\n");
    unsafe { emit(output.context(), 7, b"x".as_ptr().cast(), 1) };
    assert!(output.check(0).is_err());
}
#[test]
fn llvm_error_diagnostics_fail_the_compilation() {
    let mut output = Output::default();
    unsafe { emit(output.context(), 4, b"test warning".as_ptr().cast(), 12) };
    output.check(0).unwrap();
    unsafe { emit(output.context(), 3, b"test error".as_ptr().cast(), 10) };
    assert!(
        output
            .check(0)
            .unwrap_err()
            .to_string()
            .contains("test error")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linked_list_write_failure_is_reported() {
    let mut output = Output {
        linked: Some(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        ),
        ..Default::default()
    };
    unsafe { emit(output.context(), 7, b"entry\n".as_ptr().cast(), 6) };
    assert!(output.check(0).is_err());
}
