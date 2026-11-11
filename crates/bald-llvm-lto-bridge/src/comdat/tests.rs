use super::*;
#[test]
fn rewrite_is_scoped_and_private_names_remain_distinct() {
    unsafe extern "C" fn mutate(context: *mut std::ffi::c_void, name: Bytes) {
        let result = unsafe { &mut *context.cast::<Vec<Vec<u8>>>() };
        result.push(unsafe { name.slice() }.to_vec());
    }
    let mut policy = Policy::default();
    policy.add(&[(1, b"group".to_vec()), (2, b"group".to_vec())]);
    let mut names: Vec<Vec<u8>> = vec![];
    for (module, local) in [(0, 1), (1, 1), (2, 1), (1, 0)] {
        assert_eq!(
            unsafe {
                rewrite(
                    (&mut policy as *mut Policy).cast(),
                    module,
                    b"group".as_slice().into(),
                    b"private\xff".as_slice().into(),
                    local,
                    (&mut names as *mut Vec<Vec<u8>>).cast(),
                    mutate,
                )
            },
            0
        );
    }
    assert_eq!(
        names,
        vec![b"__bald_discarded_1.private\xff".to_vec(), b"__bald_discarded_2.private\xff".to_vec(), vec![]]
    );
}

#[test]
fn rejected_groups_persist_across_metadata_refreshes() {
    let mut policy = Policy::default();
    policy.add(&[(1, b"g".to_vec())]);
    policy.add(&[(1, b"g".to_vec()), (0, b"h".to_vec())]);
    assert_eq!(policy.modules().into_iter().collect::<Vec<_>>(), vec![0, 1]);
    let mut files = (0..2)
        .map(|_| native::File {
            groups: vec![native::Group { name: b"g".as_slice().into(), flags: 1 }],
            symbols: vec![],
        })
        .collect::<Vec<_>>();
    policy.annotate(&mut files);
    assert_eq!(files[0].groups[0].flags, 1);
    assert_eq!(files[1].groups[0].flags, 3);
}

#[test]
fn positive_choices_preserve_only_the_selected_module_group() {
    let mut policy = Policy::default();
    policy.preserve(&[(1, b"chosen".to_vec())]);
    assert!(policy.modules().is_empty(), "positive choices need no LLVM body rewriting");
    let mut files = (0..2)
        .map(|_| native::File {
            groups: vec![
                native::Group { name: b"chosen".as_slice().into(), flags: 1 },
                native::Group { name: b"ordinary".as_slice().into(), flags: 0 },
            ],
            symbols: vec![],
        })
        .collect::<Vec<_>>();
    policy.annotate(&mut files);
    assert_eq!(files[0].groups[0].flags, 1);
    assert_eq!(files[1].groups[0].flags, 5);
    assert_eq!(files[1].groups[1].flags, 0);
    policy.add(&[(1, b"chosen".to_vec())]);
    policy.annotate(&mut files);
    assert_eq!(files[1].groups[0].flags, 3, "a later rejection takes precedence");
}
