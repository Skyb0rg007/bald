use bald_args_common::{Input, InputKind};
use bald_input::expand_inputs_with_stats;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::borrow::Cow;
use std::path::Path;

fn input(path: &Path) -> Input<'static> {
    Input {
        kind: InputKind::File(Cow::Owned(path.to_str().unwrap().to_owned())),
        direct: true,
        script_applied: false,
        weak: false,
        as_needed: false,
        copy_needed: false,
        whole_archive: false,
        lazy: false,
        binary: false,
        link_static: false,
        group: 0,
    }
}

fn archive() -> Vec<u8> {
    // Empty archives suffice: loading succeeds without involving object parsing.
    b"!<arch>\n".to_vec()
}

#[test]
fn earlier_script_directories_reach_later_input_and_group_with_own_directory_priority() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let early = root.join("early");
    let own = root.join("own");
    std::fs::create_dir_all(&early).unwrap();
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(early.join("libbar.a"), archive()).unwrap();
    std::fs::write(early.join("bar.o"), archive()).unwrap();
    // These valid scripts make the initial parallel pass succeed with a
    // different provider. The ordered pass must replace successful results too.
    std::fs::write(own.join("libbar.a"), "decoy = 99;").unwrap();
    std::fs::write(own.join("bar.o"), "decoy = 99;").unwrap();
    let first = root.join("first.ld");
    let second = root.join("second.ld");
    std::fs::write(&first, format!("SEARCH_DIR({})", early.display())).unwrap();
    for lld in [false, true] {
        for command in ["INPUT", "GROUP"] {
            for name in ["-lbar", "bar.o"] {
                for second_search in [false, true] {
                    let prefix = if second_search {
                        format!("SEARCH_DIR({}) ", own.display())
                    } else {
                        String::new()
                    };
                    std::fs::write(&second, format!("{prefix}{command}({name})")).unwrap();
                    let storage = LinkStorage::new();
                    let context =
                        InputContext::new(&storage, Default::default(), false, false, None)
                            .with_lld(lld);
                    let expanded = expand_inputs_with_stats(
                        &context,
                        &[input(&first), input(&second)],
                        &[],
                        false,
                    )
                    .unwrap();
                    assert!(
                        expanded
                            .scripts
                            .iter()
                            .all(|script| script.assignments.is_empty())
                    );
                    // Replayed scripts contribute each directory just once.
                    let dirs = context.script_search_dirs();
                    assert_eq!(dirs.iter().filter(|(_, path)| *path == early).count(), 1);
                    assert_eq!(
                        dirs.iter().filter(|(_, path)| *path == own).count(),
                        usize::from(second_search)
                    );
                }
            }
        }
    }
}

#[test]
fn directories_from_retried_nested_scripts_reach_subsequent_scripts() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let nested = root.join("nested");
    let last = root.join("last");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir_all(&last).unwrap();
    std::fs::write(last.join("libbar.a"), archive()).unwrap();
    std::fs::write(
        nested.join("inner.ld"),
        format!("SEARCH_DIR({})", last.display()),
    )
    .unwrap();
    let first = root.join("first.ld");
    let second = root.join("second.ld");
    let third = root.join("third.ld");
    std::fs::write(&first, format!("SEARCH_DIR({})", nested.display())).unwrap();
    std::fs::write(&second, "INPUT(inner.ld)").unwrap();
    std::fs::write(&third, "INPUT(-lbar)").unwrap();
    for lld in [false, true] {
        let storage = LinkStorage::new();
        let context =
            InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
        expand_inputs_with_stats(
            &context,
            &[input(&first), input(&second), input(&third)],
            &[],
            false,
        )
        .unwrap();
    }
}

#[test]
fn later_directories_cannot_rescue_an_earlier_script() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(root.join("libbar.a"), archive()).unwrap();
    let first = root.join("first.ld");
    let second = root.join("second.ld");
    std::fs::write(&first, "INPUT(-lbar)").unwrap();
    std::fs::write(&second, format!("SEARCH_DIR({})", root.display())).unwrap();
    for lld in [false, true] {
        let storage = LinkStorage::new();
        let context =
            InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
        assert!(
            expand_inputs_with_stats(&context, &[input(&first), input(&second)], &[], false)
                .is_err()
        );
    }
}

#[test]
fn replaced_speculative_scripts_do_not_publish_their_search_directories() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let early = root.join("early");
    let own = root.join("own");
    let poison = root.join("poison");
    for dir in [&early, &own, &poison] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(early.join("libchosen.a"), archive()).unwrap();
    std::fs::write(
        own.join("libchosen.a"),
        format!("SEARCH_DIR({})", poison.display()),
    )
    .unwrap();
    std::fs::write(poison.join("libwrong.a"), archive()).unwrap();
    let first = root.join("first.ld");
    let second = root.join("second.ld");
    let third = root.join("third.ld");
    std::fs::write(&first, format!("SEARCH_DIR({})", early.display())).unwrap();
    std::fs::write(
        &second,
        format!("SEARCH_DIR({}) INPUT(-lchosen)", own.display()),
    )
    .unwrap();
    std::fs::write(&third, "INPUT(-lwrong)").unwrap();
    for lld in [false, true] {
        let storage = LinkStorage::new();
        let context =
            InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
        assert!(
            expand_inputs_with_stats(
                &context,
                &[input(&first), input(&second), input(&third)],
                &[],
                false
            )
            .is_err()
        );
        assert!(!context.search_dirs().contains(&poison));
    }
}

#[test]
fn reversed_own_directory_order_does_not_hide_an_earlier_provider() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let early = root.join("early");
    let own = root.join("own");
    for dir in [&early, &own] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(early.join("libchosen.a"), archive()).unwrap();
    std::fs::write(own.join("libchosen.a"), "decoy = 99;").unwrap();
    let first = root.join("first.ld");
    let second = root.join("second.ld");
    std::fs::write(
        &first,
        format!(
            "SEARCH_DIR({}) SEARCH_DIR({})",
            early.display(),
            early.display()
        ),
    )
    .unwrap();
    for reversed in [false, true] {
        let order = if reversed {
            [&own, &early]
        } else {
            [&early, &own]
        };
        std::fs::write(
            &second,
            format!(
                "SEARCH_DIR({}) SEARCH_DIR({}) INPUT(-lchosen)",
                order[0].display(),
                order[1].display()
            ),
        )
        .unwrap();
        for lld in [false, true] {
            let storage = LinkStorage::new();
            let context =
                InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
            let expanded =
                expand_inputs_with_stats(&context, &[input(&first), input(&second)], &[], false)
                    .unwrap();
            assert!(
                expanded
                    .scripts
                    .iter()
                    .all(|script| script.assignments.is_empty())
            );
        }
    }
}

#[test]
fn empty_and_include_only_lld_scripts_remain_valid_after_directory_prefixes() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let first = root.join("first.ld");
    let second = root.join("second.ld");
    std::fs::write(&first, format!("SEARCH_DIR({})", root.display())).unwrap();
    std::fs::write(root.join("included.ld"), "marker = 7;").unwrap();
    for text in [
        String::new(),
        format!("SEARCH_DIR({}) INPUT()", root.display()),
        "INCLUDE included.ld".to_owned(),
    ] {
        std::fs::write(&second, text).unwrap();
        let storage = LinkStorage::new();
        let context =
            InputContext::new(&storage, Default::default(), false, false, None).with_lld(true);
        expand_inputs_with_stats(&context, &[input(&first), input(&second)], &[], false).unwrap();
    }
}
