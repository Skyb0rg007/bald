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

#[test]
fn target_binary_forgets_speculative_search_dirs_before_later_library_search() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let poison = root.join("poison");
    std::fs::create_dir(&poison).unwrap();
    std::fs::write(poison.join("libopaque_target.a"), b"!<arch>\n").unwrap();
    let mode = root.join("mode.ld");
    let payload = root.join("payload.ld");
    std::fs::write(&payload, format!("SEARCH_DIR({})", poison.display())).unwrap();
    let mut library = input(&root.join("unused"));
    library.kind = InputKind::Lib("opaque_target".into());
    for binary in [false, true] {
        std::fs::write(
            &mode,
            if binary {
                "TARGET(binary)"
            } else {
                "TARGET(elf64-x86-64)"
            },
        )
        .unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(&storage, Default::default(), false, false, None);
        context.script_format.configure_modes(&[(2, false)]);
        let expanded = expand_inputs_with_stats(
            &context,
            &[input(&mode), input(&payload), library.clone()],
            &[],
            false,
        );
        if binary {
            let error = match expanded {
                Ok(_) => panic!("opaque SEARCH_DIR unexpectedly supplied a library"),
                Err(error) => error,
            };
            assert!(error.to_string().contains("opaque_target"), "{error}");
            assert!(context.script_search_dirs().is_empty());
        } else {
            assert!(expanded.is_ok());
            assert_eq!(context.script_search_dirs(), [(1, poison.clone())]);
        }
    }
}

#[test]
fn target_binary_discards_implicit_input_extern_and_entry_directives() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let mode = root.join("mode.ld");
    let payload = root.join("payload.ld");
    let tail = root.join("empty.a");
    std::fs::write(&mode, "TARGET(binary)").unwrap();
    std::fs::write(&tail, b"!<arch>\n").unwrap();
    for text in [
        "EXTERN(xa) ENTRY(xa)",
        "INPUT(missing.o)",
        "SEARCH_DIR(poison) EXTERN(xa) ENTRY(xa) INPUT(missing.o)",
    ] {
        std::fs::write(&payload, text).unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(&storage, Default::default(), false, false, None);
        context.script_format.configure_modes(&[(2, false)]);
        let expanded = expand_inputs_with_stats(
            &context,
            &[input(&mode), input(&payload), input(&tail)],
            &[],
            false,
        )
        .unwrap();
        assert_eq!(expanded.units.len(), 1, "{text}");
        assert!(
            expanded
                .scripts
                .iter()
                .all(|script| script.externs.is_empty() && script.entry.is_none()),
            "{text}"
        );
        assert!(context.script_search_dirs().is_empty(), "{text}");
    }
}
