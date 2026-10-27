use bald_args_common::{Input, InputKind};
use bald_input::expand_inputs_with_stats;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use bald_script_types::memory::Memory;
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
fn earlier_input_regions_and_aliases_reach_later_scripts_and_nested_siblings() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let first = root.join("first.ld");
    let alias = root.join("alias.ld");
    let next = root.join("next.ld");
    let nested = root.join("nested.ld");
    std::fs::write(
        &first,
        "MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x10000 }",
    )
    .unwrap();
    std::fs::write(&alias, "REGION_ALIAS(\"alias\", \"ram\")").unwrap();
    std::fs::write(&next, "REGION_ALIAS(\"second\", \"alias\")").unwrap();
    std::fs::write(&nested, "INPUT(alias.ld next.ld)").unwrap();
    for lld in [false, true] {
        for paths in [
            vec![input(&first), input(&alias), input(&next)],
            vec![input(&first), input(&nested)],
        ] {
            let storage = LinkStorage::new();
            let context =
                InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
            let expanded = expand_inputs_with_stats(&context, &paths, &[], false).unwrap();
            let mut memory = Memory::default();
            for script in &expanded.scripts {
                if let Some(sections) = &script.sections {
                    memory.observe(sections);
                }
            }
            assert_eq!(memory.regions.len(), 1);
            assert_eq!(memory.aliases.len(), 2);
            assert!(memory.aliases.iter().all(|(_, target)| target == "ram"));
        }
    }
}

#[test]
fn input_redeclarations_preserve_personality_and_alias_collisions() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first.ld");
    let second = directory.path().join("second.ld");
    std::fs::write(
        &first,
        "MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x10000 }",
    )
    .unwrap();
    for body in [
        "MEMORY { ram : ORIGIN = 0x500000, LENGTH = 0x20000 }",
        "REGION_ALIAS(\"a\", \"ram\") REGION_ALIAS(\"a\", \"ram\")",
        "REGION_ALIAS(\"ram\", \"ram\")",
    ] {
        std::fs::write(&second, body).unwrap();
        for lld in [false, true] {
            let storage = LinkStorage::new();
            let context =
                InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
            let result =
                expand_inputs_with_stats(&context, &[input(&first), input(&second)], &[], false);
            if !lld && body.starts_with("MEMORY") {
                let expanded = result.unwrap();
                let mut memory = Memory::default();
                for script in &expanded.scripts {
                    if let Some(sections) = &script.sections {
                        memory.observe(sections);
                    }
                }
                assert_eq!(memory.regions.len(), 1);
                assert_eq!(format!("{:?}", memory.regions[0].origin), "Num(5242880)");
            } else {
                assert!(result.is_err(), "{lld}: {body}");
            }
        }
    }
}
