use crate::common_providers::{Fixture, TARGETS, Variant, common_directive};
use bald_pe_incr_state::state::State;
use bald_test_support_pe::pe::{has, run, tools};
use std::process::Command;
#[test]
fn archive_common_providers_coalesce_grow_align_retire_and_restore_imports() {
    if !tools() || !has("llvm-dlltool") || !has("llvm-ar") {
        return;
    }
    for target in &TARGETS {
        for thin in [false, true] {
            for (derived, pdb, hashed) in
                [(false, false, false), (true, true, false), (false, false, true), (true, false, true)]
            {
                for merged in [None, Some(".bss=.text")] {
                    for start_common in [false, true] {
                        if pdb && !has("llvm-pdbutil") {
                            continue;
                        }
                        let variant = Variant { derived, pdb, hashed, merged, start_common };
                        let fx = Fixture::new(target);
                        fx.compile_consumer(
                            variant.source(target),
                            &format!("{0} provider_one\n{0} provider_two\n", target.pointer),
                        );
                        fx.compile_unchanged();
                        let link = |fresh: bool| {
                            let mut command = fx.link_command(fresh);
                            for input in ["consumer.obj", "members.lib", "unchanged.obj", "provider.lib"] {
                                command.arg(fx.path(input));
                            }
                            fx.link_variant(command, fresh, &variant)
                        };
                        let mut old_span = None;
                        for (generation, (one, two, alignment)) in variant.generations() {
                            for (name, size) in [("definition", one), ("peer", two)] {
                                let common = common_directive(target.base, size, alignment);
                                let provider = if name == "definition" { "provider_one" } else { "provider_two" };
                                fx.compile(
                                    name,
                                    format!(".data\n.globl {provider}\n{provider}: .long {generation}\n{common}"),
                                );
                            }
                            let archive = fx.path("members.lib");
                            let _ = std::fs::remove_file(&archive);
                            run(Command::new("llvm-ar").current_dir(fx.path("")).args([
                                if thin { "crsDT" } else { "crsD" },
                                "members.lib",
                                "definition.obj",
                                "peer.obj",
                            ]));
                            let log = link(false);
                            assert!(
                                generation == 0 || log.contains("patch-link:"),
                                "{} thin={thin} {variant} generation={generation}: {log}",
                                target.target
                            );
                            link(true);
                            let bytes = fx.state_bytes(false);
                            let state = State::decode(&bytes).unwrap();
                            let fresh_bytes = fx.state_bytes(true);
                            let fresh_state = State::decode(&fresh_bytes).unwrap();

                            // Physical owner indices remain stable across a logical
                            // archive permutation. Numeric bindings, PDB records and
                            // deterministic GUIDs below prove the fresh semantics.
                            let members = |selected: &State<'_>| {
                                let mut names = selected
                                    .objects
                                    .iter()
                                    .filter(|o| o.name != "<auto-import>")
                                    .map(|o| o.name.clone())
                                    .collect::<Vec<_>>();
                                names.sort();
                                names
                            };
                            assert_eq!(members(&state), members(&fresh_state));
                            let size = one.into_iter().chain(two).max();
                            old_span = fx.check_generation(
                                &variant,
                                generation,
                                &state,
                                &fresh_state,
                                size,
                                alignment,
                                None,
                                old_span,
                            );
                            fx.assert_null_relink(link);
                        }
                    }
                }
            }
        }
    }
}
