use crate::common_providers::{Fixture, TARGETS, Variant, common_directive};
use bald_pe_incr_state::state::State;
use bald_test_support_pe::pe::{has, tools};
#[test]
fn common_providers_coalesce_grow_align_retire_and_restore_imports() {
    if !tools() || !has("llvm-dlltool") {
        return;
    }
    for target in &TARGETS {
        for (derived, pdb) in [(false, false), (true, false), (false, true), (true, true)] {
            for merged in [None, Some(".bss=.data"), Some(".bss=.text")] {
                for start_common in [false, true] {
                    if pdb && !has("llvm-pdbutil") {
                        continue;
                    }
                    let variant = Variant { derived, pdb, hashed: false, merged, start_common };
                    let fx = Fixture::new(target);
                    fx.compile_consumer(variant.source(target), "");
                    fx.compile_unchanged();
                    let link = |fresh: bool| {
                        let mut command = fx.link_command(fresh);
                        for input in ["consumer.obj", "definition.obj", "peer.obj", "unchanged.obj", "provider.lib"] {
                            command.arg(fx.path(input));
                        }
                        fx.link_variant(command, fresh, &variant)
                    };
                    let mut old_span = None;
                    for (generation, (one, two, alignment)) in variant.generations() {
                        for (name, size) in [("definition", one), ("peer", two)] {
                            let common = common_directive(target.base, size, alignment);
                            fx.compile(name, format!(".data\n.long {generation}\n{common}"));
                        }
                        let log = link(false);
                        assert!(
                            generation == 0 || log.contains("patch-link:"),
                            "{} {variant} generation={generation}: {log}",
                            target.target
                        );
                        link(true);
                        let bytes = fx.state_bytes(false);
                        let state = State::decode(&bytes).unwrap();
                        let fresh_bytes = fx.state_bytes(true);
                        let fresh_state = State::decode(&fresh_bytes).unwrap();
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
