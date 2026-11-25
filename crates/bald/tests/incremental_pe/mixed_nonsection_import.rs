use crate::common_providers::{Fixture, TARGETS, Variant, common_directive, finish_link};
use crate::support::pdb_publics;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_state::state::State;
use bald_test_support_pe::pe::{has, read_at_rva, tools};
#[test]
fn mixed_nonsection_providers_coalesce_select_retire_and_restore_imports() {
    if !tools() || !has("llvm-dlltool") {
        return;
    }
    for target in &TARGETS {
        let base = target.base;
        for (derived, pdb) in [(false, false), (true, false), (false, true), (true, true)] {
            for merged in [None::<&str>] {
                for absolute_first in [false, true] {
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
                            command.arg(fx.path("consumer.obj"));
                            if absolute_first {
                                command.arg(fx.path("absolute.obj"));
                            }
                            for input in ["definition.obj", "peer.obj", "unchanged.obj", "provider.lib"] {
                                command.arg(fx.path(input));
                            }
                            if !absolute_first {
                                command.arg(fx.path("absolute.obj"));
                            }
                            fx.link_variant(command, fresh, &variant)
                        };
                        let mut old_span = None;
                        // The absolute definition each generation adds beside the COMMONs.
                        let absolutes = [
                            None,
                            Some(0x123456u64),
                            Some(0x123456),
                            None,
                            Some(0x123456),
                            Some(0x123456),
                            Some(0x123456),
                            None,
                            None,
                        ]
                        .into_iter()
                        .skip(usize::from(start_common));
                        for ((generation, (one, two, alignment)), absolute) in variant.generations().zip(absolutes) {
                            for (name, size) in [("definition", one), ("peer", two)] {
                                let common = common_directive(base, size, alignment);
                                fx.compile(name, format!(".data\n.long {generation}\n{common}"));
                            }
                            let binding = absolute
                                .map_or_else(String::new, |value| format!(".globl {base}\n.set {base},{value}\n"));
                            fx.compile("absolute", format!(".data\n.long {generation}\n{binding}"));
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
                            let import = format!("__imp_{base}");
                            assert_eq!(
                                state.resolve(import.as_bytes()).is_some(),
                                fresh_state.resolve(import.as_bytes()).is_some(),
                                "{} generation={generation} {variant} absolute_first={absolute_first}: IAT binding membership",
                                target.target
                            );
                            assert_eq!(
                                fx.imports("warm"),
                                fx.imports("fresh"),
                                "{} generation={generation} {variant} absolute_first={absolute_first}: loader import membership",
                                target.target
                            );
                            let size = one.into_iter().chain(two).max();
                            old_span = fx.check_generation(
                                &variant,
                                generation,
                                &state,
                                &fresh_state,
                                size,
                                alignment,
                                absolute,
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
#[test]
fn late_common_provider_preserves_warm_cold_import_consistency() {
    late_real_provider_import_consistency(true);
}

#[test]
fn late_section_provider_preserves_warm_cold_import_consistency() {
    late_real_provider_import_consistency(false);
}

fn late_real_provider_import_consistency(common: bool) {
    if !tools() || !has("llvm-dlltool") || !has("llvm-pdbutil") {
        return;
    }
    for target in &TARGETS {
        let (base, pointer, width) = (target.base, target.pointer, target.width);
        let target_name = target.target;
        let fx = Fixture::new(target);
        fx.compile_consumer(base, ".zero 65536\n");
        let link = |fresh: bool| {
            let mut command = fx.link_command(fresh);
            command
                .arg("/debug:full")
                .arg(format!("/pdb:{}", fx.path(&format!("{}.pdb", if fresh { "fresh" } else { "warm" })).display()))
                .arg(fx.path("consumer.obj"))
                .arg(fx.path("provider.lib"))
                // This real provider arrives after the import archive.
                .arg(fx.path("late.obj"))
                .env("BALD_CACHE", fx.cache(fresh));
            finish_link(&mut command, &format!("{target_name} common={common}"))
        };
        for generation in 0..2 {
            let binding = if generation == 0 {
                String::new()
            } else if common {
                format!(".comm {base},64,2\n")
            } else {
                format!(".globl {base}\n{base}: {pointer} 0\n")
            };
            fx.compile("late", format!(".data\n.long {generation}\n{binding}"));
            let log = link(false);
            assert!(generation == 0 || log.contains("patch-link:"), "{target_name} common={common}: {log}");
            link(true);
            let warm = fx.state_bytes(false);
            let fresh = fx.state_bytes(true);
            let warm = State::decode(&warm).unwrap();
            let fresh = State::decode(&fresh).unwrap();
            let import = format!("__imp_{base}");
            assert_eq!(
                warm.resolve(import.as_bytes()).is_some(),
                fresh.resolve(import.as_bytes()).is_some(),
                "{target_name} common={common} generation={generation}: IAT membership"
            );
            assert_eq!(
                fx.imports("warm"),
                fx.imports("fresh"),
                "{target_name} common={common} generation={generation}: loader import membership"
            );
            let publics = pdb_publics(&fx.path("warm.pdb"), &fx.exe("warm"));
            let expected = pdb_publics(&fx.path("fresh.pdb"), &fx.exe("fresh"));
            assert_eq!(
                publics.keys().collect::<Vec<_>>(),
                expected.keys().collect::<Vec<_>>(),
                "{target_name} common={common} generation={generation}: PDB public membership"
            );
            for (prefix, state, symbols) in [("warm", &warm, &publics), ("fresh", &fresh, &expected)] {
                for (name, (rva, flags)) in symbols {
                    if let Some(Resolved::Defined { rva: binding, .. } | Resolved::Address(binding)) =
                        state.resolve(name.as_bytes())
                    {
                        assert_eq!(*rva, binding, "{target_name} {prefix}: stale public {name}");
                    }
                    assert_eq!(*flags, expected[name].1, "{target_name} {prefix}: public flags {name}");
                }
                let value = match state.resolve(base.as_bytes()).unwrap() {
                    Resolved::Defined { rva, .. } | Resolved::Address(rva) => state.image_base + rva + 12,
                    other @ Resolved::Absolute(_) | other @ Resolved::Gone => {
                        panic!("{target_name}: unexpected provider {other:?}")
                    }
                };
                let Some(Resolved::Defined { rva, .. }) = state.resolve(b"pointer") else { panic!("missing pointer") };
                assert_eq!(read_at_rva(&fx.exe(prefix), rva, width), &value.to_le_bytes()[..width]);
            }
            fx.assert_null_relink(link);
        }
    }
}
