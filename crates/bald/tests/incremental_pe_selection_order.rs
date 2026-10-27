//! Changed declaration order requires current extraction even with unchanged archives.
use bald_pe_incr_model::Resolved;
use bald_pe_incr_state::state::State;
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, run, tools};
use std::process::Command;
#[test]
fn ordered_archive_references_refresh_selection_and_hashed_guid() {
    if !tools() || !has("llvm-ar") {
        return;
    }
    for (thin, auto_import) in [(false, false), (false, true), (true, false), (true, true)] {
        let t = P::new();
        let compile = |name: &str, source: String| {
            std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
            run(Command::new("clang")
                .args(["-target", "x86_64-w64-windows-gnu", "-c"])
                .arg(t.path(&format!("{name}.s")))
                .arg("-o")
                .arg(t.path(&format!("{name}.obj"))));
        };
        for (name, value) in [("one", 11), ("two", 22)] {
            compile(
                name,
                format!(
                    ".data\n.globl provider_{name}\nprovider_{name}: .long {value}\n.globl dependency_{name}\ndependency_{name}: .quad provider_{}\n",
                    if name == "one" { "two" } else { "one" },
                ),
            );
        }
        run(Command::new("llvm-ar").current_dir(t.path("")).args([
            if thin { "crsDT" } else { "crsD" },
            "members.lib",
            "one.obj",
            "two.obj",
        ]));
        let link = |tag: &str| {
            let output = Command::new(bald_executable())
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--build-id",
                    "/incremental",
                    "/nodefaultlib",
                    "/entry:entry",
                    "/subsystem:console",
                    "/opt:noref",
                    "/safeseh:no",
                    "/machine:x64",
                ])
                .args(if auto_import {
                    &["--enable-auto-import"][..]
                } else {
                    &[][..]
                })
                .arg(format!("/out:{}", t.path(&format!("{tag}.exe")).display()))
                .arg(t.path("consumer.obj"))
                .arg(t.path("members.lib"))
                .env("BALD_CACHE", t.path(&format!("{tag}.cache")))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stderr).unwrap()
        };
        let mut generation = None;
        let mut previous_order = None;
        for (step, one) in ["one", "two", "one"].into_iter().enumerate() {
            compile(
                "consumer",
                format!(
                    ".text\n.globl entry\nentry: ret\n.data\n.globl pointer\npointer: .quad provider_{one}\n"
                ),
            );
            let log = link("warm");
            let fresh = format!("fresh{step}");
            link(&fresh);
            let bytes = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
            let state = State::decode(&bytes).unwrap();
            let fresh_bytes = std::fs::read(t.path(&format!("{fresh}.cache.pe-incr"))).unwrap();
            let fresh_state = State::decode(&fresh_bytes).unwrap();
            let order: Vec<_> = fresh_state
                .objects
                .iter()
                .filter(|o| o.name.contains("members.lib("))
                .map(|o| o.name.clone())
                .collect();
            assert_eq!(order.len(), 2);
            if step > 0 {
                assert_ne!(
                    previous_order.as_ref(),
                    Some(&order),
                    "fixture must change extraction order"
                );
                assert!(log.contains("patch-link:"), "{log}");
                assert_eq!(generation, Some(state.generation));
            }
            generation = Some(state.generation);
            previous_order = Some(order);
            let guid = |tag: &str| {
                let image = std::fs::read(t.path(&format!("{tag}.exe"))).unwrap();
                let at = image.windows(4).position(|b| b == b"RSDS").unwrap();
                image[at + 4..at + 20].to_vec()
            };
            assert_eq!(guid("warm"), guid(&fresh), "thin={thin} step={step}: {log}");
            assert!(link("warm").contains("null-link:"));
        }
    }
}

#[test]
fn new_codegen_units_keep_native_patching_with_archive_dependency_tracking() {
    if !tools() || !has("llvm-ar") {
        return;
    }
    for thin in [false, true] {
        for auto in [false, true] {
            for pdb in [false, true] {
                for birth_member in [false, true] {
                    let t = P::new();
                    let one = "provider.cgu.1111111.rcgu.o";
                    let two = "other.cgu.2222222.rcgu.o";
                    let compile = |name: &str, source: String| {
                        std::fs::write(t.path("unit.s"), source).unwrap();
                        run(Command::new("clang")
                            .args(["-target", "x86_64-w64-windows-gnu", "-c"])
                            .arg(t.path("unit.s"))
                            .arg("-o")
                            .arg(t.path(name)));
                    };
                    compile(
                        one,
                        ".data\n.globl provider_one\nprovider_one: .long 11\n".into(),
                    );
                    compile(
                        two,
                        ".data\n.globl provider_two\nprovider_two: .long 22\n".into(),
                    );
                    let archive = || {
                        run(Command::new("llvm-ar").current_dir(t.path("")).args([
                            if thin { "crsDT" } else { "crsD" },
                            "members.lib",
                            one,
                            two,
                        ]))
                    };
                    archive();
                    compile("crate.0.rcgu.o", ".text\n.globl entry\nentry: ret\n.data\n.globl pointer\npointer: .quad provider_one\n".into());
                    let link = |tag: &str, units: usize| {
                        let mut c = Command::new(bald_executable());
                        c.args([
                            "--no-fork",
                            "--threads=1",
                            "--stats",
                            "/incremental",
                            "/nodefaultlib",
                            "/entry:entry",
                            "/subsystem:console",
                            "/opt:noref",
                            "/safeseh:no",
                            "/machine:x64",
                        ]);
                        if auto {
                            c.arg("--enable-auto-import");
                        }
                        if pdb {
                            c.arg("/debug:full")
                                .arg(format!("/pdb:{}", t.path(&format!("{tag}.pdb")).display()));
                        }
                        c.arg(format!("/out:{}", t.path(&format!("{tag}.exe")).display()));
                        for n in 0..=units {
                            c.arg(t.path(&format!("crate.{n}.rcgu.o")));
                        }
                        let output = c
                            .arg(t.path("members.lib"))
                            .env("BALD_CACHE", t.path(&format!("{tag}.cache")))
                            .output()
                            .unwrap();
                        assert!(
                            output.status.success(),
                            "{}",
                            String::from_utf8_lossy(&output.stderr)
                        );
                        String::from_utf8(output.stderr).unwrap()
                    };
                    let steps: &[usize] = if birth_member {
                        &[0, 0, 1, 1, 2, 2, 1]
                    } else {
                        &[0, 1, 1, 2, 2, 1, 0, 1]
                    };
                    let mut generation = None;
                    for (step, &units) in steps.iter().enumerate() {
                        let provider = if birth_member {
                            "provider_two"
                        } else {
                            "provider_one"
                        };
                        let value = if birth_member { 22 + step } else { 11 };
                        if birth_member && step > 0 {
                            compile(
                                two,
                                format!(
                                    ".data\n.globl provider_two\nprovider_two: .long {value}\n"
                                ),
                            );
                            // The thin container and its index deliberately stay unchanged.
                            if !thin {
                                archive();
                            }
                        }
                        for n in 1..=units {
                            compile(
                                &format!("crate.{n}.rcgu.o"),
                                format!(
                                    ".data\n.globl added_{n}\nadded_{n}: .long {}\n.globl reference_{n}\nreference_{n}: .quad {provider}\n",
                                    100 * n + step
                                ),
                            );
                        }
                        let log = link("warm", units);
                        let fresh = format!("fresh{step}");
                        link(&fresh, units);
                        let bytes = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
                        let state = State::decode(&bytes).unwrap();
                        if step > 0 {
                            // An unselected thin member is not an input: editing
                            // it alone leaves a null link, as fresh links agree.
                            assert!(
                                log.contains("patch-link:") || log.contains("null-link:"),
                                "thin={thin} auto={auto} pdb={pdb} birth={birth_member} step={step}: {log}"
                            );
                            assert_eq!(generation, Some(state.generation));
                        }
                        generation = Some(state.generation);
                        for tag in ["warm", fresh.as_str()] {
                            let bytes =
                                std::fs::read(t.path(&format!("{tag}.cache.pe-incr"))).unwrap();
                            let state = State::decode(&bytes).unwrap();
                            let image = std::fs::read(t.path(&format!("{tag}.exe"))).unwrap();
                            for n in 1..=units {
                                let suffix = format!("crate.{n}.rcgu.o");
                                let owner = state
                                    .objects
                                    .iter()
                                    .find(|o| o.name.ends_with(&suffix))
                                    .unwrap();
                                let (out, off) = if let Some(detail) = &owner.detail {
                                    let data = detail
                                        .sections
                                        .iter()
                                        .find(|s| s.key.starts_with(b".data"))
                                        .unwrap();
                                    (data.out, data.off)
                                } else {
                                    let &(out, off, _) = owner
                                        .ranges
                                        .iter()
                                        .find(|(out, _, len)| {
                                            *len >= 12
                                                && state.outputs[*out as usize].name == b".data"
                                        })
                                        .unwrap();
                                    (out, off)
                                };
                                let at = (state.outputs[out as usize].file_off + off) as usize;
                                assert_eq!(
                                    u32::from_le_bytes(image[at..at + 4].try_into().unwrap()),
                                    (100 * n + step) as u32
                                );
                                let Some(Resolved::Defined { rva, .. }) =
                                    state.resolve(provider.as_bytes())
                                else {
                                    panic!("missing input provider");
                                };
                                assert_eq!(
                                    u64::from_le_bytes(image[at + 4..at + 12].try_into().unwrap()),
                                    state.image_base + rva
                                );
                                let data = state
                                    .outputs
                                    .iter()
                                    .find(|s| s.rva <= rva && rva + 4 <= s.rva + s.size)
                                    .unwrap();
                                let offset = (data.file_off + rva - data.rva) as usize;
                                assert_eq!(
                                    u32::from_le_bytes(
                                        image[offset..offset + 4].try_into().unwrap()
                                    ),
                                    value as u32
                                );
                            }
                        }
                        let follow = link("warm", units);
                        assert!(
                            follow.contains("null-link:"),
                            "thin={thin} auto={auto} pdb={pdb} birth={birth_member} step={step}: {follow}"
                        );
                    }
                }
            }
        }
    }
}
