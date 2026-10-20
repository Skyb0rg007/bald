//! Changed declaration order requires current extraction even with unchanged archives.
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
                format!(".data\n.globl provider_{name}\nprovider_{name}: .long {value}\n"),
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
        for (step, (one, two)) in [("one", "two"), ("two", "one"), ("one", "two")]
            .into_iter()
            .enumerate()
        {
            compile(
                "consumer",
                format!(
                    ".text\n.globl entry\nentry: ret\n.data\n.globl pointer\npointer: .quad provider_{one},provider_{two}\n"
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
