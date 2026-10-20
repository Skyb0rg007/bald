//! A per-name definer proof must not load an unchanged owner's complete facts.
use bald_pe_incr_model::Resolved;
use bald_pe_incr_provider_facts::codec::Owner;
use bald_pe_incr_state::state::{State, name_key};
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, read_at_rva, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;
fn derived_store(dir: &Path) -> PathBuf {
    let mut pending = vec![dir.to_owned()];
    let mut found = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".pe-reuse")
                && !path
                    .components()
                    .any(|part| part.as_os_str().to_string_lossy().starts_with("fresh-"))
            {
                found.push(path);
            }
        }
    }
    assert_eq!(found.len(), 1);
    found.pop().unwrap()
}
fn corrupt_unneeded_owner(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let word = |b: &[u8]| usize::try_from(u64::from_le_bytes(b.try_into().unwrap())).unwrap();
    let footer = bytes.len() - 32;
    assert_eq!(&bytes[footer..footer + 8], b"BRUSE004");
    let index_len = word(&bytes[footer + 8..footer + 16]);
    let start = footer - index_len;
    let owners: Vec<_> = bytes[start + 16..footer]
        .as_chunks::<48>()
        .0
        .iter()
        .filter_map(|entry| {
            let offset = word(&entry[16..24]);
            let size = word(&entry[24..32]);
            let row = Owner::decode(&bytes[offset..offset + size])?;
            row.bindings
                .iter()
                .any(|b| b.key == name_key(b"values") && b.kind == 3 && b.value == 32)
                .then_some(offset)
        })
        .collect();
    assert_eq!(owners.len(), 1);
    // Corrupt only this payload. The sealed index and the independently
    // authenticated per-name definer facts remain intact.
    bytes[owners[0] + 8] ^= 1;
    std::fs::write(path, bytes).unwrap();
}
#[test]
fn unchanged_definer_uses_its_name_proof_and_changed_owner_requires_its_complete_proof() {
    if !tools() || !has("llvm-dlltool") {
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("provider.def"),
        "LIBRARY provider.dll\nEXPORTS\nvalues DATA\n",
    )
    .unwrap();
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386:x86-64", "-d"])
        .arg(t.path("provider.def"))
        .arg("-l")
        .arg(t.path("provider.lib")));
    let compile = |name: &str, text: String| {
        std::fs::write(t.path(&format!("{name}.s")), text).unwrap();
        run(Command::new("clang")
            .args(["-target", "x86_64-w64-windows-gnu", "-c"])
            .arg(t.path(&format!("{name}.s")))
            .arg("-o")
            .arg(t.path(&format!("{name}.obj"))));
    };
    compile("consumer",".text\n.globl entry,_pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n.data\n.globl pointer\npointer: .quad values+12\n".into());
    let link = |fresh: bool, generation: usize| {
        let prefix = if fresh {
            format!("fresh-{generation}")
        } else {
            "warm".into()
        };
        let mut command = Command::new(bald_executable());
        command
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--enable-auto-import",
                "/incremental",
                "/nodefaultlib",
                "/entry:entry",
                "/subsystem:console",
                "/opt:noref",
                "/safeseh:no",
                "/machine:x64",
            ])
            .arg(format!(
                "/out:{}",
                t.path(&format!("{prefix}.exe")).display()
            ))
            .arg(t.path("consumer.obj"))
            .arg(t.path("one.obj"))
            .arg(t.path("two.obj"))
            .arg(t.path("provider.lib"))
            .env("BALD_CACHE", t.path(&format!("{prefix}.cache")));
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let log = String::from_utf8(output.stderr).unwrap();
        let bytes = std::fs::read(t.path(&format!("{prefix}.cache.pe-incr"))).unwrap();
        let state = State::decode(&bytes).unwrap();
        let Some(Resolved::Defined { rva, .. }) = state.resolve(b"values") else {
            panic!("COMMON not defined");
        };
        let expected = state.image_base + rva + 12;
        let Some(Resolved::Defined { rva, .. }) = state.resolve(b"pointer") else {
            panic!("consumer missing");
        };
        assert_eq!(
            read_at_rva(&t.path(&format!("{prefix}.exe")), rva, 8),
            expected.to_le_bytes()
        );
        log
    };
    for (generation, (one, two)) in [(64, 32), (128, 32), (128, 256), (512, 256)]
        .into_iter()
        .enumerate()
    {
        for (name, size) in [("one", one), ("two", two)] {
            compile(name, format!(".comm values,{size},2\n"));
        }
        if generation == 1 {
            corrupt_unneeded_owner(&derived_store(&t.path("")));
        }
        let log = link(false, generation);
        if matches!(generation, 1 | 3) {
            assert!(
                log.contains("patch-link:"),
                "generation={generation}: {log}"
            );
        }
        if generation == 2 {
            assert!(
                !log.contains("patch-link:"),
                "changed owner bypassed missing proof: {log}"
            );
        }
        link(true, generation);
        let before = std::fs::read(t.path("warm.exe")).unwrap();
        assert!(link(false, generation).contains("null-link:"));
        assert_eq!(std::fs::read(t.path("warm.exe")).unwrap(), before);
    }
}
