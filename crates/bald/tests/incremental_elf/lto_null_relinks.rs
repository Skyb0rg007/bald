//! A link that ran LLVM's gold plugin may be reused when nothing changed,
//! but never patched: a native edit can change what LTO kept or inlined.
#![cfg(target_os = "linux")]
use bald_test_support_base::{
    bald_executable,
    elf_core::{TestDir, output_ok},
};
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

fn compile(t: &TestDir, name: &str, source: &str, options: &[&str]) {
    std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
    output_ok(
        Command::new("clang")
            .current_dir(t.dir.path())
            .args(["-O2", "-c", &format!("{name}.c"), "-o"])
            .arg(format!("{name}.o"))
            .args(options),
        "compile fixture",
    );
}

fn stats(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Relinks of the same program take the null path only while nothing changed.
fn relinked(text: &str) -> bool {
    text.contains("null-link")
}

#[test]
fn an_unchanged_lto_relink_reuses_the_output_and_any_edit_links_in_full() {
    let t = TestDir::new();
    let ld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    compile(&t, "a", "int a(int x){return x+1;}\n", &["-flto=thin"]);
    compile(&t, "main", "int a(int),n(int);int main(int c,char**v){return a(c)+n(c);}\n", &["-flto=thin"]);
    compile(&t, "n", "int n(int x){return x+10;}\n", &[]);
    let link = |extra: &[&str]| {
        let output = output_ok(
            Command::new("clang")
                .current_dir(t.dir.path())
                .env_remove("BALD_CACHE")
                .arg(format!("--ld-path={}", ld.display()))
                .args([
                    "-flto=thin",
                    "-Wl,--incremental",
                    "-Wl,--stats",
                    "-Wl,--no-fork",
                    "main.o",
                    "a.o",
                    "n.o",
                    "-o",
                    "out",
                ])
                .args(extra),
            "link fixture",
        );
        let status = Command::new(t.path("out")).status().unwrap().code().unwrap();
        (stats(&output), status)
    };
    let (first, status) = link(&[]);
    assert!(!relinked(&first), "{first}");
    assert_eq!(status, 13);
    let (again, status) = link(&[]);
    assert!(relinked(&again), "an unchanged LTO relink reuses the output: {again}");
    assert_eq!(status, 13);

    compile(&t, "n", "int n(int x){return x+20;}\n", &[]);
    let (native, status) = link(&[]);
    assert!(!relinked(&native) && !native.contains("patch-link"), "a native edit links in full: {native}");
    assert!(native.contains("only an unchanged relink"), "{native}");
    assert_eq!(status, 23);
    assert!(relinked(&link(&[]).0));

    compile(&t, "a", "int a(int x){return x+2;}\n", &["-flto=thin"]);
    let (bitcode, status) = link(&[]);
    assert!(!relinked(&bitcode) && !bitcode.contains("patch-link"), "{bitcode}");
    assert_eq!(status, 24);
    assert!(relinked(&link(&[]).0));

    // An option this proof does not know keeps every relink in full.
    let unknown = ["-Wl,-mllvm,-inline-threshold=100"];
    link(&unknown);
    let (vetoed, status) = link(&unknown);
    assert!(!relinked(&vetoed), "{vetoed}");
    assert_eq!(status, 24);
}

#[test]
fn a_replaced_plugin_links_in_full() {
    let t = TestDir::new();
    let found = bald_test_support_dynamic::elf_dynamic::clang_llvmgold_path().expect("clang's LLVMgold.so");
    let plugin = t.path("LLVMgold.so");
    std::fs::copy(found, &plugin).unwrap();
    // The copy keeps the original's mode, which a packaged plugin need not
    // let its user write (Nix's store is read-only).
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o644)).unwrap();
    compile(&t, "a", "int entry(void){return 0;}\n", &["-flto"]);
    let ld = t.path("ld.bfd");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    let link =
        || {
            stats(&output_ok(
                Command::new(&ld)
                    .current_dir(t.dir.path())
                    .env_remove("BALD_CACHE")
                    .arg("-plugin")
                    .arg(&plugin)
                    .args(["--incremental", "--stats", "--no-fork", "-e", "entry", "a.o", "-o", "out"]),
                "link fixture",
            ))
        };
    link();
    assert!(relinked(&link()), "an unchanged GNU-mode LTO relink reuses the output");
    let file = std::fs::File::options().write(true).open(&plugin).unwrap();
    file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600)).unwrap();
    // A file changed this recently could change again unseen, whatever its times say.
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!relinked(&link()), "a replaced plugin links in full");
    let last = link();
    assert!(relinked(&last), "{last}");
}

#[test]
fn an_incremental_thinlto_link_keeps_a_cache_beside_its_relink_cache() {
    let t = TestDir::new();
    let ld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    compile(&t, "a", "int a(int x){return x+1;}\n", &["-flto=thin"]);
    compile(&t, "main", "int a(int);int main(int c,char**v){return a(c);}\n", &["-flto=thin"]);
    let link = |out: &str, extra: &[&str]| {
        output_ok(
            Command::new("clang")
                .current_dir(t.dir.path())
                .env_remove("BALD_CACHE")
                .arg(format!("--ld-path={}", ld.display()))
                .args(["-flto=thin", "-Wl,--no-fork", "main.o", "a.o", "-o", out])
                .args(extra),
            "link fixture",
        );
        assert_eq!(Command::new(t.path(out)).status().unwrap().code(), Some(2));
    };
    let entries = |dir: &str| std::fs::read_dir(t.path(dir)).map_or(0, |entries| entries.count());
    link("auto", &["-Wl,--incremental"]);
    assert!(entries("auto.bald-cache.d/auto.bald-cache.thinlto") >= 2, "both modules are cached");
    link("plain", &[]);
    assert!(!t.path("plain.bald-cache.d/plain.bald-cache.thinlto").exists(), "only --incremental keeps one");
    std::fs::create_dir(t.path("own")).unwrap();
    link("named", &["-Wl,--incremental", "-Wl,--thinlto-cache-dir=own"]);
    assert!(
        entries("own") >= 2 && !t.path("named.bald-cache.d/named.bald-cache.thinlto").exists(),
        "a named cache is used instead"
    );
}

#[test]
fn an_unchanged_gcc_lto_relink_reuses_the_output_and_an_edit_links_in_full() {
    let wrapper = Command::new("gcc").arg("-print-prog-name=lto-wrapper").output();
    if !wrapper.is_ok_and(|output| std::path::Path::new(String::from_utf8_lossy(&output.stdout).trim()).is_file()) {
        eprintln!("skipping: GCC LTO support missing");
        return;
    }
    let t = TestDir::new();
    std::fs::create_dir(t.path("bin")).unwrap();
    bald_test_support_base::bald_as(&t.path("bin"), "ld.bfd");
    bald_test_support_base::bald_as(&t.path("bin"), "ld.lld");
    let gcc = |name: &str, source: &str| {
        std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
        output_ok(
            Command::new("gcc").current_dir(t.dir.path()).args(["-O2", "-flto", "-c", &format!("{name}.c")]),
            "compile fixture",
        );
    };
    gcc("a", "int a(int x){return x+1;}\n");
    gcc("main", "int a(int);int main(int c,char**v){return a(c)+10;}\n");
    for personality in ["gnu", "lld"] {
        let link = |extra: &[&str]| {
            let output = output_ok(
                Command::new("gcc")
                    .current_dir(t.dir.path())
                    .env_remove("BALD_CACHE")
                    .arg(if personality == "gnu" { "-fuse-ld=bfd" } else { "-fuse-ld=lld" })
                    .args(["-O2", "-flto", "-Bbin", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork"])
                    .args(extra)
                    .args(["main.o", "a.o", "-o", "out"]),
                "link fixture",
            );
            (stats(&output), Command::new(t.path("out")).status().unwrap().code().unwrap())
        };
        let (first, status) = link(&[]);
        assert!(!relinked(&first), "{personality}: {first}");
        assert_eq!(status, 12);
        let (again, _) = link(&[]);
        assert!(relinked(&again), "{personality}: an unchanged GCC LTO relink reuses the output: {again}");
        gcc("a", "int a(int x){return x+2;}\n");
        let (edited, status) = link(&[]);
        assert!(!relinked(&edited) && !edited.contains("patch-link"), "{personality}: {edited}");
        assert_eq!(status, 13);
        assert!(relinked(&link(&[]).0));
        // Another option reaches lto-wrapper through COLLECT_GCC_OPTIONS.
        assert!(!relinked(&link(&["-O1"]).0), "{personality}");
        gcc("a", "int a(int x){return x+1;}\n");
    }
}

#[test]
fn an_incremental_gcc_15_lto_link_keeps_gcc_s_partition_cache() {
    // The newest GCC driver installed, if it is GCC 15 or later.
    let Some(gcc) = ["gcc-16", "gcc-15", "gcc"].into_iter().find(|gcc| {
        Command::new(gcc).arg("-dumpversion").output().is_ok_and(|output| {
            String::from_utf8_lossy(&output.stdout).split('.').next().and_then(|major| major.trim().parse().ok())
                >= Some(15)
        })
    }) else {
        eprintln!("skipping: no GCC 15 or later");
        return;
    };
    let t = TestDir::new();
    std::fs::create_dir(t.path("bin")).unwrap();
    bald_test_support_base::bald_as(&t.path("bin"), "ld.bfd");
    bald_test_support_base::bald_as(&t.path("bin"), "ld.lld");
    let compile = |name: &str, source: &str| {
        std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
        output_ok(
            Command::new(gcc).current_dir(t.dir.path()).args(["-O2", "-flto", "-c", &format!("{name}.c")]),
            "compile fixture",
        );
    };
    compile("a", "int a(int x){return x+1;}\n");
    compile("main", "int a(int);int main(int c,char**v){return a(c)+10;}\n");
    let link = |extra: &[&str]| {
        output_ok(
            Command::new(gcc)
                .current_dir(t.dir.path())
                .env_remove("BALD_CACHE")
                .arg("-fuse-ld=bfd")
                .args(["-O2", "-flto", "-Bbin", "-Wl,--incremental", "-Wl,--no-fork"])
                .args(extra)
                .args(["main.o", "a.o", "-o", "out"]),
            "link fixture",
        );
        Command::new(t.path("out")).status().unwrap().code().unwrap()
    };
    assert_eq!(link(&[]), 12);
    let cache = t.path("out.bald-cache.d/out.bald-cache.gcc-lto");
    let partitions =
        || std::fs::read_dir(&cache).unwrap().flatten().filter(|entry| entry.file_name() != ".bald-links").count();
    assert!(partitions() > 0, "GCC's cache holds the partitions");
    compile("a", "int a(int x){return x+2;}\n");
    assert_eq!(link(&[]), 13, "an edit links with the cache, which GCC's plugin left intact");
    assert_eq!(std::fs::read_dir(cache.join(".bald-links")).unwrap().count(), 0, "the plugin deleted its links");
    std::fs::create_dir(t.path("own")).unwrap();
    compile("a", "int a(int x){return x+3;}\n");
    assert_eq!(link(&["-flto-incremental=own"]), 14);
    assert!(std::fs::read_dir(t.path("own")).unwrap().count() > 0, "a named cache is used instead");
}
