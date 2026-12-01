use bald_test_support_verdict::Verdict;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn clang_wasm() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let Ok(probe) = tempfile::tempdir() else {
            return false;
        };
        Command::new("clang")
            .args(["--target=wasm32", "-c", "-x", "c", "-", "-o"])
            .arg(probe.path().join("probe.o"))
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|output| output.status.success())
    })
}

fn skip() -> bool {
    if !clang_wasm() {
        eprintln!("skipping: clang without the WebAssembly backend");
        return true;
    }
    false
}

struct Relink {
    dir: tempfile::TempDir,
    inputs: Vec<String>,
    flags: Vec<String>,
}

impl Relink {
    fn new(flags: &[&str]) -> Self {
        Relink {
            dir: tempfile::tempdir().unwrap(),
            inputs: Vec::new(),
            flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn compile(&self, name: &str, source: &str, cflags: &[&str]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        let out = Command::new("clang")
            .args(["--target=wasm32", "-c"])
            .args(cflags)
            .arg(&path)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        object
    }

    fn add(&mut self, name: &str, source: &str, cflags: &[&str]) {
        let object = self.compile(name, source, cflags);
        self.inputs.push(object.to_string_lossy().into_owned());
    }

    /// Link to `output`; a scratch output never uses the cache. Scratch
    /// links keep the file name, which names the module. Others name a
    /// cache, which turns caching on without `--incremental`.
    fn link(&self, output: &str, extra: &[&str]) -> Output {
        self.link_with_env(output, extra, &[])
    }

    /// [`Relink::link`] with environment variables `envs` set.
    fn link_with_env(&self, output: &str, extra: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut command = Command::new(bald_test_support_base::bald_executable());
        command.envs(envs.iter().copied());
        if output.starts_with("scratch/") {
            std::fs::create_dir_all(self.path("scratch")).unwrap();
            command.env("BALD_CACHE", "0");
        } else {
            command.env("BALD_CACHE", self.path(&format!("{output}.cache")));
        }
        command
            .args(["-flavor", "wasm", "--stats", "--no-entry", "-o"])
            .arg(self.path(output))
            .args(&self.flags)
            .args(extra)
            .args(&self.inputs)
            .output()
            .unwrap()
    }
}

/// `run()`'s result under Node, when Node is available.
fn run(path: &Path) -> Option<String> {
    let script = "const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
        console.log(new WebAssembly.Instance(m, {}).exports.run())";
    let out = Command::new("node").args(["-e", script]).arg(path).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[track_caller]
fn verdict(out: &Output) -> Verdict {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    if err.contains("replace-link") {
        Verdict::Replace
    } else if err.contains("patch-link") {
        Verdict::Patch
    } else if err.contains("null-link") {
        Verdict::Null
    } else {
        Verdict::Full
    }
}

/// Relink into `out.wasm` expecting `want`, and check the image against a
/// scratch link of the same inputs.
#[track_caller]
fn relink(t: &Relink, extra: &[&str], want: Verdict) {
    assert_eq!(verdict(&t.link("out.wasm", extra)), want);
    let scratch_map = format!("--Map={}", t.path("scratch/map.txt").display());
    let scratch_args: Vec<_> =
        extra.iter().map(|&arg| if arg.starts_with("--Map=") { scratch_map.as_str() } else { arg }).collect();
    assert_eq!(verdict(&t.link("scratch/out.wasm", &scratch_args)), Verdict::Full);
    let read = |name| std::fs::read(t.path(name)).unwrap();
    assert!(read("out.wasm") == read("scratch/out.wasm"), "relinked output differs from a scratch link");
}

const VALUE_C: &str = "int helper(int x);\nint value(int x) { return helper(x) + VALUE; }\n";
const MAIN_C: &str = "int helper(int x) { return x * 2; }\nint value(int);\n\
    __attribute__((export_name(\"run\"))) int run(void) { return value(5); }\n";

fn two_objects(flags: &[&str]) -> Relink {
    let mut t = Relink::new(flags);
    t.add("value.c", VALUE_C, &["-O1", "-DVALUE=42"]);
    t.add("main.c", MAIN_C, &["-O1"]);
    t
}

#[test]
fn unchanged_relinks_leave_the_output_alone() {
    if skip() {
        return;
    }
    let t = two_objects(&[]);
    relink(&t, &[], Verdict::Full);
    relink(&t, &[], Verdict::Null);
    // A rebuild to the same bytes is still unchanged.
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=42"]);
    relink(&t, &[], Verdict::Null);
    // The next link after a full or patch one proves against the new inputs.
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=7"]);
    assert_ne!(verdict(&t.link("out.wasm", &[])), Verdict::Null);
    relink(&t, &[], Verdict::Null);
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=1000"]);
    relink(&t, &[], Verdict::Patch);
    relink(&t, &[], Verdict::Null);
}

#[test]
fn edited_outputs_relink_and_deleted_maps_are_restored() {
    if skip() {
        return;
    }
    let t = two_objects(&[]);
    relink(&t, &[], Verdict::Full);
    // Someone else wrote the output.
    std::fs::write(t.path("out.wasm"), b"\0asm\x01\0\0\0").unwrap();
    relink(&t, &[], Verdict::Full);
    // A sealed map is restored even when the build system deleted it.
    let map = t.path("map.txt");
    let map = map.to_str().unwrap();
    relink(&t, &[&format!("--Map={map}")], Verdict::Full);
    let expected = std::fs::read(map).unwrap();
    std::fs::remove_file(map).unwrap();
    relink(&t, &[&format!("--Map={map}")], Verdict::Null);
    assert_eq!(std::fs::read(map).unwrap(), expected);
    std::fs::write(map, b"edited by someone else").unwrap();
    relink(&t, &[&format!("--Map={map}")], Verdict::Null);
    assert_eq!(std::fs::read(map).unwrap(), expected);
    // A corrupted retained record cannot vouch for the map.
    let artifact = t.path("out.wasm.cache.relink-map");
    std::fs::write(&artifact, b"invalid map proof").unwrap();
    relink(&t, &[&format!("--Map={map}")], Verdict::Full);
    relink(&t, &[&format!("--Map={map}")], Verdict::Null);
}

#[test]
fn output_edits_that_restore_the_mtime_relink_in_full() {
    if skip() {
        return;
    }
    let t = two_objects(&[]);
    relink(&t, &[], Verdict::Full);
    relink(&t, &[], Verdict::Null);
    // One byte changed in place, the mtime put back (`touch -r`): only the
    // ctime tells (Windows keeps none in the metadata bald reads; see the
    // PE test of the same name).
    let output = t.path("out.wasm");
    let mtime = std::fs::metadata(&output).unwrap().modified().unwrap();
    let mut bytes = std::fs::read(&output).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&output, &bytes).unwrap();
    let file = std::fs::File::options().write(true).open(&output).unwrap();
    file.set_modified(mtime).unwrap();
    drop(file);
    if cfg!(unix) {
        relink(&t, &[], Verdict::Full);
        relink(&t, &[], Verdict::Null);
    }
}

#[test]
fn a_library_found_earlier_on_the_search_path_relinks() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&[]);
    t.add("value.c", VALUE_C, &["-O1", "-DVALUE=1"]);
    let main = t.compile("main.c", MAIN_C, &["-O1"]);
    for dir in ["first", "second"] {
        std::fs::create_dir(t.path(dir)).unwrap();
    }
    let archive = t.path("second/libmain.a");
    let ar = Command::new("llvm-ar").arg("rc").arg(&archive).arg(&main).status();
    if !ar.is_ok_and(|status| status.success()) {
        eprintln!("skipping: llvm-ar unavailable");
        return;
    }
    let search = [format!("-L{}", t.path("first").display()), format!("-L{}", t.path("second").display())];
    let args = [search[0].as_str(), search[1].as_str(), "-lmain"];
    relink(&t, &args, Verdict::Full);
    relink(&t, &args, Verdict::Null);
    std::fs::copy(&archive, t.path("first/libmain.a")).unwrap();
    relink(&t, &args, Verdict::Full);
    relink(&t, &args, Verdict::Null);
}

/// `calls` is zero-filled BSS, which no data segment holds.
const TABLE_C: &str = "int helper(int x);\nint table[4] = {TABLE};\nstatic int calls;\n\
    int value(int x) { calls += 0; return helper(x) + VALUE + table[x & 3] + calls; }\n";

fn table(value: u32, table: &str) -> Vec<String> {
    vec!["-O1".into(), format!("-DVALUE={value}"), format!("-DTABLE={table}")]
}

/// Function bodies and data payloads that keep their sizes are copied into
/// the output; their relocated fields keep the old output's bytes.
#[test]
fn same_size_code_and_data_edits_patch() {
    if skip() {
        return;
    }
    for flags in [&[][..], &["--gc-sections", "--strip-debug"], &["-g"]] {
        let (link_flags, cflags): (Vec<&str>, Vec<&str>) = flags.iter().partition(|flag| flag.starts_with("--"));
        let compile = |t: &Relink, value, data: &str| {
            let mut options = table(value, data);
            options.extend(cflags.iter().map(|flag| (*flag).to_owned()));
            // Changing a -D value must change only code/data, not a compiler
            // command line embedded in .debug_str. Keep DWARF itself enabled.
            if cflags.contains(&"-g") {
                options.push("-gno-record-command-line".into());
            }
            let options: Vec<&str> = options.iter().map(String::as_str).collect();
            t.compile("value.c", TABLE_C, &options);
        };
        let mut t = Relink::new(&link_flags);
        t.add("main.c", MAIN_C, &["-O1"]);
        compile(&t, 42, "1,2,3,4");
        t.inputs.push(t.path("value.o").to_string_lossy().into_owned());
        relink(&t, &[], Verdict::Full);
        compile(&t, 43, "1,2,3,4");
        relink(&t, &[], Verdict::Patch);
        assert_eq!(run(&t.path("out.wasm")).as_deref().unwrap_or("55"), "55");
        compile(&t, 43, "5,6,7,8");
        relink(&t, &[], Verdict::Patch);
        assert_eq!(run(&t.path("out.wasm")).as_deref().unwrap_or("59"), "59");
        relink(&t, &[], Verdict::Null);
    }
}

/// Archive members patch like loose objects, and a member the link left out
/// may change as long as it defines the same names.
#[test]
fn archive_members_patch() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&[]);
    t.add("main.c", MAIN_C, &["-O1"]);
    let unused = "int unused(int x) { return x + UNUSED; }\n";
    let value = t.compile("value.c", TABLE_C, &["-O1", "-DVALUE=1", "-DTABLE=1,2,3,4"]);
    let other = t.compile("unused.c", unused, &["-O1", "-DUNUSED=1"]);
    let archive = t.path("libvalue.a");
    // `rc` replaces members in place, keeping their order.
    let pack = || {
        Command::new("llvm-ar")
            .arg("rc")
            .arg(&archive)
            .args([&value, &other])
            .status()
            .is_ok_and(|status| status.success())
    };
    if !pack() {
        eprintln!("skipping: llvm-ar unavailable");
        return;
    }
    t.inputs.push(archive.to_string_lossy().into_owned());
    relink(&t, &[], Verdict::Full);
    t.compile("value.c", TABLE_C, &["-O1", "-DVALUE=2", "-DTABLE=1,2,3,4"]);
    assert!(pack());
    relink(&t, &[], Verdict::Patch);
    t.compile("unused.c", unused, &["-O1", "-DUNUSED=2"]);
    assert!(pack());
    relink(&t, &[], Verdict::Patch);
    // Now it defines another name, which could change what the link selects.
    t.compile("unused.c", "int unused2(int x) { return x; }\n", &["-O1"]);
    assert!(pack());
    relink(&t, &[], Verdict::Full);
}

/// Archive members are known by name and position, not by offset: a member
/// that changes size moves the ones after it without renaming them.
#[test]
fn archive_members_moved_by_an_earlier_member_patch() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&[]);
    t.add("main.c", MAIN_C, &["-O1"]);
    let unused = |body: &str| format!("int unused(int x) {{ {body} }}\n");
    let other = t.compile("unused.c", &unused("return x;"), &["-O1"]);
    let value = t.compile("value.c", TABLE_C, &["-O1", "-DVALUE=1", "-DTABLE=1,2,3,4"]);
    let archive = t.path("libvalue.a");
    let pack = || {
        let _ = std::fs::remove_file(&archive);
        Command::new("llvm-ar")
            .arg("rc")
            .arg(&archive)
            .args([&other, &value])
            .status()
            .is_ok_and(|status| status.success())
    };
    if !pack() {
        eprintln!("skipping: llvm-ar unavailable");
        return;
    }
    t.inputs.push(archive.to_string_lossy().into_owned());
    relink(&t, &[], Verdict::Full);
    // The unlinked first member grows; the linked one after it moves.
    t.compile("unused.c", &unused("int y = x * 3; return y * y + x / 7;"), &["-O1"]);
    t.compile("value.c", TABLE_C, &["-O1", "-DVALUE=2", "-DTABLE=1,2,3,4"]);
    assert!(pack());
    relink(&t, &[], Verdict::Patch);
}

/// Rehash content-derived IDs over patched output, including chained edits
/// and reversions. Every patch must match the normal writer byte for byte.
#[test]
fn content_build_ids_follow_patches() {
    if skip() {
        return;
    }
    for id in ["--build-id=fast", "--build-id=sha1", "--build-id=0x1234"] {
        let t = two_objects(&[id]);
        relink(&t, &[], Verdict::Full);
        relink(&t, &[], Verdict::Null);
        for value in [43, 44, 42, 43] {
            t.compile("value.c", VALUE_C, &["-O1", &format!("-DVALUE={value}")]);
            relink(&t, &[], Verdict::Patch);
            relink(&t, &[], Verdict::Null);
            if let Some(result) = run(&t.path("out.wasm")) {
                assert_eq!(result, (value + 10).to_string());
            }
        }
    }
}

/// A PIC module's data sits at `__memory_base`, in one segment.
#[test]
fn pic_code_and_data_patch() {
    if skip() {
        return;
    }
    for output in ["--shared", "-pie"] {
        let mut t = Relink::new(&["--experimental-pic", output]);
        let pic = |value, data: &str| {
            let mut options = table(value, data);
            options.push("-fPIC".into());
            options
        };
        let options = pic(1, "1,2,3,4");
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        t.add("value.c", TABLE_C, &options);
        t.add("main.c", MAIN_C, &["-O1", "-fPIC"]);
        relink(&t, &[], Verdict::Full);
        let options = pic(2, "5,6,7,8");
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        t.compile("value.c", TABLE_C, &options);
        relink(&t, &[], Verdict::Patch);
    }
}

const GROW_C: &str = "int helper(int x);\n\
    int value(int x) { int a = helper(x) + 40; GROW return a; }\n";

fn grow(t: &Relink, steps: &str) {
    let source = GROW_C.replace("GROW", steps);
    t.compile("value.c", &source, &["-O1"]);
}

/// Under `--incremental` bodies retain their function indices across both
/// in-slot edits and CODE reflow into a larger canonical slot.
#[test]
fn incremental_bodies_grow_and_shrink_in_place() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental"]);
    t.add("main.c", MAIN_C, &["-O1"]);
    grow(&t, "");
    t.inputs.push(t.path("value.o").to_string_lossy().into_owned());
    relink(&t, &[], Verdict::Full);
    grow(&t, "a += x;");
    relink(&t, &[], Verdict::Patch);
    assert_eq!(run(&t.path("out.wasm")).as_deref().unwrap_or("55"), "55");
    grow(&t, "");
    relink(&t, &[], Verdict::Patch);
    // A new canonical slot reframes CODE and moves following data safely.
    grow(&t, &"a = a * 3 + x;".repeat(12));
    relink(&t, &[], Verdict::Patch);
    relink(&t, &[], Verdict::Null);
    // A named cache can also reframe unpadded bodies without --incremental.
    let mut t = Relink::new(&[]);
    t.add("main.c", MAIN_C, &["-O1"]);
    grow(&t, "");
    t.inputs.push(t.path("value.o").to_string_lossy().into_owned());
    relink(&t, &[], Verdict::Full);
    grow(&t, "a += x;");
    relink(&t, &[], Verdict::Patch);
}

/// A plain link of objects with debug information is incremental by
/// default and keeps a cache beside its output; one of objects without, or
/// with `--no-incremental`, keeps none, so a one-off link pays nothing and
/// leaves nothing beside its output.
#[test]
fn only_incremental_links_keep_a_cache() {
    if skip() {
        return;
    }
    for debug in [false, true] {
        let mut t = Relink::new(&[]);
        let cflags: &[&str] = if debug { &["-O1", "-g"] } else { &["-O1"] };
        t.add("value.c", VALUE_C, &[cflags, &["-DVALUE=42"]].concat());
        t.add("main.c", MAIN_C, cflags);
        let names = |stem: &str, flags: &[&str]| {
            let mut verdicts = Vec::new();
            for _ in 0..2 {
                let out = Command::new(bald_test_support_base::bald_executable())
                    .env_remove("BALD_CACHE")
                    .env_remove("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL")
                    .args(["-flavor", "wasm", "--stats", "--no-entry", "-o"])
                    .arg(t.path(&format!("{stem}.wasm")))
                    .args(flags)
                    .args(&t.inputs)
                    .output()
                    .unwrap();
                verdicts.push(verdict(&out));
            }
            let mut names: Vec<_> = std::fs::read_dir(t.dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.starts_with(&format!("{stem}.")))
                .collect();
            names.sort();
            (verdicts, names)
        };
        let (verdicts, kept) = names("full", &["--no-incremental"]);
        assert_eq!(verdicts, [Verdict::Full, Verdict::Full]);
        assert_eq!(kept, ["full.wasm"]);
        let (verdicts, kept) = names("default", &[]);
        assert_eq!(verdicts[0], Verdict::Full);
        if debug {
            assert_ne!(verdicts[1], Verdict::Full, "an unchanged default relink reuses its cache");
            assert!(kept.len() > 1, "{kept:?}");
        } else {
            assert_eq!(verdicts[1], Verdict::Full);
            assert_eq!(kept, ["default.wasm"]);
        }
    }
}

/// A patch writes the output in place; another name for the same file
/// would see it change, so such outputs relink in full and are replaced.
#[cfg(unix)]
#[test]
fn shared_outputs_relink_in_full() {
    if skip() {
        return;
    }
    let t = two_objects(&[]);
    relink(&t, &[], Verdict::Full);
    std::fs::hard_link(t.path("out.wasm"), t.path("deployed.wasm")).unwrap();
    let deployed = std::fs::read(t.path("deployed.wasm")).unwrap();
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=43"]);
    relink(&t, &[], Verdict::Full);
    assert_eq!(std::fs::read(t.path("deployed.wasm")).unwrap(), deployed);
    // The full link replaced the file, so it is no longer shared.
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=44"]);
    relink(&t, &[], Verdict::Patch);
}

/// An object given twice links as two objects with one name; a placement
/// cannot say which copy it belongs to, so a change relinks in full.
#[test]
fn inputs_given_twice_relink_in_full() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--allow-multiple-definition"]);
    t.add("main.c", MAIN_C, &["-O1"]);
    t.add("value.c", VALUE_C, &["-O1", "-DVALUE=42"]);
    let value = t.inputs[1].clone();
    t.inputs.push(value);
    relink(&t, &[], Verdict::Full);
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=43"]);
    relink(&t, &[], Verdict::Full);
}

/// `--emit-relocs` lists each relocation's output offset, so a body may
/// change only where its relocations stay put.
#[test]
fn emitted_relocations_follow_their_moved_fields() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental", "--emit-relocs"]);
    t.add("main.c", MAIN_C, &["-O1"]);
    grow(&t, "");
    t.inputs.push(t.path("value.o").to_string_lossy().into_owned());
    relink(&t, &[], Verdict::Full);
    // Growth before the call moves its relocation.
    let moved = GROW_C.replace("helper(x) + 40", "helper(x * 3) + 40");
    t.compile("value.c", &moved.replace("GROW", "a ^= 5;"), &["-O1"]);
    relink(&t, &[], Verdict::Patch);
    // Growth after it does not.
    t.compile("value.c", &moved.replace("GROW", "a ^= 5; a ^= 7;"), &["-O1"]);
    relink(&t, &[], Verdict::Patch);
}

/// A FIFO output is written through; with the cache on, the link must not
/// reopen it afterwards to prove or snapshot it, which would block forever.
#[cfg(unix)]
#[test]
fn cached_links_to_a_fifo_finish() {
    if skip() {
        return;
    }
    let t = two_objects(&[]);
    let fifo = t.path("out.pipe");
    if !Command::new("mkfifo").arg(&fifo).status().is_ok_and(|status| status.success()) {
        eprintln!("skipping: mkfifo unavailable");
        return;
    }
    for _ in 0..2 {
        let reader = std::thread::spawn({
            let fifo = fifo.clone();
            move || std::fs::read(fifo).unwrap()
        });
        let mut child = Command::new(bald_test_support_base::bald_executable())
            .env("BALD_CACHE", t.path("pipe.cache"))
            .args(["-flavor", "wasm", "--no-entry", "-o"])
            .arg(&fifo)
            .args(&t.inputs)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("link to a FIFO hung");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success());
        assert!(reader.join().unwrap().starts_with(b"\0asm"));
    }
}

/// Like wasm-ld, every output is created 0777 less the umask, scratch,
/// cached and relocatable alike, replacing an older mode.
#[cfg(unix)]
#[test]
fn outputs_take_executable_mode_less_umask() {
    use std::os::unix::fs::PermissionsExt;
    if skip() {
        return;
    }
    let t = two_objects(&[]);
    std::fs::write(t.path("old.wasm"), b"").unwrap();
    std::fs::set_permissions(t.path("old.wasm"), std::fs::Permissions::from_mode(0o644)).unwrap();
    for (umask, want) in [("002", 0o775), ("022", 0o755), ("077", 0o700)] {
        for (output, cache, extra) in [
            ("plain.wasm", "0", "--no-entry"),
            ("old.wasm", "0", "--no-entry"),
            ("cached.wasm", "mode-cache", "--no-entry"),
            ("partial.o", "0", "-r"),
        ] {
            let out = t.path(output);
            let _ = std::fs::remove_file(t.path("cached"));
            if output != "old.wasm" {
                let _ = std::fs::remove_file(&out);
            }
            let status = Command::new("sh")
                .arg("-c")
                .arg(format!("umask {umask} && exec \"$@\""))
                .arg("sh")
                .arg(bald_test_support_base::bald_executable())
                .args(["-flavor", "wasm", extra, "-o"])
                .arg(&out)
                .args(&t.inputs)
                .env("BALD_CACHE", if cache == "0" { "0".into() } else { t.path(cache) })
                .status()
                .unwrap();
            assert!(status.success());
            let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, want, "{output} under umask {umask}");
        }
    }
}

/// On a filesystem with coarse times the cache records the output's digest,
/// which full links and patches take from the bytes they wrote rather than
/// read back: the untouched output null-links against it, and an edit
/// within the tick, which moves no time, relinks. Skipped without FUSE.
#[cfg(unix)]
#[test]
fn coarse_times_prove_the_output_by_the_digest_it_was_written_with() {
    if skip() {
        return;
    }
    let Some(mount) = bald_test_support_relink::coarse_mount::CoarseMount::new() else {
        return;
    };
    let mut t = Relink { dir: tempfile::tempdir_in(mount.path()).unwrap(), inputs: Vec::new(), flags: Vec::new() };
    t.add("value.c", VALUE_C, &["-O1", "-DVALUE=42"]);
    t.add("main.c", MAIN_C, &["-O1"]);
    let output = t.path("out.wasm");
    let flip_last_byte = || {
        let bytes = std::fs::read(&output).unwrap();
        let last = bytes.len() - 1;
        let file = std::fs::File::options().write(true).open(&output).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&file, &[bytes[last] ^ 1], last as u64).unwrap();
    };
    bald_test_support_relink::coarse_mount::CoarseMount::start_of_second();
    relink(&t, &[], Verdict::Full);
    flip_last_byte();
    relink(&t, &[], Verdict::Full);
    relink(&t, &[], Verdict::Null);
    bald_test_support_relink::coarse_mount::CoarseMount::start_of_second();
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=7"]);
    relink(&t, &[], Verdict::Patch);
    relink(&t, &[], Verdict::Null);
    flip_last_byte();
    relink(&t, &[], Verdict::Full);
}

#[test]
fn resized_bodies_refresh_build_ids_and_following_data_offsets() {
    if skip() {
        return;
    }
    for id in ["--build-id=fast", "--build-id=sha1"] {
        let mut t = Relink::new(&["--incremental", id]);
        t.add("value.c", &GROW_C.replace("GROW", ""), &["-O1"]);
        t.add("main.c", MAIN_C, &["-O1"]);
        t.add("data.c", "volatile int table[3] = {1, 2, 3};", &["-O1"]);
        relink(&t, &[], Verdict::Full);
        for count in [12, 40, 1, 0, 20, 0] {
            grow(&t, &"a = a * 3 + x;".repeat(count));
            let helper = format!("int a = x * 2; {} return a;", "a = a * 3 + x;".repeat(count / 2));
            t.compile("main.c", &MAIN_C.replace("return x * 2;", &helper), &["-O1"]);
            t.compile("data.c", &format!("volatile int table[3] = {{{}, 2, 3}};", count + 1), &["-O1"]);
            relink(&t, &[], Verdict::Patch);
            relink(&t, &[], Verdict::Null);
        }
    }
}

#[test]
fn relocatable_wasm_relinks_keep_relocation_records_valid() {
    if skip() {
        return;
    }
    let t = two_objects(&["-r"]);
    relink(&t, &[], Verdict::Full);
    for value in [43, 44, 42] {
        t.compile("value.c", VALUE_C, &["-O1", &format!("-DVALUE={value}")]);
        relink(&t, &[], Verdict::Patch);
        relink(&t, &[], Verdict::Null);
    }
}

#[test]
fn maps_follow_code_reframing_and_are_retained_after_resizing() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental", "--build-id=sha1", "--export=table"]);
    // Volatile asm prevents LLVM from folding an arithmetic growth fixture
    // back into a few operations. This crosses body and CODE LEB boundaries.
    let nops = |count| format!("__asm__ volatile(\"{}\");", "nop\\n".repeat(count));
    t.add("value.c", &GROW_C.replace("GROW", &nops(0)), &["-O1"]);
    t.add("main.c", &MAIN_C.replace("return x * 2;", &format!("{} return x * 2;", nops(0))), &["-O1"]);
    t.add("data.c", "volatile int table[3] = {1, 2, 3};", &["-O1"]);
    let map = t.path("actual.map");
    let flag = format!("--Map={}", map.display());
    let scratch = format!("--Map={}", t.path("scratch.map").display());
    assert_eq!(verdict(&t.link("out.wasm", &[&flag])), Verdict::Full);
    let initial_image = std::fs::read(t.path("out.wasm")).unwrap();
    let node = Command::new("node").arg("--version").output().is_ok_and(|o| o.status.success());
    if !node {
        eprintln!("skipping: Node unavailable for the optional Wasm execution check");
    }
    for count in [1, 80, 160, 0, 12_000, 0] {
        grow(&t, &nops(count));
        let helper = format!("{} return x * 2;", nops(count / 2));
        t.compile("main.c", &MAIN_C.replace("return x * 2;", &helper), &["-O1"]);
        t.compile("data.c", &format!("volatile int table[3] = {{{}, 2, 3}};", count + 1), &["-O1"]);
        assert_eq!(verdict(&t.link("out.wasm", &[&flag])), Verdict::Patch);
        let written = std::fs::read(&map).unwrap();
        let image = std::fs::read(t.path("out.wasm")).unwrap();
        if count == 12_000 {
            assert!(image.len() > initial_image.len() + 12_000);
        }
        if count == 0 {
            assert_eq!(image, initial_image);
        }
        if node {
            assert_eq!(run(&t.path("out.wasm")).as_deref(), Some("50"));
        }
        assert_eq!(verdict(&t.link("scratch/out.wasm", &[&scratch])), Verdict::Full);
        assert_eq!(std::fs::read(t.path("out.wasm")).unwrap(), std::fs::read(t.path("scratch/out.wasm")).unwrap());
        assert_eq!(written, std::fs::read(t.path("scratch.map")).unwrap());
        std::fs::remove_file(&map).unwrap();
        assert_eq!(verdict(&t.link("out.wasm", &[&flag])), Verdict::Null);
        assert_eq!(std::fs::read(&map).unwrap(), written);
    }
}

#[test]
fn emitted_and_partial_relocations_follow_reframed_code_and_moved_fields() {
    if skip() {
        return;
    }
    for options in [vec!["--incremental", "--emit-relocs", "--build-id=sha1"], vec!["-r"], vec![]] {
        let mut t = Relink::new(&options);
        let source = |count| {
            format!(
                "int helper(int); int value(int x) {{ __asm__ volatile(\"{}\"); return helper(x) + 40; }}",
                "nop\\n".repeat(count)
            )
        };
        t.add("value.c", &source(0), &["-O1"]);
        t.add("main.c", MAIN_C, &["-O1"]);
        let map = t.path("actual.map");
        let actual = format!("--Map={}", map.display());
        let scratch = format!("--Map={}", t.path("scratch.map").display());
        assert_eq!(verdict(&t.link("out.wasm", &[&actual])), Verdict::Full);
        for count in [1, 80, 160, 0, 12_000, 0] {
            t.compile("value.c", &source(count), &["-O1"]);
            assert_eq!(verdict(&t.link("out.wasm", &[&actual])), Verdict::Patch);
            assert_eq!(verdict(&t.link("scratch/out.wasm", &[&scratch])), Verdict::Full);
            assert_eq!(std::fs::read(t.path("out.wasm")).unwrap(), std::fs::read(t.path("scratch/out.wasm")).unwrap());
            let expected = std::fs::read(t.path("scratch.map")).unwrap();
            assert_eq!(std::fs::read(&map).unwrap(), expected);
            std::fs::remove_file(&map).unwrap();
            assert_eq!(verdict(&t.link("out.wasm", &[&actual])), Verdict::Null);
            assert_eq!(std::fs::read(&map).unwrap(), expected);
            if options.contains(&"-r") {
                let out = Command::new(bald_test_support_base::bald_executable())
                    .args(["-flavor", "wasm", "--no-entry", "-o"])
                    .arg(t.path("linked.wasm"))
                    .arg(t.path("out.wasm"))
                    .env("BALD_CACHE", "0")
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            }
        }
    }
}

#[test]
fn structural_replans_reuse_bindings_and_rebuild_current_metadata() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental", "--emit-relocs", "--build-id=sha1"]);
    t.add("anchor.c", "__attribute__((noinline)) int fixed(int x){return x+1;} __attribute__((export_name(\"anchor\"))) int anchor(int x){return fixed(x)+2;}", &["-O1", "-g"]);
    let source = |added: bool, size: usize, call: bool| {
        format!(
            "int helper(int); volatile int table[{size}]={{1,2}}; {} int value(int x){{return helper(x)+40+table[x&1]{};}}",
            if added { "__attribute__((export_name(\"added\"))) int added(int x){return x+3;}" } else { "" },
            if call { "+added(x)" } else { "" }
        )
    };
    t.add("value.c", &source(false, 2, false), &["-O1", "-g"]);
    t.add("main.c", MAIN_C, &["-O1", "-g"]);
    relink(&t, &[], Verdict::Full);
    for (added, size, call) in [(true, 2, false), (true, 16, true), (false, 16, false), (false, 2, false)] {
        t.compile("value.c", &source(added, size, call), &["-O1", "-g"]);
        let output = t.link("out.wasm", &[]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(verdict(&t.link("scratch/out.wasm", &[])), Verdict::Full);
        assert_eq!(std::fs::read(t.path("out.wasm")).unwrap(), std::fs::read(t.path("scratch/out.wasm")).unwrap());
        assert_eq!(
            run(&t.path("out.wasm")).as_deref().unwrap_or(if call { "60" } else { "52" }),
            if call { "60" } else { "52" }
        );
    }
}

fn wasm_section(bytes: &[u8], id: u8) -> &[u8] {
    let mut input = bald_wasm_binary::binary::Reader::new(&bytes[8..]);
    while !input.done() {
        let kind = input.byte().unwrap();
        let len = input.u32().unwrap();
        let payload = input.take(len as usize).unwrap();
        if kind == id {
            return payload;
        }
    }
    panic!("missing Wasm section {id}")
}

fn named_function_offset(bytes: &[u8], name: &str) -> usize {
    use bald_wasm_binary::binary::Reader;
    let mut input = Reader::new(&bytes[8..]);
    while !input.done() {
        let kind = input.byte().unwrap();
        let payload = input.blob().unwrap();
        if kind != 0 {
            continue;
        }
        let mut custom = Reader::new(payload);
        if custom.name_ref().unwrap() != "name" {
            continue;
        }
        while !custom.done() {
            let kind = custom.byte().unwrap();
            let payload = custom.blob().unwrap();
            if kind != 1 {
                continue;
            }
            let mut names = Reader::new(payload);
            for _ in 0..names.u32().unwrap() {
                let index = names.u32().unwrap();
                if names.name_ref().unwrap() != name {
                    continue;
                }
                let mut code = Reader::new(wasm_section(bytes, 10));
                assert!(index < code.u32().unwrap()); // Every fixture function is defined locally.
                for _ in 0..index {
                    code.blob().unwrap();
                }
                code.u32().unwrap(); // Body size precedes the function-offset coordinate.
                return code.pos;
            }
        }
    }
    panic!("missing function name {name}")
}

/// Emit the function-offset form, which LLVM's assembler emits only in custom
/// sections. Other producers may use it in ordinary data too.
fn function_offset_data(path: &Path, wide: bool) {
    use bald_wasm_binary::binary::{Reader, section};
    let bytes = std::fs::read(path).unwrap();
    let mut input = Reader::new(&bytes[8..]);
    let mut output = bytes[..8].to_vec();
    let mut changed = false;
    while !input.done() {
        let kind = input.byte().unwrap();
        let len = input.u32().unwrap();
        let mut payload = input.take(len as usize).unwrap().to_vec();
        if kind == 0 {
            let mut custom = Reader::new(&payload);
            let len = custom.u32().unwrap();
            if custom.take(len as usize).unwrap() == b"reloc.DATA" {
                custom.u32().unwrap(); // target section
                assert_eq!(custom.u32().unwrap(), 1);
                let at = custom.pos;
                assert_eq!(custom.byte().unwrap(), if wide { 19 } else { 2 });
                payload[at] = if wide { 22 } else { 8 };
                payload.push(0); // signed addend
                changed = true;
            }
        }
        section(&mut output, kind, &payload);
    }
    assert!(changed);
    std::fs::write(path, output).unwrap();
}

#[test]
fn resized_code_keeps_function_offsets_in_unchanged_data_current() {
    if skip() {
        return;
    }
    let grow_source = ".functype grow () -> ()\n.section .text.grow,\"\",@\n.globl grow\n.type grow,@function\ngrow:\n.functype grow () -> ()\nGROW\nend_function\n";
    let source = r#"
.functype grow () -> ()
.section .text.target,"",@
.globl target
.type target,@function
target:
.functype target () -> (i32)
i32.const 7
end_function
.section .text.run,"",@
.globl run
.type run,@function
run:
.functype run () -> (i32)
call grow
i32.const ptr
i32.load 0
end_function
.section .data.ptr,"",@
.globl ptr
.type ptr,@object
ptr:
.int32 target
.size ptr,4
"#;
    for (wide, mode, tls) in [false, true].into_iter().flat_map(|wide| {
        ["", "--emit-relocs", "-r", "--shared-memory"]
            .into_iter()
            .flat_map(move |mode| [false, true].map(move |tls| (wide, mode, tls)))
    }) {
        let mut flags = vec!["--incremental", "--export=run", "--no-gc-sections"];
        if !mode.is_empty() {
            flags.push(mode);
        }
        if tls || mode == "--shared-memory" {
            flags.push("--extra-features=atomics,bulk-memory");
        }
        if mode == "--shared-memory" {
            flags.push("--max-memory=131072");
        }
        let mut t = Relink::new(&flags);
        t.add("grow.s", &grow_source.replace("GROW", ""), &[]);
        let source = if tls {
            source.replace(".section .data.ptr,\"\",@", ".section .tdata.ptr,\"T\",@")
        } else {
            source.into()
        };
        t.add(
            "offsets.s",
            &if wide {
                source.replace(".int32 target", ".int64 target").replace(".size ptr,4", ".size ptr,8")
            } else {
                source
            },
            &[],
        );
        function_offset_data(&t.path("offsets.o"), wide);
        relink(&t, &[], Verdict::Full);
        // The reference-bearing object never changes. A small edit fits the
        // same slot and must retain the fast patch path.
        t.compile("grow.s", &grow_source.replace("GROW", "nop"), &[]);
        let small = t.link("out.wasm", &[]);
        assert_eq!(
            verdict(&small),
            Verdict::Patch,
            "mode={mode} wide={wide} tls={tls}: {}",
            String::from_utf8_lossy(&small.stderr)
        );
        relink(&t, &[], Verdict::Null);
        for count in [100, 1, 512, 0] {
            t.compile("grow.s", &grow_source.replace("GROW", &"nop\n".repeat(count)), &[]);
            let linked = t.link("out.wasm", &[]);
            verdict(&linked);
            let image = std::fs::read(t.path("out.wasm")).unwrap();
            if !tls
                && mode != "-r"
                && mode != "--shared-memory"
                && Command::new("node").arg("--version").output().is_ok()
            {
                let expected = named_function_offset(&image, "target");
                assert_eq!(run(&t.path("out.wasm")), Some(expected.to_string()));
            }
            relink(&t, &[], Verdict::Null); // compare cached output with a scratch link
            assert_eq!(verdict(&linked), Verdict::Patch, "mode={mode} wide={wide} tls={tls} count={count}");
        }
    }
}

/// A valid reference-types object: the unused first function forces index
/// remapping, and the declarative segment permits ref.func in run's body.
fn reference_types_object(reference: bool) -> Vec<u8> {
    use bald_wasm_binary::binary::{blob, name, section, uint};
    let mut output = b"\0asm\x01\0\0\0".to_vec();
    section(&mut output, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut output, 3, &[3, 0, 0, 0]);
    let mut exports = vec![1];
    name(&mut exports, "run");
    exports.extend([0, 1]);
    section(&mut output, 7, &exports);
    section(&mut output, 9, &[1, 3, 0, 1, 2]);
    let mut code = vec![3];
    blob(&mut code, &[0, 0x41, 1, 0x0b]);
    let mut body = vec![0, if reference { 0xd2 } else { 0x10 }, 0x82, 0x80, 0x80, 0x80, 0];
    if reference {
        body.push(0xd1); // ref.is_null -> 0
    }
    body.push(0x0b);
    uint(&mut code, body.len() as u32);
    let operand = code.len() as u32 + 2;
    code.extend(body);
    blob(&mut code, &[0, 0x41, 42, 0x0b]);
    section(&mut output, 10, &code);
    let mut symbols = vec![3];
    for (i, label) in ["unused", "run", "target"].into_iter().enumerate() {
        symbols.extend([0, 0, i as u8]);
        name(&mut symbols, label);
    }
    let mut linking = Vec::new();
    name(&mut linking, "linking");
    linking.push(2);
    section(&mut linking, 8, &symbols);
    section(&mut output, 0, &linking);
    let mut relocs = Vec::new();
    name(&mut relocs, "reloc.CODE");
    relocs.extend([4, 1, 0]);
    uint(&mut relocs, operand);
    relocs.push(2);
    section(&mut output, 0, &relocs);
    let mut features = Vec::new();
    name(&mut features, "target_features");
    features.extend([1, b'+']);
    name(&mut features, "reference-types");
    section(&mut output, 0, &features);
    output
}

#[test]
fn reference_types_functions_remain_declared_after_final_and_partial_links() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipping: Node unavailable for reference-types validation");
        return;
    }
    for partial in [false, true] {
        let mut t = Relink::new(&[]);
        let object = t.path("reference.o");
        std::fs::write(&object, reference_types_object(true)).unwrap();
        assert_eq!(run(&object).as_deref(), Some("0"), "input object must run");
        t.inputs.push(object.to_string_lossy().into_owned());
        if partial {
            let linked = t.link("partial.o", &["-r"]);
            verdict(&linked);
            let path = t.path("partial.o");
            assert_eq!(run(&path).as_deref(), Some("0"));
            t.inputs = vec![path.to_string_lossy().into_owned()];
        }
        relink(&t, &[], Verdict::Full);
        assert_eq!(run(&t.path("out.wasm")).as_deref(), Some("0"));
    }
}

#[test]
fn reference_types_code_edits_refresh_function_declarations() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipping: Node unavailable for reference-types validation");
        return;
    }
    let mut t = Relink::new(&["--incremental"]);
    let object = t.path("reference.o");
    std::fs::write(&object, reference_types_object(false)).unwrap();
    t.inputs.push(object.to_string_lossy().into_owned());
    relink(&t, &[], Verdict::Full);
    assert_eq!(run(&t.path("out.wasm")).as_deref(), Some("42"));
    for reference in [true, false, true] {
        std::fs::write(&object, reference_types_object(reference)).unwrap();
        assert_eq!(run(&object).as_deref(), Some(if reference { "0" } else { "42" }));
        let linked = t.link("out.wasm", &[]);
        verdict(&linked);
        assert_eq!(run(&t.path("out.wasm")).as_deref(), Some(if reference { "0" } else { "42" }));
        relink(&t, &[], Verdict::Null);
    }
}

/// Snapshot hash collection must keep linked and unlinked members in order
/// once enough archive bytes activate multiple hash workers.
#[test]
fn large_archive_hashes_keep_member_order_through_edits() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&[]);
    t.add("main.c", MAIN_C, &["-O1"]);
    let value = t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=42"]);
    let source = |index: usize, byte: u8| {
        format!(
            "const unsigned char pad_{index}[1048576] = {{{byte}}};\n\
             int unused_{index}(void) {{ return pad_{index}[0]; }}\n"
        )
    };
    let padding: Vec<_> = (0..17).map(|i| t.compile(&format!("padding{i}.c"), &source(i, 1), &["-O1"])).collect();
    let archive_bytes: u64 = padding.iter().map(|p| std::fs::metadata(p).unwrap().len()).sum();
    assert!(archive_bytes >= 16 << 20);
    let archive = t.path("libvalue.a");
    let pack = || {
        Command::new("llvm-ar")
            .arg("rc")
            .arg(&archive)
            .arg(&value)
            .args(&padding)
            .status()
            .is_ok_and(|status| status.success())
    };
    if !pack() {
        eprintln!("skipping: llvm-ar unavailable");
        return;
    }
    t.inputs.push(archive.to_string_lossy().into_owned());
    relink(&t, &[], Verdict::Full);
    relink(&t, &[], Verdict::Null);
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=43"]);
    assert!(pack());
    relink(&t, &[], Verdict::Patch);
    if let Some(value) = run(&t.path("out.wasm")) {
        assert_eq!(value, "53");
    }
    t.compile("padding0.c", &source(0, 2), &["-O1"]);
    assert!(pack());
    relink(&t, &[], Verdict::Patch);
}

/// A crash after a patch wrote everything but the final output identity
/// (`BALD_INTERNAL_TEST_COMMIT_CRASH`) must leave a cache no relink trusts:
/// the next link is full and matches a scratch link.
#[cfg(unix)]
#[test]
fn a_crash_before_the_commit_marker_forces_a_full_link() {
    if skip() {
        return;
    }
    let t = two_objects(&[]);
    relink(&t, &[], Verdict::Full);
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=7"]);
    relink(&t, &[], Verdict::Patch);
    t.compile("value.c", VALUE_C, &["-O1", "-DVALUE=1000"]);
    let crashed = t.link_with_env("out.wasm", &[], &[("BALD_INTERNAL_TEST_COMMIT_CRASH", "1")]);
    assert_eq!(
        crashed.status.code(),
        Some(128 + libc::SIGABRT),
        "the patch did not reach its commit: {}",
        String::from_utf8_lossy(&crashed.stderr)
    );
    relink(&t, &[], Verdict::Full);
    relink(&t, &[], Verdict::Null);
}

/// An `--incremental` image keeps room for a re-placing patch after CODE,
/// DATA and each debug section, in custom sections that hold zeros: the
/// module runs as one without them, and patches leave it as a full link
/// of their objects writes it.
#[test]
fn incremental_images_reserve_room_after_code_data_and_debug_sections() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental"]);
    t.add("value.c", &VALUE_C.replace("VALUE", "8"), &["-O1", "-g"]);
    t.add("main.c", MAIN_C, &["-O1", "-g"]);
    relink(&t, &[], Verdict::Full);
    let image = std::fs::read(t.path("out.wasm")).unwrap();
    let mut at = 8;
    let mut order = Vec::new();
    let uleb = |at: &mut usize| {
        let (mut value, mut shift) = (0usize, 0);
        loop {
            let byte = image[*at];
            *at += 1;
            value |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return value;
            }
            shift += 7;
        }
    };
    while at < image.len() {
        let id = image[at];
        at += 1;
        let size = uleb(&mut at);
        let end = at + size;
        let label = match id {
            0 => {
                let len = uleb(&mut at);
                let name = String::from_utf8(image[at..at + len].to_vec()).unwrap();
                if name == "bald.room" {
                    assert!(image[at + len..end].iter().all(|&byte| byte == 0), "room holds zeros");
                }
                name
            }
            id => id.to_string(),
        };
        order.push(label);
        at = end;
    }
    let after = |label: &str| order.iter().position(|l| l == label).map(|i| order[i + 1].as_str());
    assert_eq!(after("10"), Some("bald.room"), "{order:?}");
    if order.iter().any(|l| l == "11") {
        assert_eq!(after("11"), Some("bald.room"), "{order:?}");
    }
    assert_eq!(after(".debug_info"), Some("bald.room"), "{order:?}");
    assert_eq!(order[order.iter().position(|l| l == "10").unwrap() - 1], "bald.room", "{order:?}");
    assert_eq!(verdict(&t.link("scratch/out.wasm", &[])), Verdict::Full);
    assert_eq!(run(&t.path("out.wasm")), run(&t.path("scratch/out.wasm")));
    // A patch leaves the image a full link of its objects writes.
    t.compile("value.c", &VALUE_C.replace("VALUE", "9"), &["-O1", "-g"]);
    relink(&t, &[], Verdict::Patch);
    let patched = std::fs::read(t.path("out.wasm")).unwrap();
    assert_eq!(verdict(&t.link("scratch/out.wasm", &[])), Verdict::Full);
    assert_eq!(patched, std::fs::read(t.path("scratch/out.wasm")).unwrap());
}

/// rustc repartitions a crate's codegen units as an edit changes its
/// functions' sizes, renaming the units: a re-placing patch keeps every
/// function and datum where it was, by its name, and the module runs as a
/// full link of the same units does, with debug information.
#[test]
fn moved_codegen_units_re_place() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental"]);
    let run_c = "int value(int);\n__attribute__((export_name(\"run\"))) int run(void) { return value(5); }\n";
    let helper =
        |k: i32| format!("static const char tag[] = \"tag {k}\";\nint helper(int x) {{ return x * 2 + tag[4]; }}\n");
    let value =
        |k: i32, extra: &str| format!("int helper(int);\n{extra}int value(int x) {{ return helper(x) + {k}; }}\n");
    let flags = ["-O1", "-g"];
    let units = |t: &mut Relink, sources: &[(&str, String)]| {
        t.inputs = vec![t.compile("run.rcgu.c", run_c, &flags).to_string_lossy().into_owned()];
        for (name, source) in sources {
            t.inputs.push(t.compile(name, source, &flags).to_string_lossy().into_owned());
        }
    };
    units(&mut t, &[("a1.rcgu.c", format!("{}{}", helper(1), value(1, "")))]);
    assert_eq!(verdict(&t.link("out.wasm", &[])), Verdict::Full);
    let edits = [
        // The unit is renamed and grows a function.
        vec![("a2.rcgu.c", format!("{}{}", helper(1), value(2, "int spare(int y) { return y * 3; }\n")))],
        // A function moves to a new unit, its constant changing.
        vec![("b3.rcgu.c", helper(7)), ("c3.rcgu.c", value(3, ""))],
        // And back.
        vec![("a4.rcgu.c", format!("{}{}", helper(1), value(4, "")))],
        // A function of a new type, called through the table.
        vec![(
            "a5.rcgu.c",
            format!(
                "{}{}",
                helper(1),
                value(5, "typedef double (*half_fn)(double);\n__attribute__((noinline)) double half(double d) { return d / 2; }\n\
                 volatile half_fn pick = half;\nint halved(int x) { return (int)pick((double)x); }\n")
                    .replace("helper(x) + 5", "helper(x) + halved(10)")
            ),
        )],
    ];
    for edit in edits {
        units(&mut t, &edit);
        let log = t.link("out.wasm", &[]);
        assert_eq!(verdict(&log), Verdict::Replace, "{}", String::from_utf8_lossy(&log.stderr));
        assert_eq!(verdict(&t.link("scratch/out.wasm", &[])), Verdict::Full);
        if let Some(ran) = run(&t.path("scratch/out.wasm")) {
            assert_eq!(run(&t.path("out.wasm")).as_deref(), Some(ran.as_str()));
        }
    }
    assert_eq!(verdict(&t.link("out.wasm", &[])), Verdict::Null);
}

/// Data that keeps its address across a re-place takes its new initial
/// bytes there: a global's value, a static's, and a pointer to a constant
/// of the same length that moved. One that grows past its place goes
/// elsewhere or the patch is declined, never over its neighbours.
#[test]
fn re_placed_data_keeps_its_address_and_takes_its_new_bytes() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental"]);
    let unit = |g: &str, h: &str, tag: &str, extra: &str| {
        format!(
            "{g} G = 60;\nint H = 1;\nstatic int S = 4;\nconst char *P = \"{tag}\";\nint after = 7;\n\
             __attribute__((export_name(\"run\"))) int run(void) {{ return (int)G * 1000 + S * 100 + P[2] + after{h}{extra}; }}\n"
        )
    };
    let edits = [
        unit("int", "", "ab6", "").replace("G = 60", "G = 61"),
        unit("int", " + H", "ab6", "").replace("G = 60", "G = 85").replace("S = 4", "S = 9"),
        unit("int", " + H", "ab2", " + 1"),
        unit("long long", " + H", "ab2", " + 2").replace("G = 60", "G = 123456789012"),
    ];
    t.inputs = vec![t.compile("u1.rcgu.c", &unit("int", "", "ab6", ""), &["-O1"]).to_string_lossy().into_owned()];
    assert_eq!(verdict(&t.link("out.wasm", &[])), Verdict::Full);
    for (i, source) in edits.iter().enumerate() {
        let name = format!("u{}.rcgu.c", i + 2);
        t.inputs = vec![t.compile(&name, source, &["-O1"]).to_string_lossy().into_owned()];
        let log = t.link("out.wasm", &[]);
        verdict(&log);
        assert_eq!(verdict(&t.link("scratch/out.wasm", &[])), Verdict::Full);
        let Some(ran) = run(&t.path("scratch/out.wasm")) else { return };
        assert_eq!(run(&t.path("out.wasm")).as_deref(), Some(ran.as_str()), "edit {i}: {source}");
    }
}

/// An edit that comes to use what an unchanged unit or an archive member
/// defines but the link left out places it, with the data it uses, and
/// leaves the rest out; a renumbered function of another type takes a new
/// slot.
#[test]
fn re_places_pull_in_what_the_link_left_out() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental"]);
    let run_c = "int value(int);\n__attribute__((export_name(\"run\"))) int run(void) { return value(5); }\n";
    let lib = "int bump = 3;\nint helper(int x) { return x * 2; }\n\
               int spare(int y) { bump += y; return bump * 5; }\nint other(int z) { return z - 1; }\n";
    let flags = ["-O1", "-g"];
    // An archive with a member the link loads and one it does not.
    let loaded =
        t.compile("loaded.c", "int loaded(int z) { return z + 7; }\nint tripled(int z) { return z * 3; }\n", &flags);
    let fresh =
        t.compile("fresh.c", "static int calls;\nint fresh(int z) { calls += 1; return z * 11 + calls; }\n", &flags);
    let archive = t.path("libx.a");
    let ar = Command::new("llvm-ar").arg("rc").arg(&archive).arg(&loaded).arg(&fresh).status();
    if !ar.is_ok_and(|s| s.success()) {
        eprintln!("skipping: llvm-ar unavailable");
        return;
    }
    let archive = archive.to_string_lossy().into_owned();
    let units = |t: &mut Relink, name: &str, source: &str| {
        t.inputs = vec![t.compile("run.rcgu.c", run_c, &flags).to_string_lossy().into_owned()];
        t.inputs.push(t.compile("lib.rcgu.c", lib, &flags).to_string_lossy().into_owned());
        t.inputs.push(t.compile(name, source, &flags).to_string_lossy().into_owned());
        t.inputs.push(archive.clone());
    };
    let value = "int helper(int);\nint loaded(int);\nint value(int x) { return helper(x) + loaded(x); }\n";
    units(&mut t, "a1.rcgu.c", &format!("__attribute__((noinline)) int f(int x) {{ return x + 1; }}\n{value}"));
    assert_eq!(verdict(&t.link("out.wasm", &[])), Verdict::Full);
    let edits = [
        // `spare` and `bump` were left out; `other` stays out.
        (
            "a2.rcgu.c",
            "__attribute__((noinline)) int f(int x) { return x + 1; }\nint helper(int);\nint spare(int);\n\
          int value(int x) { return helper(x) + spare(x) + spare(f(1)); }\n"
                .to_owned(),
        ),
        // `f` comes back with another type.
        (
            "a3.rcgu.c",
            "__attribute__((noinline)) double f(double x) { return x / 4; }\n\
          int helper(int);\nint spare(int);\nint value(int x) { return helper(x) + spare(x) + (int)f(x); }\n"
                .to_string(),
        ),
        // What the loaded member left out, and the member the link did not load.
        (
            "a4.rcgu.c",
            "int helper(int);\nint tripled(int);\nint fresh(int);\n\
          int value(int x) { return helper(x) + tripled(x) + fresh(x) + fresh(2); }\n"
                .to_owned(),
        ),
    ];
    for (name, source) in edits {
        units(&mut t, name, &source);
        let log = t.link("out.wasm", &[]);
        assert_eq!(verdict(&log), Verdict::Replace, "{}", String::from_utf8_lossy(&log.stderr));
        assert_eq!(verdict(&t.link("scratch/out.wasm", &[])), Verdict::Full);
        if let Some(ran) = run(&t.path("scratch/out.wasm")) {
            assert_eq!(run(&t.path("out.wasm")).as_deref(), Some(ran.as_str()));
        }
    }
}

/// rustc reorders its rlibs as a crate's uses of them change. A re-place
/// follows the reorder when the moved rlibs define no name alike, since
/// each name then resolves as before; otherwise the link runs in full.
#[test]
fn reordered_rlibs_re_place_unless_they_define_a_name_alike() {
    if skip() {
        return;
    }
    let mut t = Relink::new(&["--incremental"]);
    let flags = ["-O1"];
    let rlib = |t: &Relink, name: &str, source: &str| -> Option<String> {
        let object = t.compile(&format!("{name}.c"), source, &flags);
        let archive = t.path(&format!("lib{name}.rlib"));
        let ar = Command::new("llvm-ar").arg("rc").arg(&archive).arg(&object).status();
        ar.is_ok_and(|s| s.success()).then(|| archive.to_string_lossy().into_owned())
    };
    let (Some(a), Some(b), Some(c)) = (
        rlib(&t, "a", "int from_a(int x) { return x + 1; }\n"),
        rlib(&t, "b", "int from_b(int x) { return x * 2; }\n"),
        rlib(&t, "c", "int from_b(int x) { return x * 3; }\n"),
    ) else {
        eprintln!("skipping: llvm-ar unavailable");
        return;
    };
    let run_c = "int value(int);\n__attribute__((export_name(\"run\"))) int run(void) { return value(5); }\n";
    let value = |k: i32| {
        format!("int from_a(int);\nint from_b(int);\nint value(int x) {{ return from_a(x) + from_b(x) + {k}; }}\n")
    };
    let units = |t: &mut Relink, name: &str, k: i32, archives: &[&String]| {
        t.inputs = vec![t.compile("run.rcgu.c", run_c, &flags).to_string_lossy().into_owned()];
        t.inputs.push(t.compile(name, &value(k), &flags).to_string_lossy().into_owned());
        t.inputs.extend(archives.iter().map(|a| (*a).clone()));
    };
    units(&mut t, "value.rcgu.c", 1, &[&a, &b, &c]);
    assert_eq!(verdict(&t.link("out.wasm", &[])), Verdict::Full);
    // a and b define nothing alike.
    units(&mut t, "value.rcgu.c", 2, &[&b, &a, &c]);
    let log = t.link("out.wasm", &[]);
    assert_eq!(verdict(&log), Verdict::Replace, "{}", String::from_utf8_lossy(&log.stderr));
    assert_eq!(verdict(&t.link("scratch/out.wasm", &[])), Verdict::Full);
    if let Some(ran) = run(&t.path("scratch/out.wasm")) {
        assert_eq!(run(&t.path("out.wasm")).as_deref(), Some(ran.as_str()));
    }
    // b and c both define from_b: which one a link takes follows the order.
    units(&mut t, "value.rcgu.c", 3, &[&c, &a, &b]);
    let log = t.link("out.wasm", &[]);
    assert_eq!(verdict(&log), Verdict::Full, "{}", String::from_utf8_lossy(&log.stderr));
    assert!(String::from_utf8_lossy(&log.stderr).contains("define a name alike"));
}

/// Every export of the module at `path` called with 5 and 3, under Node.
fn run_exports(path: &Path) -> Option<String> {
    let script = "const m = new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1])), {});\
        const out = []; for (const x of [5, 3]) for (const [k, v] of Object.entries(m.exports).sort())\
        if (typeof v === 'function') { try { out.push(k + '=' + v(x)); } catch (e) { out.push(k + '=trap'); } }\
        console.log(out.join(' '))";
    let out = Command::new("node").args(["-e", script]).arg(path).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// A re-placing patch places a unit's functions and data and nothing else
/// the link makes of it: an edit that adds or drops constructors or exports,
/// turns a weak definition another unit has into the strong one, drops a
/// name another unit uses or defines, or moves an exported function, links
/// in full, and the module runs as a full link of the same units does.
#[test]
fn re_places_follow_what_the_link_makes_of_a_unit() {
    if skip() {
        return;
    }
    let cases: &[(&str, &str, &[&str], &[&str])] = &[
        (
            "c",
            "int ctr; extern void __wasm_call_ctors(void); static int done;\nint f(int);\n\
             __attribute__((export_name(\"run\"))) int run(int x){ if(!done){done=1; __wasm_call_ctors();} return ctr*1000+f(x); }\n",
            &[
                "extern int ctr;\nint f(int x){ return x+1; }\n",
                "extern int ctr;\nint f(int x){ return x+1; }\n__attribute__((constructor)) static void ct0(void){ ctr = ctr*7 + 5; }\n",
                "extern int ctr;\nint f(int x){ return x+1; }\n",
            ],
            &[],
        ),
        (
            "c",
            "int f(int);\n__attribute__((export_name(\"run\"))) int run(int x){ return f(x); }\n",
            &[
                "int f(int x){ return x+1; }\n",
                "int f(int x){ return x+1; }\n__attribute__((export_name(\"g\"))) int g(int x){ return x*100; }\n",
                "int f(int x){ return x+2; }\n",
            ],
            &[],
        ),
        (
            "c",
            "int h(int); __attribute__((weak)) int f(int x){ return x+1; } __attribute__((weak)) int wd[2] = {1,2};\n\
             __attribute__((export_name(\"run\"))) int run(int x){ return wd[1]*100000+f(x)*10+h(x); }\n",
            &[
                "int h(int x){ return x*2; }\n",
                "int h(int x){ return x*2; }\nint f(int x){ return x+500; }\nint wd[2] = {7,9};\n",
                "int h(int x){ return x*3; }\n",
            ],
            &[],
        ),
        (
            "c",
            "int h(int); extern int dd;\n__attribute__((export_name(\"run\"))) int run(int x){ return h(x)+dd; }\n",
            &["int h(int x){ return x*2; } int dd=5; int k(int x){return x;}\n", "int k(int x){return x+1;}\n"],
            &[],
        ),
        (
            "c",
            "__attribute__((export_name(\"run\"))) int run(int x){ return x; }\n",
            &["int f(int x){ return x*2; }\n", "long long f(int x, int y){ return x*3+y; }\n"],
            &["--export=f"],
        ),
        (
            "cc",
            "__attribute__((noinline)) inline int g(int x){ return x*7+1; }\nint ha(int);\n\
             extern \"C\" __attribute__((export_name(\"run\"))) int run(int x){ return ha(x)*1000+g(x); }\n",
            &[
                "__attribute__((noinline)) inline int g(int x){ return x*7+1; }\nint ha(int x){ return g(x+1); }\n",
                "__attribute__((noinline)) static int k(int x){ return x*100+50; }\nint ha(int x){ return k(x+1); }\n",
            ],
            &[],
        ),
        (
            "cc",
            "inline int cv[4] = {5,6,7,8};\nint ha(int);\n\
             extern \"C\" __attribute__((export_name(\"run\"))) int run(int x){ cv[x&3] += 1; return ha(x)*1000+cv[x&3]; }\n",
            &[
                "inline int cv[4] = {5,6,7,8};\nint ha(int x){ return cv[x&3]; }\n",
                "static int arr[4] = {100,200,300,400};\nint ha(int x){ return arr[x&3]; }\n",
            ],
            &[],
        ),
    ];
    for (case, &(ext, main, edits, extra)) in cases.iter().enumerate() {
        let mut t = Relink::new(&["--incremental"]);
        let main = t.compile(&format!("main{case}.rcgu.{ext}"), main, &["-O1"]).to_string_lossy().into_owned();
        for (edit, source) in edits.iter().enumerate() {
            let unit =
                t.compile(&format!("a{case}_{edit}.rcgu.{ext}"), source, &["-O1"]).to_string_lossy().into_owned();
            t.inputs = vec![main.clone(), unit];
            let live = t.link("out.wasm", extra);
            let fresh = t.link("scratch/out.wasm", extra);
            assert_eq!(live.status.success(), fresh.status.success(), "case {case} edit {edit}: {live:?}");
            if fresh.status.success() {
                let ran = run_exports(&t.path("scratch/out.wasm"));
                assert_eq!(run_exports(&t.path("out.wasm")), ran, "case {case} edit {edit}");
            }
        }
    }
}

/// Relink `steps` of re-placed units (`*.rcgu.o`, each a list of a unit's
/// name and source) into `out.wasm`, each against a scratch link of the
/// same inputs: both link or neither does, and `run()` agrees.
fn replaced_steps(flags: &[&str], cflags: &[&str], steps: &[&[(&str, &str)]]) {
    let mut t = Relink::new(&[flags, &["--incremental"]].concat());
    for (step, units) in steps.iter().enumerate() {
        t.inputs =
            units.iter().map(|(name, source)| t.compile(name, source, cflags).to_string_lossy().into_owned()).collect();
        let (out, scratch) = (t.link("out.wasm", &[]), t.link("scratch/out.wasm", &[]));
        let log = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), scratch.status.success(), "step {step}: {log}");
        if scratch.status.success() {
            let fresh = run(&t.path("scratch/out.wasm"));
            assert_eq!(run(&t.path("out.wasm")), fresh, "step {step}: {log}");
        }
    }
}

/// A patch that adds a function rewrites the name section, moving what
/// follows it: a debug section an earlier patch appended there takes its
/// writes where it went, and the module stays valid.
#[test]
fn a_debug_section_appended_after_the_names_moves_with_them() {
    if skip() {
        return;
    }
    let main = "int f(int);\n__attribute__((export_name(\"run\"))) int run(void) { return f(5); }\n";
    let g = "volatile int v;\n__attribute__((noinline)) int g(int y) { int z = y * v; v = z; return z + y; }\n";
    let h = "__attribute__((noinline)) int h(int y) { int q = y - v; v = q; return q * 2; }\n";
    let first = "int f(int x) { return x + 1; }\n".to_owned();
    let second = format!("{g}int f(int x) {{ int t = g(x) * 3; v = t; return g(t) + 2; }}\n");
    let third = format!("{g}{h}int f(int x) {{ int t = g(x) * 3; v = t; return g(t) + h(t); }}\n");
    let steps: Vec<Vec<(&str, &str)>> =
        [&first, &second, &third].map(|a| vec![("main.rcgu.c", main), ("a.rcgu.c", a.as_str())]).into();
    let steps: Vec<&[(&str, &str)]> = steps.iter().map(Vec::as_slice).collect();
    replaced_steps(&["--export=run"], &["-O1", "-g"], &steps);
}

/// A datum keeps its address by name; another of the unit is placed where
/// an old body's field says, unless that address is the first one's.
#[test]
fn a_datum_takes_no_address_another_keeps() {
    if skip() {
        return;
    }
    let source = |y: u32, f: &str, g: &str| {
        format!(
            "int G = 5; static volatile int y = {y};\n__attribute__((noinline)) int f(void) {{ return {f}; }}\n\
             __attribute__((noinline)) int g(void) {{ return {g}; }}\n\
             __attribute__((export_name(\"run\"))) int run(void) {{ return f() + g() * 100; }}\n"
        )
    };
    let (first, second) = (source(7, "G", "y"), source(9, "y", "G"));
    replaced_steps(&["--export=run"], &["-O1"], &[&[("a.rcgu.c", &first)], &[("a.rcgu.c", &second)]]);
}

/// A definition one replaced unit drops while another still uses it is
/// not taken from its old copy: the relink fails as a fresh link does.
#[test]
fn a_definition_a_replaced_unit_drops_is_gone() {
    if skip() {
        return;
    }
    let user = |extra: &str| {
        format!(
            "int foo(void); int bar(void);\n__attribute__((export_name(\"run\"))) int run(void) {{ return foo() + bar(){extra}; }}\n"
        )
    };
    let (both, one) = (
        "__attribute__((noinline)) int foo(void) { return 1; } __attribute__((noinline)) int bar(void) { return 2; }\n",
        "__attribute__((noinline)) int bar(void) { return 3; }\n",
    );
    let (b1, b2) = (user(""), user(" + 10"));
    replaced_steps(
        &["--export=run"],
        &["-O1"],
        &[&[("a.rcgu.c", both), ("b.rcgu.c", &b1)], &[("a.rcgu.c", one), ("b.rcgu.c", &b2)]],
    );
}

/// The command line's exports follow the definitions a patch adds and
/// drops, as a fresh link's do.
#[test]
fn command_line_exports_follow_added_and_removed_definitions() {
    if skip() {
        return;
    }
    let steps: [&[(&str, &str)]; 3] = [
        &[("a.rcgu.c", "int run(void) { return 1; }\n")],
        &[("a.rcgu.c", "int run(void) { return 2; } int foo(void) { return 3; }\n")],
        &[("a.rcgu.c", "int run(void) { return 2; }\n")],
    ];
    for flag in ["--export-all", "--export-if-defined=foo"] {
        let t = Relink::new(&["--export=run", "--incremental", flag]);
        let mut t = t;
        for (step, units) in steps.iter().enumerate() {
            t.inputs = units.iter().map(|(n, s)| t.compile(n, s, &["-O1"]).to_string_lossy().into_owned()).collect();
            t.link("out.wasm", &[]);
            t.link("scratch/out.wasm", &[]);
            let exports = |name: &str| {
                let script = "const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
                    console.log(WebAssembly.Module.exports(m).map(e => e.name).sort().join(','))";
                let out = Command::new("node").args(["-e", script]).arg(t.path(name)).output().ok()?;
                Some(String::from_utf8_lossy(&out.stdout).into_owned())
            };
            assert_eq!(exports("out.wasm"), exports("scratch/out.wasm"), "{flag} step {step}");
        }
    }
}
