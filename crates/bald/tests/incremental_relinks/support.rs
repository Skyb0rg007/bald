//! Helpers shared by this binary's modules.

use bald_relink_cost::History;
use bald_test_support_base::bald_as;
#[cfg(target_os = "linux")]
use bald_test_support_lld::{Flavor, reference_lld_path};
#[cfg(target_os = "linux")]
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::process::Output;

pub(crate) fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    bald_as(&bin, "ld");
    bin
}

/// Runs `program` in `dir` with `args` and relink cache `cache`; returns
/// stderr.
#[cfg(target_os = "linux")]
pub(crate) fn checked(dir: &Path, program: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub(crate) fn command_stderr(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Links `objects` with `driver` and `link` under a cache with
/// `--incremental`, writes `edit` and recompiles it with `compile`,
/// relinks under the cache (`out`) and links fresh (`fresh`). Returns the
/// relink's stats.
#[cfg(target_os = "linux")]
pub(crate) fn edit_and_relink(
    dir: &Path,
    driver: &str,
    compile: &[&str],
    edit: (&str, &str),
    objects: &[&str],
    link: &[&str],
) -> String {
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let link_to = |out: &str, cache: &str, extra: &[&str]| {
        let mut args: Vec<&str> = objects.to_vec();
        args.extend_from_slice(&["-o", out]);
        args.extend_from_slice(link);
        args.extend_from_slice(extra);
        checked(dir, driver, cache, &args)
    };
    link_to("out", cache, &["-Wl,--incremental,--no-fork"]);
    std::fs::write(dir.join(edit.0), edit.1).unwrap();
    let mut args = compile.to_vec();
    args.extend_from_slice(&["-c", edit.0]);
    checked(dir, compile[0], "0", &args[1..]);
    let stats = link_to("out", cache, &["-Wl,--incremental,--no-fork,--stats"]);
    link_to("fresh", "0", &[]);
    stats
}

#[cfg(target_os = "linux")]
pub(crate) fn scratch(names: &[&str]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    for name in names {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), temp.path().join(name)).unwrap();
    }
    temp
}

pub(crate) fn gcc(dir: &Path, cache: &str, args: &[&str]) -> String {
    let output = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", cache)
        .arg(format!("-B{}", dir.display()))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub(crate) fn gnu_dir() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    bald_as(temp.path(), "ld");
    temp
}

/// The Mach-O header's `flags` word.
pub(crate) fn header_flags(image: &Path) -> u32 {
    let data = std::fs::read(image).unwrap();
    u32::from_le_bytes(data[24..28].try_into().unwrap())
}

pub(crate) fn history(dir: &Path) -> History {
    let bytes = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    History::decode(&bytes, word(1), word(2)).unwrap()
}

/// Whether the image's load command for `libp.dylib` is `LC_LOAD_WEAK_DYLIB`.
pub(crate) fn libp_weak(image: &Path) -> bool {
    let data = std::fs::read(image).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let mut at = 32;
    for _ in 0..u32_at(16) {
        let (cmd, size) = (u32_at(at), u32_at(at + 4) as usize);
        if cmd == 0xc || cmd == 0x8000_0018 {
            let name = &data[at + u32_at(at + 8) as usize..at + size];
            if name.split(|&b| b == 0).next().unwrap().ends_with(b"libp.dylib") {
                return cmd != 0xc;
            }
        }
        at += size;
    }
    panic!("no load command for libp.dylib in {}", image.display());
}

/// A stand-in SDK: libSystem exporting `system`, and `libp.dylib` exporting
/// `libp` (with `weak`, the weak definitions' line).
#[cfg(target_os = "linux")]
pub(crate) fn macho_sdk(t: &Md, system: &str, libp: &str, weak: &str) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    for (file, install, symbols, weak) in
        [("libSystem.tbd", "libSystem.B.dylib", system, ""), ("libp.tbd", "libp.dylib", libp, weak)]
    {
        std::fs::write(
            lib.join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/{install}'\n\
                 exports:\n  - targets: {targets}\n    symbols: [ {symbols} ]{weak}\n...\n"
            ),
        )
        .unwrap();
    }
    root
}

#[cfg(target_os = "linux")]
pub(crate) struct MachoEdit {
    pub(crate) cached: PathBuf,
    pub(crate) fresh: PathBuf,
    pub(crate) reference: Option<PathBuf>,
    pub(crate) stats: String,
}

/// Compile `fixed` and `first` for `arch`, link them `--incremental` with a
/// private cache, then recompile `second` in place of `first` and relink with
/// the same cache.
#[cfg(target_os = "linux")]
pub(crate) fn macho_edit(
    system: &str,
    arch: &str,
    version: &str,
    (fixed, fixed_flags): (&str, &[&str]),
    first: &str,
    second: &str,
    flags: &[&str],
) -> Option<(Md, MachoEdit)> {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return None;
    }
    let t = Md::new();
    let root = macho_sdk(&t, system, "_p1", "\n    weak-symbols: [ _pw ]");
    let triple = format!("{arch}-apple-macos11");
    let target = ["clang", "-target", triple.as_str()];
    let fixed = t.compile(&target, "fixed.c", fixed, &[&["-O1"], fixed_flags].concat());
    let link = |linker: &Path, out: &Path, cache: Option<&Path>, edited: &Path| {
        let mut command = Command::new(linker);
        match cache {
            Some(cache) => command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache),
            None => command.env("BALD_CACHE", "0"),
        };
        let output = command
            .args(["-arch", arch, "-platform_version", "macos", version, version, "-syslibroot"])
            .arg(&root)
            .args(["-lSystem", "-lp"])
            .args(flags)
            .arg("-o")
            .arg(out)
            .arg(edited)
            .arg(&fixed)
            .output()
            .unwrap();
        assert_success(&output, "link");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let bald = bald_test_support_base::bald_executable();
    let cache = t.path("cache");
    std::fs::create_dir_all(t.path("cached")).unwrap();
    let cached = t.path("cached/out");
    let edited = t.compile(&target, "edited.c", first, &["-O1"]);
    link(&bald, &cached, Some(&cache), &edited);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let edited = t.compile(&target, "edited.c", second, &["-O1"]);
    let stats = link(&bald, &cached, Some(&cache), &edited);
    let fresh = t.path("fresh");
    link(&bald, &fresh, None, &edited);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let reference = reference.is_file().then(|| {
        let out = t.path("reference");
        link(&reference, &out, None, &edited);
        out
    });
    let stats = stats
        .lines()
        .filter(|line| line.contains("patch-place") || line.contains("declined") || line.contains("replan"))
        .collect::<Vec<_>>()
        .join("\n");
    Some((t, MachoEdit { cached, fresh, reference, stats }))
}

pub(crate) fn readelf(image: &Path, flag: &str) -> String {
    let output = Command::new("readelf").args(["-W", flag]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Runs `program`; returns its stdout.
pub(crate) fn stdout_of(program: &Path) -> String {
    let output = Command::new(program).output().unwrap();
    assert!(output.status.success(), "{}: {}", program.display(), String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub(crate) fn success(output: Output) -> String {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stderr).unwrap()
}

/// Runs `exe` under wine and returns its exit code.
pub(crate) fn wine_exit(dir: &Path, exe: &str) -> Option<i32> {
    Command::new("wine").current_dir(dir).arg(exe).env("WINEDEBUG", "-all").output().unwrap().status.code()
}

pub(crate) fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}
