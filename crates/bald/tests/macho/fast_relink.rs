//! Mach-O relinks that patch the previous output in place.
//!
//! Every relink here is checked against a scratch link of the same inputs
//! to the same file name (the ad-hoc signature names the file): a patch
//! must leave exactly the bytes a full link writes when geometry is unchanged.
//! Import declaration edits compare fresh binding policy across code-size changes.

use bald_test_support_macho::image::{c_str, le32, load_commands};
use bald_test_support_macho::macho::{
    Md, Sdk, assert_success, can_execute_macho, exports_text, have_tools, nm_with, objdump, run,
};
#[cfg(unix)]
use bald_test_support_relink::coarse_mount::CoarseMount;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAIN: &str = r#"
int printf(const char *, ...);
int scale(int x);
int offset(int x);
int main(int argc, char **argv) {
    printf("%d\n", offset(scale(argc + 40)));
    return 0;
}
"#;

/// Changing `add` changes one instruction's immediate, never a size.
fn scale(add: u32) -> String {
    format!("int scale(int x) {{ return x * 3 + {add}; }}\n")
}

fn offset(by: u32) -> String {
    format!("int offset(int x) {{ return x - {by}; }}\n")
}

struct Project {
    t: Md,
    sdk: Sdk,
}

impl Project {
    /// A project linking against the SDK, or where none is installed a
    /// stand-in libSystem: its sources declare what they call rather than
    /// include it.
    fn new() -> Option<Self> {
        if !have_tools() {
            eprintln!("skipping: arm64 toolchain unavailable");
            return None;
        }
        Some(Self {
            t: Md::new(),
            sdk: Sdk::or_stand_in(),
        })
    }

    /// A project that needs the installed SDK: against the stand-in these
    /// relinks fall back to full links (see each caller).
    fn with_sdk() -> Option<Self> {
        let p = Self::new()?;
        if Sdk::probe().is_none() {
            eprintln!(
                "skipping: no macOS SDK (xcrun --show-sdk-path); the stand-in does not patch here"
            );
            return None;
        }
        Some(p)
    }

    /// Compile `src` to `name` (a `.c`), with a debug map's worth of DWARF.
    fn object(&self, name: &str, src: &str) -> PathBuf {
        self.t.cc_with(name, src, &["-g", "-O1"])
    }

    /// `ar` the objects, replacing any previous archive.
    fn archive(&self, name: &str, members: &[&Path]) -> PathBuf {
        let _ = std::fs::remove_file(self.t.path(name));
        self.t.archive(name, members)
    }

    /// Link `inputs` to `dir/app` and return its path and bald's stderr.
    /// `cache` false links from scratch.
    fn link(&self, dir: &str, inputs: &[&Path], cache: bool) -> (PathBuf, String) {
        let dir = self.t.path(dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("app");
        let cache_path = self.t.path("relink-cache");
        let result = bald_test_support_macho::macho::link_command()
            .args(["--no-fork", "--stats", "-arch", "arm64", "-syslibroot"])
            .arg(&self.sdk.path)
            .args(["-lSystem", "-o"])
            .arg(&out)
            .args(inputs)
            .env(
                "BALD_CACHE",
                if cache {
                    cache_path.as_os_str()
                } else {
                    "0".as_ref()
                },
            )
            .output()
            .unwrap();
        assert_success(&result, "bald");
        (out, String::from_utf8_lossy(&result.stderr).into_owned())
    }

    /// Relink `inputs` through the cache, and check the output against a
    /// scratch link and, where it runs, against `expect`.
    fn relink(&self, inputs: &[&Path], expect: &str) -> String {
        let (out, stats) = self.link("cached", inputs, true);
        let (scratch, _) = self.link("scratch", inputs, false);
        assert!(
            std::fs::read(&out).unwrap() == std::fs::read(&scratch).unwrap(),
            "the relinked output differs from a scratch link:\n{stats}"
        );
        let verify = Command::new("codesign").arg("-v").arg(&out).output();
        if let Ok(verify) = verify {
            assert!(verify.status.success(), "{verify:?}");
        }
        if can_execute_macho() {
            let run = run(&out);
            assert_eq!(String::from_utf8_lossy(&run.stdout), expect, "{run:?}");
        }
        stats
    }

    /// Bump an input's timestamp past the cached one, as a rebuild would.
    fn settle(&self) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn patched(stats: &str) -> bool {
    stats.contains("patch-link")
}

/// A personality defined beside its handler is named by section in clang's
/// compact-unwind record. Patching must keep its index, as a full link does.
#[test]
fn incremental_local_personalities_keep_their_unwind_indices() {
    use bald_test_support_macho::macho::{have_clangxx, sym_addr};

    if !have_tools() || !have_clangxx() {
        return;
    }
    for chained in [false, true] {
        let t = Md::new();
        let link = |cached: bool, object: &Path| {
            let dir = t.path(if cached { "cached" } else { "scratch" });
            std::fs::create_dir_all(&dir).unwrap();
            let output = dir.join("personality.dylib");
            let result = Command::new(bald_test_support_base::bald_executable())
                .args([
                    "--incremental",
                    "--no-fork",
                    "--stats",
                    "-dylib",
                    "-install_name",
                    "/usr/lib/personality.dylib",
                    "-arch",
                    "arm64",
                    "-platform_version",
                    "macos",
                    if chained { "14" } else { "11" },
                    if chained { "14" } else { "11" },
                    "-undefined",
                    "dynamic_lookup",
                ])
                .arg(object)
                .arg("-o")
                .arg(&output)
                .env(
                    "BALD_CACHE",
                    if cached {
                        t.path("cache")
                    } else {
                        PathBuf::from("0")
                    },
                )
                .output()
                .unwrap();
            assert_success(&result, "personality relink");
            (output, String::from_utf8_lossy(&result.stderr).into_owned())
        };
        let encoding = |image: &Path, symbol: &str| {
            let user = sym_addr(image, symbol);
            let text = objdump(&["--macho", "--unwind-info"], image);
            text.lines()
                .find_map(|line| {
                    let (_, values) = line.split_once("function offset=0x")?;
                    let (address, encoding) = values.split_once(", encoding=0x")?;
                    (u64::from_str_radix(address, 16).ok()? == user)
                        .then(|| u32::from_str_radix(encoding, 16).unwrap())
                })
                .unwrap_or_else(|| panic!("no user unwind entry: {text}"))
        };
        for (index, body) in [
            "return 1;",
            "return 2;",
            "volatile int y = x; return y + 3;",
            "return 4;",
        ]
        .into_iter()
        .enumerate()
        {
            let object = t.compile(
                &["clang++", "-target", "arm64-apple-macos11"], "personality.cpp",
                &format!(
                    "extern \"C\" int __gxx_personality_v0(int,int,unsigned long,void*,void*) {{ return 0; }}\n\
                     void may_throw(int);\n\
                     int user(int x) {{ try {{ may_throw(x); }} catch (int i) {{ return i; }} {body} }}\n\
                     int other(int x) {{ try {{ may_throw(x + 1); }} catch (int i) {{ return i + 1; }} {body} }}\n"
                ), &["-O2"],
            );
            let relocations = objdump(&["--macho", "--reloc"], &object);
            let compact = relocations.split("(__LD,__compact_unwind)").nth(1).unwrap();
            assert!(
                compact.lines().any(|line| {
                    let words: Vec<_> = line.split_whitespace().collect();
                    words
                        .first()
                        .and_then(|address| u32::from_str_radix(address, 16).ok())
                        .is_some_and(|address| address % 32 == 16)
                        && words.windows(2).any(|pair| pair == ["False", "UNSIGND"])
                }),
                "fixture must name its personality by section"
            );
            let (output, stats) = link(true, &object);
            if index > 0 {
                assert!(patched(&stats), "{stats}");
            }
            let (scratch, _) = link(false, &object);
            let symbols = ["__Z4useri", "__Z5otheri"];
            let encodings = symbols.map(|symbol| encoding(&output, symbol));
            for (symbol, patched_encoding) in symbols.into_iter().zip(encodings) {
                assert_eq!(patched_encoding & 0x3000_0000, 0x1000_0000, "{stats}");
                assert_eq!(
                    patched_encoding & 0xff00_0000,
                    encoding(&scratch, symbol) & 0xff00_0000
                );
            }
            let (_, stats) = link(true, &object);
            assert!(stats.contains("null-link"), "{stats}");
            assert_eq!(symbols.map(|symbol| encoding(&output, symbol)), encodings);
        }
    }
}

#[test]
fn same_size_edits_patch_loose_objects_and_archive_members() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let lib = p.archive("liboffset.a", &[&p.object("offset.c", &offset(2))]);
    // (1 + 40) * 3 + 1 - 2
    p.relink(&[&main, &scale_o, &lib], "122\n");
    p.settle();
    let scale_o = p.object("scale.c", &scale(5));
    let stats = p.relink(&[&main, &scale_o, &lib], "126\n");
    assert!(
        patched(&stats),
        "a same-size object edit should patch:\n{stats}"
    );
    p.settle();
    let lib = p.archive("liboffset.a", &[&p.object("offset.c", &offset(7))]);
    let stats = p.relink(&[&main, &scale_o, &lib], "121\n");
    assert!(
        patched(&stats),
        "a same-size member edit should patch:\n{stats}"
    );
}

#[test]
fn size_and_string_edits_link_in_full() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    p.relink(&[&main, &scale_o, &offset_o], "122\n");
    p.settle();
    let grown = p.object(
        "scale.c",
        "int scale(int x) { return x * 3 + 1 + (x > 9 ? x / 7 : 0); }\n",
    );
    let stats = p.relink(&[&main, &grown, &offset_o], "127\n");
    assert!(
        !patched(&stats),
        "a grown function must not patch:\n{stats}"
    );
    p.settle();
    let main = p.object("main.c", &MAIN.replace("%d\\n", "%d!\\n"));
    let stats = p.relink(&[&main, &grown, &offset_o], "127!\n");
    assert!(!patched(&stats), "a string edit must not patch:\n{stats}");
}

#[test]
fn renamed_inputs_patch_and_update_the_debug_map() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let offset_o = p.object("offset.c", &offset(2));
    // A build tool's objects for one unit, renamed every build keeping
    // their length, as rustc names codegen units.
    let unit = |name: &str, add: u32| {
        let object = p.t.path(name);
        std::fs::rename(p.object("scale.c", &scale(add)), &object).unwrap();
        object
    };
    let scale_a = unit("scale_a.o", 1);
    p.relink(&[&main, &scale_a, &offset_o], "122\n");
    p.settle();
    let scale_b = unit("scale_b.o", 5);
    std::fs::remove_file(&scale_a).unwrap();
    let stats = p.relink(&[&main, &scale_b, &offset_o], "126\n");
    assert!(
        patched(&stats),
        "a renamed, edited object should patch:\n{stats}"
    );
    let map = nm_with(&["-a"], &p.t.path("cached/app"));
    assert!(
        map.contains("scale_b.o") && !map.contains("scale_a.o"),
        "{map}"
    );
}

#[test]
fn a_missing_snapshot_links_in_full() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    p.relink(&[&main, &scale_o, &offset_o], "122\n");
    std::fs::remove_file(p.t.path("relink-cache.macho-patch")).unwrap();
    p.settle();
    let scale_o = p.object("scale.c", &scale(5));
    let stats = p.relink(&[&main, &scale_o, &offset_o], "126\n");
    assert!(!patched(&stats), "{stats}");
    // The full link records a new snapshot, so the next edit patches.
    p.settle();
    let scale_o = p.object("scale.c", &scale(9));
    let stats = p.relink(&[&main, &scale_o, &offset_o], "130\n");
    assert!(patched(&stats), "{stats}");
}

#[test]
fn output_edits_that_restore_the_mtime_link_in_full() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    p.relink(&[&main, &scale_o, &offset_o], "122\n");
    let stats = p.relink(&[&main, &scale_o, &offset_o], "122\n");
    assert!(stats.contains("null-link"), "{stats}");
    // One byte changed in place, the mtime put back (`touch -r`): only the
    // ctime tells.
    let output = p.t.path("cached/app");
    let mtime = std::fs::metadata(&output).unwrap().modified().unwrap();
    let mut bytes = std::fs::read(&output).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    p.settle();
    std::fs::write(&output, &bytes).unwrap();
    let file = std::fs::File::options().write(true).open(&output).unwrap();
    file.set_modified(mtime).unwrap();
    drop(file);
    let stats = p.relink(&[&main, &scale_o, &offset_o], "122\n");
    assert!(!stats.contains("null-link") && !patched(&stats), "{stats}");
}

#[test]
fn incremental_images_keep_room_and_run() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    let out = p.t.path("app");
    let link = bald_test_support_macho::macho::link_command()
        .args(["--incremental", "-arch", "arm64", "-syslibroot"])
        .arg(&p.sdk.path)
        .args(["-lSystem", "-o"])
        .arg(&out)
        .args([&main, &scale_o, &offset_o])
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert_success(&link, "bald --incremental");
    let verify = Command::new("codesign")
        .args(["-v", "--strict"])
        .arg(&out)
        .output();
    if let Ok(verify) = verify {
        assert!(verify.status.success(), "{verify:?}");
    }
    // Each code atom has a slot, and __text a reserve past its last slot.
    let text = bald_test_support_macho::image::section_size(&out, "__text");
    assert!(text >= 16 << 10, "__text holds no reserve: {text} bytes");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "122\n");
    }
}

#[test]
fn incremental_links_record_where_every_name_is() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    let out = p.t.path("app");
    let cache = p.t.path("cache");
    let link = bald_test_support_macho::macho::link_command()
        .args([
            "--incremental",
            "--no-fork",
            "-arch",
            "arm64",
            "-syslibroot",
        ])
        .arg(&p.sdk.path)
        .args(["-lSystem", "-o"])
        .arg(&out)
        .args([&main, &scale_o, &offset_o])
        .env("BALD_CACHE", &cache)
        .output()
        .unwrap();
    assert_success(&link, "bald --incremental");
    let bytes = std::fs::read(bald_macho_incr_state::path_beside(&cache)).unwrap();
    let state = bald_macho_incr_state::StateView::parse(&bytes).unwrap();
    // Every external the image defines is recorded at its address.
    for line in nm_with(&["-P", "-g", "--defined-only"], &out).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (name, address) = (fields[0], u64::from_str_radix(fields[2], 16).unwrap());
        if name == "__mh_execute_header" {
            continue;
        }
        let global = state
            .global(name)
            .unwrap_or_else(|| panic!("{name} unrecorded"));
        assert_eq!(global.addr, address, "{name}");
    }
    // Each object's function is a pinned atom inside its section.
    let names: Vec<&str> = (0..state.object_count())
        .map(|i| state.object_name(i))
        .collect();
    let scale_index = names
        .iter()
        .position(|name| name.ends_with("scale.o"))
        .unwrap();
    let atom = state.atoms(scale_index).next().unwrap();
    let section = state.section(atom.out_sec as usize);
    assert_eq!(section.sectname, "__text");
    assert!(
        atom.pinned && atom.slot > atom.size,
        "{:?}",
        (atom.size, atom.slot)
    );
    assert!(atom.addr >= section.addr && atom.addr + atom.slot <= section.addr + section.cursor);
    assert!(section.cursor < section.size, "no reserve past the cursor");
    assert_eq!(state.global("_scale").unwrap().addr, atom.addr);
    assert!(
        state
            .import("_printf")
            .is_some_and(|import| import.stub != 0)
    );
}

/// Link `inputs` incrementally to `dir/app`, with chained fixups (a macOS
/// 14 target) or classic dyld opcodes (no platform version).
fn link_incremental(p: &Project, inputs: &[&Path], chained: bool) -> (PathBuf, String) {
    link_incremental_with(p, inputs, chained, &[])
}

/// [`link_incremental`] with `extra` arguments.
fn link_incremental_with(
    p: &Project,
    inputs: &[&Path],
    chained: bool,
    extra: &[&str],
) -> (PathBuf, String) {
    let out = p.t.path("inc/app");
    std::fs::create_dir_all(p.t.path("inc")).unwrap();
    let mut command = bald_test_support_macho::macho::link_command();
    command.args(["--incremental", "--no-fork", "--stats", "-arch", "arm64"]);
    if chained {
        command.args(["-platform_version", "macos", "14.0", "14.0"]);
    }
    let result = command
        .arg("-syslibroot")
        .arg(&p.sdk.path)
        .args(["-lSystem", "-o"])
        .arg(&out)
        .args(inputs)
        .args(extra)
        .env("BALD_CACHE", p.t.path("inc-cache"))
        .output()
        .unwrap();
    assert_success(&result, "bald --incremental");
    let verify = Command::new("codesign")
        .args(["-v", "--strict"])
        .arg(&out)
        .output();
    if let Ok(verify) = verify {
        assert!(verify.status.success(), "{verify:?}");
    }
    (out, String::from_utf8_lossy(&result.stderr).into_owned())
}

/// ld64's `-stats` and `-print_statistics` only report, as `--stats` does:
/// adding one to an unchanged link leaves it a null link.
#[test]
fn ld64_statistics_options_keep_a_null_relink() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    let link = |extra: &[&str]| {
        let result = bald_test_support_macho::macho::link_command()
            .args(["--no-fork", "-arch", "arm64", "-syslibroot"])
            .arg(&p.sdk.path)
            .args(["-lSystem", "-o"])
            .arg(p.t.path("app"))
            .args([&main, &scale_o, &offset_o])
            .args(extra)
            .env("BALD_CACHE", p.t.path("stats-cache"))
            .output()
            .unwrap();
        assert_success(&result, "bald");
        String::from_utf8_lossy(&result.stderr).into_owned()
    };
    link(&[]);
    for stats in ["-stats", "-print_statistics"] {
        let report = link(&[stats]);
        assert!(report.contains("null-link"), "{stats}:\n{report}");
    }
}

/// rustc deletes its objects as soon as the link returns, before the
/// lingering child that records the incremental state has checked them.
/// A deleted input still holds the bytes the link read, so the state is
/// recorded, and the next build's renamed objects, one of them edited,
/// patch.
#[test]
fn incremental_state_survives_inputs_deleted_after_the_link() {
    let Some(p) = Project::new() else { return };
    let units = p.t.path("units");
    std::fs::create_dir_all(&units).unwrap();
    let unit = |source: &Path, name: &str, generation: &str| {
        let path = units.join(format!("a-1234abcd.{name}.{generation}.rcgu.o"));
        std::fs::copy(source, &path).unwrap();
        path
    };
    let main_o = p.object("main.c", MAIN);
    let offset_o = p.object("offset.c", &offset(2));
    let scale_o = p.object("scale.c", &scale(1));
    // Data enough that the child is still at work when the objects go.
    let data_o = p.t.cc(
        "data.s",
        ".section __DATA,__data\n.globl _bulk\n_bulk: .fill 33554432,1,7\n",
    );
    let link = |inputs: &[&Path], fork: bool| {
        let mut command = bald_test_support_macho::macho::link_command();
        command.args(["--incremental", "--stats", "-arch", "arm64"]);
        if !fork {
            command.arg("--no-fork");
        }
        let result = command
            .arg("-syslibroot")
            .arg(&p.sdk.path)
            .args(["-lSystem", "-o"])
            .arg(p.t.path("app"))
            .args(inputs)
            .env("BALD_CACHE", p.t.path("app-cache"))
            .output()
            .unwrap();
        assert_success(&result, "bald --incremental");
        String::from_utf8_lossy(&result.stderr).into_owned()
    };
    let first = [
        unit(&main_o, "main", "0aaaaaa"),
        unit(&offset_o, "offset", "0aaaaaa"),
        unit(&scale_o, "scale", "0aaaaaa"),
        unit(&data_o, "data", "0aaaaaa"),
    ];
    link(&first.each_ref().map(PathBuf::as_path), true);
    for object in &first {
        std::fs::remove_file(object).unwrap();
    }
    // The child records the state, then the cache, once the link is
    // written.
    let state = p.t.path("app-cache.macho-incremental");
    let cache = p.t.path("app-cache");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !(state.exists() && cache.exists()) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(state.exists(), "no incremental state was recorded");
    p.settle();
    let scale_o = p.object("scale.c", &scale(5));
    let second = [
        unit(&main_o, "main", "0bbbbbb"),
        unit(&offset_o, "offset", "0bbbbbb"),
        unit(&scale_o, "scale", "0bbbbbb"),
        unit(&data_o, "data", "0bbbbbb"),
    ];
    let stats = link(&second.each_ref().map(PathBuf::as_path), false);
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(
            String::from_utf8_lossy(&run(&p.t.path("app")).stdout),
            "126\n"
        );
    }
}

fn incremental_edits_patch(chained: bool) {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        &MAIN.replace("#include <stdio.h>", "int printf(const char *, ...);"),
    );
    // LLVM 23 aligns the edited conditional's text to 64 bytes. Reserve that
    // alignment initially so this fixture exercises growth within a stable base.
    let scale_o = p.object(
        "scale.c",
        &format!("__attribute__((aligned(64))) {}", scale(1)),
    );
    let lib = p.archive("liboffset.a", &[&p.object("offset.c", &offset(2))]);
    let check = |stats: &str, out: &Path, expect: &str, patch: bool| {
        assert_eq!(patched(stats), patch, "{expect}: {stats}");
        if can_execute_macho() {
            assert_eq!(String::from_utf8_lossy(&run(out).stdout), expect, "{stats}");
        }
    };
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "122\n", false);
    // A function that grows past its old size, with a new local helper.
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "static int helper(int x) { return x * x + 7; }\n\
         int scale(int x) { return x * 3 + 1 + helper(x) + (x > 9 ? x / 7 : 0); }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "1815\n", true);
    // A new string, and a new import to print it.
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "int printf(const char *, ...);\nint scale(int x) { printf(\"scaling %d\\n\", x); return x * 3 + 1; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "scaling 41\n122\n", true);
    // Imports the image never had: a call through a new stub, and a
    // function's address loaded through a new GOT entry.
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "int putchar(int);\nint puts(const char *);\n\
         int scale(int x) {\n\
             int (*volatile put)(int) = putchar;\n\
             puts(\"new import\");\n\
             put('!');\n\
             put('\\n');\n\
             return x * 3 + 1;\n\
         }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "new import\n!\n122\n", true);
    // An archive member, shrinking.
    p.settle();
    let lib = p.archive(
        "liboffset.a",
        &[&p.object("offset.c", "int offset(int x) { return x; }\n")],
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "new import\n!\n124\n", true);
    // A first mutable static, initialised data and a float constant, in
    // sections the incremental image keeps even when no input had them.
    // Leaving puts and putchar unused links in full first, as a full link
    // drops their imports.
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "static int calls; int scale(int x) { calls += 2; return x + calls; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "43\n", false);
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "static int calls; int scale(int x) { calls += 3; return x + calls; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "44\n", true);
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "static int table[4] = {5, 6, 7, 8};\n\
         static const double k = 2.5;\n\
         int scale(int x) { return (int)(x * k) + table[x % 4]; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "108\n", true);
}

/// Thread-local variables a patch adds, zero-initialised and not, beside one
/// the image already has.
fn incremental_thread_locals_patch(chained: bool) {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        &MAIN.replace("#include <stdio.h>", "int printf(const char *, ...);"),
    );
    let lib = p.archive(
        "liboffset.a",
        &[&p.object("offset.c", "int offset(int x) { return x; }\n")],
    );
    let check = |stats: &str, out: &Path, expect: &str, patch: bool| {
        assert_eq!(patched(stats), patch, "{stats}");
        if can_execute_macho() {
            assert_eq!(String::from_utf8_lossy(&run(out).stdout), expect, "{stats}");
        }
    };
    let scale_o = p.object(
        "scale.c",
        "static __thread int calls;\nint scale(int x) { calls += 1; return x + calls; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "42\n", false);
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "static __thread int calls;\n\
         static __thread long total;\n\
         int scale(int x) { calls += 1; total += x; return (int)total * 3 + calls; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "124\n", true);
    p.settle();
    let scale_o = p.object(
        "scale.c",
        "static __thread int calls;\n\
         static __thread int base = 7;\n\
         int scale(int x) { calls += 1; return x + base + calls; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], chained);
    check(&stats, &out, "49\n", true);
}

/// A function unchanged code calls and points at, grown past its slot: it
/// moves, and its old address becomes a thunk that every reference to it
/// shares, so its address stays one.
fn incremental_moved_function_patch(chained: bool) {
    const MAIN: &str = "int printf(const char *, ...);\n\
        int scale(int x);\n\
        int same(void);\n\
        int (*volatile kept)(int) = scale;\n\
        int main(int argc, char **argv) {\n\
            printf(\"%d %d %d\\n\", scale(argc + 40), kept(argc + 40), same());\n\
            return 0;\n\
        }\n";
    // `steps` volatile additions of zero make the function as large as asked.
    let scale = |steps: usize| {
        let mut source = String::from(
            "extern int (*volatile kept)(int);\n\
             int scale(int x) { volatile int a = x * 3 + 1;\n",
        );
        for _ in 0..steps {
            source.push_str("a = a + 0;\n");
        }
        source.push_str("return a; }\nint same(void) { return kept == scale; }\n");
        source
    };
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let check = |stats: &str, out: &Path, patch: bool| {
        assert_eq!(patched(stats), patch, "{stats}");
        if can_execute_macho() {
            assert_eq!(
                String::from_utf8_lossy(&run(out).stdout),
                "124 124 1\n",
                "{stats}"
            );
        }
    };
    let (out, stats) = link_incremental(&p, &[&main, &p.object("scale.c", &scale(0))], chained);
    check(&stats, &out, false);
    for steps in [80, 200, 1] {
        p.settle();
        let scale_o = p.object("scale.c", &scale(steps));
        let (out, stats) = link_incremental(&p, &[&main, &scale_o], chained);
        check(&stats, &out, true);
    }
}

#[test]
fn incremental_moved_function_patch_chained_images() {
    incremental_moved_function_patch(true);
}

#[test]
fn incremental_moved_function_patch_classic_images() {
    incremental_moved_function_patch(false);
}

/// rustc deletes its output before every link. The copy bald keeps beside
/// its cache takes the output's place, so the edit still patches, and a
/// relink with nothing changed still skips the link.
#[test]
fn incremental_patches_an_output_the_build_deleted() {
    // The copy kept beside the cache is a clone on macOS and a copy on Linux.
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        eprintln!("skipping: no kept copy of an incremental output on this host");
        return;
    }
    let Some(p) = Project::with_sdk() else { return };
    let main = p.object("main.c", MAIN);
    let lib = p.archive("liboffset.a", &[&p.object("offset.c", &offset(2))]);
    let scale_o = p.object("scale.c", &scale(1));
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], true);
    assert!(!patched(&stats), "{stats}");
    p.settle();
    std::fs::remove_file(&out).unwrap();
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], true);
    assert!(stats.contains("null-link"), "{stats}");
    p.settle();
    // Restoring a clone changed the inode. The null commit must certify
    // that new file too, so an ordinary unchanged link can still reuse it.
    let (_, stats) = link_incremental(&p, &[&main, &scale_o, &lib], true);
    assert!(stats.contains("null-link"), "{stats}");
    p.settle();
    std::fs::remove_file(&out).unwrap();
    let scale_o = p.object("scale.c", &scale(2));
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], true);
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "123\n");
    }
}

/// A patch that rewrites an atom in place with its pointers elsewhere must
/// still chain the unchanged pointers on its page: walking the chain over the
/// new bytes once lost them, and dyld never fixed them. The tables are
/// mutable so that the compiler loads their pointers rather than folding
/// the calls.
#[test]
fn incremental_keeps_neighbouring_pointers_of_a_rewritten_atom() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int printf(const char *, ...);\nint a_sum(void);\nint b_sum(void);\n\
         int main(void) { printf(\"%d %d\\n\", a_sum(), b_sum()); return 0; }\n",
    );
    let b = p.object(
        "b.c",
        "int g1(void) { return 10; }\nint g2(void) { return 20; }\n\
         int (*b_table[])(void) = {g1, g2};\n\
         int b_sum(void) { return b_table[0]() + b_table[1](); }\n",
    );
    let a = |pointer_first: bool| {
        let fields = if pointer_first {
            "int (*f)(void); long x;"
        } else {
            "long x; int (*f)(void);"
        };
        let entries = if pointer_first {
            "{fa, 1}, {fb, 2}"
        } else {
            "{1, fa}, {2, fb}"
        };
        format!(
            "int fa(void) {{ return 3; }}\nint fb(void) {{ return 4; }}\n\
             struct pair {{ {fields} }};\n\
             struct pair a_table[2] = {{ {entries} }};\n\
             int a_sum(void) {{ return a_table[0].f() + a_table[1].f() + (int)a_table[1].x; }}\n"
        )
    };
    let (out, stats) = link_incremental(&p, &[&main, &p.object("a.c", &a(true)), &b], true);
    assert!(!patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "9 30\n");
    }
    p.settle();
    let (out, stats) = link_incremental(&p, &[&main, &p.object("a.c", &a(false)), &b], true);
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "9 30\n");
    }
}

/// Weak definitions, as C++ inline functions are, resolve in a patch as in
/// the full link: the first copy in link order wins. A changed object's copy
/// that won keeps winning; one that lost is not placed, and its object's
/// calls reach the winner. Hidden ones, as under -fvisibility=hidden, and
/// exported ones alike: an image that only exports weak names patches.
#[test]
fn incremental_patches_weak_definitions() {
    let main = "int printf(const char *, ...);\nint shared(void);\nint a_fn(void);\n\
                int main(void) { printf(\"%d %d\\n\", shared(), a_fn()); return 0; }\n";
    for hidden in [true, false] {
        let attribute = if hidden {
            "__attribute__((weak, visibility(\"hidden\")))"
        } else {
            "__attribute__((weak))"
        };
        let a = |add: u32| {
            format!(
                "{attribute} int shared(void) {{ return 1; }}\n\
                 int a_fn(void) {{ return shared() + {add}; }}\n"
            )
        };
        let b = format!(
            "{attribute} int shared(void) {{ return 2; }}\nint b_fn(void) {{ return shared(); }}\n"
        );
        for a_first in [true, false] {
            let Some(p) = Project::new() else { return };
            let (main, b) = (p.object("main.c", main), p.object("b.c", &b));
            let link = |a: &Path| {
                let inputs: [&Path; 3] = if a_first {
                    [&main, a, &b]
                } else {
                    [&main, &b, a]
                };
                link_incremental(&p, &inputs, true)
            };
            let winner = if a_first { 1 } else { 2 };
            let (out, stats) = link(&p.object("a.c", &a(10)));
            assert!(!patched(&stats), "{stats}");
            if can_execute_macho() {
                let expect = format!("{winner} {}\n", winner + 10);
                assert_eq!(String::from_utf8_lossy(&run(&out).stdout), expect);
            }
            p.settle();
            let (out, stats) = link(&p.object("a.c", &a(20)));
            assert!(
                patched(&stats),
                "hidden {hidden}, a first {a_first}: {stats}"
            );
            if can_execute_macho() {
                let expect = format!("{winner} {}\n", winner + 20);
                assert_eq!(String::from_utf8_lossy(&run(&out).stdout), expect);
            }
        }
    }
}

/// An archive member the link left out may change what it defines and
/// needs without a full link, while nothing needs what it defines.
#[test]
fn incremental_patches_past_a_changed_unused_member() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    let lib = |extra: &str| {
        let unused = p.object("unused.c", extra);
        p.archive("liboffset.a", &[&offset_o, &unused])
    };
    let (_, stats) = link_incremental(
        &p,
        &[
            &main,
            &scale_o,
            &lib("int unused_one(void) { return 1; }\n"),
        ],
        true,
    );
    assert!(!patched(&stats), "{stats}");
    p.settle();
    let lib = lib("int unused_one(void) { return 1; }\nint unused_two(void) { return 2; }\n");
    let scale_o = p.object("scale.c", &scale(3));
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], true);
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "124\n");
    }
}

/// A changed object that newly loads a global through the GOT gets a GOT
/// entry holding its address. Without one, the load once read the global's
/// value as its address.
#[test]
fn incremental_gives_a_new_got_load_its_entry() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int printf(const char *, ...);\nint b(void);\nint main(void) { printf(\"%d\\n\", b()); return 0; }\n",
    );
    let a = p.object(
        "a.c",
        "int counter = 5;\nint *counter_ptr(void) { return &counter; }\n",
    );
    let (_, stats) = link_incremental(
        &p,
        &[&main, &a, &p.object("b.c", "int b(void) { return 1; }\n")],
        true,
    );
    assert!(!patched(&stats), "{stats}");
    p.settle();
    let b = p.object(
        "b.c",
        "extern int counter;\nint b(void) { return counter + 1; }\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &a, &b], true);
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "6\n");
    }
}

/// An archive that gains a member places it as a new object, and one that
/// loses a member nothing needs any more frees it, as rustc's codegen units
/// come and go.
#[test]
fn incremental_patches_archives_gaining_and_losing_members() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let (_, stats) = link_incremental(
        &p,
        &[
            &main,
            &scale_o,
            &p.archive("liboffset.a", &[&p.object("offset.c", &offset(2))]),
        ],
        true,
    );
    assert!(!patched(&stats), "{stats}");
    // A new member, which the changed one now calls.
    p.settle();
    let helper = p.object("helper.c", "int helper(int x) { return x - 7; }\n");
    let offset_o = p.object(
        "offset.c",
        "int helper(int x);\nint offset(int x) { return helper(x); }\n",
    );
    let (out, stats) = link_incremental(
        &p,
        &[
            &main,
            &scale_o,
            &p.archive("liboffset.a", &[&offset_o, &helper]),
        ],
        true,
    );
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "117\n");
    }
    // The member again gone, once nothing calls it.
    p.settle();
    let offset_o = p.object("offset.c", &offset(5));
    let (out, stats) = link_incremental(
        &p,
        &[&main, &scale_o, &p.archive("liboffset.a", &[&offset_o])],
        true,
    );
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "119\n");
    }
}

#[test]
fn incremental_thread_locals_patch_chained_images() {
    incremental_thread_locals_patch(true);
}

#[test]
fn incremental_thread_locals_patch_classic_images() {
    incremental_thread_locals_patch(false);
}

#[test]
fn incremental_edits_patch_chained_images() {
    incremental_edits_patch(true);
}

#[test]
fn incremental_edits_patch_classic_images() {
    incremental_edits_patch(false);
}

/// `src`, compiled as `source` (a `.c`), as an object named `name`, as
/// rustc names a codegen unit's.
fn rustc_unit(p: &Project, name: &str, source: &str, src: &str) -> PathBuf {
    let object = p.t.path(name);
    std::fs::rename(p.object(source, src), &object).unwrap();
    object
}

/// rustc renames an incremental codegen unit's object on every build,
/// changing only its per-invocation component: the member still patches,
/// and the debug map names it anew. Another unit's name of the same length
/// is no rename, though the member sits where the old one did.
#[test]
fn rustc_renamed_members_patch_and_other_units_do_not() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let lib = |member: &str, by: u32| {
        let object = rustc_unit(&p, member, "offset.c", &offset(by));
        let lib = p.archive("liba-1234abcd.a", &[&object]);
        std::fs::remove_file(object).unwrap();
        lib
    };
    let unit = "a-1234abcd.11jd5sivzr8zd1erlutcj6h6o";
    let first = lib(&format!("{unit}.131wxgi.rcgu.o"), 2);
    p.relink(&[&main, &scale_o, &first], "122\n");
    p.settle();
    let renamed = lib(&format!("{unit}.0nu6zro.rcgu.o"), 7);
    let stats = p.relink(&[&main, &scale_o, &renamed], "117\n");
    assert!(patched(&stats), "a renamed unit should patch:\n{stats}");
    let map = nm_with(&["-a"], &p.t.path("cached/app"));
    assert!(
        map.contains(".0nu6zro.rcgu.o") && !map.contains(".131wxgi.rcgu.o"),
        "{map}"
    );
    p.settle();
    let other = lib("a-1234abcd.57lz2kx52zylzgo1gfjr55wbh.0nu6zro.rcgu.o", 9);
    let stats = p.relink(&[&main, &scale_o, &other], "115\n");
    assert!(!patched(&stats), "another unit must not patch:\n{stats}");
}

/// Without incremental compilation rustc numbers a crate's codegen units,
/// `crate-extra.crate.hash-cgu.N.rcgu.o`. Each matches only itself, so an
/// edit to one patches it alone, past a sibling the link left out.
#[test]
fn incremental_patches_numbered_codegen_units() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let cgu = |n: u32| format!("a-1234abcd.a.ae7c48acefc6d09a-cgu.{n}.rcgu.o");
    let unused = rustc_unit(
        &p,
        &cgu(1),
        "unused.c",
        "int unused_one(void) { return 1; }\n",
    );
    let lib = |by: u32| {
        let offset_o = rustc_unit(&p, &cgu(0), "offset.c", &offset(by));
        p.archive("liba-1234abcd.a", &[&offset_o, &unused])
    };
    let (_, stats) = link_incremental(&p, &[&main, &scale_o, &lib(2)], true);
    assert!(!patched(&stats), "{stats}");
    p.settle();
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib(5)], true);
    assert!(patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "119\n");
    }
}

/// An absolute symbol the image records is absolute to a patch too: a
/// pointer to it gets no rebase, as in a fresh link. It was once recorded
/// as an address in the image, with no defining object, and a patch whose
/// objects used it fell back to a full link.
#[test]
fn incremental_patch_keeps_absolute_symbols_absolute() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let t = Md::new();
    let definitions = t.cc(
        "abs.s",
        ".section __TEXT,__text,regular,pure_instructions\n\
         .globl _f\n_f: ret\n.globl _abs\n_abs = 0x1234\n.subsections_via_symbols\n",
    );
    let user = |value: u32| {
        t.cc(
            "user.s",
            &format!(
                ".section __TEXT,__text,regular,pure_instructions\n\
                 .globl _g\n_g: mov w0, #{value}\n ret\n\
                 .section __DATA,__data\n.globl _p\n_p: .quad _abs\n.quad _f\n\
                 .subsections_via_symbols\n"
            ),
        )
    };
    let link = |dir: &str, inputs: &[&Path], cache: bool| {
        let out = t.path(dir).join("libabs.dylib");
        std::fs::create_dir_all(t.path(dir)).unwrap();
        let cache_path = t.path("cache");
        let result = Command::new(bald_test_support_base::bald_executable())
            .args(["--incremental", "--no-fork", "--stats", "-dylib"])
            .args(["-install_name", "/usr/lib/libabs.dylib"])
            .args(["-platform_version", "macos", "14.0", "14.0", "-o"])
            .arg(&out)
            .args(inputs)
            .env(
                "BALD_CACHE",
                if cache {
                    cache_path.as_os_str()
                } else {
                    "0".as_ref()
                },
            )
            .output()
            .unwrap();
        assert_success(&result, "bald --incremental");
        (out, String::from_utf8_lossy(&result.stderr).into_owned())
    };
    let fixups = |image: &Path| {
        let text = bald_test_support_macho::macho::objdump(
            &[
                "--macho",
                "--chained-fixups",
                "-s",
                "--section=__DATA,__data",
            ],
            image,
        );
        text.lines().skip(1).collect::<Vec<_>>().join("\n")
    };
    let first = user(1);
    link("inc", &[&definitions, &first], true);
    std::thread::sleep(std::time::Duration::from_millis(20));
    let second = user(2);
    let (patched_out, stats) = link("inc", &[&definitions, &second], true);
    assert!(patched(&stats), "the edit did not patch:\n{stats}");
    let (fresh, _) = link("fresh", &[&definitions, &second], false);
    let (patched_fixups, fresh_fixups) = (fixups(&patched_out), fixups(&fresh));
    assert_eq!(patched_fixups, fresh_fixups);
    assert!(
        fresh_fixups.contains("00001234 00000000"),
        "_p does not hold _abs:\n{fresh_fixups}"
    );
}

/// A full link records its inputs anew: relinking the inputs of the link
/// before it is not a null link that keeps the output it replaced.
#[test]
fn a_full_link_refreshes_what_a_null_link_compares() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let offset_o = p.object("offset.c", &offset(2));
    let scale_o = p.object("scale.c", &scale(1));
    p.relink(&[&main, &scale_o, &offset_o], "122\n");
    p.settle();
    let grown = p.object(
        "scale.c",
        "int scale(int x) { return x * 3 + 1 + (x > 9 ? x / 7 : 0); }\n",
    );
    let stats = p.relink(&[&main, &grown, &offset_o], "127\n");
    assert!(!patched(&stats), "{stats}");
    p.settle();
    let scale_o = p.object("scale.c", &scale(1));
    p.relink(&[&main, &scale_o, &offset_o], "122\n");
}

/// `-sectcreate` names a file whose bytes the command line does not hold:
/// an edit must relink, as a scratch link reads it.
#[test]
fn sectcreate_edits_relink() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    let blob = p.t.path("blob");
    std::fs::write(&blob, "AAAA").unwrap();
    let inputs: [&Path; 7] = [
        &main,
        &scale_o,
        &offset_o,
        Path::new("-sectcreate"),
        Path::new("__DATA"),
        Path::new("__blob"),
        &blob,
    ];
    p.relink(&inputs, "122\n");
    p.settle();
    std::fs::write(&blob, "BBBB").unwrap();
    p.relink(&inputs, "122\n");
}

/// `-filelist` names inputs the command line does not: naming another
/// object there must relink, as a scratch link reads the list.
#[test]
fn filelist_edits_relink() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let scale_o = p.object("scale.c", &scale(1));
    let offset_o = p.object("offset.c", &offset(2));
    let other = p.object("other.c", &offset(3));
    let list = p.t.path("list");
    std::fs::write(&list, format!("{}\n", offset_o.display())).unwrap();
    let inputs: [&Path; 4] = [&main, &scale_o, Path::new("-filelist"), &list];
    p.relink(&inputs, "122\n");
    p.settle();
    std::fs::write(&list, format!("{}\n", other.display())).unwrap();
    p.relink(&inputs, "121\n");
}

/// Each exported name and its address, by name.
fn exports(image: &Path) -> Vec<(String, u64)> {
    let mut exports: Vec<(String, u64)> = (exports_text(image).lines())
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let address = u64::from_str_radix(words.next()?.strip_prefix("0x")?, 16).ok()?;
            Some((words.next()?.to_owned(), address))
        })
        .collect();
    exports.sort();
    exports
}

/// The external names the symbol table defines, and their addresses.
fn defined_externals(image: &Path) -> Vec<(String, u64)> {
    let mut names: Vec<(String, u64)> = (nm_with(&["-g", "--defined-only"], image).lines())
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let address = u64::from_str_radix(words.next()?, 16).ok()?;
            Some((words.nth(1)?.to_owned(), address))
        })
        .collect();
    names.sort();
    names
}

/// A patch exports the names its objects now define, where they now are,
/// as a full link would: a new function, one that moved, one gone.
#[test]
fn incremental_patches_rewrite_the_export_trie() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let offset_o = p.object("offset.c", &offset(2));
    let check = |stats: &str, out: &Path, names: &[&str]| {
        assert!(patched(stats), "{stats}");
        let exported = exports(out);
        assert_eq!(exported, defined_externals(out), "{stats}");
        for name in names {
            assert!(
                exported.iter().any(|(export, _)| export == name),
                "{name} is not exported: {exported:?}"
            );
        }
    };
    link_incremental(
        &p,
        &[&main, &p.object("scale.c", &scale(1)), &offset_o],
        true,
    );
    p.settle();
    let with_helper = "int helper(int x) { return x * 9; }\n\
        int scale(int x) { return helper(x) * 3 + 1; }\n";
    let (out, stats) = link_incremental(
        &p,
        &[&main, &p.object("scale.c", with_helper), &offset_o],
        true,
    );
    check(&stats, &out, &["_helper", "_scale"]);
    // Grown past its slot, `scale` moves; the trie names its new code.
    p.settle();
    let mut grown = String::from(
        "int helper(int x) { return x * 9; }\nint scale(int x) { volatile int a = helper(x);\n",
    );
    for _ in 0..60 {
        grown.push_str("a = a + 1;\n");
    }
    grown.push_str("return a; }\n");
    let (out, stats) =
        link_incremental(&p, &[&main, &p.object("scale.c", &grown), &offset_o], true);
    check(&stats, &out, &["_helper", "_scale"]);
    p.settle();
    let (out, stats) = link_incremental(
        &p,
        &[&main, &p.object("scale.c", &scale(4)), &offset_o],
        true,
    );
    check(&stats, &out, &["_scale"]);
    assert!(!exports(&out).iter().any(|(name, _)| name == "_helper"));
}

/// The 32-bit little-endian word at file offset `at`.
fn word_at(image: &Path, at: u64) -> u32 {
    let bytes = std::fs::read(image).unwrap();
    let at = at as usize;
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Where an arm64 `b` at `at` goes, if `word` is one.
fn branch_target(at: u64, word: u32) -> Option<u64> {
    (word & 0xfc00_0000 == 0x1400_0000).then(|| {
        let offset = (((word & 0x03ff_ffff) << 6) as i32 >> 4) as i64;
        at.wrapping_add_signed(offset)
    })
}

/// The entry point and the `-init` function the image's own tables name
/// keep reaching their functions when a patch moves them, through the
/// thunk left at the old address; the rest of the old code traps.
#[test]
fn incremental_patches_keep_the_entry_and_init_and_trap_freed_code() {
    let Some(p) = Project::new() else { return };
    const BASE: u64 = 0x1_0000_0000;
    let body = |steps: usize| {
        let mut source = String::from(
            "int printf(const char *, ...);\nint scale(int x) { return x * 3; }\n\
             int setup(void) { volatile int a = 1;\n",
        );
        for _ in 0..steps {
            source.push_str("a = a + 1;\n");
        }
        source.push_str(
            "return a; }\nint main(int argc, char **argv) { volatile int a = scale(argc);\n",
        );
        for _ in 0..steps {
            source.push_str("a = a * 3;\n");
        }
        source.push_str("printf(\"%d\\n\", a); return 0; }\n");
        source
    };
    let init = ["-init", "_setup"];
    let (out, _) = link_incremental_with(&p, &[&p.object("main.c", &body(1))], true, &init);
    let entry_of = |image: &Path| {
        let headers = objdump(&["--macho", "--private-headers"], image);
        (headers.lines())
            .find_map(|line| line.trim().strip_prefix("entryoff "))
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap()
    };
    // `-init` is LC_ROUTINES_64's address, as an offset like the entry's.
    let init_of = |image: &Path| {
        let headers = objdump(&["--macho", "--private-headers"], image);
        let address = (headers.lines())
            .find_map(|line| line.trim().strip_prefix("init_address 0x"))
            .unwrap()
            .trim();
        u64::from_str_radix(address, 16).unwrap() - BASE
    };
    let (entry, init_at) = (entry_of(&out), init_of(&out));
    let old_main = bald_test_support_macho::macho::sym_addr(&out, "_main");
    let old_setup = bald_test_support_macho::macho::sym_addr(&out, "_setup");
    assert_eq!((BASE + entry, BASE + init_at), (old_main, old_setup));
    p.settle();
    let (out, stats) = link_incremental_with(&p, &[&p.object("main.c", &body(80))], true, &init);
    assert!(patched(&stats), "{stats}");
    let new_main = bald_test_support_macho::macho::sym_addr(&out, "_main");
    let new_setup = bald_test_support_macho::macho::sym_addr(&out, "_setup");
    assert_eq!(
        (new_main, new_setup),
        (old_main, old_setup),
        "public addresses moved"
    );
    let mut moved = 0;
    for (offset, public) in [(entry_of(&out), new_main), (init_of(&out), new_setup)] {
        assert_eq!(
            BASE + offset,
            public,
            "image metadata lost the public entry"
        );
        if let Some(body) = branch_target(public, word_at(&out, public - BASE)) {
            assert_ne!(body, public, "the function branches to itself");
            moved += 1;
        }
    }
    assert_ne!(moved, 0, "no function moved");
    // A function may also grow into its section tail without a thunk.
    if branch_target(old_main, word_at(&out, old_main - BASE)).is_some() {
        for at in (12..64).step_by(4) {
            assert_eq!(word_at(&out, old_main - BASE + at), 0, "old main + {at}");
        }
    }
}

/// The file offset of `address`, from the image's segment commands.
fn file_offset(image: &Path, address: u64) -> u64 {
    let headers = objdump(&["--macho", "--private-headers"], image);
    let mut fields = std::collections::HashMap::new();
    for line in headers.lines() {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("cmd"), _) => fields.clear(),
            (Some(key @ ("vmaddr" | "vmsize" | "fileoff")), Some(value)) => {
                let value = match value.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
                    None => value.parse().unwrap(),
                };
                fields.insert(key, value);
                if let (Some(&vmaddr), Some(&vmsize), Some(&fileoff)) = (
                    fields.get("vmaddr"),
                    fields.get("vmsize"),
                    fields.get("fileoff"),
                ) && (vmaddr..vmaddr + vmsize).contains(&address)
                {
                    return address - vmaddr + fileoff;
                }
            }
            _ => {}
        }
    }
    panic!("{address:#x} is in no segment");
}

/// A symbol difference to a function that moves behind a thunk measures
/// the function's code where it now is, as a full link's would; it was
/// once overwritten with the thunk's absolute address.
#[test]
fn incremental_moved_function_keeps_symbol_differences() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int g(int);\nextern long delta;\n\
         int main(int argc, char **argv) { return g(argc) + (int)delta; }\n",
    );
    let source = |steps: usize| {
        let body: String = (0..steps)
            .map(|step| format!("    add w0, w0, #{}\n", step + 1))
            .collect();
        format!(
            ".text\n.globl _g\n.p2align 2\n_g:\n{body}    ret\n\
             .globl _h\n.p2align 2\n_h:\n    ret\n\
             .data\n.globl _delta\n.p2align 3\n_delta:\n.quad _g - _h\n"
        )
    };
    link_incremental(&p, &[&main, &p.t.cc("a.s", &source(2))], true);
    p.settle();
    let (out, stats) = link_incremental(&p, &[&main, &p.t.cc("a.s", &source(200))], true);
    assert!(patched(&stats), "{stats}");
    let symbol = |name| bald_test_support_macho::macho::sym_addr(&out, name);
    let at = file_offset(&out, symbol("_delta"));
    let bytes = std::fs::read(&out).unwrap();
    let delta = i64::from_le_bytes(bytes[at as usize..at as usize + 8].try_into().unwrap());
    assert_eq!(delta, symbol("_g") as i64 - symbol("_h") as i64);
}

/// Archive selection after a patch is what a full link's would be: a member
/// the archive gains that nothing needs stays out, and a member the link
/// left out that now defines a name the image has (and so might be
/// selected for it first) links in full.
#[test]
fn incremental_patches_select_archive_members_as_a_full_link() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int f1(int);\nint main(int argc, char **argv) { return f1(argc); }\n",
    );
    let x3 = p.object("x3.c", "int f3(int x) { return x + 3; }\n");
    let x1 = |add: u32| p.object("x1.c", &format!("int f1(int x) {{ return x + {add}; }}\n"));
    let (_, stats) = link_incremental(&p, &[&main, &p.archive("libx.a", &[&x3, &x1(1)])], true);
    assert!(!patched(&stats), "{stats}");
    p.settle();
    let unneeded = p.object("x4.c", "int f4(int x) { return x * 4; }\n");
    let lib = p.archive("libx.a", &[&x3, &x1(2), &unneeded]);
    let (out, stats) = link_incremental(&p, &[&main, &lib], true);
    assert!(patched(&stats), "{stats}");
    let names = nm_with(&["-g", "--defined-only"], &out);
    assert!(
        !names.contains("_f4"),
        "an unneeded member was linked:\n{names}"
    );
    p.settle();
    let x3 = p.object(
        "x3.c",
        "int f3(int x) { return x + 3; }\nint f1(int x) { return x + 333; }\n",
    );
    let lib = p.archive("libx.a", &[&x3, &x1(2), &unneeded]);
    let (_, stats) = link_incremental(&p, &[&main, &lib], true);
    assert!(!patched(&stats), "{stats}");
}

/// An absolute symbol whose value changes: other objects hold the old value
/// where they use it, so the edit links in full; one nothing else uses
/// patches, leaving one symbol and one export with the new value.
#[test]
fn incremental_patch_changes_absolute_values_as_a_full_link() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let t = Md::new();
    let definitions = |used: u32, lone: u32| {
        t.cc(
            "abs.s",
            &format!(
                ".section __TEXT,__text,regular,pure_instructions\n\
                 .globl _f\n_f: ret\n.globl _abs\n_abs = {used:#x}\n\
                 .globl _lone\n_lone = {lone:#x}\n.subsections_via_symbols\n"
            ),
        )
    };
    let user = t.cc(
        "user.s",
        ".section __DATA,__data\n.globl _p\n_p: .quad _abs\n.subsections_via_symbols\n",
    );
    let link = |inputs: &[&Path]| {
        let out = t.path("libabs.dylib");
        let result = Command::new(bald_test_support_base::bald_executable())
            .args(["--incremental", "--no-fork", "--stats", "-dylib"])
            .args(["-install_name", "/usr/lib/libabs.dylib"])
            .args(["-platform_version", "macos", "14.0", "14.0", "-o"])
            .arg(&out)
            .args(inputs)
            .env("BALD_CACHE", t.path("cache"))
            .output()
            .unwrap();
        assert_success(&result, "bald --incremental");
        (out, String::from_utf8_lossy(&result.stderr).into_owned())
    };
    let values = |image: &Path, name: &str| {
        let symbols: Vec<String> = (nm_with(&[], image).lines())
            .filter(|line| line.ends_with(&format!(" {name}")))
            .map(|line| line.split_whitespace().next().unwrap().to_owned())
            .collect();
        let exports: Vec<String> = (exports_text(image).lines())
            .filter(|line| line.split_whitespace().nth(1) == Some(name))
            .map(|line| line.split_whitespace().next().unwrap().to_owned())
            .collect();
        (symbols, exports)
    };
    link(&[&definitions(0x1234, 0x10), &user]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (out, stats) = link(&[&definitions(0x1234, 0x20), &user]);
    assert!(patched(&stats), "{stats}");
    assert_eq!(
        values(&out, "_lone"),
        (
            vec!["0000000000000020".to_owned()],
            vec!["0x00000020".to_owned()]
        )
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (out, stats) = link(&[&definitions(0x5678, 0x20), &user]);
    assert!(!patched(&stats), "{stats}");
    assert_eq!(values(&out, "_abs").0, ["0000000000005678"]);
}

/// Code that incremental room would spread past an arm64 branch's reach
/// (128 MiB) links without the room, as a plain link does, rather than
/// failing with a branch out of range.
#[test]
fn incremental_links_too_much_code_for_room_without_it() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int far(int);\nint main(int argc, char **argv) { return far(argc); }\n",
    );
    let big = p.t.cc(
        "big.s",
        ".text\n.globl _filler\n_filler:\n.space 45*1024*1024\n\
         .globl _filler2\n_filler2:\n.space 45*1024*1024\n\
         .globl _far\n.p2align 2\n_far:\n    ret\n.subsections_via_symbols\n",
    );
    let (out, stats) = link_incremental(&p, &[&main, &big], true);
    assert!(
        stats.contains("too large to keep incremental room"),
        "{stats}"
    );
    std::fs::remove_file(out).unwrap();
}

/// An import a patch binds only from data gets an undefined symbol, as a
/// full link gives it; one nothing uses any more is dropped by a full link,
/// which a patch cannot do, so the edit links in full.
#[test]
fn incremental_patches_name_new_imports_and_drop_unused_ones_in_full() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int printf(const char *, ...);\nint f(int);\n\
         int main(int argc, char **argv) { printf(\"%d\\n\", f(argc)); return 0; }\n",
    );
    let plain = "int f(int x) { return x + 1; }\n";
    let (_, stats) = link_incremental(&p, &[&main, &p.object("a.c", plain)], false);
    assert!(!patched(&stats), "{stats}");
    p.settle();
    // This checks import changes, independently of classic weak-bind export
    // notifications required by SDKs that provide weak definitions.
    let pointer = "int puts(const char *);\n__attribute__((visibility(\"hidden\"))) int (*volatile put)(const char *) = puts;\n\
                   int f(int x) { return x + (put != 0); }\n";
    let (out, stats) = link_incremental(&p, &[&main, &p.object("a.c", pointer)], false);
    assert!(patched(&stats), "{stats}");
    let undefined = nm_with(&["-u"], &out);
    assert!(undefined.contains("_puts"), "{undefined}");
    p.settle();
    let (out, stats) = link_incremental(&p, &[&main, &p.object("a.c", plain)], false);
    assert!(!patched(&stats), "{stats}");
    let undefined = nm_with(&["-u"], &out);
    assert!(!undefined.contains("_puts"), "{undefined}");
}

/// The `__got` words that hold `addr`, rebased: chained entries keep the
/// target in their low 36 bits, as an address or as an offset from the
/// image base; classic ones hold the address itself.
fn got_holds(image: &Path, addr: u64) -> bool {
    let data = std::fs::read(image).unwrap();
    let got = bald_test_support_macho::image::section(&data, "__got").expect("a __got section");
    let at = got.file_offset as usize;
    (data[at..at + got.size as usize].as_chunks::<8>().0.iter()).any(|&word| {
        let word = u64::from_le_bytes(word);
        let target = word & 0xf_ffff_ffff;
        word >> 63 == 0 && (word == addr || target == addr || target + 0x1_0000_0000 == addr)
    })
}

/// A data pointer another object loads through a local GOT entry, removed
/// and then defined again at a new address: the entry a patch stopped
/// defining must not keep the first address.
fn incremental_readded_got_data_patch(chained: bool) {
    let Some(p) = Project::new() else { return };
    let source = |on: bool| {
        let s = format!(
            "int d = 7;\n__attribute__((noinline)) int g(int x) {{ return x * 3 + d; }}\n{}",
            if on {
                "__attribute__((visibility(\"hidden\"))) int (*fp)(int) = g;\n"
            } else {
                ""
            }
        );
        let m = format!(
            "int printf(const char *, ...);\nint g(int);\n{}\
             int main(int c, char **v) {{ int t = g(c); {} printf(\"%d\\n\", t); return 0; }}\n",
            if on { "extern int (*fp)(int);\n" } else { "" },
            if on { "t += fp(3);" } else { "" }
        );
        (p.object("s.c", &s), p.object("m.c", &m))
    };
    let mut first = true;
    for on in [true, false, true, false, true] {
        let (s, m) = source(on);
        let (out, stats) = link_incremental(&p, &[&m, &s], chained);
        assert_eq!(patched(&stats), !first, "{stats}");
        first = false;
        if on {
            let fp = bald_test_support_macho::macho::sym_addr(&out, "_fp");
            assert!(
                got_holds(&out, fp),
                "no GOT entry holds _fp at {fp:#x}\n{stats}"
            );
        }
        if can_execute_macho() {
            let expect = if on { "26\n" } else { "10\n" };
            assert_eq!(
                String::from_utf8_lossy(&run(&out).stdout),
                expect,
                "{stats}"
            );
        }
        p.settle();
    }
}

#[test]
fn incremental_readded_got_data_patch_chained_images() {
    incremental_readded_got_data_patch(true);
}

#[test]
fn incremental_readded_got_data_patch_classic_images() {
    incremental_readded_got_data_patch(false);
}

/// An object renamed with identical bytes, as rustc renames its codegen
/// units every build: the debug map names it by path, so the relink patches
/// the debug map to name the new path, as a fresh link does, rather than
/// linking in full. An object the debug map does not name (no DWARF) still
/// null-links when renamed.
#[test]
fn renamed_debug_objects_relink_their_debug_map() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int printf(const char *, ...);\nint f(int);\n\
         int main(int argc, char **argv) { printf(\"%d\\n\", f(argc)); return 0; }\n",
    );
    let source = "int f(int x) { return x * 3 + 5; }\n";
    for incremental in [false, true] {
        let link = |object: &Path| {
            if incremental {
                link_incremental(&p, &[&main, object], true)
            } else {
                p.link("cached", &[&main, object], true)
            }
        };
        // Debug info: the rename reaches the output.
        let a = p.t.path("a_f.o");
        std::fs::rename(p.object("f.c", source), &a).unwrap();
        let (_, stats) = link(&a);
        assert!(!stats.contains("null-link"), "{stats}");
        p.settle();
        let b = p.t.path("b_f.o");
        std::fs::rename(&a, &b).unwrap();
        let (out, stats) = link(&b);
        assert!(patched(&stats), "{stats}");
        let map = nm_with(&["-a"], &out);
        assert!(map.contains("b_f.o") && !map.contains("a_f.o"), "{map}");
        if !incremental {
            let (scratch, _) = p.link("scratch", &[&main, &b], false);
            assert!(
                std::fs::read(&out).unwrap() == std::fs::read(&scratch).unwrap(),
                "the patched output differs from a scratch link"
            );
        }
        std::fs::remove_file(&b).unwrap();
        // No debug info: nothing in the output names it.
        let c = p.t.path("c_f.o");
        std::fs::rename(p.t.cc_with("f.c", source, &["-O1"]), &c).unwrap();
        let (_, stats) = link(&c);
        assert!(!stats.contains("null-link"), "{stats}");
        p.settle();
        let d = p.t.path("d_f.o");
        std::fs::rename(&c, &d).unwrap();
        let (_, stats) = link(&d);
        assert!(stats.contains("null-link"), "{stats}");
        std::fs::remove_file(&d).unwrap();
    }
}

/// A null link reads no inputs: `-why_load` and `-t`, which report what
/// loading them finds, need a full link, and `--dependency-file` lists the
/// inputs the cache recorded.
#[test]
fn null_links_keep_load_reports() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int printf(const char *, ...);\nint f(int);\n\
         int main(int argc, char **argv) { printf(\"%d\\n\", f(argc)); return 0; }\n",
    );
    let lib = p.archive(
        "libf.a",
        &[&p.object("f.c", "int f(int x) { return x; }\n")],
    );
    let dep = p.t.path("dep.d");
    let dep_arg = format!("--dependency-file={}", dep.display());
    // Both streams, and the verdict.
    let link = |extra: &str| {
        let result = bald_test_support_macho::macho::link_command()
            .args(["--no-fork", "--stats", "-arch", "arm64", "-syslibroot"])
            .arg(&p.sdk.path)
            .args(["-lSystem", "-o"])
            .arg(p.t.path("reports"))
            .args([&main, &lib])
            .arg(extra)
            .output()
            .unwrap();
        assert_success(&result, "bald");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (
            text(&result.stdout) + &text(&result.stderr),
            text(&result.stderr),
        )
    };
    let reports = |out: &str| (out.lines()).filter(|line| line.contains("libf.a")).count();
    for extra in ["-why_load", "-t"] {
        let (first, _) = link(extra);
        let (second, stats) = link(extra);
        assert!(!stats.contains("null-link"), "{extra}: {stats}");
        assert!(reports(&second) > 0, "{extra}: {second}");
        assert_eq!(reports(&first), reports(&second), "{extra}: {second}");
    }
    link(&dep_arg);
    std::fs::remove_file(&dep).unwrap();
    let (_, stats) = link(&dep_arg);
    assert!(stats.contains("null-link"), "{stats}");
    let rule = std::fs::read_to_string(&dep).unwrap();
    assert!(rule.contains("main.o") && rule.contains("libf.a"), "{rule}");
}

/// A strong definition turning weak while an earlier object's weak copy
/// lost to it: the full link now takes that earlier copy, which the image
/// does not record, so the edit links in full rather than keep the edited
/// copy.
#[test]
fn incremental_strong_definitions_turning_weak_link_in_full() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int printf(const char *, ...);\nint f(int);\n\
         __attribute__((weak)) int g(int x) { return x; }\n\
         int main(int argc, char **argv) { printf(\"%d\\n\", g(f(argc))); return 0; }\n",
    );
    let early = p.object(
        "early.c",
        "__attribute__((weak, visibility(\"hidden\"), noinline)) int f(int x) { return x + 71; }\n",
    );
    let late = |weak: &str| {
        p.object(
            "late.c",
            &format!("{weak} __attribute__((noinline)) int f(int x) {{ return x + 46; }}\n"),
        )
    };
    let (_, stats) = link_incremental(&p, &[&main, &early, &late("")], true);
    assert!(!patched(&stats), "{stats}");
    p.settle();
    let late = late("__attribute__((weak))");
    let (out, stats) = link_incremental(&p, &[&main, &early, &late], true);
    assert!(!patched(&stats), "{stats}");
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "72\n");
    }
}

/// Each defined name's symbol type (`T`, `t`, `D`, ...), by name.
fn symbol_types(image: &Path) -> std::collections::BTreeMap<String, String> {
    (nm_with(&["--defined-only"], image).lines())
        .filter_map(|line| {
            let mut words = line.split_whitespace().skip(1);
            let kind = words.next()?.to_owned();
            Some((words.next()?.to_owned(), kind))
        })
        .collect()
}

/// A weak name stays visible while any copy of it is, winning or not: a
/// losing copy that turns hidden, or visible, makes the name local, or
/// external and exported, as in a full link, though the winning copy's
/// object did not change.
#[test]
fn incremental_weak_names_follow_their_losing_copies_visibility() {
    let main = "int printf(const char *, ...);\nint shared(void);\nint b_fn(void);\n\
                int main(void) { printf(\"%d %d\\n\", shared(), b_fn()); return 0; }\n";
    let hidden = "__attribute__((weak, visibility(\"hidden\"), noinline))";
    let visible = "__attribute__((weak, noinline))";
    for (before, after) in [(visible, hidden), (hidden, visible)] {
        let Some(p) = Project::new() else { return };
        let main = p.object("main.c", main);
        let a = p.object(
            "a.c",
            &format!("{hidden} int shared(void) {{ return 1; }}\n"),
        );
        let b = |attribute: &str| {
            p.object(
                "b.c",
                &format!(
                    "{attribute} int shared(void) {{ return 2; }}\n\
                     int b_fn(void) {{ return shared() + 10; }}\n"
                ),
            )
        };
        let (_, stats) = link_incremental(&p, &[&main, &a, &b(before)], true);
        assert!(!patched(&stats), "{stats}");
        p.settle();
        let b = b(after);
        let (out, stats) = link_incremental(&p, &[&main, &a, &b], true);
        let (scratch, _) = p.link("scratch", &[&main, &a, &b], false);
        let kind = symbol_types(&out).get("_shared").cloned();
        assert_eq!(kind, symbol_types(&scratch).get("_shared").cloned());
        assert_eq!(
            kind.as_deref(),
            Some(if after == hidden { "t" } else { "T" })
        );
        let exported = exports(&out).iter().any(|(name, _)| name == "_shared");
        assert_eq!(exported, after == visible, "{stats}");
        if can_execute_macho() {
            assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "1 11\n");
        }
    }
}

/// An archive that loses the member whose strong definition won leaves
/// the name to another member's hidden weak copy, which lost before and
/// which the image therefore did not hold: the patch places that copy, a
/// local symbol as in a full link, rather than keep the freed member's
/// address.
#[test]
fn incremental_patches_place_the_weak_copy_a_lost_member_overrode() {
    let Some(p) = Project::new() else { return };
    let main = |extra: &str| {
        p.object(
            "main.c",
            &format!(
                "int printf(const char *, ...);\nint f(void);\nint g(void);\n{extra}\
                 int main(void) {{ printf(\"%d\\n\", f() + g()); return 0; }}\n"
            ),
        )
    };
    let two = |add: u32| {
        p.object(
            "two.c",
            &format!(
                "__attribute__((weak, visibility(\"hidden\"), noinline)) int f(void) \
                 {{ return 2; }}\nint g(void) {{ return f() + {add}; }}\n"
            ),
        )
    };
    let one = p.object(
        "one.c",
        "__attribute__((noinline)) int f(void) { return 1; }\nint one_fn(void) { return 7; }\n",
    );
    let main_o = main("int one_fn(void);\nint (*keep)(void) = one_fn;\n");
    let lib = p.archive("libparts.a", &[&one, &two(10)]);
    let (out, stats) = link_incremental(&p, &[&main_o, &lib], true);
    assert!(!patched(&stats), "{stats}");
    assert_eq!(symbol_types(&out).get("_f").map(String::as_str), Some("T"));
    p.settle();
    let main_o = main("");
    let lib = p.archive("libparts.a", &[&two(20)]);
    let (out, stats) = link_incremental(&p, &[&main_o, &lib], true);
    assert!(patched(&stats), "{stats}");
    let (scratch, _) = p.link("scratch", &[&main_o, &lib], false);
    assert_eq!(symbol_types(&out), symbol_types(&scratch));
    assert_eq!(symbol_types(&out).get("_f").map(String::as_str), Some("t"));
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "24\n");
    }
}

/// Data that shrinks in place leaves zeros past its new end, as the full
/// link leaves the room past an atom, not its old tail.
#[test]
fn incremental_shrunk_data_leaves_no_stale_tail() {
    let Some(p) = Project::new() else { return };
    let main = p.object(
        "main.c",
        "int printf(const char *, ...);\nextern unsigned table[];\n\
         int main(void) { printf(\"%u\\n\", table[0]); return 0; }\n",
    );
    let table = |count: u32| {
        let values: Vec<String> = (1..=count)
            .map(|value| format!("{}u", value * 11))
            .collect();
        p.object(
            "table.c",
            &format!("unsigned table[{count}] = {{{}}};\n", values.join(", ")),
        )
    };
    let (out, stats) = link_incremental(&p, &[&main, &table(12)], true);
    assert!(!patched(&stats), "{stats}");
    let old = bald_test_support_macho::macho::sym_addr(&out, "_table");
    p.settle();
    let (out, stats) = link_incremental(&p, &[&main, &table(7)], true);
    assert!(patched(&stats), "{stats}");
    let at = bald_test_support_macho::macho::sym_addr(&out, "_table");
    assert_eq!(at, old, "the table moved");
    let offset = file_offset(&out, at);
    for index in 0..12 {
        let expect = if index < 7 { (index + 1) * 11 } else { 0 };
        assert_eq!(
            word_at(&out, offset + 4 * index),
            expect as u32,
            "table[{index}]"
        );
    }
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "11\n");
    }
}

/// A changed alias target must keep the full link's export and symbol metadata,
/// including chains whose original name is filtered out of the export list.
#[test]
fn changed_alias_targets_relink_with_complete_metadata() {
    if !have_tools() {
        return;
    }
    for reverse in [false, true] {
        let t = Md::new();
        let mut flags = vec![
            "--no-fork",
            "--stats",
            "-dylib",
            "-install_name",
            "/usr/lib/attributes.dylib",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-undefined",
            "dynamic_lookup",
            "-exported_symbol",
            "_chain",
        ];
        if reverse {
            flags.extend(["-alias", "_alias", "_chain", "-alias", "_value", "_alias"]);
        } else {
            flags.extend(["-alias", "_value", "_alias", "-alias", "_alias", "_chain"]);
        }
        let link = |cached: bool, object: &Path| {
            let dir = t.path(if cached { "cached" } else { "scratch" });
            std::fs::create_dir_all(&dir).unwrap();
            let output = dir.join("attributes.dylib");
            let result = bald_test_support_macho::macho::link_command()
                .args(&flags)
                .arg(object)
                .arg("-o")
                .arg(&output)
                .env(
                    "BALD_CACHE",
                    if cached {
                        t.path("cache")
                    } else {
                        PathBuf::from("0")
                    },
                )
                .output()
                .unwrap();
            assert_success(&result, "alias relink");
            (
                std::fs::read(output).unwrap(),
                String::from_utf8_lossy(&result.stderr).into_owned(),
            )
        };
        for source in [
            "int value = 42;",
            "int value = 43;",
            "__attribute__((weak)) int value = 44;",
            "__attribute__((weak)) int value = 45;",
            "__thread int value = 46;",
            "__thread int value = 47;",
            "__attribute__((visibility(\"hidden\"))) int value = 48;",
            "__attribute__((visibility(\"hidden\"))) int value = 49;",
            "__attribute__((weak)) int value(int x) { return x + 1; }",
            "__attribute__((weak)) int value(int x) { volatile int y = x; for (int i = 0; i < 20; ++i) y = y * 3 + x; return y; }",
        ] {
            let object = t.cc("definition.c", source);
            let (cached, stats) = link(true, &object);
            let (scratch, _) = link(false, &object);
            assert!(
                cached == scratch,
                "alias metadata differs after {source}: {stats}"
            );
            let (unchanged, stats) = link(true, &object);
            assert!(stats.contains("null-link"), "{stats}");
            assert!(unchanged == scratch);
        }
    }
}

/// Growing an aliased function must keep the native patch path, including when
/// only a chained alias is exported or the original definition is private.
#[test]
fn native_alias_edits_keep_patching() {
    if !have_tools() {
        return;
    }
    for (attribute, exported, private) in [
        ("", false, false),
        ("", true, false),
        ("__attribute__((weak))", false, false),
        ("__attribute__((weak))", true, false),
        ("__attribute__((visibility(\"hidden\")))", false, true),
        ("__attribute__((visibility(\"hidden\"),weak))", false, true),
    ] {
        for reverse in [false, true] {
            let t = Md::new();
            let flags = &mut vec![
                "--incremental",
                "--no-fork",
                "--stats",
                "-dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "14.0",
                "14.0",
            ];
            if reverse {
                flags.extend(["-alias", "_alias", "_chain", "-alias", "_value", "_alias"]);
            } else {
                flags.extend(["-alias", "_value", "_alias", "-alias", "_alias", "_chain"]);
            }
            if exported {
                flags.extend(["-exported_symbol", "_chain"]);
            }
            let compile = |grow: bool| {
                let body = if grow {
                    "volatile int y = x; y += 1; y *= 3; return y;"
                } else {
                    "return x + 1;"
                };
                t.cc_with(
                    "definition.c",
                    &format!("{attribute} int value(int x) {{ {body} }}"),
                    &["-O1"],
                )
            };
            let link = |object: &Path| {
                let (out, result) = t.link_to("attributes.dylib", &[object], flags);
                assert_success(&result, "incremental alias link");
                (out, String::from_utf8_lossy(&result.stderr).into_owned())
            };
            link(&compile(false));
            let (out, stats) = link(&compile(true));
            assert!(patched(&stats), "{attribute}/{exported}/{reverse}: {stats}");
            let exports = exports_text(&out);
            let symbols = nm_with(&["-m"], &out);
            for name in ["_alias", "_chain"] {
                let symbol = symbols
                    .lines()
                    .find(|line| line.ends_with(&format!(" {name}")))
                    .unwrap();
                let hidden = private || (exported && name != "_chain");
                assert_eq!(symbol.contains("non-external"), hidden, "{symbol}");
                assert_eq!(
                    symbol.contains(" weak "),
                    !hidden && attribute.contains("weak"),
                    "{symbol}"
                );
                let export = exports
                    .lines()
                    .find(|line| line.split_whitespace().any(|word| word == name));
                assert_eq!(export.is_none(), hidden, "{exports}");
                if let Some(export) = export {
                    assert_eq!(
                        export.contains("weak_def"),
                        attribute.contains("weak"),
                        "{export}"
                    );
                }
            }
            if !private && !exported && !attribute.contains("weak") {
                let hidden = t.cc_with("definition.c", "__attribute__((visibility(\"hidden\"))) int value(int x) { volatile int y = x; y += 1; y *= 3; return y; }", &["-O1"]);
                let (out, stats) = link(&hidden);
                assert!(patched(&stats), "{stats}");
                let exports = exports_text(&out);
                for name in ["_alias", "_chain"] {
                    assert!(
                        !exports
                            .lines()
                            .any(|line| line.split_whitespace().any(|word| word == name)),
                        "{exports}"
                    );
                    assert!(
                        nm_with(&["-m"], &out)
                            .lines()
                            .any(|line| line.ends_with(&format!(" {name}"))
                                && line.contains("non-external"))
                    );
                }
            }
            let (_, stats) = link(&compile(true));
            assert!(stats.contains("null-link") || patched(&stats), "{stats}");
        }
    }
}

/// Absolute aliases must replace old symbols by name, including local aliases
/// hidden by export lists, since their values do not belong to section ranges.
#[test]
fn native_absolute_alias_edits_replace_symbols() {
    if !have_tools() {
        return;
    }
    for exported in [false, true] {
        let t = Md::new();
        let flags = &mut vec![
            "--incremental",
            "--no-fork",
            "--stats",
            "-dylib",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "14.0",
            "14.0",
            "-alias",
            "_alias",
            "_chain",
            "-alias",
            "_value",
            "_alias",
        ];
        if exported {
            flags.extend(["-exported_symbol", "_chain"]);
        }
        let compile = |value| {
            t.cc("absolute.s", &format!(
            ".text\n.globl _f\n_f: ret\n.globl _value\n_value = {value}\n.subsections_via_symbols\n"
        ))
        };
        let untouched = t.cc(
            "local.s",
            ".data\n.globl _unrelated\n_unrelated: .quad 0\n_alias = 99\n",
        );
        let link = |object: &Path| {
            let (out, result) = t.link_to("absolute.dylib", &[object, &untouched], flags);
            assert_success(&result, "incremental absolute alias link");
            (out, String::from_utf8_lossy(&result.stderr).into_owned())
        };
        link(&compile(16));
        for value in [32, 64] {
            let (out, stats) = link(&compile(value));
            assert!(patched(&stats), "{stats}");
            let symbols = nm_with(&[], &out);
            for name in ["_alias", "_chain"] {
                let entries: Vec<_> = symbols
                    .lines()
                    .filter(|line| line.ends_with(&format!(" {name}")))
                    .collect();
                let mut values: Vec<_> = entries
                    .iter()
                    .map(|line| {
                        u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
                    })
                    .collect();
                values.sort_unstable();
                assert_eq!(
                    values,
                    if name == "_alias" {
                        vec![value, 99]
                    } else {
                        vec![value]
                    },
                    "{symbols}"
                );
            }
            let exports = exports_text(&out);
            for name in ["_alias", "_chain"] {
                assert_eq!(
                    exports
                        .lines()
                        .any(|line| line.split_whitespace().any(|word| word == name)),
                    !exported || name == "_chain",
                    "{exports}"
                );
            }
        }
    }
}

/// Declaration edits must update dyld's optional-import policy, even when
/// only the nlist flags changed and a code patch otherwise fits.
#[test]
fn incremental_import_strength_changes_patch_binding_policy() {
    for chained in [false, true] {
        let Some(p) = Project::new() else { return };
        let provider = p.object("optional.c", "int optional(void){return 42;}");
        let lib = p.t.path("liboptional.dylib");
        p.t.link_to_ok(
            "liboptional.dylib",
            &[&provider],
            &[
                "-arch",
                "arm64",
                "-dylib",
                "-install_name",
                lib.to_str().unwrap(),
            ],
        );
        let link = |cached: bool, inputs: &[&Path]| {
            let directory = p.t.path(if cached { "cached" } else { "scratch" });
            std::fs::create_dir_all(&directory).unwrap();
            let output = directory.join("app");
            let mut command = bald_test_support_macho::macho::link_command();
            command.args(["--incremental", "--no-fork", "--stats", "-arch", "arm64"]);
            if chained {
                command.args(["-platform_version", "macos", "14", "14"]);
            }
            let result = command
                .arg("-syslibroot")
                .arg(&p.sdk.path)
                .args(["-lSystem", "-o"])
                .arg(&output)
                .args(inputs)
                .env(
                    "BALD_CACHE",
                    if cached {
                        p.t.path("cache")
                    } else {
                        PathBuf::from("0")
                    },
                )
                .output()
                .unwrap();
            assert_success(&result, "import-strength relink");
            (output, String::from_utf8_lossy(&result.stderr).into_owned())
        };
        for (index, weak) in [true, false, true, false].into_iter().enumerate() {
            p.settle();
            let object = p.object("main.c", &format!(
                "extern int optional(void) {}; int main(void){{return optional ? optional() : 0;}}",
                if weak { "__attribute__((weak_import))" } else { "" }
            ));
            let inputs = [object.as_path(), lib.as_path()];
            let (output, stats) = link(true, &inputs);
            if index > 0 {
                assert!(patched(&stats), "{chained}/{index}: {stats}");
            }
            let (scratch, _) = link(false, &inputs);
            // Declaration edits can change code geometry; compare both policies.
            for image in [&output, &scratch] {
                let symbols = nm_with(&["-m"], image);
                let optional = symbols
                    .lines()
                    .find(|line| line.contains("_optional (from"))
                    .unwrap();
                assert_eq!(optional.contains("weak external"), weak, "{symbols}");
                let headers = objdump(&["--macho", "--private-headers"], image);
                let weak_load = headers
                    .split("cmd LC_LOAD_WEAK_DYLIB")
                    .skip(1)
                    .any(|command| {
                        command
                            .split("Load command")
                            .next()
                            .unwrap()
                            .contains("liboptional.dylib")
                    });
                assert_eq!(weak_load, weak, "{headers}");
            }
            let (_, stats) = link(true, &inputs);
            assert!(stats.contains("null-link"), "{stats}");
            if can_execute_macho() {
                assert_eq!(run(&output).status.code(), Some(42));
                if weak {
                    let hidden = p.t.path("temporarily-hidden.dylib");
                    std::fs::rename(&lib, &hidden).unwrap();
                    let result = run(&output);
                    std::fs::rename(&hidden, &lib).unwrap();
                    assert_eq!(result.status.code(), Some(0), "{result:?}");
                }
            }
        }
    }
}

/// A remaining strong reference keeps the combined import strong. Removing
/// its declaration patches the unchanged weak reference to optional binding.
#[test]
fn incremental_mixed_imports_keep_patching_until_the_last_strong_reference_goes() {
    let Some(p) = Project::new() else { return };
    let provider = p.object("optional.c", "int optional(void){return 42;}");
    let lib = p.t.dylib_ok("liboptional.dylib", &[&provider]);
    let main = p.object("main.c", "extern int optional(void) __attribute__((weak_import)); int main(void){return optional ? optional() : 0;}");
    let strong = |value| {
        p.object(
            "strong.c",
            &format!("extern int optional(void); int helper(void){{return optional()+{value};}}"),
        )
    };
    let object = strong(1);
    let (_, stats) = link_incremental(&p, &[&main, &object, &lib], true);
    assert!(!patched(&stats), "{stats}");
    p.settle();
    strong(2);
    let (output, stats) = link_incremental(&p, &[&main, &object, &lib], true);
    assert!(patched(&stats), "{stats}");
    let symbols = nm_with(&["-m"], &output);
    assert!(
        !symbols
            .lines()
            .find(|line| line.contains("_optional (from"))
            .unwrap()
            .contains("weak external"),
        "{symbols}"
    );
    p.settle();
    p.object("strong.c", "int helper(void){return 3;}");
    let (output, stats) = link_incremental(&p, &[&main, &object, &lib], true);
    assert!(patched(&stats), "{stats}");
    let symbols = nm_with(&["-m"], &output);
    assert!(
        symbols
            .lines()
            .find(|line| line.contains("_optional (from"))
            .unwrap()
            .contains("weak external"),
        "{symbols}"
    );
    p.settle();
    strong(3);
    let (_, stats) = link_incremental(&p, &[&main, &object, &lib], true);
    assert!(patched(&stats), "{stats}");
}

/// A forked teardown must record the input generation that produced the
/// output. Rapid rewrites of an implicit addend used to reopen later bytes
/// and could arm a null link or patch against the earlier pointer.
#[test]
fn rapid_forked_relinks_do_not_record_new_inputs_against_old_outputs() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc(
        "pointer.s",
        ".section __TEXT,__text,regular,pure_instructions\n\
         .globl _target\n_target: ret\n\
         .section __DATA,__data\n.p2align 3\n.globl _pointer\n_pointer: .quad _target\n",
    );
    let original = std::fs::read(&object).unwrap();
    let field = bald_test_support_macho::image::section(&original, "__data")
        .unwrap()
        .file_offset as usize;
    let output = t.path("app.dylib");
    for index in 0u64..128 {
        let addend = index.wrapping_mul(257);
        let mut bytes = original.clone();
        bytes[field..field + 8].copy_from_slice(&addend.to_le_bytes());
        std::fs::write(&object, bytes).unwrap();
        let linked = Command::new(bald_test_support_base::bald_executable())
            .args([
                "--stats",
                "-dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-o",
            ])
            .arg(&output)
            .arg(&object)
            .env("BALD_CACHE", t.path("cache"))
            .output()
            .unwrap();
        assert_success(&linked, "forked relink");
        let image = std::fs::read(&output).unwrap();
        let target = bald_test_support_macho::image::symbol_table(&image)
            .into_iter()
            .find(|symbol| symbol.name == "_target")
            .unwrap()
            .n_value;
        let pointer = bald_test_support_macho::image::section(&image, "__data").unwrap();
        let value = bald_test_support_macho::image::le64(&image, pointer.file_offset as usize);
        assert_eq!(
            value,
            target + addend,
            "generation {index}: {}",
            String::from_utf8_lossy(&linked.stderr)
        );
    }
}

/// On a filesystem with coarse times the cache records the output's digest,
/// which full links and patches take from the bytes they wrote rather than
/// read back: the untouched output null-links against it, and an edit
/// within the tick, which moves no time, relinks. Skipped without FUSE.
#[test]
#[cfg(unix)]
fn coarse_times_prove_the_output_by_the_digest_it_was_written_with() {
    if Project::new().is_none() {
        return;
    }
    let Some(mount) = CoarseMount::new() else {
        return;
    };
    let p = Project {
        t: Md {
            dir: tempfile::tempdir_in(mount.path()).unwrap(),
        },
        sdk: Sdk::or_stand_in(),
    };
    let main = p.object("main.c", MAIN);
    let offset_o = p.object("offset.c", &offset(2));
    let output = p.t.path("cached/app");
    let flip_middle_byte = || {
        let bytes = std::fs::read(&output).unwrap();
        let middle = bytes.len() / 2;
        let file = std::fs::File::options().write(true).open(&output).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&file, &[bytes[middle] ^ 1], middle as u64)
            .unwrap();
    };
    let verdict = |stats: &str| {
        if stats.contains("null-link") {
            "null"
        } else if patched(stats) {
            "patch"
        } else {
            "full"
        }
    };
    let scale_o = p.object("scale.c", &scale(1));
    CoarseMount::start_of_second();
    p.relink(&[&main, &scale_o, &offset_o], "122\n");
    flip_middle_byte();
    let stats = p.relink(&[&main, &scale_o, &offset_o], "122\n");
    assert_eq!(
        verdict(&stats),
        "full",
        "edited after a full link:\n{stats}"
    );
    let stats = p.relink(&[&main, &scale_o, &offset_o], "122\n");
    assert_eq!(
        verdict(&stats),
        "null",
        "the written digest proves it:\n{stats}"
    );
    CoarseMount::start_of_second();
    let scale_o = p.object("scale.c", &scale(5));
    let stats = p.relink(&[&main, &scale_o, &offset_o], "126\n");
    assert_eq!(verdict(&stats), "patch", "{stats}");
    let stats = p.relink(&[&main, &scale_o, &offset_o], "126\n");
    assert_eq!(
        verdict(&stats),
        "null",
        "the patched digest proves it:\n{stats}"
    );
    flip_middle_byte();
    let stats = p.relink(&[&main, &scale_o, &offset_o], "126\n");
    assert_eq!(verdict(&stats), "full", "edited after a patch:\n{stats}");
}

/// An incremental relink whose new import a full link would bind to a
/// public library some dylib re-exports, which the image does not load yet,
/// links in full, so the library gets its own load command as in a full
/// link; a new import from a private re-exported library still patches.
#[test]
fn incremental_imports_from_public_reexports_link_in_full() {
    let Some(p) = Project::new() else { return };
    let sdk = p.t.path("umbrella-sdk");
    std::fs::create_dir_all(sdk.join("usr/lib")).unwrap();
    let tbd = |install: &str, symbols: &str| {
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
             install-name: '{install}'\nexports:\n  - targets: [ arm64-macos ]\n\
             \x20   symbols: [ {symbols} ]\n"
        )
    };
    for name in ["libSystem.tbd", "libSystem.B.tbd"] {
        let system = tbd("/usr/lib/libSystem.B.dylib", "dyld_stub_binder, _printf") + "...\n";
        std::fs::write(sdk.join("usr/lib").join(name), system).unwrap();
    }
    let umbrella = tbd("/usr/lib/libUmb.dylib", "_umb").replace(
        "exports:",
        "reexported-libraries:\n  - targets: [ arm64-macos ]\n\
         \x20   libraries: [ '/usr/lib/libPub.dylib', '/usr/local/lib/libPriv.dylib' ]\nexports:",
    );
    std::fs::write(
        sdk.join("usr/lib/libUmb.tbd"),
        umbrella
            + &tbd("/usr/lib/libPub.dylib", "_pub")
            + &tbd("/usr/local/lib/libPriv.dylib", "_priv")
            + "...\n",
    )
    .unwrap();
    let extra = ["-syslibroot", sdk.to_str().unwrap(), "-lUmb"];
    let main = p.object(
        "main.c",
        "int scale(int);\nint main(int argc, char **argv) { return scale(argc); }\n",
    );
    let link = |calls: &str| {
        p.settle();
        let declared: String = calls
            .split('+')
            .map(|call| format!("int {call}(void);\n"))
            .collect();
        let body: String = calls
            .split('+')
            .map(|call| format!(" + {call}()"))
            .collect();
        let scale = p.object(
            "scale.c",
            &format!("{declared}int scale(int x) {{ return x * 3{body}; }}\n"),
        );
        let (out, stats) = link_incremental_with(&p, &[&main, &scale], false, &extra);
        let image = std::fs::read(out).unwrap();
        let loads: Vec<String> = (load_commands(&image).into_iter())
            .filter(|command| command.cmd == 0xc)
            .map(|command| {
                c_str(
                    &image,
                    command.offset + le32(&image, command.offset + 8) as usize,
                )
            })
            .collect();
        (patched(&stats), loads, stats)
    };
    let (_, loads, _) = link("umb");
    assert_eq!(
        loads,
        ["/usr/lib/libSystem.B.dylib", "/usr/lib/libUmb.dylib"]
    );
    // A private library's symbol binds to the umbrella the image loads.
    let (patch, loads, stats) = link("umb+priv");
    assert!(patch, "{stats}");
    assert_eq!(loads.len(), 2);
    // A public one's makes a full link, which loads it.
    let (patch, loads, stats) = link("umb+priv+pub");
    assert!(!patch, "{stats}");
    assert_eq!(
        loads,
        [
            "/usr/lib/libSystem.B.dylib",
            "/usr/lib/libUmb.dylib",
            "/usr/lib/libPub.dylib"
        ]
    );
}

/// A classic patch must rebuild weak notifications when exports change,
/// including adding the first strong override to a previously empty stream.
#[test]
fn incremental_classic_strong_overrides_refresh_weak_notifications() {
    let Some(project) = Project::new() else {
        return;
    };
    let t = &project.t;
    let dependency = t.path("weak.tbd");
    std::fs::write(&dependency, "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/x/libweak.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    weak-symbols: [ _value ]\n...\n").unwrap();
    let link = |object: &Path, cached: bool| {
        let dir = t.path(if cached { "cached" } else { "scratch" });
        std::fs::create_dir_all(&dir).unwrap();
        let output = dir.join("override.dylib");
        let result = Command::new(bald_test_support_base::bald_executable())
            .args([
                "--incremental",
                "--no-fork",
                "--stats",
                "-dylib",
                "-install_name",
                "/x/override.dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-no_fixup_chains",
            ])
            .args([object, dependency.as_path()])
            .arg("-o")
            .arg(&output)
            .env(
                "BALD_CACHE",
                if cached {
                    t.path("cache")
                } else {
                    PathBuf::from("0")
                },
            )
            .output()
            .unwrap();
        assert_success(&result, "weak override relink");
        (output, String::from_utf8_lossy(&result.stderr).into_owned())
    };
    for (index, source) in [
        "int value=42; int read_value(void){return value;}",
        "int value=43; int read_value(void){return value;}",
        "int other=43; int read_value(void){return other;}",
        "int value=44; int read_value(void){return value;}",
    ]
    .into_iter()
    .enumerate()
    {
        project.settle();
        let object = project.object("override.c", source);
        let (output, stats) = link(&object, true);
        if index == 1 {
            assert!(patched(&stats), "{stats}");
        } else if index > 1 {
            assert!(
                stats.contains("changed exports need a fresh classic weak-bind stream"),
                "{stats}"
            );
        }
        let (scratch, _) = link(&object, false);
        let actual = objdump(&["--macho", "--weak-bind"], &output);
        let expected = objdump(&["--macho", "--weak-bind"], &scratch);
        let strong = |text: &str| {
            text.lines()
                .filter(|line| line.trim_start().starts_with("strong "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(strong(&actual), strong(&expected), "{stats}");
        assert_eq!(strong(&actual).len(), usize::from(index != 2), "{actual}");
    }
}

/// dyld requires ordered streams and strings after symbols on full
/// links and patches, including a growing set of imports and exports.
#[test]
fn incremental_linkedit_tables_stay_ordered_after_relinks() {
    let Some(p) = Project::new() else { return };
    let dependency = p.t.path("ordered.tbd");
    std::fs::write(&dependency, format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '{}'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ _a, _b ]\n...\n", dependency.display())).unwrap();
    for (arch, target, chained) in [
        ("arm64", "arm64-apple-macos11", false),
        ("x86_64", "x86_64-apple-macos11", false),
        ("arm64", "arm64-apple-macos13", true),
        ("x86_64", "x86_64-apple-macos13", true),
    ] {
        let out = p.t.path(&format!("ordered-{arch}-{chained}.dylib"));
        for (index, source) in [
            "int a(void); int (*pointer)(void)=a; int call(void){return a();}",
            "int a(void); int b(void); int (*pointer)(void)=a; int (*second)(void)=b; int call(void){return a()+b();}",
            "int a(void); int b(void); int (*pointer)(void)=a; int (*second)(void)=b; int call(void){return a()+b()+1;}",
        ].into_iter().enumerate() {
            p.settle();
            let object = p.t.cc_for(target, "ordered.c", source);
            let version = if chained { "13" } else { "11" };
            let result = Command::new(bald_test_support_base::bald_executable())
                .args(["--incremental", "--no-fork", "--stats", "-dylib", "-arch", arch,
                    "-platform_version", "macos", version, version,
                    if chained { "-fixup_chains" } else { "-no_fixup_chains" },
                    "-undefined", "dynamic_lookup"])
                .arg(&object).arg(&dependency).arg("-o").arg(&out)
                .env("BALD_CACHE", p.t.path(&format!("ordered-cache-{arch}-{chained}")))
                .output().unwrap();
            assert_success(&result, "classic ordered relink");
            let stats = String::from_utf8_lossy(&result.stderr);
            if index > 0 {
                assert!(patched(&stats), "{stats}");
            }
            let data = std::fs::read(&out).unwrap();
            let commands = load_commands(&data);
            let mut previous_end = 0;
            let streams: Vec<_> = if chained {
                [0x8000_0034, 0x8000_0033].into_iter().map(|cmd| {
                    let c = commands.iter().find(|c| c.cmd == cmd).unwrap();
                    (le32(&data, c.offset + 8), le32(&data, c.offset + 12))
                }).collect()
            } else {
                let c = commands.iter().find(|c| c.cmd == 0x8000_0022).unwrap();
                [8, 16, 24, 32, 40].into_iter().map(|field| {
                    (le32(&data, c.offset + field), le32(&data, c.offset + field + 4))
                }).collect()
            };
            for (offset, size) in streams {
                if size != 0 {
                    assert!(offset >= previous_end, "dyld streams out of order: {arch}, chained={chained}, edit {index}: {offset} < {previous_end}");
                    previous_end = offset + size;
                }
            }
            let sym = load_commands(&data).into_iter().find(|c| c.cmd == 2).unwrap();
            assert!(le32(&data, sym.offset + 8) >= previous_end, "symbols precede dyld streams");
            let symbol_end = le32(&data, sym.offset + 8) + le32(&data, sym.offset + 12) * 16;
            assert!(le32(&data, sym.offset + 16) >= symbol_end, "strings precede symbols");
            let exports = exports_text(&out);
            assert!(exports.contains("_call") && exports.contains("_pointer"), "{exports}");
            assert_eq!(exports.contains("_second"), index > 0, "{exports}");
        }
    }
}

/// An image can initially export weak definitions without referencing them.
/// An edit adding the first reference must install dyld coalescing fixups.
#[test]
fn incremental_first_reference_to_exported_weak_definition_coalesces() {
    let Some(p) = Project::new() else { return };
    let anchor = p.object("weak-anchor.c", "int anchor=1;");
    let defs =
        "__attribute__((weak)) int value=7; __attribute__((weak)) int target(void){return 7;}";
    for chained in [false, true] {
        for separate in [false, true] {
            for (label, body) in [
                ("got", "int get(void){return value;}"),
                ("call", "int get(void){return target();}"),
                (
                    "pointer",
                    "int *pointer=&value; int get(void){return *pointer;}",
                ),
            ] {
                let key = format!("first-weak-{chained}-{separate}-{label}");
                let definition = p.object(&format!("{key}-def.c"), defs);
                let link = |object: &Path, cached: bool| {
                    let dir = p.t.path(&format!(
                        "{key}-{}",
                        if cached { "cached" } else { "fresh" }
                    ));
                    std::fs::create_dir_all(&dir).unwrap();
                    let out = dir.join("weak.dylib");
                    let mut cmd = bald_test_support_macho::macho::incremental_import_command(
                        chained,
                        "/x/weak.dylib",
                    );
                    cmd.arg(&anchor);
                    if separate {
                        cmd.arg(&definition);
                    }
                    let result = cmd
                        .arg(object)
                        .arg("-o")
                        .arg(&out)
                        .env(
                            "BALD_CACHE",
                            if cached {
                                p.t.path(&format!("{key}-cache"))
                            } else {
                                PathBuf::from("0")
                            },
                        )
                        .output()
                        .unwrap();
                    assert_success(&result, "first weak reference link");
                    (out, String::from_utf8_lossy(&result.stderr).into_owned())
                };
                let source = |body: &str| {
                    format!(
                        "extern int anchor; {} {body}",
                        if separate {
                            "extern int value; int target(void);"
                        } else {
                            defs
                        }
                    )
                };
                let object = p.object(
                    &format!("{key}.c"),
                    &source("int get(void){return anchor;}"),
                );
                let (initial, _) = link(&object, true);
                assert_eq!(
                    le32(&std::fs::read(initial).unwrap(), 24) & 0x10000,
                    0,
                    "fixture already binds weakly"
                );
                p.settle();
                let object = p.object(&format!("{key}.c"), &source(body));
                let (cached, stats) = link(&object, true);
                let (fresh, _) = link(&object, false);
                let flags = |path: &Path| le32(&std::fs::read(path).unwrap(), 24) & 0x10000;
                assert_ne!(flags(&fresh), 0, "fresh link must coalesce {key}");
                assert_eq!(
                    flags(&cached),
                    flags(&fresh),
                    "{key}: cached link misses first weak binding:\n{stats}"
                );
                if separate && label == "got" {
                    p.settle();
                    let object = p.object(
                        &format!("{key}.c"),
                        &source("int get(void){return value+1;}"),
                    );
                    let (_, stats) = link(&object, true);
                    assert!(
                        !stats.contains("changed references need weak dyld coalescing"),
                        "an existing coalesced GOT slot needs no new lookup metadata: {stats}"
                    );
                }
            }
        }
    }
}

#[test]
fn incremental_new_flat_references_and_hidden_weak_controls() {
    let Some(p) = Project::new() else { return };
    let anchor = p.object("flat-anchor.c", "int anchor=1;");
    for chained in [false, true] {
        for flat in [false, true] {
            let key = format!("lookup-{chained}-{flat}");
            let defs = if flat {
                "int value=7;"
            } else {
                "__attribute__((weak,visibility(\"hidden\"))) int value=7;"
            };
            let definition = p.object(&format!("{key}-def.c"), defs);
            let object_name = format!("{key}.c");
            let link = |object: &Path, cached: bool| {
                let dir = p.t.path(&format!("{key}-{cached}"));
                std::fs::create_dir_all(&dir).unwrap();
                let out = dir.join("lookup.dylib");
                let mut cmd = bald_test_support_macho::macho::incremental_import_command(
                    chained,
                    "/x/lookup.dylib",
                );
                if flat {
                    cmd.arg("-flat_namespace");
                }
                cmd.args([&anchor, &definition]);
                let result = cmd
                    .arg(object)
                    .arg("-o")
                    .arg(&out)
                    .env(
                        "BALD_CACHE",
                        if cached {
                            p.t.path(&format!("{key}-cache"))
                        } else {
                            PathBuf::from("0")
                        },
                    )
                    .output()
                    .unwrap();
                assert_success(&result, "lookup relink");
                (out, String::from_utf8_lossy(&result.stderr).into_owned())
            };
            let object = p.object(
                &object_name,
                "extern int anchor,value; int get(void){return anchor;}",
            );
            link(&object, true);
            p.settle();
            let object = p.object(
                &object_name,
                "extern int anchor,value; int get(void){return anchor+1;}",
            );
            let (_, stats) = link(&object, true);
            assert!(
                patched(&stats),
                "edits without lookup references should patch: {stats}"
            );
            p.settle();
            let object = p.object(
                &object_name,
                "extern int anchor,value; int get(void){return anchor+value;}",
            );
            let (cached, stats) = link(&object, true);
            let (fresh, _) = link(&object, false);
            let binding =
                |path: &Path| bald_test_support_macho::macho::fixups_text(path).contains("_value");
            assert_eq!(binding(&fresh), flat, "fixture lookup classification");
            assert_eq!(
                binding(&cached),
                binding(&fresh),
                "{key}: missing flat lookup:\n{stats}"
            );
            if !flat {
                assert!(
                    patched(&stats),
                    "hidden weak references should patch: {stats}"
                );
            }
            p.settle();
            let object = p.object(
                &object_name,
                "extern int anchor,value; int get(void){return anchor+value+1;}",
            );
            let (_, stats) = link(&object, true);
            assert!(
                patched(&stats),
                "existing lookup slots should remain patchable: {stats}"
            );
        }
    }
}

#[test]
fn incremental_executable_weak_references_check_dependency_identity() {
    let Some(p) = Project::new() else { return };
    let anchor = p.object("exec-anchor.c", "int anchor=1;");
    for chained in [false, true] {
        for overlap in [false, true] {
            let key = format!("exec-weak-{chained}-{overlap}");
            let stub = p.t.path(&format!("{key}.tbd"));
            std::fs::write(&stub, format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\nexports:\n  - targets: [ arm64-macos ]\n    weak-symbols: [ {} ]\n...\n", stub.display(), if overlap { "_value" } else { "_unrelated" })).unwrap();
            let link = |object: &Path, cached: bool| {
                let dir = p.t.path(&format!("{key}-{cached}"));
                std::fs::create_dir_all(&dir).unwrap();
                let out = dir.join("app");
                let version = if chained { "13" } else { "11" };
                let result = Command::new(bald_test_support_base::bald_executable())
                    .args([
                        "--incremental",
                        "--no-fork",
                        "--stats",
                        "-arch",
                        "arm64",
                        "-platform_version",
                        "macos",
                        version,
                        version,
                    ])
                    .args([object, stub.as_path(), &anchor])
                    .arg("-o")
                    .arg(&out)
                    .env(
                        "BALD_CACHE",
                        if cached {
                            p.t.path(&format!("{key}-cache"))
                        } else {
                            PathBuf::from("0")
                        },
                    )
                    .output()
                    .unwrap();
                assert_success(&result, "executable weak relink");
                (out, String::from_utf8_lossy(&result.stderr).into_owned())
            };
            let source = |body: &str| {
                format!(
                    "extern int anchor; __attribute__((weak)) int value=7; int get(void){{{body}}} int main(void){{return get();}}"
                )
            };
            let name = format!("{key}.c");
            let object = p.object(&name, &source("return anchor;"));
            link(&object, true);
            p.settle();
            let object = p.object(&name, &source("return anchor+value;"));
            let (cached, stats) = link(&object, true);
            let (fresh, _) = link(&object, false);
            let binds_weakly = |path: &Path| le32(&std::fs::read(path).unwrap(), 24) & 0x10000 != 0;
            assert_eq!(binds_weakly(&fresh), overlap);
            assert_eq!(binds_weakly(&cached), overlap, "{key}: {stats}");
            if !overlap {
                assert!(
                    patched(&stats),
                    "an unrelated weak dylib export should not prevent patching: {stats}"
                );
            }
        }
    }
}

#[test]
fn x86_64_self_addresses_pull_unchanged_consumers() {
    check_x86_64_self_addresses(false);
}

#[test]
fn x86_64_self_addresses_grow_at_the_section_tail() {
    check_x86_64_self_addresses(true);
}

fn check_x86_64_self_addresses(tail: bool) {
    if !have_tools() {
        return;
    }
    // A resolved address may name the function, or an arbitrary addend
    // beyond either end of its atom. All must preserve the public address.
    for addend in [None, Some(0i64), Some(65536), Some(-65536)] {
        let t = Md::new();
        let compiler = ["clang", "-target", "x86_64-apple-macos11"];
        let flags = ["-O1", "-fPIC", "-fvisibility=hidden"];
        let body = |nops: usize| {
            let nops = "nop\\n".repeat(nops);
            if let Some(addend) = addend {
                format!(
                    "extern volatile unsigned long callback; int run(int x) {{ unsigned long here; __asm__ volatile(\"{nops}leaq _run{addend:+}(%%rip), %0\" : \"=r\"(here)); return callback == here ? x + 7 : -1; }}"
                )
            } else {
                format!(
                    "extern int (*volatile callback)(int); int run(int x) {{ __asm__ volatile(\"{nops}\"); return callback == run ? x + 7 : -1; }}"
                )
            }
        };
        let other_source = addend.map_or_else(
            || "int run(int); int (*volatile callback)(int) = run; int entry(void) { return run(4); }".to_owned(),
            |addend| format!("int run(int); volatile unsigned long callback = (unsigned long)run {addend:+}; int entry(void) {{ return run(4); }}"),
        );
        let function = t.compile(&compiler, "self.c", &body(0), &flags);
        let other = t.compile(&compiler, "other.c", &other_source, &flags);
        let link = |scratch: bool| {
            let folder = t.path(if scratch { "scratch" } else { "cached" });
            std::fs::create_dir_all(&folder).unwrap();
            let out = folder.join("self.dylib");
            let mut command = bald_test_support_macho::macho::link_command();
            command
                .args([
                    "--incremental",
                    "--no-fork",
                    "--stats",
                    "-dylib",
                    "-arch",
                    "x86_64",
                    "-platform_version",
                    "macos",
                    "11",
                    "11",
                    "-no_fixup_chains",
                    "-o",
                ])
                .arg(&out)
                .args(if tail {
                    [&other, &function]
                } else {
                    [&function, &other]
                });
            if scratch {
                command.env("BALD_CACHE", "0");
            } else {
                command.env("BALD_CACHE", t.path("self.cache"));
            }
            let result = command.output().unwrap();
            assert_success(&result, "self-address link");
            (out, String::from_utf8_lossy(&result.stderr).into_owned())
        };
        assert!(!patched(&link(false).1));
        assert!(link(false).1.contains("null-link"));
        t.compile(&compiler, "self.c", &body(160), &flags);
        let (_, stats) = link(false);
        assert!(patched(&stats), "{stats}");
        // Full fallbacks can use the retained hot-object ordering. The audit
        // checks behavior against scratch rather than assuming identical layout.
        let (_, scratch_stats) = link(true);
        assert!(!patched(&scratch_stats) && !scratch_stats.contains("null-link"));
    }
}

/// Reusing a symbol's name must not shift the signature on every edit. The
/// structural checks run with the stand-in SDK on Linux as well as macOS.
#[test]
fn repeated_edits_reuse_symbol_names_and_keep_the_signature_in_place() {
    use bald_test_support_macho::image::{LC_CODE_SIGNATURE, LC_SYMTAB};
    for debug in [false, true] {
        let Some(p) = Project::new() else { return };
        let main = p.object("main.c", MAIN);
        let offset_o = p.object("offset.c", &offset(2));
        let flags = if debug {
            vec!["-O1", "-g"]
        } else {
            vec!["-O1"]
        };
        let scale_o = p.t.cc_with("scale.c", &scale(1), &flags);
        link_incremental(&p, &[&main, &scale_o, &offset_o], true);
        let mut previous = None;
        for value in 2..7 {
            p.settle();
            let scale_o = p.t.cc_with("scale.c", &scale(value), &flags);
            let (out, stats) = link_incremental(&p, &[&main, &scale_o, &offset_o], true);
            assert!(patched(&stats), "debug={debug} value={value}: {stats}");
            let bytes = std::fs::read(&out).unwrap();
            let commands = load_commands(&bytes);
            let symtab = commands.iter().find(|c| c.cmd == LC_SYMTAB).unwrap();
            let signature = commands
                .iter()
                .find(|c| c.cmd == LC_CODE_SIGNATURE)
                .unwrap();
            let layout = (
                le32(&bytes, symtab.offset + 20),
                le32(&bytes, signature.offset + 8),
            );
            if let Some(previous) = previous {
                assert_eq!(
                    layout, previous,
                    "duplicate symbol names grew LINKEDIT: {stats}"
                );
            }
            previous = Some(layout);
            if can_execute_macho() {
                assert_eq!(
                    String::from_utf8_lossy(&run(&out).stdout),
                    format!("{}\n", 121 + value)
                );
            }
        }
    }
}

/// SDKs retain old deployment directives in otherwise ordinary stubs. New
/// imports must use the same hide/add policy as the full link, on every host.
#[test]
fn incremental_imports_apply_sdk_deployment_directives() {
    let Some(mut p) = Project::new() else { return };
    p.sdk = Sdk::stand_in();
    for name in ["libSystem.tbd", "libSystem.B.tbd"] {
        let path = Path::new(p.sdk.lib_dir()).join(name);
        let stub = std::fs::read_to_string(&path).unwrap();
        let stub = stub.replace(
            "_printf,",
            "_printf, '$ld$hide$os10.4$_puts', '$ld$add$os14.0$_new_api',",
        );
        std::fs::write(path, stub).unwrap();
    }
    let padding = p.object("padding.c", "const char padding[65536] = {1};");
    let main = p.object("main.c", "int main(void) { return 0; }");
    link_incremental(&p, &[&main, &padding], true);
    p.settle();
    let main = p.object(
        "main.c",
        "extern int new_api(void); int main(void) { return new_api(); }",
    );
    let (_, stats) = link_incremental(&p, &[&main, &padding], true);
    assert!(patched(&stats), "{stats}");
}

/// Run bald as `link` (`incremental`: as `link_incremental`) would, but
/// aborting just before the final cache marker
/// (`BALD_INTERNAL_TEST_COMMIT_CRASH`), every other cache field written.
#[cfg(unix)]
fn crashed_relink(p: &Project, inputs: &[&Path], incremental: bool) {
    use std::os::unix::process::ExitStatusExt as _;
    let (dir, cache) = if incremental {
        ("inc", "inc-cache")
    } else {
        ("cached", "relink-cache")
    };
    let mut command = bald_test_support_macho::macho::link_command();
    if incremental {
        command.arg("--incremental");
    }
    let out = command
        .args(["--no-fork", "--stats", "-arch", "arm64", "-syslibroot"])
        .arg(&p.sdk.path)
        .args(["-lSystem", "-o"])
        .arg(p.t.path(dir).join("app"))
        .args(inputs)
        .env("BALD_CACHE", p.t.path(cache))
        .env("BALD_INTERNAL_TEST_COMMIT_CRASH", "1")
        .output()
        .unwrap();
    assert_eq!(
        out.status.signal(),
        Some(libc::SIGABRT),
        "the patch did not reach its commit: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A crash after a patch wrote everything but the final output identity
/// must leave a cache no relink trusts, for the plain patch and the
/// incremental one: the next link is full, and matches a scratch link.
#[cfg(unix)]
#[test]
fn a_crash_before_the_commit_marker_forces_a_full_link() {
    let Some(p) = Project::new() else { return };
    let main = p.object("main.c", MAIN);
    let lib = p.archive("liboffset.a", &[&p.object("offset.c", &offset(2))]);
    let scale_o = p.object("scale.c", &scale(1));
    p.relink(&[&main, &scale_o, &lib], "122\n");
    p.settle();
    let scale_o = p.object("scale.c", &scale(5));
    crashed_relink(&p, &[&main, &scale_o, &lib], false);
    let stats = p.relink(&[&main, &scale_o, &lib], "126\n");
    assert!(!patched(&stats) && !stats.contains("null-link"), "{stats}");

    let (_, stats) = link_incremental(&p, &[&main, &scale_o, &lib], false);
    assert!(!patched(&stats), "{stats}");
    p.settle();
    let scale_o = p.object("scale.c", &scale(9));
    crashed_relink(&p, &[&main, &scale_o, &lib], true);
    let (out, stats) = link_incremental(&p, &[&main, &scale_o, &lib], false);
    assert!(!patched(&stats) && !stats.contains("null-link"), "{stats}");
    let (scratch, _) = p.link("scratch-inc", &[&main, &scale_o, &lib], false);
    if can_execute_macho() {
        assert_eq!(String::from_utf8_lossy(&run(&out).stdout), "130\n");
        assert_eq!(String::from_utf8_lossy(&run(&scratch).stdout), "130\n");
    }
}
