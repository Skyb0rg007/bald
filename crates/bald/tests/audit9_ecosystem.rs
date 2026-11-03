#![cfg(target_os = "linux")]
//! Round-9 ecosystem audit: configure-time probes and tools that read what
//! bald prints or writes, compared with GNU ld 2.44.

use std::path::Path;
use std::process::Command;

use bald_test_support_base::bald_executable;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

/// `ld --help` as printed by the linker at `ld` (stdout and stderr, as
/// `$LD --help 2>&1` sees it).
fn help(ld: &Path) -> String {
    let out = Command::new(ld).arg("--help").env("BALD_CACHE", "0").output().expect("spawn ld --help");
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// GCC's probe: `$gcc_cv_ld --help 2>&1 | grep -- '--compress-debug-sections.*\<FORMAT\>'`.
fn lists_compress_format(help: &str, format: &str) -> bool {
    help.lines().any(|line| {
        line.find("--compress-debug-sections").is_some_and(|at| {
            line[at..].split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).any(|w| w == format)
        })
    })
}

/// Severity: wrong-output. Input: real-project:gcc (gcc/configure.ac's
/// "linker for compressed debug sections" check, and libstdc++-v3's
/// acinclude.m4 GLIBCXX_CHECK_LINKER_FEATURES `-z relro` check).
/// Configure scripts decide linker features by grepping `$LD --help`. GCC's
/// configure sets HAVE_LD_COMPRESS_DEBUG from
/// `grep -- '--compress-debug-sections.*\<zlib-gabi\>'` (and `\<zstd\>` for
/// level 2); libstdc++ adds `-Wl,-z,relro` only if
/// `$LD -v --help | grep "z relro"` matches. GNU ld 2.44 prints
/// `--compress-debug-sections=[none|zlib|zlib-gnu|zlib-gabi|zstd]` and one
/// line per `-z` keyword (`-z relro  Create RELRO program header`, ...).
/// Bald's generated option list prints a bare `--compress-debug-sections`
/// and no `-z` keyword except `max-page-size`, although it accepts all of
/// them. A GCC configured with bald as its linker therefore gets
/// HAVE_LD_COMPRESS_DEBUG=0, whose LINK_COMPRESS_DEBUG_SPEC makes the built
/// driver reject every `-gz` with "-gz is not supported in this
/// configuration" (the host gcc, configured against GNU ld, emits
/// `--compress-debug-sections=zstd` for `-gz=zstd`), and libstdc++ is
/// linked without its explicit `-z relro`.
#[test]
fn gnu_help_lists_compress_debug_formats_and_z_keywords() {
    let dir = tempfile_dir();
    let ld = dir.join("ld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    let bald = help(&ld);
    if Path::new(GNU_LD).exists() {
        let gnu = help(Path::new(GNU_LD));
        assert!(lists_compress_format(&gnu, "zlib-gabi") && lists_compress_format(&gnu, "zstd"), "{gnu}");
        assert!(gnu.contains("z relro"), "{gnu}");
    }
    let compress = bald.lines().filter(|l| l.contains("--compress-debug-sections")).collect::<Vec<_>>();
    assert!(
        lists_compress_format(&bald, "zlib-gabi") && lists_compress_format(&bald, "zstd"),
        "GCC's configure finds no compressed-debug support in bald's --help: {compress:?}"
    );
    assert!(bald.contains("z relro"), "libstdc++'s `grep \"z relro\"` finds no -z relro in bald's --help");
    std::fs::remove_dir_all(&dir).ok();
}

fn tempfile_dir() -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bald-audit9-eco-{}-{:?}", std::process::id(), std::thread::current().id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
