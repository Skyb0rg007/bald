#![cfg(target_os = "linux")]
//! Round-7 audit findings for AArch64 ELF (both personalities), compared with
//! aarch64-linux-gnu-ld 2.44 and LLD 23, with programs run under
//! qemu-aarch64-static.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write input");
    path
}

/// `aarch64-linux-gnu-as` of `source`, written as `name` in `dir`.
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = write(dir, name, source);
    let obj = src.with_extension("o");
    run_ok(Command::new("aarch64-linux-gnu-as").arg(&src).arg("-o").arg(&obj), "aarch64-linux-gnu-as");
    obj
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald_ok(dir: &Path, personality: &str, args: &[&str]) {
    run_ok(Command::new(bald_as(dir, personality)).env("BALD_CACHE", "0").current_dir(dir).args(args), personality);
}

/// `(value, type, name)` of every `.symtab` entry, from `readelf -sW`.
fn symbols(file: &Path) -> Vec<(u64, String, String)> {
    let out = run_ok(Command::new("readelf").arg("-sW").arg(file), "readelf");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 8 || !parts[0].ends_with(':') {
                return None;
            }
            let value = u64::from_str_radix(parts[1], 16).ok()?;
            Some((value, parts[3].to_string(), parts[7].to_string()))
        })
        .collect()
}

/// The target of the `bl` at `site`, decoded from the image's bytes.
fn bl_target(file: &Path, site: u64) -> u64 {
    let out = run_ok(
        Command::new("aarch64-linux-gnu-objdump")
            .arg("-d")
            .arg(format!("--start-address={site:#x}"))
            .arg(format!("--stop-address={:#x}", site + 4))
            .arg(file),
        "objdump",
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let line =
        text.lines().find(|line| line.contains("\tbl\t")).unwrap_or_else(|| panic!("no bl at {site:#x}:\n{text}"));
    let target = line.split('\t').nth(3).and_then(|field| field.split_whitespace().next()).expect("bl operand");
    u64::from_str_radix(target, 16).expect("bl target")
}

const VENEER_LOW: &str = "\t.text
\t.globl _start
\t.type _start, %function
_start:
\tbl caller
\tmov x8, #93
\tsvc #0
\t.size _start, .-_start
\t.globl caller
\t.type caller, %function
caller:
\tstp x29, x30, [sp, -16]!
\tmov x29, sp
\tbl far_fn
\tldr x1, .LC0
\tldr w1, [x1]
\tadd w0, w0, w1
\tldp x29, x30, [sp], 16
\tret
\t.align 3
.LC0:
\t.xword gv
\t.size caller, .-caller
\t.data
\t.globl gv
\t.type gv, %object
gv:\t.word 1
\t.size gv, 4
";

const VENEER_HIGH: &str = "\t.section .text.far,\"ax\",%progbits
\t.globl far_fn
\t.type far_fn, %function
far_fn:
\tmov w0, #41
\tret
\t.size far_fn, .-far_fn
";

const VENEER_SCRIPT: &str = "PHDRS { text PT_LOAD; data PT_LOAD; far PT_LOAD; }
SECTIONS {
  . = 0x400000;
  .text : { *(.text) } :text
  . = ALIGN(0x10000);
  .data : { *(.data) } :data
  . = 0x20000000;
  .fartext : { *(.text.far) } :far
}
";

/// Severity: wrong-output. Input: realistic-asm.
///
/// Both references give every AArch64 range-extension veneer a `.symtab`
/// entry and a `$x` mapping symbol: GNU ld 2.44 a FUNC `__<target>_veneer`
/// with `$x` at its start, LLD 23 a FUNC `__AArch64AbsLongThunk_<target>`
/// (or `ADRPThunk`) with `$x` (and `$d` for its literal). bald writes the
/// veneer with no symbol at all, in either personality. Disassemblers and
/// debuggers then attribute the veneer to the preceding function
/// (`bl 400038 <caller+0x2c>`, so backtraces through a far call name the
/// wrong function), and when the preceding input section ends in data, as a
/// `-mcmodel=large` function's literal pool does, the veneer sits in that
/// `$d` region: `objdump -d` and gdb decode its code as `.word`s. Found with
/// a C program whose far-placed (`-Ttext`/script) code needed veneers; the
/// reproducer is the caller as GCC writes it for `-mcmodel=large`.
#[test]
fn aarch64_range_veneers_get_symbols_and_code_mapping_symbols() {
    if !tools(&["aarch64-linux-gnu-as", "aarch64-linux-gnu-objdump", "readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let low = assemble(dir, "low.s", VENEER_LOW);
    let high = assemble(dir, "high.s", VENEER_HIGH);
    let script = write(dir, "far.lds", VENEER_SCRIPT);
    let mut problems = Vec::new();
    for personality in ["aarch64-linux-gnu-ld", "ld.lld"] {
        let out = dir.join(format!("{personality}.out"));
        bald_ok(
            dir,
            personality,
            &[
                "-T",
                script.to_str().unwrap(),
                low.to_str().unwrap(),
                high.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ],
        );
        let syms = symbols(&out);
        let caller = syms.iter().find(|(_, _, name)| name == "caller").expect("caller").0;
        let far = syms.iter().find(|(_, _, name)| name == "far_fn").expect("far_fn").0;
        // `stp`, `mov`, then the `bl far_fn`.
        let veneer = bl_target(&out, caller + 8);
        assert_ne!(veneer, far, "{personality}: far_fn is out of range and needs a veneer");
        let named = syms.iter().any(|(value, kind, name)| *value == veneer && kind == "FUNC" && !name.starts_with('$'));
        let code = syms.iter().any(|(value, _, name)| *value == veneer && name == "$x");
        if !named || !code {
            problems.push(format!("{personality}: veneer at {veneer:#x}: named FUNC symbol {named}, `$x` {code}"));
        }
    }
    assert!(
        problems.is_empty(),
        "GNU ld names the veneer `__far_fn_veneer` and LLD `__AArch64AbsLongThunk_far_fn`, each with `$x`:\n{}",
        problems.join("\n")
    );
}

/// A `.note.gnu.property` marking an object BTI, as GCC's
/// `-mbranch-protection=bti` (and `standard`) writes it.
const BTI_NOTE: &str = "\t.section .note.gnu.property,\"a\"
\t.p2align 3
\t.word 4, 16, 5
\t.asciz \"GNU\"
\t.word 0xc0000000, 4, 1, 0
";

/// Severity: wrong-output. Input: realistic-asm.
///
/// GNU ld 2.44 gives a BTI shared library 16-byte PLT entries without
/// `bti c` (only PLT0, which entries branch to indirectly, and executables'
/// entries, whose addresses may be canonical, get landing pads); BFD's
/// synthetic `@plt` symbols (objdump, gdb) assume exactly that layout for an
/// `ET_DYN` image. bald's GNU personality writes 24-byte `bti c` entries in
/// shared libraries too, so `objdump -d` and gdb name every entry after the
/// first wrongly (`bl <libg@plt+0x8>`; `break libg@plt` stops inside the
/// previous entry). Found with a library built with
/// `-mbranch-protection=standard` (Debian/Fedora's default flags) whose
/// calls through the PLT disassembled to the wrong import.
#[test]
fn aarch64_gnu_bti_shared_library_plt_entries_match_gnu_ld() {
    if !tools(&["aarch64-linux-gnu-as", "aarch64-linux-gnu-objdump", "readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let dep = assemble(
        dir,
        "dep.s",
        &format!(
            "\t.text\n\t.globl libf, libg\n\t.type libf, %function\n\t.type libg, %function\nlibf:\n\tbti c\n\tret\nlibg:\n\tbti c\n\tret\n{BTI_NOTE}"
        ),
    );
    let user = assemble(
        dir,
        "user.s",
        &format!(
            "\t.text\n\t.globl use_both\n\t.type use_both, %function\nuse_both:\n\tbti c\n\tstp x29, x30, [sp, -16]!\n\tbl libf\n\tbl libg\n\tbl libf\n\tldp x29, x30, [sp], 16\n\tret\n\t.size use_both, .-use_both\n{BTI_NOTE}"
        ),
    );
    bald_ok(
        dir,
        "aarch64-linux-gnu-ld",
        &["-shared", "-soname", "libdep.so", dep.to_str().unwrap(), "-o", "libdep.so"],
    );
    bald_ok(dir, "aarch64-linux-gnu-ld", &["-shared", user.to_str().unwrap(), "libdep.so", "-o", "libuser.so"]);
    let mut tagged = vec![dir.join("libuser.so")];
    if available("aarch64-linux-gnu-ld") {
        let reference = dir.join("libuser-gnu.so");
        run_ok(
            Command::new("aarch64-linux-gnu-ld")
                .current_dir(dir)
                .args(["-shared", user.to_str().unwrap(), "libdep.so", "-o"])
                .arg(&reference),
            "GNU BTI reference",
        );
        tagged.push(reference);
    }
    for file in tagged {
        let dynamic = run_ok(Command::new("readelf").arg("-dW").arg(&file), "readelf dynamic");
        assert!(
            String::from_utf8_lossy(&dynamic.stdout).contains("AARCH64_BTI_PLT"),
            "{}: the BTI PLT header requires its dynamic tag even without landing pads on entries",
            file.display()
        );
    }
    let out = run_ok(Command::new("aarch64-linux-gnu-objdump").arg("-d").arg(dir.join("libuser.so")), "objdump");
    let text = String::from_utf8_lossy(&out.stdout);
    let calls: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("\tbl\t"))
        .filter_map(|line| line.split('<').nth(1))
        .map(|target| target.trim_end_matches('>'))
        .collect();
    assert_eq!(
        calls,
        ["libf@plt", "libg@plt", "libf@plt"],
        "GNU ld writes 16-byte PLT entries in a BTI shared library, which objdump names exactly:\n{text}"
    );
}
