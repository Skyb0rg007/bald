#![cfg(target_os = "linux")]
//! Round-34 audit of boundary and scale behaviour (SCALE): many sections,
//! large objects and address-space edges, generated deterministically and
//! compared with GNU ld 2.42/2.44 and LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The tests time links and write large inputs, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// A scratch directory, removed when dropped (also when a test fails), and
/// the test's turn to run.
struct Scratch {
    dir: PathBuf,
    _turn: MutexGuard<'static, ()>,
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.dir
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn scratch(name: &str) -> Scratch {
    let turn = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = std::env::temp_dir().join(format!("bald-audit34-scale-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Scratch { dir, _turn: turn }
}

/// bald under `name` (`ld`, `ld.lld`, `ld64.lld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run(dir: &Path, program: &str, args: &[&str]) -> Output {
    Command::new(program).current_dir(dir).args(args).output().unwrap()
}

fn ok(out: &Output, what: &str) {
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Assemble `source` with llvm-mc for `triple`.
fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", &format!("-triple={triple}"), "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .unwrap();
    ok(&out, "llvm-mc");
    obj
}

/// `count` functions, each in its own `.text.fN` section and pointed to from
/// its own `.data.dN` section, plus `_start`.
fn many_sections_source(count: usize) -> String {
    let mut s = String::from(".globl _start\n.section .text._start,\"ax\",@progbits\n_start:\n call f0\n ret\n");
    for i in 0..count {
        let next = (i + 1) % count;
        write!(
            s,
            ".section .text.f{i},\"ax\",@progbits\n.globl f{i}\n.type f{i},@function\nf{i}:\n call f{next}\n ret\n\
             .section .data.d{i},\"aw\",@progbits\n.globl d{i}\nd{i}: .quad f{i}\n"
        )
        .unwrap();
    }
    s
}

/// The fastest of three timed runs of `bald` as `personality`, each into a
/// fresh output so no incremental cache from an earlier run is reused.
fn fastest(dir: &Path, personality: &str, envs: &[(&str, &str)], args: &[&str], tag: &str) -> Duration {
    let mut best = Duration::MAX;
    for round in 0..3 {
        let out_name = format!("{tag}-{round}.out");
        let start = Instant::now();
        let out = Command::new(driver(dir, personality))
            .current_dir(dir)
            .envs(envs.iter().copied())
            .args(args)
            .args(["-o", &out_name])
            .output()
            .unwrap();
        let elapsed = start.elapsed();
        ok(&out, &format!("bald as {personality} {args:?}"));
        best = best.min(elapsed);
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().is_some_and(|name| name.to_string_lossy().starts_with(&out_name)) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    best
}

/// Severity: quadratic slowdown (link time). Input: assembler-generated.
///
/// GNU ld 2.42 links an object whose 2N `.text.fN`/`.data.dN` sections
/// each become their own output section (`--unique=*`) in time linear in N
/// (40,000 functions: 0.8 s; 160,000: 4.3 s). bald, with its default
/// incremental cache, takes 0.24 s for 5,000 functions and 4.5 s for
/// 40,000 (19x for 8x the input; 60 s for 160,000, 14x GNU ld); with
/// `BALD_CACHE=0` the same links take 0.08 s and 0.59 s. The cached link
/// records the gaps between each file's executable contributions in
/// `crates/bald-output-code-fill/src/lib.rs` `FileFill::add`, which looks up
/// the output section's extent with a linear `extents.iter_mut().find`
/// ("a file contributes to very few executable output sections"), so a file
/// feeding N executable output sections costs O(N^2).
#[test]
fn a34_scale_01_unique_output_sections_code_fill_is_linear() {
    if !have("as") {
        eprintln!("skipping: GNU as is missing");
        return;
    }
    let dir = scratch("unique");
    for (count, name) in [(5_000, "small"), (40_000, "large")] {
        std::fs::write(dir.join(format!("{name}.s")), many_sections_source(count)).unwrap();
        ok(&run(&dir, "as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]), "as");
    }
    let small = fastest(&dir, "ld", &[], &["--unique=*", "small.o"], "small");
    let large = fastest(&dir, "ld", &[], &["--unique=*", "large.o"], "large");
    let ratio = large.as_secs_f64() / small.as_secs_f64();
    assert!(
        ratio < 12.0,
        "8x the output sections took {ratio:.1}x as long ({small:?} -> {large:?}); a linear link stays near 8x"
    );
}

/// Severity: quadratic slowdown (link time). Input: assembler-generated,
/// with a generated linker script.
///
/// A `SECTIONS` script naming N output sections (`.text.fN : {
/// *(.text.fN) }`) links in time linear in N under GNU ld 2.42 (10,000:
/// 0.25 s, 40,000: 0.61 s). bald, in both personalities, takes 0.41 s for
/// 2,500 and 4.4 s for 10,000 (11x for 4x the script; 17 s for 20,000,
/// 55x GNU ld). `crates/bald-script-sections/src/lib.rs`
/// `Sections::output(name)` finds a description by scanning every command,
/// and per-output-section passes call it for each section
/// (`bald-elf-finish-resolution` `resolution::run`,
/// `bald-layout-segments` `validate_section_addresses`, ...), so the link
/// is O(N^2) in the number of script output sections.
#[test]
fn a34_scale_02_script_output_section_lookup_is_linear() {
    if !have("as") {
        eprintln!("skipping: GNU as is missing");
        return;
    }
    let dir = scratch("script");
    for (count, name) in [(2_500, "small"), (10_000, "large")] {
        std::fs::write(dir.join(format!("{name}.s")), many_sections_source(count)).unwrap();
        ok(&run(&dir, "as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]), "as");
        let mut script = String::from("SECTIONS {\n . = 0x400000;\n .text._start : { *(.text._start) }\n");
        for i in 0..count {
            writeln!(script, " .text.f{i} : {{ *(.text.f{i}) }}").unwrap();
        }
        script.push_str(" .data : { *(.data*) }\n}\n");
        std::fs::write(dir.join(format!("{name}.t")), script).unwrap();
    }
    for personality in ["ld", "ld.lld"] {
        let env = [("BALD_CACHE", "0")];
        let small = fastest(&dir, personality, &env, &["-T", "small.t", "small.o"], "small");
        let large = fastest(&dir, personality, &env, &["-T", "large.t", "large.o"], "large");
        let ratio = large.as_secs_f64() / small.as_secs_f64();
        assert!(
            ratio < 8.0,
            "{personality}: 4x the script output sections took {ratio:.1}x as long ({small:?} -> {large:?}); \
             a linear link stays near 4x"
        );
    }
}

/// A stand-in SDK whose libSystem stub exports `dyld_stub_binder`.
fn macho_sdk(dir: &Path) -> PathBuf {
    let root = dir.join("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    root
}

/// Preserve input order for unranked Mach-O output sections so a symbol
/// whose ordinal fits in a byte remains representable. Two valid objects
/// contribute 128 data sections each: the combined output has 257 sections,
/// but `_v` in `__d99` belongs to section 101 and `_last` in `__d253` to
/// section 255. Sorting section names would move `_v` to section 257. Splitting the inputs keeps each object's own
/// section ordinals within the Mach-O byte limit accepted by LLVM 22.
/// A second case defines a symbol in the last output section and must fail
/// instead of truncating its section ordinal back to a different section.
#[test]
fn a34_scale_03_macho_section_order_keeps_symbols_below_256() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc is missing");
        return;
    }
    let dir = scratch("macho256");
    let root = macho_sdk(&dir);
    let bald = driver(&dir, "ld64.lld");
    let reference = reference_lld_path(Flavor::Ld64Lld);
    for overflow in [false, true] {
        for part in 0..2 {
            let mut source = if part == 0 { String::from(".globl _main\n.text\n_main: ret\n") } else { String::new() };
            for i in part * 128..(part + 1) * 128 {
                writeln!(source, ".section __DATA,__d{i}").unwrap();
                if i == 99 {
                    source.push_str(".globl _v\n_v:\n");
                }
                if i == 253 {
                    source.push_str(".globl _last\n_last:\n");
                }
                if overflow && i == 255 {
                    source.push_str(".globl _overflow\n_overflow:\n");
                }
                source.push_str(" .quad _main\n");
            }
            assemble(&dir, "x86_64-apple-macos11", &format!("part{part}"), &source);
        }
        // LLD 23 wraps the unrepresentable ordinal in the negative case;
        // only use it as the oracle for the representable symbol.
        let linkers = if overflow { vec![("bald", &bald)] } else { vec![("bald", &bald), ("reference", &reference)] };
        for (name, linker) in linkers {
            let out = Command::new(linker)
                .current_dir(&dir)
                .env("BALD_CACHE", "0")
                .args(["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
                .arg(&root)
                .args(["-lSystem", "part0.o", "part1.o", "-o", name])
                .output()
                .unwrap();
            if overflow {
                assert!(!out.status.success(), "a symbol in section 257 must not wrap its ordinal");
                assert!(String::from_utf8_lossy(&out.stderr).contains("section number exceeds u8"), "{out:?}");
            } else {
                ok(&out, &format!("{name} (257 sections, symbol in the 101st)"));
                let nm = run(&dir, "llvm-nm", &["-m", name]);
                ok(&nm, "llvm-nm");
                let listing = String::from_utf8_lossy(&nm.stdout);
                assert!(listing.lines().any(|line| line.ends_with("(__DATA,__d99) external _v")), "{listing}");
                assert!(listing.lines().any(|line| line.ends_with("(__DATA,__d253) external _last")), "{listing}");
            }
        }
    }
}

/// Severity: wrong-decision (out-of-range branch accepted). Input:
/// assembler-generated.
///
/// riscv32: `_start` at 0xfffff000 jumps (`jal`, `R_RISCV_JAL`) to `lo` at
/// 0x1000. The displacement is 0x2000 only modulo 2^32; GNU ld 2.44
/// (`relocation truncated to fit: R_RISCV_JAL`) and LLD 23 (`relocation
/// R_RISCV_JAL out of range: -4294959104 is not in [-1048576, 1048575]`)
/// both reject the link. bald links it in both personalities and writes
/// `jal 0x2000`: `crates/bald-output-apply-riscv64/src/lib.rs`
/// `relative_branch` truncates the RV32 displacement to `i32` before the
/// range check (`if rv64 { value } else { i64::from(value as i32) }`), so a
/// branch across the top of the address space always fits.
#[test]
fn a34_scale_04_riscv32_jal_across_the_address_space_top_is_out_of_range() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc is missing");
        return;
    }
    let dir = scratch("rv32wrap");
    assemble(
        &dir,
        "riscv32",
        "wrap",
        ".section .text.lo,\"ax\"\n.globl lo\nlo: ret\n.section .text.hi,\"ax\"\n.globl _start\n_start: jal lo\n ret\n",
    );
    std::fs::write(dir.join("wrap.t"), "SECTIONS { .lo 0x1000 : { *(.text.lo) } .hi 0xfffff000 : { *(.text.hi) } }\n")
        .unwrap();
    for (personality, args) in [
        ("ld", &["-m", "elf32lriscv", "--no-relax", "-T", "wrap.t", "wrap.o", "-o", "gnu.out"][..]),
        ("ld.lld", &["--no-relax", "-T", "wrap.t", "wrap.o", "-o", "lld.out"][..]),
    ] {
        let out = Command::new(driver(&dir, personality))
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "bald as {personality} accepted a riscv32 jal whose displacement only fits modulo 2^32"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("range"), "{personality}: {stderr}");
    }
}

/// Severity: wrong-decision (valid link refused). Input: assembler output
/// with its contents moved past 4 GiB (a sparse file).
///
/// A relocatable object whose section contents and section header table
/// lie past file offset 4 GiB (file size 4,294,968,144 bytes; ELF64 offsets
/// are 64-bit). GNU ld 2.42 and LLD 23 link it (`lea dv(%rip)` resolves to
/// `.data`). bald refuses it in both personalities: "ELF object exceeds the
/// supported 4294967294-byte size limit"
/// (`crates/bald-input-parse/src/lib.rs` `parse_headers`, and the same
/// bound in `crates/bald-input-scan/src/lib.rs`), because its parser IDs
/// are `u32` offsets into the object.
#[test]
fn a34_scale_05_elf_object_larger_than_4_gib_links() {
    if !have("as") {
        eprintln!("skipping: GNU as is missing");
        return;
    }
    let dir = scratch("huge");
    std::fs::write(
        dir.join("small.s"),
        ".globl _start\n.text\n_start: lea dv(%rip), %rax\n ret\n.data\n.globl dv\ndv: .quad _start\n",
    )
    .unwrap();
    ok(&run(&dir, "as", &["small.s", "-o", "small.o"]), "as");
    let object = std::fs::read(dir.join("small.o")).unwrap();
    move_past_4_gib(&object, &dir.join("huge.o"));
    for personality in ["ld", "ld.lld"] {
        let out = Command::new(driver(&dir, personality))
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["huge.o", "-o", &format!("{personality}.out")])
            .output()
            .unwrap();
        ok(&out, &format!("bald as {personality} (object larger than 4 GiB)"));
    }
}

/// Rewrite an ELF64 relocatable object so every section's contents and the
/// section header table sit 4 GiB further into the file, leaving a hole.
fn move_past_4_gib(object: &[u8], to: &Path) {
    use std::io::{Seek, SeekFrom, Write};
    const BASE: u64 = 1 << 32;
    let u16_at = |at: usize| u16::from_le_bytes(object[at..at + 2].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(object[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(object[at..at + 8].try_into().unwrap());
    let shoff = u64_at(0x28) as usize;
    let shnum = usize::from(u16_at(0x3c));
    let mut file = std::fs::File::create(to).unwrap();
    let mut header = object[..64].to_vec();
    header[0x28..0x30].copy_from_slice(&(BASE + shoff as u64).to_le_bytes());
    file.write_all(&header).unwrap();
    let mut table = Vec::new();
    for i in 0..shnum {
        let at = shoff + 64 * i;
        let mut shdr = object[at..at + 64].to_vec();
        let (kind, offset, size) = (u32_at(at + 4), u64_at(at + 24), u64_at(at + 32));
        if i != 0 && kind != 8 {
            file.seek(SeekFrom::Start(BASE + offset)).unwrap();
            file.write_all(&object[offset as usize..(offset + size) as usize]).unwrap();
            shdr[24..32].copy_from_slice(&(BASE + offset).to_le_bytes());
        }
        table.extend_from_slice(&shdr);
    }
    file.seek(SeekFrom::Start(BASE + shoff as u64)).unwrap();
    file.write_all(&table).unwrap();
}

/// Severity: wrong-decision / malformed output (GNU personality). Input:
/// assembler-generated.
///
/// `-shared --unique=*` over 33,000 functions gives more than 65,279 output
/// sections, so exported symbols such as `d32999` live in sections whose
/// index needs `SHN_XINDEX`. `.dynsym` has no extended-index table, so GNU
/// ld 2.42 refuses the link ("too many sections: 120011 (>= 65280)",
/// "nonrepresentable section on output"). bald's GNU personality writes it,
/// with `d32999`'s `.dynsym` `st_shndx` = `SHN_XINDEX` (readelf:
/// `RSV[0xffff]`) and no `SHT_SYMTAB_SHNDX` section linked to `.dynsym`,
/// which the gABI does not allow (only `.symtab` gets `.symtab_shndx`).
/// LLD 23 writes the same malformed `.dynsym` from an equivalent script, so
/// only the GNU decision is asserted: refuse, or give `.dynsym` its table.
/// Dynamic symbol writer: `crates/bald-output-dynsym` (section index taken
/// through the `.symtab` escape without a `.dynsym` counterpart).
#[test]
fn a34_scale_06_gnu_shared_output_with_xindex_dynamic_symbols() {
    if !have("as") || !have("readelf") {
        eprintln!("skipping: GNU as/readelf are missing");
        return;
    }
    let dir = scratch("dynxindex");
    std::fs::write(dir.join("many.s"), many_sections_source(33_000)).unwrap();
    ok(&run(&dir, "as", &["many.s", "-o", "many.o"]), "as");
    let out = Command::new(driver(&dir, "ld"))
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-shared", "--unique=*", "many.o", "-o", "many.so"])
        .output()
        .unwrap();
    if !out.status.success() {
        return;
    }
    let sections = run(&dir, "readelf", &["-SW", "many.so"]);
    ok(&sections, "readelf -S");
    let sections = String::from_utf8_lossy(&sections.stdout);
    let index_of =
        |line: &str| line.split(']').next().and_then(|head| head.split('[').nth(1)).map(str::trim).map(str::to_owned);
    let dynsym = sections.lines().find(|line| line.contains(" .dynsym ")).and_then(index_of).expect(".dynsym");
    let dynsym_has_table = sections.lines().filter(|line| line.contains("SYMTAB SECTION INDICES")).any(|line| {
        let fields: Vec<&str> = line.split(']').nth(1).unwrap_or_default().split_whitespace().collect();
        // Name, type (three words), address, offset, size, entsize, link, ...
        fields.get(8) == Some(&dynsym.as_str())
    });
    let symbols = run(&dir, "readelf", &["--dyn-syms", "-W", "many.so"]);
    ok(&symbols, "readelf --dyn-syms");
    let escaped = String::from_utf8_lossy(&symbols.stdout).lines().filter(|line| line.contains("RSV[0xffff]")).count();
    assert!(
        escaped == 0 || dynsym_has_table,
        "{escaped} .dynsym entries carry SHN_XINDEX but no SHT_SYMTAB_SHNDX section is linked to .dynsym \
         (GNU ld 2.42 refuses this link)"
    );
}
