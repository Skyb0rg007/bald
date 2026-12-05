#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr, sym_addr_opt};
use bald_test_support_dynamic::driver::{assert_success, with_bald};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The host assembler emits SFrame (GNU as 2.40 or later, x86-64).
fn gsframe(t: &TestDir) -> bool {
    let probe = t.path("probe.c");
    std::fs::write(&probe, "int probe(void) { return 0; }\n").unwrap();
    cfg!(target_arch = "x86_64")
        && Command::new("cc")
            .args(["-c", "-Wa,--gsframe", "-o"])
            .arg(t.path("probe.o"))
            .arg(&probe)
            .output()
            .is_ok_and(|out| out.status.success())
}

fn compile(t: &mut TestDir, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let mut all = vec!["-O1", "-Wa,--gsframe"];
    all.extend_from_slice(flags);
    t.obj(name, source, &all)
}

fn link(t: &TestDir, name: &str, objects: &[&Path], flags: &[&str]) -> (PathBuf, String) {
    let exe = t.path(name);
    let out = with_bald("cc", t).arg("-o").arg(&exe).args(objects).args(flags).output().unwrap();
    assert_success(&out);
    let status = Command::new(&exe).status().unwrap();
    assert!(status.success(), "{} exited {status:?}", exe.display());
    (exe, String::from_utf8_lossy(&out.stderr).into_owned())
}

fn sframe_section(image: &Path) -> Option<(u64, usize, usize)> {
    let text = readelf_stdout(&["-SW"], image);
    let row = text.lines().find(|line| line.contains(" .sframe "))?;
    let cols: Vec<&str> = row.split_once(']')?.1.split_whitespace().collect();
    let hex = |at: usize| u64::from_str_radix(cols[at], 16).unwrap();
    Some((hex(2), hex(3) as usize, hex(4) as usize))
}

#[derive(Debug)]
struct Descriptor {
    start: u64,
    size: u32,
    rows: u32,
    info: u8,
    repetition: u8,
}

fn descriptors(image: &Path) -> (u8, Vec<Descriptor>) {
    let (base, offset, size) = sframe_section(image).expect("no .sframe");
    let file = std::fs::read(image).unwrap();
    let table = &file[offset..offset + size];
    let word = |at: usize| u32::from_le_bytes(table[at..at + 4].try_into().unwrap());
    assert_eq!(&table[..2], &[0xe2, 0xde]);
    let body = 28 + table[7] as usize;
    let index = body + word(20) as usize;
    let entries = (0..word(8) as usize)
        .map(|i| match table[2] {
            2 => {
                let at = index + i * 20;
                Descriptor {
                    start: base.wrapping_add_signed(i64::from(word(at) as i32)),
                    size: word(at + 4),
                    rows: word(at + 12),
                    info: table[at + 16],
                    repetition: table[at + 17],
                }
            }
            3 => {
                let at = index + i * 16;
                let relative = i64::from_le_bytes(table[at..at + 8].try_into().unwrap());
                let attr = body + word(24) as usize + word(at + 12) as usize;
                Descriptor {
                    start: (base + at as u64).wrapping_add_signed(relative),
                    size: word(at + 8),
                    rows: u32::from(u16::from_le_bytes(table[attr..attr + 2].try_into().unwrap())),
                    info: table[attr + 2],
                    repetition: table[attr + 4],
                }
            }
            version => panic!("unexpected SFrame version {version}"),
        })
        .collect();
    (table[3], entries)
}

fn fde_starts(image: &Path) -> (u8, Vec<u64>) {
    let (flags, entries) = descriptors(image);
    (flags, entries.iter().map(|entry| entry.start).collect())
}

fn has_sframe_segment(image: &Path) -> bool {
    readelf_stdout(&["-lW"], image).contains("GNU_SFRAME")
}

const CALLEE: &str = "int g(int x) { return x * 2; }\n";
const CALLER: &str = "int g(int);\nint f(int x) { return g(x) + 1; }\n";
const MAIN: &str = "int f(int);\nint main(void) { return f(3) - 7; }\n";

#[test]
fn sframe_tables_merge_into_one_sorted_table() {
    let mut t = TestDir::new();
    if !gsframe(&t) {
        eprintln!("skipping: the assembler does not emit SFrame");
        return;
    }
    let objects = [
        compile(&mut t, "main.c", MAIN, &[]),
        compile(&mut t, "caller.c", CALLER, &[]),
        compile(&mut t, "callee.c", CALLEE, &[]),
    ];
    let objects: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
    for (name, flags) in [("pie", &[][..]), ("nopie", &["-no-pie"]), ("static", &["-static"])] {
        let (exe, _) = link(&t, name, &objects, flags);
        let (flags, starts) = fde_starts(&exe);
        assert_eq!(flags & 1, 1, "{name}: SFRAME_F_FDE_SORTED");
        let want = ["main", "f", "g"].map(|function| sym_addr(&exe, function));
        // Static glibc may bring its own tables; ours must all be there.
        for address in want {
            assert!(starts.contains(&address), "{name}: no FDE at {address:#x}: {starts:x?}");
        }
        assert!(starts.is_sorted(), "{name}: {starts:x?}");
        assert!(has_sframe_segment(&exe), "{name}: no PT_GNU_SFRAME");
    }
}

/// The FDE starting at `address`: its size, FRE count, info byte and
/// repetition size.
fn fde_at(image: &Path, address: u64) -> Option<(u32, u32, u8, u8)> {
    descriptors(image)
        .1
        .into_iter()
        .find(|entry| entry.start == address)
        .map(|entry| (entry.size, entry.rows, entry.info, entry.repetition))
}

/// The PLT the link writes is described as GNU ld describes its own: an
/// FDE for the header, and one whose FREs repeat for every entry.
#[test]
fn the_plt_has_fdes_like_gnu_ld_gives_it() {
    let mut t = TestDir::new();
    if !gsframe(&t) {
        eprintln!("skipping: the assembler does not emit SFrame");
        return;
    }
    let source = "#include <stdio.h>\nint main(void) { puts(\"sframe\"); return 0; }\n";
    let plain = compile(&mut t, "plain.c", source, &["-fcf-protection=none"]);
    let ibt = compile(&mut t, "ibt.c", source, &["-fcf-protection=full"]);
    for (name, object, flags, header, header_fres) in [
        ("lazy", &plain, &["-Wl,-z,lazy"][..], 16, 2),
        ("now", &plain, &["-Wl,-z,now"], 16, 2),
        ("ibtplt", &plain, &["-Wl,-z,ibtplt"], 16, 2),
        // Distribution startup objects need not all carry IBT properties.
        ("ibt", &ibt, &["-Wl,-z,ibt"], 16, 2),
    ] {
        let (exe, _) = link(&t, name, &[object], flags);
        let sections = readelf_stdout(&["-SW"], &exe);
        let row = sections.lines().find(|line| line.contains(" .plt ")).unwrap();
        let cols: Vec<&str> = row.split_once(']').unwrap().1.split_whitespace().collect();
        let plt = u64::from_str_radix(cols[2], 16).unwrap();
        let size = u32::from_str_radix(cols[4], 16).unwrap();
        assert_eq!(fde_at(&exe, plt), Some((header, header_fres, 0, 0)), "{name}: the PLT header");
        let entry_fres = 2;
        assert_eq!(
            fde_at(&exe, plt + u64::from(header)),
            Some((size - header, entry_fres, 0x10, 16)),
            "{name}: the PLT entries"
        );
        if name.starts_with("ibt") {
            let bound = sections.lines().find(|line| line.contains(" .plt.sec ")).unwrap();
            let cols: Vec<&str> = bound.split_once(']').unwrap().1.split_whitespace().collect();
            let address = u64::from_str_radix(cols[2], 16).unwrap();
            let size = u32::from_str_radix(cols[4], 16).unwrap();
            assert_eq!(fde_at(&exe, address), Some((size, 1, 0x10, 16)), "{name}: bound IBT entries");
        }
        let (_, starts) = fde_starts(&exe);
        assert!(starts.is_sorted(), "{name}: {starts:x?}");
    }
    // GNU ld writes no retpoline PLT and lld no `.sframe`: the FREs above
    // would misdescribe its thunk, so it has no FDEs.
    for (name, header) in [("retpoline", 48), ("retpoline-now", 32)] {
        let bind = if header == 32 { "-Wl,-z,now" } else { "-Wl,-z,lazy" };
        let (exe, _) = link(&t, name, &[&plain], &["-Wl,-z,retpolineplt", bind]);
        let sections = readelf_stdout(&["-SW"], &exe);
        let row = sections.lines().find(|line| line.contains(" .plt ")).unwrap();
        let cols: Vec<&str> = row.split_once(']').unwrap().1.split_whitespace().collect();
        let plt = u64::from_str_radix(cols[2], 16).unwrap();
        assert_eq!(fde_at(&exe, plt), None, "{name}: the PLT header");
        assert_eq!(fde_at(&exe, plt + header), None, "{name}: the PLT entries");
        assert!(sframe_section(&exe).is_some(), "{name}");
    }
}

#[test]
fn gc_and_icf_drop_the_fdes_of_dead_and_folded_functions() {
    let mut t = TestDir::new();
    if !gsframe(&t) {
        eprintln!("skipping: the assembler does not emit SFrame");
        return;
    }
    let lib = compile(
        &mut t,
        "lib.c",
        r#"
int dead(int x) { return x * 3 + 1; }
__attribute__((noinline)) int twin1(int x) { return x * 5 + 2; }
__attribute__((noinline)) int twin2(int x) { return x * 5 + 2; }
int use(int x) { return twin1(x) + twin2(x); }
"#,
        &["-ffunction-sections"],
    );
    let main =
        compile(&mut t, "main.c", "int use(int);\nint main(void) { return use(1) - 14; }\n", &["-ffunction-sections"]);
    let (exe, _) = link(&t, "gc", &[&main, &lib], &["-Wl,--gc-sections,--icf=all"]);
    let (_, starts) = fde_starts(&exe);
    assert!(sym_addr_opt(&exe, "dead").is_none(), "dead was kept");
    let twin = sym_addr_opt(&exe, "twin1").or_else(|| sym_addr_opt(&exe, "twin2")).unwrap();
    for (function, address) in [("main", sym_addr(&exe, "main")), ("use", sym_addr(&exe, "use"))] {
        assert!(starts.contains(&address), "no FDE for {function}: {starts:x?}");
    }
    // One FDE for the folded pair.
    assert_eq!(starts.iter().filter(|&&start| start == twin).count(), 1, "{starts:x?}");
    let mut unique = starts.clone();
    unique.dedup();
    assert_eq!(unique, starts, "duplicate FDEs");
}

#[test]
fn a_relocatable_output_keeps_tables_a_final_link_merges() {
    let mut t = TestDir::new();
    if !gsframe(&t) {
        eprintln!("skipping: the assembler does not emit SFrame");
        return;
    }
    let caller = compile(&mut t, "caller.c", CALLER, &[]);
    let callee = compile(&mut t, "callee.c", CALLEE, &[]);
    let main = compile(&mut t, "main.c", MAIN, &[]);
    let partial = t.path("partial.o");
    output_ok(
        Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-r", "-o"])
            .arg(&partial)
            .args([&caller, &callee]),
        "bald -r",
    );
    // One table, as GNU ld's `-r` writes (a reader sees only the first of
    // several), each FDE's start relocation moved with it.
    let (_, offset, size) = sframe_section(&partial).expect("no .sframe");
    let file = std::fs::read(&partial).unwrap();
    let table = &file[offset..offset + size];
    let word = |at: usize| u32::from_le_bytes(table[at..at + 4].try_into().unwrap());
    assert_eq!(&table[..2], &[0xe2, 0xde]);
    let stride = match table[2] {
        2 => 20,
        3 => 16,
        version => panic!("unexpected version {version}"),
    };
    assert_eq!((table[7], word(8), word(20)), (0, 2, 0), "{table:02x?}");
    let fres = 28 + 2 * stride + word(16) as usize;
    assert!(table[fres..].iter().all(|&b| b == 0), "{table:02x?}");
    let relocations = readelf_stdout(&["-rW"], &partial);
    let offsets: Vec<&str> = relocations
        .split("'.rela.sframe'")
        .nth(1)
        .expect("no .rela.sframe")
        .lines()
        .skip(2)
        .map_while(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(offsets, ["000000000000001c", &format!("{:016x}", 28 + stride)]);
    // A second partial link sees a single merged table, so every descriptor
    // relocation must retain its coordinate through another rewrite.
    let repacked = t.path("repacked.o");
    output_ok(
        Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-r", "-o"])
            .arg(&repacked)
            .arg(&partial),
        "bald -r again",
    );
    let (_, again_offset, again_size) = sframe_section(&repacked).expect("no .sframe");
    let again = std::fs::read(&repacked).unwrap();
    assert_eq!(&again[again_offset..again_offset + again_size], table);
    let (exe, _) = link(&t, "final", &[&main, &repacked], &[]);
    let (_, starts) = fde_starts(&exe);
    for function in ["main", "f", "g"] {
        let address = sym_addr(&exe, function);
        assert!(starts.contains(&address), "no FDE for {function}: {starts:x?}");
    }
}

// Encode a v3 object directly so the regression runs with a v2-only assembler.
#[cfg(target_arch = "x86_64")]
#[test]
fn v3_partial_and_final_links_keep_rows_and_field_relative_starts() {
    let mut t = TestDir::new();
    for name in ["_start", "second"] {
        t.compile(
            &format!("{name}.s"),
            &format!(
                r#"
.text
.globl {name}
{name}: ret
.section .sframe,"a",@0x6ffffff4
.balign 8
.short 0xdee2
.byte 3,4,3,0,-8,0
.long 1,1,8,0,16
.quad {name} - .
.long 1,0
.short 1
.byte 0,0,0, 0,3,8
"#
            ),
            &[],
        );
    }
    let partial = t.link_ok(&["-r"]);
    let output = t.path("final");
    output_ok(
        Command::new(bald_test_support_base::bald_bfd_executable()).arg("-o").arg(&output).arg(partial),
        "link v3 partial",
    );
    let (flags, entries) = descriptors(&output);
    assert_eq!(flags, 5);
    assert_eq!(entries.len(), 2);
    for (entry, name) in entries.iter().zip(["_start", "second"]) {
        assert_eq!(entry.start, sym_addr(&output, name));
        assert_eq!((entry.size, entry.rows), (1, 1));
    }
    assert!(has_sframe_segment(&output));
}

#[test]
fn unmergeable_tables_are_rejected_instead_of_emitting_wrong_pcs() {
    let mut t = TestDir::new();
    if !gsframe(&t) {
        eprintln!("skipping: the assembler does not emit SFrame");
        return;
    }
    let main = compile(&mut t, "main.c", "int main(void) { return 0; }\n", &[]);
    let junk = t.obj("junk.s", ".section .sframe,\"a\"\n.quad 0x1234, 0x5678, 0x9abc, 0xdef0\n", &[]);
    let out = with_bald("cc", &t).args(["-o"]).arg(t.path("junk")).args([&main, &junk]).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot merge .sframe"), "{stderr}");
}

/// `other`: CFI in `.sframe` alone, so an edit to it moves no other table.
const OTHER_ASM: &str = "
    .cfi_sections .sframe
    .text
    .globl other
    .type other, @function
other:
    .cfi_startproc
    push %rbx
    .cfi_adjust_cfa_offset 8
    lea 0x11111111(%rdi), %eax
    pop %rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
";

const START_ASM: &str = "
    .cfi_sections .sframe
    .text
    .globl start
    .type start, @function
start:
    .cfi_startproc
    call other
    ret
    .cfi_endproc
";

/// `.sframe` inputs are merged rather than placed, so a relink may patch an
/// edit only while every table stays the same.
#[test]
fn relinks_patch_only_edits_that_keep_the_tables() {
    use bald_test_support_elf::elf_cache::assert_verdict;
    use bald_test_support_elf::elf_harness::link_image;
    use bald_test_support_verdict::Verdict;
    let mut t = TestDir::new();
    if !gsframe(&t) {
        eprintln!("skipping: the assembler does not emit SFrame");
        return;
    }
    let flags = ["-Wa,--gsframe"];
    t.compile("start.s", START_ASM, &flags);
    t.compile("other.s", OTHER_ASM, &flags);
    let args = ["--no-fork", "--stats", "-static", "-e", "start"];
    let (_, out) = t.link(&args);
    assert_verdict(&out, Verdict::Full);
    let scratch = |t: &TestDir| link_image(t, "scratch", &args, &[("BALD_CACHE", "0")]);

    // A new immediate leaves the table alone: it patches.
    t.obj("other.s", &OTHER_ASM.replace("0x11111111", "0x22222222"), &flags);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, Verdict::Patch);
    assert_eq!(std::fs::read(&exe).unwrap(), scratch(&t));

    // The same code with different CFI changes only `other`'s FREs: the
    // merged table must be rebuilt, so it links in full.
    let reframed = OTHER_ASM.replace("0x11111111", "0x22222222");
    let reframed = reframed.replace("cfa_offset 8\n", "cfa_offset 16\n");
    t.obj("other.s", &reframed, &flags);
    let (exe, out) = t.link(&args);
    assert_verdict(&out, Verdict::Full);
    assert_eq!(std::fs::read(&exe).unwrap(), scratch(&t));
}
