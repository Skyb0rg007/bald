#![cfg(target_os = "linux")]
//! Round-34 audit: ELF relocatable output (`-r`) in both personalities,
//! checked against GNU ld 2.42/2.44 and ld.lld 23 (expected values are
//! theirs).

use std::path::PathBuf;
use std::process::Command;

use bald_test_support_base::bald_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    /// Assemble `source` with `llvm-mc -triple triple` into `name.o`.
    fn assemble(&self, triple: &str, name: &str, source: &str) {
        std::fs::write(self.dir.join(format!("{name}.s")), source).unwrap();
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &format!("{name}.o")])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Run bald as `linker` with `args` (which name the output).
    fn link(&self, linker: &str, args: &[&str]) {
        let out = Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `llvm-readelf` output for `file` with `flag`.
    fn readelf(&self, flag: &str, file: &str) -> String {
        let out = Command::new("llvm-readelf").args([flag, file]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// `(type, name)` of each `.symtab` entry of `file`, in table order.
    fn symbols(&self, file: &str) -> Vec<(String, String)> {
        self.readelf("-s", file)
            .lines()
            .filter(|line| line.trim_start().split(':').next().is_some_and(|n| n.parse::<u32>().is_ok()))
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields[3].to_string(), fields.get(7).copied().unwrap_or("").to_string())
            })
            .collect()
    }

    /// `sh_size` of the section `name` in `file`.
    fn section_size(&self, file: &str, name: &str) -> u64 {
        let text = self.readelf("-SW", file);
        let row = text
            .lines()
            .find(|line| line.split_whitespace().any(|field| field == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"));
        let fields: Vec<&str> = row.split_whitespace().skip_while(|field| *field != name).collect();
        u64::from_str_radix(fields[4], 16).unwrap()
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Severity: wrong-output (low; symbol attribution).
///
/// Reference: GNU ld 2.42 (`elf_link_input_bfd`) writes an `STT_FILE` symbol
/// named after the input file (basename, or the archive member name) in
/// front of the local symbols of every input that has locals but no
/// `STT_FILE` of its own, in `-r` exactly as in final links (bald's GNU
/// personality does it for final links). Without it, the locals of such an
/// input are attributed to whichever `STT_FILE` precedes them, i.e. to the
/// previous input's source file.
///
/// Repro: `printf '.file "c.c"\n.text\n.globl c\nc: ret\nlc: ret\n' |
/// llvm-mc -filetype=obj -o c.o; printf '.text\n.globl a\na: ret\nla: ret\n' |
/// llvm-mc -filetype=obj -o a.o; ld -r c.o a.o -o r.o` → GNU ld 2.42
/// `.symtab`: `FILE c.c, lc, FILE a.o, la`; bald as `ld`: `FILE c.c, lc, la`
/// (`la` now belongs to `c.c`).
///
/// Offender: `bald-output-rel-plan` `plan` (the per-file local-symbol loop
/// never synthesizes the `STT_FILE` that `bald-layout-assign-locals`
/// adds for final links).
#[test]
fn gnu_partial_link_names_inputs_without_a_file_symbol() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble("x86_64", "c", ".file \"c.c\"\n.text\n.globl c\nc: ret\nlc: ret\n");
    case.assemble("x86_64", "a", ".text\n.globl a\na: ret\nla: ret\n");
    case.link("ld", &["-r", "c.o", "a.o", "-o", "r.o"]);
    let locals: Vec<(String, String)> = case
        .symbols("r.o")
        .into_iter()
        .filter(|(kind, name)| !name.is_empty() && kind != "SECTION" && name != "a" && name != "c")
        .collect();
    let expected: Vec<(String, String)> = [("FILE", "c.c"), ("NOTYPE", "lc"), ("FILE", "a.o"), ("NOTYPE", "la")]
        .iter()
        .map(|(kind, name)| (kind.to_string(), name.to_string()))
        .collect();
    assert_eq!(locals, expected);
}

/// Severity: wrong-output (low; partial-object size, duplicated strings and
/// constants survive).
///
/// Reference: LLD 23 merges `SHF_MERGE` input sections in relocatable links
/// as in final links (`shouldMerge` skips merging for `-O0` only when not
/// `-r`), so two objects' `.rodata.str1.1` holding `"dup"` and `"dup","up"`
/// give a 7-byte `dup\0up\0` section in `ld.lld -r` output, also at `-O0`
/// (the same for `.debug_str`/`.debug_line_str`). GNU ld 2.42 keeps `-r`
/// merge sections unmerged, which bald's GNU personality matches.
///
/// Repro: `printf '.section .rodata.str1.1,"aMS",@progbits,1\n.asciz
/// "dup"\n' | as -o m1.o; printf '... .asciz "dup"\n.asciz "up"\n' | as -o
/// m2.o; ld.lld -r m1.o m2.o -o r.o` → LLD 23 `.rodata.str1.1` size 7; bald as
/// `ld.lld` size 0xb (plain concatenation).
///
/// Offender: the relocatable path never classifies `SHF_MERGE` inputs as
/// merge sections (`bald-layout-bin-classify` `PreSec::Merge` is
/// final-link-only; `bald-output-rel` copies merge inputs whole).
#[test]
fn lld_partial_link_merges_mergeable_strings() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    let section = ".section .rodata.str1.1,\"aMS\",@progbits,1\n";
    case.assemble("x86_64", "m1", &format!("{section}.asciz \"dup\"\n"));
    case.assemble("x86_64", "m2", &format!("{section}.asciz \"dup\"\n.asciz \"up\"\n"));
    case.link("ld.lld", &["-r", "m1.o", "m2.o", "-o", "r.o"]);
    assert_eq!(case.section_size("r.o", ".rodata.str1.1"), 7);
}

/// Severity: wrong-output (a later `-shared` link stops exporting the
/// function).
///
/// Reference: GNU ld 2.44 (powerpc64, ELFv1) `-r` writes the input symbol
/// table: an object whose `.opd` descriptor `f` has no `.f` code-entry
/// symbol gets no `.f` in the partial object (LLD 23 has no ELFv1 support).
/// bald's input rewrite (`dot_entries`) synthesizes `.f` as a HIDDEN global
/// alias for old ELFv1 callers, and under `-r` that synthetic symbol is
/// written into the partial object. A later `powerpc64-linux-gnu-ld -shared
/// r.o e.o`, where `e.o` defines `f` and `.f` itself, then merges the
/// hidden visibility into `.f`, and GNU's ppc64 backend hides `f` with it:
/// neither appears in `.dynsym` (with GNU's own `-r` output, or the original
/// object, both are exported).
///
/// Repro: `printf '.section .opd,"aw"\n.p2align 3\n.weak f\n.type
/// f,@function\nf: .quad .Lf, .TOC.@tocbase, 0\n.text\n.Lf: blr\n' |
/// llvm-mc -triple powerpc64 -filetype=obj -o w.o; ld -r w.o -o r.o` →
/// bald (`ld` and `ld.lld`): `.symtab` has `FUNC WEAK HIDDEN .text .f`;
/// GNU ld 2.44: no `.f`.
///
/// Offender: `bald-input-ppc64-opd` `dot_entries`, which runs for
/// relocatable links too.
#[test]
fn ppc64_elfv1_partial_link_adds_no_synthetic_dot_symbols() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble(
        "powerpc64",
        "w",
        ".section .opd,\"aw\"\n.p2align 3\n.weak f\n.type f,@function\nf: .quad .Lf, .TOC.@tocbase, 0\n\
         .text\n.Lf: blr\n",
    );
    for linker in ["ld", "ld.lld"] {
        case.link(linker, &["-r", "w.o", "-o", "r.o"]);
        let names: Vec<String> = case.symbols("r.o").into_iter().map(|(_, name)| name).collect();
        assert!(!names.iter().any(|name| name == ".f"), "{linker}: {names:?}");
        assert!(names.iter().any(|name| name == "f"), "{linker}: {names:?}");
    }
}

/// Severity: accepts-invalid (low).
///
/// Reference: LLD 23 (`LinkerDriver::inferMachineType`) cannot pick a
/// target when the only inputs are `-b binary` blobs and no `-m` is given,
/// and fails "target emulation unknown: -m or at least one .o file
/// required", for `-r` and final links alike. (GNU ld uses its default
/// emulation and links, which bald's GNU personality matches.)
///
/// Repro: `head -c 5 /dev/urandom > blob.bin; ld.lld -r -b binary blob.bin
/// -o r.o` → LLD 23 exit 1; bald as `ld.lld` writes an x86-64 `r.o` and
/// exits 0 (also without `-r`, and with `-shared`).
///
/// Offender: the ld.lld machine inference falls back to the host machine
/// for the object `bald-input-binary-object` `binary_object` synthesizes.
#[test]
fn lld_binary_only_partial_link_without_emulation_is_refused() {
    let case = Case::new();
    std::fs::write(case.dir.join("blob.bin"), b"\x01\x02\x03\x04\x05").unwrap();
    for args in [&["-r", "-b", "binary", "blob.bin", "-o", "r.o"][..], &["-b", "binary", "blob.bin", "-o", "x"]] {
        let out = Command::new(case.dir.join("ld.lld"))
            .arg("--no-fork")
            .args(args)
            .current_dir(&case.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "ld.lld {args:?}: {stderr}");
        assert!(stderr.contains("target emulation unknown"), "ld.lld {args:?}: {stderr}");
    }
    // With an emulation the same partial link is fine.
    case.link("ld.lld", &["-m", "elf_x86_64", "-r", "-b", "binary", "blob.bin", "-o", "r.o"]);
}

fn uleb(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn sleb(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Rewrite every `SHT_RELA` table of the ELF64 little-endian object at
/// `path` as an `SHT_CREL` table (LLVM's encoding, shift 0, explicit addends)
/// in place.
fn rela_to_crel(path: &std::path::Path) {
    const SHT_RELA: u32 = 4;
    const SHT_CREL: u32 = 0x4000_0014;
    let mut data = std::fs::read(path).unwrap();
    let u16_at = |d: &[u8], at: usize| u16::from_le_bytes(d[at..at + 2].try_into().unwrap());
    let u32_at = |d: &[u8], at: usize| u32::from_le_bytes(d[at..at + 4].try_into().unwrap());
    let u64_at = |d: &[u8], at: usize| u64::from_le_bytes(d[at..at + 8].try_into().unwrap());
    let shoff = u64_at(&data, 0x28) as usize;
    let shnum = usize::from(u16_at(&data, 0x3c));
    for index in 0..shnum {
        let header = shoff + index * 64;
        if u32_at(&data, header + 4) != SHT_RELA {
            continue;
        }
        let (offset, size) = (u64_at(&data, header + 24) as usize, u64_at(&data, header + 32) as usize);
        let count = size / 24;
        let mut encoded = Vec::new();
        uleb((count as u64) << 3 | 4, &mut encoded);
        let (mut at, mut symbol, mut kind, mut addend) = (0u64, 0u64, 0u64, 0i64);
        for entry in 0..count {
            let base = offset + entry * 24;
            let r_offset = u64_at(&data, base);
            let info = u64_at(&data, base + 8);
            let r_addend = u64_at(&data, base + 16) as i64;
            let (sym, ty) = (info >> 32, info & 0xffff_ffff);
            let delta = r_offset - at;
            at = r_offset;
            let flags = u8::from(sym != symbol) | (u8::from(ty != kind) << 1) | (u8::from(r_addend != addend) << 2);
            let first = ((delta << 3) as u8) | flags;
            if delta < 0x10 {
                encoded.push(first);
            } else {
                encoded.push(first | 0x80);
                uleb(delta >> 4, &mut encoded);
            }
            if flags & 1 != 0 {
                sleb(sym as i64 - symbol as i64, &mut encoded);
                symbol = sym;
            }
            if flags & 2 != 0 {
                sleb(ty as i64 - kind as i64, &mut encoded);
                kind = ty;
            }
            if flags & 4 != 0 {
                sleb(r_addend.wrapping_sub(addend), &mut encoded);
                addend = r_addend;
            }
        }
        assert!(encoded.len() <= size);
        data[offset..offset + encoded.len()].copy_from_slice(&encoded);
        data[header + 4..header + 8].copy_from_slice(&SHT_CREL.to_le_bytes());
        data[header + 32..header + 40].copy_from_slice(&(encoded.len() as u64).to_le_bytes());
        data[header + 48..header + 56].copy_from_slice(&1u64.to_le_bytes());
        data[header + 56..header + 64].copy_from_slice(&1u64.to_le_bytes());
    }
    std::fs::write(path, data).unwrap();
}

/// Severity: wrong-output (low; the partial object loses the compact
/// relocation encoding its inputs used).
///
/// Reference: LLD 23 copies the relocations of a `-r` link in the
/// encoding of the input relocation section: CREL inputs (`.crel.text`,
/// `SHT_CREL`) give `.crel.*` output tables (an output section whose
/// relocations all come from RELA inputs keeps `.rela.*`). bald as ld.lld
/// decodes the CREL tables and writes every output table as `SHT_RELA`.
///
/// Repro: assemble `.text\n.globl _start\n_start: call f\n call g\n.data\n
/// .quad _start` with llvm-mc, rewrite its `.rela.*` sections as `SHT_CREL`
/// (LLVM's encoding), then `ld.lld -r c.o -o r.o` → LLD 23: `.crel.text`
/// and `.crel.data` (type 0x40000014), no `SHT_RELA`; bald: `.rela.text` and
/// `.rela.data`.
///
/// Offender: `bald-output-rel` writes every planned relocation table as
/// RELA (or REL) regardless of the input relocation encoding.
#[test]
fn lld_partial_link_keeps_crel_relocation_tables() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble("x86_64", "c", ".text\n.globl _start\n_start: call f\n call g\n.data\n.quad _start\n");
    rela_to_crel(&case.dir.join("c.o"));
    case.link("ld.lld", &["-r", "c.o", "-o", "r.o"]);
    let out = Command::new("readelf").args(["-SW", "r.o"]).current_dir(&case.dir).output().unwrap();
    let headers = String::from_utf8(out.stdout).unwrap();
    assert!(!headers.contains(" RELA "), "{headers}");
    assert!(headers.contains(".crel.text"), "{headers}");
}

/// Severity: wrong-output (low; padding bytes inside code).
///
/// Reference: GNU ld 2.42 and LLD 23 fill the gap a script `. = ALIGN(N)`
/// (or `. += N`) opens after the last input of an executable output section
/// with the target's code fill in `-r` output as in final links: x86-64
/// GNU writes multi-byte NOPs (`66 2e 0f 1f 84 00 00 00 00 00 0f 1f 40
/// 00`), LLD writes `0xcc` traps. bald fills such gaps in final links, and
/// in `-r` only between inputs: a gap at the end of the section, or before
/// script data (`BYTE(0xaa)`), stays zero.
///
/// Repro: `printf '.text\nnop\nret\n' | as -o c.o; echo 'SECTIONS { .text :
/// { *(.text) . = ALIGN(16); } }' > v.ld; ld -r -T v.ld c.o -o x.o` → GNU
/// ld 2.42 `.text` = `90c3662e 0f1f8400 00000000 0f1f4000`; bald as `ld`
/// `90c30000 00000000 00000000 00000000` (ld.lld 23: `90c3cccc ...`; bald as
/// `ld.lld`: zeros). With `*(.t2)` after the `ALIGN`, both match.
///
/// Offender: `bald-elf-code-fill` `fill_gaps_for` (called from
/// `bald-output-rel-copy`) fills only "before and between" the copied
/// executable inputs, never from the last input to the section end.
#[test]
fn partial_link_fills_trailing_script_gaps_in_code_sections() {
    if !have("llvm-mc") || !have("llvm-objcopy") {
        eprintln!("skip: llvm-mc or llvm-objcopy unavailable");
        return;
    }
    let case = Case::new();
    case.assemble("x86_64", "c", ".text\nnop\nret\n");
    std::fs::write(case.dir.join("v.ld"), "SECTIONS { .text : { *(.text) . = ALIGN(16); } }\n").unwrap();
    let gnu: &[u8] = &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, 0x0f, 0x1f, 0x40, 0];
    for (linker, fill) in [("ld", gnu.to_vec()), ("ld.lld", vec![0xcc; 14])] {
        case.link(linker, &["-r", "-T", "v.ld", "c.o", "-o", "x.o"]);
        let out = Command::new("llvm-objcopy")
            .args(["-O", "binary", "--only-section=.text", "x.o", "text.bin"])
            .current_dir(&case.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = std::fs::read(case.dir.join("text.bin")).unwrap();
        assert_eq!(text.len(), 16, "{linker}");
        assert_eq!(&text[..2], &[0x90, 0xc3], "{linker}");
        assert_eq!(&text[2..], &fill[..], "{linker}: {text:02x?}");
    }
}

/// Severity: wrong-output (low; misaligned `Elf64_Chdr`).
///
/// Reference: GNU ld 2.42 gives a section it compresses with
/// `--compress-debug-sections` the compression header's alignment
/// (`sh_addralign` 8 for ELF64, 4 for ELF32) and an aligned file offset, in
/// `-r` output exactly as in final links. A34-LAYOUT-04 repaired the final
/// link (`bald-output-build`); the relocatable path still writes
/// `sh_addralign` 1 and packs the compressed sections at odd offsets.
///
/// Repro: `printf '.text\nret\n.section .debug_info,"",@progbits\n.fill
/// 256,1,7\n.section .debug_line,"",@progbits\n.fill 300,1,3\n' | llvm-mc
/// -filetype=obj -o d.o; ld -r --compress-debug-sections=zlib d.o -o x.o` →
/// GNU ld 2.42: `.debug_info` at 0xb0, `.debug_line` at 0xd8, both align 8;
/// bald as `ld`: 0x41 and 0x6f, align 1. (ld.lld 23 writes align 1, which
/// bald's ld.lld personality matches.)
///
/// Offender: `bald-output-rel-compress` `compress_impl` (lays each
/// compressed section out with the input `sh_addralign` and never rewrites
/// it; it is not told the personality).
#[test]
fn gnu_partial_link_aligns_compressed_debug_sections() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble(
        "x86_64",
        "d",
        ".text\nret\n.section .debug_info,\"\",@progbits\n.fill 256,1,7\n\
         .section .debug_line,\"\",@progbits\n.fill 300,1,3\n",
    );
    case.link("ld", &["-r", "--compress-debug-sections=zlib", "d.o", "-o", "x.o"]);
    let headers = case.readelf("-SW", "x.o");
    for name in [".debug_info", ".debug_line"] {
        let row = headers.lines().find(|line| line.contains(name)).unwrap_or_else(|| panic!("{headers}"));
        let fields: Vec<&str> = row.split_whitespace().skip_while(|field| *field != name).collect();
        assert!(fields.contains(&"C"), "{name} not compressed: {row}");
        let offset = u64::from_str_radix(fields[3], 16).unwrap();
        let align: u64 = fields.last().unwrap().parse().unwrap();
        assert_eq!((align, offset % 8), (8, 0), "{name}: {row}");
    }
}

/// Severity: wrong-output (low; section layout of the partial object).
///
/// Reference: GNU ld 2.42's built-in `-r` script (`ld --verbose -r`, the
/// same on every ELF emulation) has two statements that rename inputs:
/// `.text 0 : { *(.text .stub) ... }` and `.gnu_extab 0 : ONLY_IF_RO {
/// *(.gnu_extab*) }`, so `.stub` joins `.text` and `.gnu_extab.foo` joins
/// `.gnu_extab` in the partial object (other suffixed names such as
/// `.debug_line.foo` stay separate under `-r`). bald applies these names in
/// final links (`gnu_extra_output_name`) but not in relocatable links,
/// which keep `.stub` and `.gnu_extab.foo` as their own sections.
///
/// Repro: `printf '.text\nret\n.section .stub,"ax"\nnop\n.section
/// .gnu_extab,"a"\n.byte 1\n.section .gnu_extab.foo,"a"\n.byte 2\n' | as -o
/// a.o; ld -r a.o -o r.o` → GNU ld 2.42: `.text` (2 bytes), `.gnu_extab` (2
/// bytes); bald as `ld`: `.text`, `.stub`, `.gnu_extab`, `.gnu_extab.foo`.
///
/// Offender: `bald-layout-bin-core/src/serial.rs` keeps the input name as
/// the output name under `-r` (`named_by_relocatable_script` even lists
/// `.stub` as named) and never applies `bald-layout-default-names`
/// `gnu_extra_output_name`'s `.stub`/`.gnu_extab*` rules there.
#[test]
fn gnu_partial_link_renames_stub_and_gnu_extab_inputs() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble(
        "x86_64",
        "a",
        ".text\nret\n.section .stub,\"ax\",@progbits\nnop\n.section .gnu_extab,\"a\",@progbits\n.byte 1\n\
         .section .gnu_extab.foo,\"a\",@progbits\n.byte 2\n",
    );
    case.link("ld", &["-r", "a.o", "-o", "r.o"]);
    let headers = case.readelf("-SW", "r.o");
    assert!(!headers.contains(".stub") && !headers.contains(".gnu_extab.foo"), "{headers}");
    assert_eq!(case.section_size("r.o", ".text"), 2, "{headers}");
    assert_eq!(case.section_size("r.o", ".gnu_extab"), 2, "{headers}");
}

#[test]
fn lld_partial_merge_preserves_named_and_section_references() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let case = Case::new();
    case.assemble("x86_64", "m1", ".section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"dup\"\n");
    case.assemble(
        "x86_64",
        "m2",
        concat!(
            ".section .rodata.str1.1,\"aMS\",@progbits,1\n.Lanonymous: .asciz \"dup\"\n",
            ".globl named_string\nnamed_string: .asciz \"up\"\n",
            ".data\npointer1: .quad .rodata.str1.1 + 4\npointer2: .quad named_string\n",
            ".text\n.globl _start\n_start: mov pointer1(%rip), %rax\ncmpb $117, (%rax)\njne 1f\n",
            "mov pointer2(%rip), %rax\ncmpb $117, (%rax)\njne 1f\n",
            "lea named_string(%rip), %rax\ncmpb $117, (%rax)\njne 1f\n",
            "lea .Lanonymous(%rip), %rax\ncmpb $100, (%rax)\njne 1f\nmov $42, %edi\njmp 2f\n",
            "1: mov $1, %edi\n2: mov $60, %eax\nsyscall\n",
        ),
    );
    for optimization in ["-O0", "-O2"] {
        case.link("ld.lld", &["-r", optimization, "m1.o", "m2.o", "-o", "r.o"]);
        assert_eq!(case.section_size("r.o", ".rodata.str1.1"), 7);
        case.link("ld.lld", &["r.o", "-o", "final"]);
        let status = Command::new(case.dir.join("final")).status().unwrap();
        assert_eq!(status.code(), Some(42));
    }
}
