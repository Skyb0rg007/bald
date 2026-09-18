use std::path::{Path, PathBuf};

use std::process::Command;

pub fn llvm_tool(name: &str) -> Command {
    if cfg!(target_os = "macos") {
        let mut command = Command::new("xcrun");
        command.arg(name);
        command
    } else {
        Command::new(name)
    }
}

pub fn have_arm64_clang() -> bool {
    // The `-` is the input (empty stdin); it must appear exactly ONCE. An
    // earlier version passed it twice, so clang saw two inputs and failed
    // with "cannot specify -o when generating multiple output files" — on
    // every host, toolchain or not. That made this predicate constant-false
    // and every Mach-O test below an unconditional skip-pass, which read in
    // the test census as a missing cross toolchain.
    let clang = Command::new("clang")
        .args([
            "-target",
            "arm64-apple-macos11",
            "-x",
            "c",
            "-c",
            "-",
            "-o",
            "/dev/null",
        ])
        .stdin(std::process::Stdio::null())
        .output();
    // `.output()` is Ok as long as the process SPAWNED — for a tool that is
    // present but failing, that is still a lie. Demand a successful exit.
    matches!(clang, Ok(o) if o.status.success())
}

pub fn have_tools() -> bool {
    have_arm64_clang()
        && ["llvm-objdump", "llvm-nm", "llvm-dwarfdump"]
            .iter()
            .all(|tool| {
                llvm_tool(tool)
                    .arg("--version")
                    .output()
                    .is_ok_and(|output| output.status.success())
            })
}

pub fn file_headers(path: &Path) -> String {
    if let Ok(output) = llvm_tool("llvm-readobj")
        .args(["--file-headers"])
        .arg(path)
        .output()
        && output.status.success()
    {
        return String::from_utf8_lossy(&output.stdout).into_owned();
    }
    let output = llvm_tool("llvm-objdump")
        .args(["--macho", "--private-header"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cannot read Mach-O header:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub struct Md {
    pub dir: tempfile::TempDir,
}

impl Default for Md {
    fn default() -> Self {
        Self::new()
    }
}

impl Md {
    pub fn new() -> Self {
        Md {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    pub fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    /// Compile C to an arm64 Mach-O object.
    pub fn cc(&self, name: &str, src: &str) -> PathBuf {
        self.cc_for("arm64-apple-macos11", name, src)
    }
    /// Compile C to a Mach-O object for a specific target triple.
    ///
    /// `name` MUST carry a source extension clang recognizes. Given a name
    /// with none, clang classifies the file as a *linker* input, warns
    /// ("'linker' input unused"), writes no object — and exits 0, so an
    /// exit-status assertion alone passes while producing nothing. bald then
    /// receives a path that does not exist, and since format dispatch reads
    /// the first input's magic, an unopenable file silently routes a Mach-O
    /// link to the ELF backend. The extension check and the exists check
    /// below both exist to make that failure loud at its source.
    pub fn cc_for(&self, target: &str, name: &str, src: &str) -> PathBuf {
        assert!(
            Path::new(name)
                .extension()
                .is_some_and(|e| e == "c" || e == "cpp" || e == "S"),
            "cc_for({name:?}): source name needs a .c/.cpp/.S extension or clang \
             treats it as a linker input and emits nothing",
        );
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args(["-target", target, "-O0", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            o.exists(),
            "clang exited 0 but wrote no {}: {}",
            o.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        o
    }
    pub fn link(&self, objs: &[&Path], extra: &[&str]) -> (PathBuf, std::process::Output) {
        let exe = self.path("out.exe");
        let out = Command::new(crate::bald_executable())
            .arg("-o")
            .arg(&exe)
            .args(extra)
            .args(objs)
            .output()
            .unwrap();
        (exe, out)
    }
    /// Link a named output (e.g. a .dylib) with extra flags.
    pub fn link_to(
        &self,
        out_name: &str,
        objs: &[&Path],
        extra: &[&str],
    ) -> (PathBuf, std::process::Output) {
        let out_path = self.path(out_name);
        let out = Command::new(crate::bald_executable())
            .arg("-o")
            .arg(&out_path)
            .args(extra)
            .args(objs)
            .output()
            .unwrap();
        (out_path, out)
    }
}

/// Can this host actually RUN what we link?
///
/// Everything above establishes correctness structurally, because that is
/// all a Linux host can do. A macOS host can do better: load the image
/// through dyld and look at what it returns. These tests skip visibly
/// elsewhere rather than pretending the oracle exists.
pub fn can_execute_macho() -> bool {
    cfg!(all(target_os = "macos", target_arch = "aarch64")) && have_arm64_clang()
}

/// The SDK holding libSystem.tbd — anything that calls into libc needs it.
pub fn sdk_path() -> Option<String> {
    let o = Command::new("xcrun")
        .args(["--show-sdk-path"])
        .output()
        .ok()?;
    let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
    (o.status.success() && !p.is_empty()).then_some(p)
}

/// End of the highest-addressed segment: where a well-formed image stops.
/// Anything past this is bytes no load command accounts for.
pub fn last_segment_end(data: &[u8]) -> u64 {
    let le32 = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let le64 = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
    let ncmds = le32(16);
    let mut off = 32usize;
    let mut end = 0u64;
    for _ in 0..ncmds {
        let (cmd, cmdsize) = (le32(off), le32(off + 4) as usize);
        if cmd == 0x19 {
            // LC_SEGMENT_64: fileoff at +40, filesize at +48
            end = end.max(le64(off + 40) + le64(off + 48));
        }
        off += cmdsize;
    }
    end
}

/// Fixups as text, whichever encoding the image uses.
///
/// `llvm-objdump --macho --bind` / `--rebase` only understand the classic
/// LC_DYLD_INFO opcode streams. With chained fixups — bald's default, as in
/// ld64 — that information lives in the data and those dumps come back empty.
/// `dyld_info` reads both, so the assertions below stay true whichever encoder
/// produced the image. That is the point: they are about what the image MEANS,
/// not how it was spelled.
pub fn fixups_text(exe: &Path) -> String {
    if let Ok(o) = Command::new("dyld_info")
        .args(["-fixups"])
        .arg(exe)
        .output()
        && o.status.success()
    {
        return String::from_utf8_lossy(&o.stdout).to_string();
    }
    // No dyld_info (i.e. not a macOS host): fall back to llvm-objdump. The
    // classic --bind/--rebase dumps read the LC_DYLD_INFO opcode streams and
    // print NOTHING for a chained-fixups image — and chained fixups have been
    // the default since a1ea974, so on Linux these dumps went silently empty
    // and every fixup assertion failed for want of a decoder, not a fixup.
    // --chained-fixups is the decoder for the current default; keep the
    // classic pair for -no_fixup_chains images.
    let mut t = String::new();
    for flag in ["--chained-fixups", "--dyld-info", "--bind", "--rebase"] {
        let o = llvm_tool("llvm-objdump")
            .args(["--macho", flag])
            .arg(exe)
            .output()
            .unwrap();
        t.push_str(&String::from_utf8_lossy(&o.stdout));
    }
    t
}

/// Exported symbols as text, whichever encoding the image uses.
pub fn exports_text(exe: &Path) -> String {
    if let Ok(o) = Command::new("dyld_info")
        .args(["-exports"])
        .arg(exe)
        .output()
        && o.status.success()
    {
        return String::from_utf8_lossy(&o.stdout).to_string();
    }
    let o = llvm_tool("llvm-objdump")
        .args(["--macho", "--exports-trie"])
        .arg(exe)
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).to_string()
}

pub fn have_ld64() -> bool {
    Command::new("ld64.lld-18")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
        || Command::new("ld64.lld")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
}

pub fn ld64() -> &'static str {
    if Command::new("ld64.lld-18")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        "ld64.lld-18"
    } else {
        "ld64.lld"
    }
}

/// Disassembly with RAW operands.
///
/// `--no-symbolic-operands` matters: objdump prints a symbol NAME wherever the
/// image has one, so once local symbols are emitted a resolved branch reads
/// `bl _sq` instead of `bl 0x1000003a0`. These tests ask whether the
/// relocation was applied, which is a question about the address; letting the
/// answer depend on the symbol table made them fail the moment the symbol
/// table got better. (scripts/difftest-macho.py passes the same flag, for the
/// same reason.)
pub fn objdump_d(exe: &Path) -> String {
    let out = llvm_tool("llvm-objdump")
        .args(["--macho", "-d", "--no-symbolic-operands"])
        .arg(exe)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub fn nm(exe: &Path) -> String {
    let out = llvm_tool("llvm-nm").arg(exe).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Address of a symbol from `llvm-nm` output.
pub fn sym_addr(exe: &Path, name: &str) -> u64 {
    for line in nm(exe).lines() {
        let mut it = line.split_whitespace();
        let addr = it.next().unwrap_or("");
        let _ty = it.next();
        if it.next() == Some(name) {
            return u64::from_str_radix(addr, 16).unwrap();
        }
    }
    panic!("symbol {name} not found in\n{}", nm(exe));
}

/// Read a little-endian value from `d` at `off`.
pub fn le32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}

pub fn be32(d: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(d[off..off + 4].try_into().unwrap())
}

/// Build a `.a` from named (source, body) pairs using the host `ar`, which on
/// macOS writes the BSD format: a `__.SYMDEF` armap and `#1/<len>` long names
/// whose bytes live at the front of the member body and count toward its size.
pub fn make_archive(t: &Md, archive: &str, members: &[(&str, &str)]) -> PathBuf {
    let objs: Vec<PathBuf> = members.iter().map(|(n, src)| t.cc(n, src)).collect();
    let path = t.path(archive);
    let out = Command::new("ar")
        .arg("rcs")
        .arg(&path)
        .args(&objs)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    path
}

/// Read `len` bytes at a virtual address, following the section table.
pub fn read_at_vmaddr(d: &[u8], addr: u64, len: usize) -> Option<Vec<u8>> {
    let ncmds = le32(d, 16) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let (cmd, sz) = (le32(d, off), le32(d, off + 4) as usize);
        if cmd == 0x19 {
            let nsects = le32(d, off + 64) as usize;
            let mut p = off + 72;
            for _ in 0..nsects {
                let a = u64::from_le_bytes(d[p + 32..p + 40].try_into().unwrap());
                let z = u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap());
                let fo = le32(d, p + 48) as usize;
                // fileoff 0 marks a zerofill section, which has no bytes.
                if fo != 0 && a <= addr && addr + len as u64 <= a + z {
                    let s = fo + (addr - a) as usize;
                    return Some(d[s..s + len].to_vec());
                }
                p += 80;
            }
        }
        off += sz;
    }
    None
}

#[derive(Debug)]
pub struct MachoSection {
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: u32,
}

/// Parse an MH_OBJECT and return its file type and sections.
pub fn macho_sections(data: &[u8]) -> (u32, Vec<MachoSection>) {
    let name16 = |b: &[u8]| {
        let end = b.iter().position(|&c| c == 0).unwrap_or(16);
        String::from_utf8_lossy(&b[..end]).into_owned()
    };
    let le64 = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
    let filetype = le32(data, 12);
    let ncmds = le32(data, 16);
    let mut secs = Vec::new();
    let mut off = 32usize;
    for _ in 0..ncmds {
        let (cmd, cmdsize) = (le32(data, off), le32(data, off + 4) as usize);
        if cmd == 0x19 {
            let nsects = le32(data, off + 64) as usize;
            for i in 0..nsects {
                let s = off + 72 + i * 80;
                secs.push(MachoSection {
                    segment: name16(&data[s + 16..s + 32]),
                    name: name16(&data[s..s + 16]),
                    address: le64(s + 32),
                    size: le64(s + 40),
                    file_offset: le32(data, s + 48),
                });
            }
        }
        off += cmdsize;
    }
    (filetype, secs)
}
