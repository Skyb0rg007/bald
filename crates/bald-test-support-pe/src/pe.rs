use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Run a PE image directly on Windows, or through Wine on other hosts.
pub fn pe_command(image: &Path) -> Option<Command> {
    #[cfg(windows)]
    {
        Some(Command::new(image))
    }
    #[cfg(not(windows))]
    {
        if Command::new("wine").arg("--version").output().is_err() {
            return None;
        }
        let mut command = Command::new("wine");
        command.arg(image).env("WINEDEBUG", "-all");
        Some(command)
    }
}

/// Captured process execution with a portable deadline. The polling is test
/// harness only; production linker timing is unaffected.
pub fn output_with_timeout(command: &mut Command, timeout: Duration) -> (Output, bool) {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return (child.wait_with_output().unwrap(), false);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            return (child.wait_with_output().unwrap(), true);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// clang can emit COFF for the MSVC target, and the LLVM binutils understand
/// PE — both are required.
pub fn tools() -> bool {
    // `-` (stdin) is the ONLY input. Passing `/dev/null` as well made clang
    // see two inputs and refuse `-o` ("cannot specify -o when generating
    // multiple output files"), so this probe returned false on every host and
    // every PE test below skip-passed unconditionally — the same defect the
    // Mach-O probe carried. stdin is closed explicitly so the compiler reads
    // EOF instead of inheriting (and potentially blocking on) the terminal.
    // Each test calls this probe, and the test harness runs them in parallel.
    // A shared path in /tmp lets one clang invocation unlink or truncate the
    // output while another is still writing it, making the probe randomly
    // fail and skip otherwise runnable tests.
    let Ok(probe_dir) = tempfile::tempdir() else {
        return false;
    };
    let clang_coff = Command::new("clang")
        .args([
            "--target=x86_64-pc-windows-msvc",
            "-c",
            "-x",
            "c",
            "-",
            "-o",
        ])
        .arg(probe_dir.path().join("probe.obj"))
        .stdin(std::process::Stdio::null())
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    clang_coff
        && Command::new("llvm-readobj")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
}

pub struct P {
    pub dir: tempfile::TempDir,
}
impl Default for P {
    fn default() -> Self {
        Self::new()
    }
}
impl P {
    pub fn new() -> Self {
        P {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    pub fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    pub fn cc(&self, name: &str, src: &str) -> PathBuf {
        self.cc_target("x86_64-pc-windows-msvc", name, src)
    }
    pub fn cc_arm64(&self, name: &str, src: &str) -> PathBuf {
        self.cc_target("aarch64-pc-windows-msvc", name, src)
    }
    pub fn cc_target(&self, target: &str, name: &str, src: &str) -> PathBuf {
        self.cc_flags(target, name, src, &[])
    }
    /// `cc_target` with extra clang flags (e.g. -fcommon, which is what makes
    /// a tentative definition a COFF common symbol rather than a .bss one).
    pub fn cc_flags(&self, target: &str, name: &str, src: &str, extra: &[&str]) -> PathBuf {
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("obj");
        let out = Command::new("clang")
            .args([&format!("--target={target}"), "-O1", "-c"])
            .args(extra)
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
        o
    }
    pub fn link_bald(&self, out: &str, entry: &str, objs: &[&Path]) -> PathBuf {
        let exe = self.path(out);
        let o = Command::new(crate::bald_executable())
            .args(["--no-fork", "-e", entry, "-o"])
            .arg(&exe)
            .args(objs)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        exe
    }
    /// Synthesize an import library from a .def with llvm-dlltool.
    pub fn import_lib(&self, dll: &str, exports: &[&str]) -> Option<PathBuf> {
        if Command::new("llvm-dlltool")
            .arg("--version")
            .output()
            .is_err()
        {
            return None;
        }
        let def = self.path(&format!("{dll}.def"));
        std::fs::write(
            &def,
            format!("LIBRARY {dll}.dll\nEXPORTS\n{}\n", exports.join("\n")),
        )
        .unwrap();
        let lib = self.path(&format!("{dll}.lib"));
        let o = Command::new("llvm-dlltool")
            .args(["-m", "i386:x86-64", "-d"])
            .arg(&def)
            .arg("-l")
            .arg(&lib)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "llvm-dlltool: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        Some(lib)
    }
}

/// One field of `llvm-readobj --file-headers`, e.g. "AddressOfEntryPoint".
pub fn header_field(exe: &Path, key: &str) -> String {
    let out = Command::new("llvm-readobj")
        .arg("--file-headers")
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find(|l| l.trim_start().starts_with(&format!("{key}:")))
        .map(|l| l.split(':').nth(1).unwrap().trim().to_string())
        .unwrap_or_default()
}

pub fn pdb_stream(bytes: &[u8], wanted: usize) -> Vec<u8> {
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let block = u32_at(32);
    let directory_size = u32_at(44);
    let block_map = u32_at(52);
    let mut directory = Vec::with_capacity(directory_size);
    for i in 0..directory_size.div_ceil(block) {
        let map_at = block_map * block + i * 4;
        let directory_block = u32_at(map_at);
        let take = (directory_size - directory.len()).min(block);
        directory
            .extend_from_slice(&bytes[directory_block * block..directory_block * block + take]);
    }
    let dir32 = |at: usize| u32::from_le_bytes(directory[at..at + 4].try_into().unwrap()) as usize;
    let streams = dir32(0);
    assert!(wanted < streams);
    let sizes: Vec<usize> = (0..streams).map(|i| dir32(4 + i * 4)).collect();
    let mut cursor = 4 + streams * 4;
    let mut result = Vec::new();
    for (stream, &size) in sizes.iter().enumerate() {
        let blocks = size.div_ceil(block);
        if stream == wanted {
            result.reserve(size);
            for i in 0..blocks {
                let source = dir32(cursor + i * 4) * block;
                let take = (size - result.len()).min(block);
                result.extend_from_slice(&bytes[source..source + take]);
            }
            return result;
        }
        cursor += blocks * 4;
    }
    unreachable!()
}

/// The little-endian value at a virtual address, mapped through the section
/// that contains it (llvm-readobj --sections gives RVA/offset/size).
pub fn read_at_rva(exe: &Path, rva: u64, n: usize) -> Vec<u8> {
    let out = Command::new("llvm-readobj")
        .args(["--sections"])
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // Parse whole `Section { … }` BLOCKS.
    //
    // Scanning line-by-line and testing the accumulated (va, off, size) after
    // every line is order-dependent, and the order does not cooperate:
    // llvm-readobj prints VirtualSize, then VirtualAddress, then (several
    // fields later) PointerToRawData. So while reading section N the tuple
    // briefly holds N's VirtualSize and VirtualAddress with N-1's
    // PointerToRawData — and that mixed state can satisfy the range test,
    // returning bytes from the wrong section. Reading `.data` came back with
    // `.text`'s file offset, so a correctly linked function pointer looked
    // missing.
    for block in text.split("Section {").skip(1) {
        let field = |key: &str| -> Option<u64> {
            block.lines().map(str::trim).find_map(|l| {
                l.strip_prefix(key)
                    .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
            })
        };
        let (Some(va), Some(off), Some(size)) = (
            field("VirtualAddress:"),
            field("PointerToRawData:"),
            field("VirtualSize:"),
        ) else {
            continue;
        };
        if rva >= va && rva + n as u64 <= va + size {
            let file = std::fs::read(exe).unwrap();
            let fo = (off + (rva - va)) as usize;
            return file[fo..fo + n].to_vec();
        }
    }
    panic!("rva {rva:#x} not found in any section of {}", exe.display());
}

/// RVA and raw initialized bytes of one generated PE section.
pub fn pe_section(exe: &Path, wanted: &[u8]) -> (u64, Vec<u8>) {
    let file = std::fs::read(exe).unwrap();
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let coff = pe + 4;
    let sections = u16::from_le_bytes(file[coff + 2..coff + 4].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(file[coff + 16..coff + 18].try_into().unwrap()) as usize;
    let headers = coff + 20 + optional;
    for index in 0..sections {
        let header = headers + index * 40;
        let name = &file[header..header + 8];
        let name = &name[..name.iter().position(|&byte| byte == 0).unwrap_or(8)];
        if name != wanted {
            continue;
        }
        let virtual_size =
            u32::from_le_bytes(file[header + 8..header + 12].try_into().unwrap()) as usize;
        let rva = u32::from_le_bytes(file[header + 12..header + 16].try_into().unwrap()) as u64;
        let raw_size =
            u32::from_le_bytes(file[header + 16..header + 20].try_into().unwrap()) as usize;
        let raw = u32::from_le_bytes(file[header + 20..header + 24].try_into().unwrap()) as usize;
        let size = virtual_size.min(raw_size);
        return (rva, file[raw..raw + size].to_vec());
    }
    panic!(
        "section {} not found in {}",
        String::from_utf8_lossy(wanted),
        exe.display()
    );
}

pub fn pe_section_bytes(exe: &Path, wanted: &[u8]) -> Vec<u8> {
    pe_section(exe, wanted).1
}

pub fn pe_has_section(exe: &Path, wanted: &[u8]) -> bool {
    let file = std::fs::read(exe).unwrap();
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let coff = pe + 4;
    let sections = u16::from_le_bytes(file[coff + 2..coff + 4].try_into().unwrap()) as usize;
    let optional = u16::from_le_bytes(file[coff + 16..coff + 18].try_into().unwrap()) as usize;
    let headers = coff + 20 + optional;
    (0..sections).any(|index| {
        let name = &file[headers + index * 40..headers + index * 40 + 8];
        let name = &name[..name.iter().position(|&byte| byte == 0).unwrap_or(8)];
        name == wanted
    })
}

pub fn pe_data_directory(exe: &Path, index: usize) -> (u32, u32) {
    let file = std::fs::read(exe).unwrap();
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let optional = pe + 4 + 20;
    assert_eq!(
        u16::from_le_bytes(file[optional..optional + 2].try_into().unwrap()),
        0x20b
    );
    let count =
        u32::from_le_bytes(file[optional + 108..optional + 112].try_into().unwrap()) as usize;
    assert!(index < count);
    let at = optional + 112 + index * 8;
    (
        u32::from_le_bytes(file[at..at + 4].try_into().unwrap()),
        u32::from_le_bytes(file[at + 4..at + 8].try_into().unwrap()),
    )
}

pub fn coff_relocation_offset(object: &Path, kind: &str, symbol: &str) -> usize {
    let output = Command::new("llvm-readobj")
        .arg("--relocations")
        .arg(object)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find(|line| line.contains(kind) && line.contains(symbol))
        .unwrap_or_else(|| panic!("no {kind} relocation against {symbol}:\n{text}"));
    usize::from_str_radix(
        line.split_whitespace()
            .next()
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap()
}

pub fn arm64_veneer_target(text_rva: u64, text: &[u8], veneer: usize) -> u64 {
    let adrp = u32::from_le_bytes(text[veneer..veneer + 4].try_into().unwrap());
    let encoded = (((adrp >> 29) & 0x3) | ((adrp >> 3) & 0x1f_fffc)) as i64;
    let page_delta = (encoded << 43) >> 43;
    let page = (((text_rva + veneer as u64) as i64 >> 12) + page_delta) << 12;
    let add = u32::from_le_bytes(text[veneer + 4..veneer + 8].try_into().unwrap());
    (page as u64) + u64::from((add >> 10) & 0xfff)
}

/// Execute an import-free ARM64 PE payload under qemu by mapping every raw PE
/// section at ImageBase+RVA in a tiny ELF carrier. The instructions and data
/// are the exact bytes bald emitted; only the Windows image loader is replaced.
pub fn run_arm64_pe_payload(t: &P, exe: &Path, resolve_first_import: bool) -> Option<i32> {
    for tool in [
        "qemu-aarch64-static",
        "aarch64-linux-gnu-as",
        "aarch64-linux-gnu-ld",
        "aarch64-linux-gnu-objcopy",
    ] {
        if Command::new(tool).arg("--version").output().is_err() {
            return None;
        }
    }
    let image = std::fs::read(exe).unwrap();
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let coff = pe + 4;
    let nsec = u16::from_le_bytes(image[coff + 2..coff + 4].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(image[coff + 16..coff + 18].try_into().unwrap()) as usize;
    let opt = coff + 20;
    let entry_rva = u32::from_le_bytes(image[opt + 16..opt + 20].try_into().unwrap()) as u64;
    let image_base = u64::from_le_bytes(image[opt + 24..opt + 32].try_into().unwrap());
    let iat_rva = u32::from_le_bytes(
        image[opt + 112 + 12 * 8..opt + 116 + 12 * 8]
            .try_into()
            .unwrap(),
    ) as u64;

    let wrapper = t.path("arm64_payload_start.s");
    let loader = if resolve_first_import {
        assert_ne!(
            iat_rva, 0,
            "requested an IAT patch for an image with no IAT"
        );
        format!(
            " ldr x16, ={:#x}\n adr x17, imported_exit\n str x17, [x16]\n",
            image_base + iat_rva
        )
    } else {
        String::new()
    };
    std::fs::write(
        &wrapper,
        format!(
            ".text\n.globl _start\n_start:\n{} ldr x16, ={:#x}\n blr x16\n mov x8, #93\n svc #0\nimported_exit:\n mov x8, #93\n svc #0\n",
            loader,
            image_base + entry_rva
        ),
    )
    .unwrap();
    let wrapper_obj = t.path("arm64_payload_start.o");
    let assembled = Command::new("aarch64-linux-gnu-as")
        .arg(&wrapper)
        .arg("-o")
        .arg(&wrapper_obj)
        .output()
        .unwrap();
    assert!(
        assembled.status.success(),
        "aarch64 as: {}",
        String::from_utf8_lossy(&assembled.stderr)
    );

    let sh = opt + opt_size;
    let mut script =
        String::from("ENTRY(_start)\nSECTIONS {\n . = 0x10000; .boot : { *(.text) }\n");
    let mut payload_objects = Vec::new();
    for i in 0..nsec {
        let at = sh + i * 40;
        let rva = u32::from_le_bytes(image[at + 12..at + 16].try_into().unwrap()) as u64;
        let raw_size = u32::from_le_bytes(image[at + 16..at + 20].try_into().unwrap()) as usize;
        let raw = u32::from_le_bytes(image[at + 20..at + 24].try_into().unwrap()) as usize;
        let characteristics = u32::from_le_bytes(image[at + 36..at + 40].try_into().unwrap());
        if raw_size == 0 {
            continue;
        }
        let bin = t.path(&format!("arm64_payload_{i}.bin"));
        let obj = t.path(&format!("arm64_payload_{i}.o"));
        std::fs::write(&bin, &image[raw..raw + raw_size]).unwrap();
        let section = format!(".pe{i}");
        let flags = if characteristics & 0x2000_0000 != 0 {
            "alloc,load,readonly,code,contents"
        } else if characteristics & 0x8000_0000 != 0 {
            "alloc,load,data,contents"
        } else {
            "alloc,load,readonly,data,contents"
        };
        let converted = Command::new("aarch64-linux-gnu-objcopy")
            .args(["-I", "binary", "-O", "elf64-littleaarch64", "-B", "aarch64"])
            .arg(&bin)
            .arg(&obj)
            .arg("--rename-section")
            .arg(format!(".data={section},{flags}"))
            .output()
            .unwrap();
        assert!(
            converted.status.success(),
            "aarch64 objcopy: {}",
            String::from_utf8_lossy(&converted.stderr)
        );
        script.push_str(&format!(
            " . = {:#x}; {section} : {{ *({section}) }}\n",
            image_base + rva
        ));
        payload_objects.push(obj);
    }
    script.push_str("}\n");
    let script_path = t.path("arm64_payload.ld");
    std::fs::write(&script_path, script).unwrap();
    let carrier = t.path("arm64_payload.elf");
    let linked = Command::new("aarch64-linux-gnu-ld")
        .arg("-T")
        .arg(&script_path)
        .arg(&wrapper_obj)
        .args(&payload_objects)
        .arg("-o")
        .arg(&carrier)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "aarch64 ld: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let status = Command::new("qemu-aarch64-static")
        .arg(&carrier)
        .status()
        .unwrap();
    Some(status.code().unwrap_or(139))
}

/// Execute a self-contained Windows ARM64 payload on an Apple Silicon host.
/// The fixture must align sections to the host's 16 KiB pages and use no OS APIs.
/// Windows loader services and unwind dispatch are not emulated.
pub fn run_arm64_pe_payload_on_macos(t: &P, exe: &Path) -> Option<i32> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return None;
    }
    let bytes = std::fs::read(exe).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let pe = u32_at(0x3c);
    let opt = pe + 24;
    let base = u64::from_le_bytes(bytes[opt + 24..opt + 32].try_into().unwrap());
    let size = u32_at(opt + 56);
    let mut image = vec![0u8; size];
    let headers = u32_at(opt + 60);
    image[..headers].copy_from_slice(&bytes[..headers]);
    let mut protect = String::new();
    for i in 0..u16_at(pe + 6) {
        let at = opt + u16_at(pe + 20) + i * 40;
        let rva = u32_at(at + 12);
        assert_eq!(
            rva % 16384,
            0,
            "native PE payload needs --section-alignment=16384"
        );
        let raw = u32_at(at + 20);
        let len = u32_at(at + 16);
        image[rva..rva + len].copy_from_slice(&bytes[raw..raw + len]);
        if u32_at(at + 36) & 0x20000000 != 0 {
            assert_eq!(
                u32_at(at + 36) & 0x80000000,
                0,
                "native payload needs separate code and writable data"
            );
            let length = (u32_at(at + 8).max(len) + 16383) & !16383;
            protect.push_str(&format!(
                "assert(mprotect(p+{rva},{length},PROT_READ|PROT_EXEC)==0);\n"
            ));
        }
    }
    let payload = t.path("native-arm64-payload.bin");
    std::fs::write(&payload, image).unwrap();
    let source = t.path("native-arm64-loader.c");
    std::fs::write(
        &source,
        format!(
            r#"
#include <assert.h>
#include <stdio.h>
#include <sys/mman.h>
int main(int argc,char **argv) {{
    assert(argc==2);
    char *p=mmap((void*){base}ULL,{size},PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
    assert(p==(void*){base}ULL);
    FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(p,1,{size},f)=={size});fclose(f);
    __builtin___clear_cache(p,p+{size});
    {protect}
    return ((int(*)(void))(p+{entry}))();
}}
"#,
            entry = u32_at(opt + 16)
        ),
    )
    .unwrap();
    let loader = t.path("native-arm64-loader");
    let output = Command::new("/usr/bin/clang")
        .arg(&source)
        .arg("-o")
        .arg(&loader)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let output = Command::new(loader).arg(payload).output().unwrap();
    Some(
        output
            .status
            .code()
            .unwrap_or_else(|| panic!("native PE payload failed: {output:?}")),
    )
}
