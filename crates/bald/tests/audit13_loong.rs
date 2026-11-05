#![cfg(target_os = "linux")]
//! Round-13 audit of LoongArch (LA64 and LA32) and RISC-V 32 links: objects
//! from LLVM 23's code generator and assembler (with linker relaxation),
//! linked by bald and by LLD 23, run under qemu-user.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_lld::{Flavor, reference_lld_path};

/// The `llc` that ships with the Rust toolchain (LLVM 23), if it has the
/// LoongArch backend.
fn llc() -> Option<PathBuf> {
    let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().ok()?;
    let host = Command::new("rustc").args(["--print", "host-tuple"]).output().ok()?;
    let sysroot = String::from_utf8_lossy(&sysroot.stdout).trim().to_owned();
    let host = String::from_utf8_lossy(&host.stdout).trim().to_owned();
    let llc = Path::new(&sysroot).join("lib/rustlib").join(host).join("bin/llc");
    let version = Command::new(&llc).arg("--version").output().ok()?;
    String::from_utf8_lossy(&version.stdout).contains("loongarch32").then_some(llc)
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

/// Put an LA32 executable's loadable segments in an ELF64 container that
/// qemu-loongarch64 loads at the same addresses (LA32 code is LA64 code
/// below 2 GiB), and run it.
fn run_la32(image: &Path) -> Option<i32> {
    let data = std::fs::read(image).expect("read LA32 image");
    let u16_at = |o: usize| u16::from_le_bytes(data[o..o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let (entry, phoff, phnum) = (u32_at(24), u32_at(28) as usize, u16_at(44) as usize);
    let loads: Vec<[u32; 8]> = (0..phnum)
        .map(|i| std::array::from_fn(|k| u32_at(phoff + i * 32 + k * 4)))
        .filter(|p: &[u32; 8]| p[0] == 1)
        .collect();
    const DELTA: u64 = 0x1_0000;
    let mut out = vec![0u8; DELTA as usize];
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    put(16, &2u16.to_le_bytes());
    put(18, &258u16.to_le_bytes());
    put(20, &1u32.to_le_bytes());
    put(24, &u64::from(entry).to_le_bytes());
    put(32, &64u64.to_le_bytes());
    put(48, &0x43u32.to_le_bytes());
    put(52, &64u16.to_le_bytes());
    put(54, &56u16.to_le_bytes());
    put(56, &(loads.len() as u16).to_le_bytes());
    put(58, &64u16.to_le_bytes());
    for (i, p) in loads.iter().enumerate() {
        let at = 64 + i * 56;
        put(at, &1u32.to_le_bytes());
        put(at + 4, &p[6].to_le_bytes());
        let fields = [u64::from(p[1]) + DELTA, p[2].into(), p[2].into(), p[4].into(), p[5].into(), 0x1_0000];
        for (k, v) in fields.into_iter().enumerate() {
            put(at + 8 + k * 8, &v.to_le_bytes());
        }
    }
    out.extend_from_slice(&data);
    let wrapped = image.with_extension("la64");
    std::fs::write(&wrapped, out).expect("write wrapper");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapped, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Command::new("qemu-loongarch64-static").arg(&wrapped).status().ok()?.code()
}

/// LA32 startup code: `call` is the ordinary call pseudo-instruction.
const LA32_CALL: &str = r#"target triple = "loongarch32-unknown-elf"
module asm ".text"
module asm ".globl _start"
module asm "_start:"
module asm "  call main_fn"
module asm "  li.w $a7, 93"
module asm "  syscall 0"
module asm "main_fn:"
module asm "  li.w $a0, 42"
module asm "  ret"
"#;

/// Severity: rejection. Input: realistic-asm (LA32 startup code using the
/// `call` pseudo-instruction, assembled by LLVM 23; the same relocation is
/// what LLVM 23 emits for every call in `-mcmodel=medium` LA32 code).
///
/// On LoongArch32 LLVM 23's assembler expands `call sym` (and `call30`,
/// `tail30`) to `pcaddu12i $ra, %call30(sym)` + `jirl`, relocated by
/// `R_LARCH_CALL30` (type 127) with an `R_LARCH_RELAX` companion. LLD 23
/// resolves it (relaxing the pair to `bl`, or patching both instructions
/// with `--no-relax`) and the program runs (exit 42). bald knows no type
/// 127 — `bald-elf-loongarch` stops at `R_LARCH_TLS_GD_PCADD_LO12` (137) —
/// and refuses the object in both personalities ("an unknown LoongArch
/// relocation is not supported"), so no LA32 program whose assembly makes
/// a call links, although docs/compatibility.md lists LA32 as supported.
#[test]
fn la32_call30_from_the_call_pseudo_instruction_links() {
    let Some(llc) = llc() else {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("start.ll"), LA32_CALL).expect("write IR");
    for (attr, extra) in [("+relax", None), ("-relax", Some("--no-relax"))] {
        let obj = dir.path().join(format!("start{attr}.o"));
        let st = Command::new(&llc)
            .args(["-filetype=obj", &format!("-mattr={attr}")])
            .arg(dir.path().join("start.ll"))
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("run llc");
        assert!(st.success(), "llc failed");
        let reference = dir.path().join(format!("ref{attr}"));
        let mut cmd = Command::new(reference_lld_path(Flavor::LdLld));
        cmd.arg(&obj).arg("-o").arg(&reference).args(extra);
        assert!(cmd.status().expect("run LLD").success(), "LLD 23 links the object");
        let run = run_la32(&reference);
        if run.is_some() {
            assert_eq!(run, Some(42), "LLD's program runs");
        }
        for personality in ["ld.lld", "ld"] {
            let image = dir.path().join(format!("{personality}{attr}"));
            let out = Command::new(bald_as(dir.path(), personality))
                .env("BALD_CACHE", "0")
                .arg(&obj)
                .arg("-o")
                .arg(&image)
                .args(extra)
                .output()
                .expect("run bald");
            assert!(
                out.status.success(),
                "{personality} {attr}: LLD 23 links an LA32 `call` (R_LARCH_CALL30); bald refused: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            if run.is_some() {
                assert_eq!(run_la32(&image), Some(42), "{personality} {attr}: the call must reach main_fn");
            }
        }
    }
}
