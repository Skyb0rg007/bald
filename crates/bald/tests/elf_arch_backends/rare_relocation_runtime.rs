#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-relocrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// `ld` (GNU personality) or `ld.lld` naming bald.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, extra: &[&str], name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .arg(format!("--triple={triple}"))
        .arg("--filetype=obj")
        .args(extra)
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, personality: &str, args: &[&str], objs: &[&Path], out: &Path) -> Output {
    Command::new(driver(dir, personality))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .args(objs)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
}

fn assert_linked(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what}: link failed (status {:?}):\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).lines().take(6).collect::<Vec<_>>().join("\n")
    );
}

/// GNU ld 2.44 links a static executable that references an
/// undefined weak symbol with `-s` (`--strip-all`) and the program runs; the
/// weak reference resolves to 0. LLD 23 likewise.
#[test]
fn gnu_strip_all_with_an_undefined_weak_symbol_links_and_runs() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("strip-weak");
    let obj = assemble(
        &dir,
        "x86_64-linux-gnu",
        &[],
        "a",
        "\t.weak wu\n\t.text\n\t.globl _start\n_start:\n\tmovabs $wu, %rdi\n\tmov $1, %eax\n\tmov $42, %ecx\n\
         \ttest %rdi, %rdi\n\tcmovz %ecx, %eax\n\tmov %eax, %edi\n\tmov $60, %eax\n\tsyscall\n\
         \t.data\n\t.quad wu+1\n",
    );
    let exe = dir.join("a.out");
    let out = link(&dir, "ld", &["-static", "-s"], &[&obj], &exe);
    assert_linked(&out, "ld -static -s");
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(run.status.code(), Some(42), "weak undefined must resolve to 0");
}

fn qemu(arch: &str) -> Option<String> {
    let tool = format!("qemu-{arch}-static");
    Command::new(&tool).arg("--version").output().ok().filter(|o| o.status.success()).map(|_| tool)
}

/// Retypes the relocation at a chosen instruction in a little-endian ELF64
/// object. Explicit `.reloc` records need not precede assembler fixups.
fn retype_rela_at(obj: &Path, at: usize, from: u32, to: u32) {
    let mut bytes = std::fs::read(obj).unwrap();
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as usize;
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) as usize;
    let (shoff, shentsize, shnum) = (u64_at(&bytes, 0x28), u16_at(&bytes, 0x3a), u16_at(&bytes, 0x3c));
    for index in 0..shnum {
        let header = shoff + index * shentsize;
        if u32::from_le_bytes(bytes[header + 4..header + 8].try_into().unwrap()) != 4 {
            continue;
        }
        let (offset, size) = (u64_at(&bytes, header + 0x18), u64_at(&bytes, header + 0x20));
        for record in (offset..offset + size).step_by(24) {
            let info = record + 8;
            if u64_at(&bytes, record) == at && u32::from_le_bytes(bytes[info..info + 4].try_into().unwrap()) == from {
                bytes[info..info + 4].copy_from_slice(&to.to_le_bytes());
                std::fs::write(obj, bytes).unwrap();
                return;
            }
        }
    }
    panic!("no relocation of type {from} at {at:#x} in {}", obj.display());
}

/// Runs `prog` under qemu; the program exits 42 when its relocated value
/// matches the one computed through `bcl`/`mflr` + `REL16_HA`/`REL16_LO`.
fn ppc64le_exit(tool: &str, cpu: &str, prog: &Path) -> Option<i32> {
    Command::new(tool).arg("-cpu").arg(cpu).arg(prog).output().unwrap().status.code()
}

const PPC64LE_CHECK: &str = "\tbcl 20, 31, .Lb\n.Lb:\tmflr 4\n\taddis 4, 4, (v+1-.Lb)@ha\n\taddi 4, 4, (v+1-.Lb)@l\n\
     \tli 5, 1\n\tcmpd 3, 4\n\tbne 1f\n\tli 5, 42\n1:\tmr 3, 5\n\tli 0, 1\n\tsc\n\t.data\n\t.quad 0\nv:\t.quad 7\n";

/// GNU ld 2.44 (`ppc64_elf_relocate_section`,
/// `R_PPC64_REL16DX_HA`: `#ha(S + A - P)` split into the `d0:d1:d2` fields
/// of `addpcis`) links this static executable and it runs (exit 42). The
/// ELFv2 ABI lists `R_PPC64_REL16DX_HA` (246); GNU as emits it for
/// `addpcis rT, (sym - .)@ha` (POWER9). (LLD 23 does not implement it.)
#[test]
fn gnu_ppc64_rel16dx_ha_addpcis_links_and_runs() {
    let Some(tool) = qemu("ppc64le") else { return };
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("rel16dx");
    // llvm-mc cannot spell R_PPC64_REL16DX_HA: assemble REL16_HA on the
    // `addpcis` and retype it (252 -> 246).
    let source = format!(
        "\t.abiversion 2\n\t.text\n\t.globl _start\n_start:\n\t.reloc ., R_PPC64_REL16_HA, v-3\n\taddpcis 3, 0\n\
         \t.reloc ., R_PPC64_REL16_LO, v+1\n\taddi 3, 3, 0\n{PPC64LE_CHECK}"
    );
    let obj = assemble(&dir, "powerpc64le-linux-gnu", &["-mcpu=pwr10"], "a", &source);
    retype_rela_at(&obj, 0, 252, 246);
    let exe = dir.join("a.out");
    let out = link(&dir, "ld", &["-static"], &[&obj], &exe);
    assert_linked(&out, "ld -static (R_PPC64_REL16DX_HA)");
    assert_eq!(ppc64le_exit(&tool, "power9", &exe), Some(42), "addpcis must reach v+1");
}

/// GNU ld 2.44 (`ppc64_elf_relocate_section`, `R_PPC64_D34`:
/// `S + A` into the 34-bit split immediate of a prefixed `pli`/`paddi` with
/// R=0) links this static executable and it runs (exit 42). GNU as emits
/// `R_PPC64_D34` (128) for `pli rT, sym` (POWER10). (LLD 23 does not
/// implement it.)
#[test]
fn gnu_ppc64_d34_pli_links_and_runs() {
    let Some(tool) = qemu("ppc64le") else { return };
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("d34");
    // llvm-mc aborts on `pli 3, sym`: assemble PCREL34 on a `pli 3, 0` (R=0)
    // and retype it (132 -> 128).
    let source = format!(
        "\t.abiversion 2\n\t.text\n\t.globl _start\n_start:\n\t.reloc ., R_PPC64_PCREL34, v+1\n\tpli 3, 0\n{PPC64LE_CHECK}"
    );
    let obj = assemble(&dir, "powerpc64le-linux-gnu", &["-mcpu=pwr10"], "a", &source);
    retype_rela_at(&obj, 0, 132, 128);
    let exe = dir.join("a.out");
    let out = link(&dir, "ld", &["-static"], &[&obj], &exe);
    assert_linked(&out, "ld -static (R_PPC64_D34)");
    assert_eq!(ppc64le_exit(&tool, "power10", &exe), Some(42), "pli must load v+1");
}

/// LLD 23 only rewrites the pair when the symbol is within the 32-bit
/// `pcalau12i` reach and otherwise keeps the GOT load: this static executable,
/// whose GOT-loaded `h` sits behind 5 GiB of NOBITS, links and runs (exit 42).
#[test]
fn lld_loongarch_got_load_of_a_far_symbol_stays_a_got_load() {
    let Some(tool) = qemu("loongarch64") else { return };
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("larch-far-got");
    let obj = assemble(
        &dir,
        "loongarch64-linux-gnu",
        &[],
        "a",
        "\t.text\n\t.globl _start\n_start:\n\tpcalau12i $a0, %got_pc_hi20(h)\n\tld.d $a0, $a0, %got_pc_lo12(h)\n\
         \tlu12i.w $a1, %abs_hi20(h)\n\tori $a1, $a1, %abs_lo12(h)\n\tlu32i.d $a1, %abs64_lo20(h)\n\
         \tlu52i.d $a1, $a1, %abs64_hi12(h)\n\tli.w $a2, 1\n\tbne $a0, $a1, 1f\n\tli.w $a2, 42\n1:\tmove $a0, $a2\n\
         \tli.w $a7, 93\n\tsyscall 0\n\t.section .hbss,\"aw\",@nobits\n\t.zero 0x140000000\n\t.globl h\nh:\t.zero 16\n",
    );
    let exe = dir.join("a.out");
    let out = link(&dir, "ld.lld", &["-static"], &[&obj], &exe);
    assert_linked(&out, "ld.lld -static (GOT load of a far symbol)");
    let run = Command::new(&tool).arg(&exe).output().unwrap();
    assert_eq!(run.status.code(), Some(42), "the GOT load must yield h");
}

/// GNU ld 2.44 (`elf_i386_relocate_section` resolves a non-PIE
/// executable's `R_386_32` word naming a shared library's function
/// to the function's PLT entry once the executable also takes its address
/// PC-relatively) and LLD 23 (canonical PLT entry: `st_value` = PLT, the
/// word an `R_386_32` the loader binds to that same entry): in both, the
/// data word and the `R_386_PC32`-computed address are the same pointer and
/// the program exits 42. The i386 psABI makes the PLT entry the canonical
/// address of such a function.
#[test]
fn gnu_i386_data_pointer_to_a_library_function_equals_its_pc_relative_address() {
    let loader = std::env::var("BALD_TEST_I386_LOADER").unwrap_or_else(|_| "/lib/ld-linux.so.2".into());
    if !have("llvm-mc") || !Path::new(&loader).exists() {
        return;
    }
    let dir = scratch("i386-fnptr");
    let lib = assemble(
        &dir,
        "i386-linux-gnu",
        &[],
        "lib",
        "\t.text\n\t.globl f\n\t.type f,@function\nf:\tmov $1, %eax\n\tret\n\t.size f, .-f\n",
    );
    let main = assemble(
        &dir,
        "i386-linux-gnu",
        &[],
        "main",
        "\t.text\n\t.globl _start\n_start:\n\tcall 1f\n1:\tpop %ecx\n\tlea f-1b(%ecx), %ecx\n\tmov v, %eax\n\tmov $1, %ebx\n\
         \tcmp %ecx, %eax\n\tjne 2f\n\tmov $42, %ebx\n2:\tmov $1, %eax\n\tint $0x80\n\t.data\nv:\t.long f\n",
    );
    let so = dir.join("libf.so");
    let out = link(&dir, "ld", &["-m", "elf_i386", "-shared", "-soname", "libf.so"], &[&lib], &so);
    assert_linked(&out, "ld -shared");
    let exe = dir.join("a.out");
    let out = link(&dir, "ld", &["-m", "elf_i386", "-dynamic-linker", &loader], &[&main, &so], &exe);
    assert_linked(&out, "ld (i386 executable)");
    let run = if let Some(emulator) = std::env::var_os("BALD_TEST_I386_EMULATOR") {
        Command::new(emulator).arg(&exe).env("LD_LIBRARY_PATH", &dir).output()
    } else {
        bald_test_support_base::i386::output(&exe, |command| {
            command.env("LD_LIBRARY_PATH", &dir);
        })
    }
    .unwrap();
    assert_eq!(run.status.code(), Some(42), "the data word and the PC-relative address of f must agree");
}
