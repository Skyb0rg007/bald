#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! ICF on each architecture keeps apart functions whose relocated
//! instructions differ in an opcode, register or condition bit outside the
//! relocation's immediate, or in a neighbouring byte, while an identical
//! twin still folds; target and addend changes fold as the reference LLD's do.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};

const CASES: [(&str, &str, &str, &str, &str); 16] = [
    ("armv7-linux-gnueabi", ".syntax unified\n.arm\n", "beq target", "bne target", "bx lr"),
    ("armv7-linux-gnueabi", ".syntax unified\n.arm\n", "movw r0, :lower16:target", "movw r1, :lower16:target", "bx lr"),
    ("aarch64-linux-gnu", "", "adrp x0, target", "adrp x1, target", "ret"),
    ("aarch64-linux-gnu", "", "b.eq target", "b.ne target", "ret"),
    ("x86_64-linux-gnu", "", "movq $target, %rax", "movq $target, %rbx", "ret"),
    ("powerpc-linux-gnu", "", "lis 3, target@ha", "lis 4, target@ha", "blr"),
    ("powerpc64le-linux-gnu", "", "lis 3, target@ha", "lis 4, target@ha", "blr"),
    ("riscv64-linux-gnu", ".option norvc\n.option norelax\n", "lui a0, %hi(target)", "lui a1, %hi(target)", "ret"),
    ("riscv32-linux-gnu", ".option norvc\n.option norelax\n", "lui a0, %hi(target)", "lui a1, %hi(target)", "ret"),
    (
        "loongarch64-linux-gnu",
        "",
        "lu12i.w $a0, %abs_hi20(target)",
        "lu12i.w $a1, %abs_hi20(target)",
        "jirl $zero, $ra, 0",
    ),
    ("s390x-linux-gnu", "", "larl %r2, target", "larl %r3, target", "br %r14"),
    ("sparcv9-linux-gnu", "", "sethi %hi(target), %o0", "sethi %hi(target), %o1", "retl\nnop"),
    (
        "armv7-linux-gnueabi",
        ".syntax unified\n.thumb\n",
        "movw r0, :lower16:target",
        "movw r1, :lower16:target",
        "bx lr",
    ),
    (
        "armebv7-linux-gnueabi",
        ".syntax unified\n.thumb\n",
        "movw r0, :lower16:target",
        "movw r1, :lower16:target",
        "bx lr",
    ),
    ("armv7-linux-gnueabi", ".syntax unified\n.thumb\n", "beq.w target", "bne.w target", "bx lr"),
    ("armebv7-linux-gnueabi", ".syntax unified\n.thumb\n", "beq.w target", "bne.w target", "bx lr"),
];

const X86_64_START: &str = ".section .text.start,\"ax\",@progbits\n.globl _start\n_start:\n\
    call first\nmov $target,%rsi\ncmp %rsi,%rax\njne 1f\ncall twin\ncmp %rsi,%rax\njne 1f\nxor %ebx,%ebx\n\
    call different\ncmp %rsi,%rbx\njne 1f\nxor %edi,%edi\njmp 2f\n1:mov $1,%edi\n2:mov $60,%eax\nsyscall\n";

fn source(target: &str, preamble: &str, first: &str, second: &str, ret: &str, neighbor: u8, width: usize) -> String {
    let thumb = if preamble.contains(".thumb\n") { ".thumb_func\n" } else { "" };
    // LLVM's Thumb conditional branch assembler rejects a symbol+constant;
    // the Thumb MOVW cases carry the nonzero-addend controls instead.
    let addend = if !thumb.is_empty() && first.starts_with('b') {
        first.to_owned()
    } else {
        first.replace("target", "target+4")
    };
    let mut text = preamble.to_owned();
    let other_target = first.replace("target", "target2");
    for (name, instruction) in [
        ("first", first),
        ("different", second),
        ("twin", first),
        ("neighbor", first),
        ("other_target", &other_target),
        ("other_addend", &addend),
    ] {
        let byte = if name == "neighbor" { neighbor ^ 0x7f } else { neighbor };
        text += &format!(
            ".section .text.{name},\"ax\",%progbits\n.p2align 2\n.globl {name}\n.type {name},%function\n{thumb}{name}:\n{instruction}\n{ret}\n.byte {byte}\n"
        );
    }
    text += &format!(
        ".section .text.target,\"ax\",%progbits\n.p2align 2\n.globl target\n.type target,%function\n{thumb}target:\n{ret}\n"
    );
    text += &format!(
        ".section .text.target2,\"ax\",%progbits\n.p2align 2\n.globl target2\n.type target2,%function\n{thumb}target2:\n{ret}\n.byte 127\n"
    );
    let word = if width == 8 { ".quad" } else { ".long" };
    text +=
        &format!(".data\n.globl pointers\npointers:{word} first,different,twin,neighbor,other_target,other_addend\n");
    if target == "x86_64-linux-gnu" {
        text += X86_64_START;
    }
    text
}

#[test]
fn relocated_instruction_pairs_keep_identity_outside_the_immediate() {
    if !have(&["clang", "llvm-objdump"]) {
        return;
    }
    let t = AsmLinks::new();
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.bfd")];
    for (index, (target, preamble, first, second, ret)) in CASES.into_iter().enumerate() {
        let width = if ["64", "s390x", "sparcv9"].iter().any(|arch| target.contains(arch)) { 8 } else { 4 };
        for neighbor in [0, 0x7f] {
            let object = t.obj_for("pair", target, &[], &source(target, preamble, first, second, ret, neighbor, width));
            for mode in ["--icf=all", "--icf=safe"] {
                for relax in [&[][..], &["--no-relax"]] {
                    let mut results = Vec::new();
                    for linker in &linkers {
                        let mut args = vec![mode, "-e", if target == "x86_64-linux-gnu" { "_start" } else { "first" }];
                        if target.starts_with("loongarch") {
                            args.push("-Ttext=0x200000");
                        }
                        if target.starts_with("armeb") {
                            args.push("--be8");
                        }
                        args.extend(relax);
                        args.push(&object);
                        t.link_ok(linker, &args);
                        t.tool("llvm-objdump", &["-d", "out"]);
                        if target == "x86_64-linux-gnu" {
                            assert_eq!(t.exit_code("out"), Some(0), "{index} {mode} {relax:?} {}", linker.display());
                        }
                        let image = Image::read(&t.path("out"));
                        let big = std::fs::read(t.path("out")).unwrap()[5] == 2;
                        let bytes = image.bytes_at(image.symbol("pointers"), 6 * width as u64);
                        let values: Vec<u64> = bytes
                            .chunks(width)
                            .map(|word| {
                                let word = word.iter();
                                let fold = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
                                if big { word.fold(0, fold) } else { word.rev().fold(0, fold) }
                            })
                            .collect();
                        let what = (index, target, mode, relax, linker.display().to_string());
                        assert_ne!(values[0], values[1], "{what:?}");
                        if mode == "--icf=all" {
                            assert_eq!(values[0], values[2], "{what:?}");
                        }
                        assert_ne!(values[0], values[3], "{what:?}");
                        results.push([2, 4, 5].map(|i| values[0] == values[i]));
                    }
                    assert_eq!(results[0], results[1], "{index} {target} {mode} {relax:?} neighbor {neighbor}");
                }
            }
        }
    }
}
