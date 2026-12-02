#![cfg(target_os = "linux")]
//! ARM/Thumb call instructions to typed, untyped and script-aliased targets,
//! before and after a bald `-r` link, compared with LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

const TARGET: &str = "armv7a-linux-gnueabihf";

fn setup() -> Option<AsmLinks> {
    AsmLinks::ready(&["clang", "llvm-objdump", "llvm-objcopy"], false)
}

/// `out`'s Thumb disassembly, each line's whitespace collapsed.
fn disassembly(t: &AsmLinks) -> Vec<String> {
    t.tool("llvm-objdump", &["-d", "--no-show-raw-insn", "--triple=thumbv7a", "out"])
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// The instruction lines of `_start`.
fn start(lines: &[String]) -> Vec<String> {
    let at = lines.iter().position(|line| line.ends_with("<_start>:")).unwrap();
    lines[at + 1..].iter().take_while(|line| !line.is_empty()).cloned().collect()
}

/// `bald -r inputs` into `name`, or the inputs themselves.
fn maybe_partial(t: &AsmLinks, partial: bool, inputs: &[&str], name: &str) -> Vec<String> {
    if !partial {
        return inputs.iter().map(|input| (*input).to_owned()).collect();
    }
    t.link_to_ok(&t.bald("ld.bfd"), name, &[&["-r"], inputs].concat(), false);
    vec![name.to_owned()]
}

#[test]
fn thumb_calls_keep_their_target_states_after_a_partial_link() {
    let Some(t) = setup() else { return };
    for partial in [false, true] {
        for typed in [false, true] {
            let caller = t.obj_for(
                "state-caller",
                TARGET,
                &[],
                ".syntax unified\n.arch armv7-a\n.thumb\n.text\n.globl _start\n.type _start,%function\n.thumb_func\n\
                 _start: bl target\nblx arm_target\nbx lr\n",
            );
            let marker = if typed { ".type target,%function\n.thumb_func\n" } else { "" };
            let target = t.obj_for(
                "state-target",
                TARGET,
                &[],
                &format!(
                    ".syntax unified\n.arch armv7-a\n.thumb\n.text\n.globl target\n{marker}target: bx lr\n\
                     .arm\n.globl arm_target\n.type arm_target,%function\narm_target: bx lr\n"
                ),
            );
            let inputs = maybe_partial(&t, partial, &[&caller, &target], "state-partial.o");
            let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            for linker in t.lld_pair(Flavor::LdLld) {
                t.link_ok(&linker, &inputs);
                let calls: Vec<String> = start(&disassembly(&t))
                    .iter()
                    .filter_map(|line| Some(line.split_once(':')?.1.split_whitespace().next()?.to_owned()))
                    .take(2)
                    .collect();
                assert_eq!(calls, ["bl", "blx"], "{} partial={partial} typed={typed}", linker.display());
            }
        }
    }
}

/// A far untyped alias goes through an ARM-state veneer that carries the
/// even target address: the code bytes happen to be Thumb, but no Thumb
/// function metadata authorizes a change of state for the label.
#[test]
fn an_equal_address_untyped_alias_keeps_blx_through_a_veneer() {
    let Some(t) = setup() else { return };
    let object = t.obj_for(
        "equal-state",
        TARGET,
        &[],
        ".syntax unified\n.arch armv7-a\n.thumb\n.section .caller,\"ax\"\n.globl _start\n.thumb_func\n\
         _start: blx alias\nbx lr\n.section .target,\"ax\"\n.globl raw_label, arm_equal\nraw_label:\narm_equal: bx lr\n",
    );
    for far in [false, true] {
        let address: u32 = if far { 0x300_0000 } else { 0x1_1000 };
        t.write(
            "state.ld",
            &format!(
                "alias = raw_label; SECTIONS {{ .caller 0x10000 : {{ *(.caller) }} .target {address:#x} : {{ *(.target) }} }}"
            ),
        );
        for partial in [false, true] {
            let inputs = maybe_partial(&t, partial, &[&object], "equal-part.o");
            let [reference, bald] = t.lld_pair(Flavor::LdLld);
            for (lld, linker) in [(true, reference), (false, bald)] {
                t.link_ok(&linker, &[&inputs[0], "-T", "state.ld"]);
                let lines = disassembly(&t);
                let what = format!("{} far={far} partial={partial}", linker.display());
                if !far {
                    assert!(start(&lines)[0].contains("blx"), "{what}: {lines:?}");
                } else if lld {
                    for instruction in ["movw r12, #0x0", "movt r12, #0x300", "bx r12"] {
                        assert!(lines.iter().any(|line| line.contains(instruction)), "{what}: {instruction}");
                    }
                } else {
                    let data = t.dump(".caller");
                    assert_eq!(data[8..12], [0x78, 0x47, 0xc0, 0x46], "{what}");
                    let delta = u32::from_le_bytes(data[20..24].try_into().unwrap());
                    assert_eq!(0x1_0008u32.wrapping_add(16).wrapping_add(delta), address, "{what}");
                }
            }
        }
    }
}
