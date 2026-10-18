//! Reuse must follow the dependencies of a phase or relocation form.
use bald_test_support_incremental::{compile, fixture, fresh_equal, link, relocated};

fn input_data_offset(wide: bool, pointer: bool) {
    let temp = fixture();
    let dir = temp.path();
    let triple = if wide { "wasm64" } else { "wasm32" };
    compile(
        dir,
        triple,
        "entry",
        if pointer {
            "extern int target; int *pointer=&target; int fixed(void){return *pointer;}"
        } else {
            "extern int target; int fixed(void){return target;}"
        },
        true,
    );
    for step in 0..4 {
        let extra = if step == 2 { 16 } else { 0 };
        compile(
            dir,
            triple,
            "target",
            &format!(
                ".section .data.shared,\"\",@\n.p2align 2\n.space {}\n.globl target\n.type target,@object\ntarget:\n.int32 7\n.size target,4\n",
                step * 16 + extra
            ),
            false,
        );
        let base = format!("--global-base={}", 131072 - step * 16);
        let args = [
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--export=fixed",
            &base,
            "target.o",
            "entry.o",
        ];
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert_eq!(
                relocated(&log),
                if pointer { 2 } else { 1 },
                "step={step}: {log}"
            );
        }
        if step == 2 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn wasm32_code_ignores_input_data_offsets_after_output_resolution() {
    input_data_offset(false, false);
}
#[test]
fn wasm64_code_ignores_input_data_offsets_after_output_resolution() {
    input_data_offset(true, false);
}
#[test]
fn wasm32_data_ignores_input_data_offsets_after_output_resolution() {
    input_data_offset(false, true);
}
#[test]
fn wasm64_data_ignores_input_data_offsets_after_output_resolution() {
    input_data_offset(true, true);
}
