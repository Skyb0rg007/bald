#![cfg(target_os = "linux")]
//! An `.eh_frame` relocation that points past the end of the mergeable
//! section it names is malformed input, reported with the file and section
//! as lld words it ("offset 0x1e is outside the section"), not an internal
//! error.

use bald_test_support_base::bald_executable;
use std::process::Command;

const SOURCE: &str = ".globl _start\n.text\n_start: ret\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"hello world\"\n.section .eh_frame,\"a\",@unwind\n.Lcie: .long 0x14\n.long 0\n.byte 1\n.asciz \"zR\"\n.uleb128 1\n.sleb128 -8\n.uleb128 16\n.uleb128 1\n.byte 0x1b\n.byte 0x0c, 0x07, 0x08\n.byte 0x90, 0x01\n.byte 0, 0\n.long 0x14\n.long . - .Lcie\n.long .rodata.str1.1+30-.\n.long 1\n.uleb128 0\n.byte 0,0,0\n.long 0\n";

#[test]
fn eh_frame_reference_past_a_merge_section_is_malformed_input() {
    let dir = std::env::temp_dir().join(format!("bald-eh-merge-oob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("eh.s"), SOURCE).unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["eh.s", "-o", "eh.o"]).status().unwrap().success());
    for personality in ["--personality=gnu", "--personality=lld"] {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args([personality, "-static", "eh.o", "-o", "out"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("error[malformed-input]: eh.o:(.rodata.str1.1): offset 0x1e is outside the section"),
            "{stderr}"
        );
    }
}
