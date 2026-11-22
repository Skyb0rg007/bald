#![cfg(target_os = "linux")]
use bald_elf_types::{SHF_ALLOC, SHF_MERGE, SHT_PROGBITS};
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::MergeWritePlan;
use bald_layout_placement::{DROPPED, Placement};
use bald_layout_script_merge::{Policy, finish, plan};
use bald_layout_script_replay::replay_script_section;
use bald_layout_script_types::OutSecs;
use std::{fs, process::Command};

#[test]
fn gnu_mixed_default_inputs_keep_first_merge_class_position_and_deduplicate() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let sources = [
        r#".section .rodata.cst4,"aM",@progbits,4
.globl _IO_stdin_used
_IO_stdin_used: .long 0x20001
"#,
        r#".text
.globl _start
_start: nop
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "main"
"#,
        r#".section .rodata,"a"
.balign 16
.globl vector_table
vector_table: .space 16
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "main"
.asciz "ctor app"
"#,
    ];
    let mut bytes = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        fs::write(dir.join(format!("{index}.s")), source).unwrap();
        let output = Command::new("clang")
            .current_dir(dir)
            .args(["-target", "x86_64-linux-gnu", "-c", &format!("{index}.s"), "-o", &format!("{index}.o")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        bytes.push(fs::read(dir.join(format!("{index}.o"))).unwrap());
    }
    let reference = Command::new("/usr/bin/ld")
        .current_dir(dir)
        .args(["-m", "elf_x86_64", "0.o", "1.o", "2.o", "-o", "gnu.out"])
        .output()
        .unwrap();
    assert!(reference.status.success(), "{}", String::from_utf8_lossy(&reference.stderr));
    let symbols = Command::new("nm").current_dir(dir).arg("gnu.out").output().unwrap();
    assert!(symbols.status.success());
    let symbols = String::from_utf8(symbols.stdout).unwrap();
    let address = |name| {
        let line = symbols.lines().find(|line| line.split_whitespace().last() == Some(name)).unwrap();
        u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
    };
    let expected = address("vector_table") - address("_IO_stdin_used");
    assert_eq!(expected, 32, "GNU puts the entire deduplicated string class before the ordinary object");

    let storage = LinkStorage::new();
    let files: Vec<FileRef<'_>> =
        bytes.iter().map(|bytes| &*parse_object(&storage, "input.o", bytes).unwrap()).collect();
    let mut outsecs = OutSecs::default();
    let output = outsecs.get_sec(b".rodata", SHF_ALLOC, SHT_PROGBITS);
    outsecs.secs[output].flags |= SHF_MERGE;
    outsecs.secs[output].entsize = 4;
    let mut tables = Vec::new();
    let mut offset = 0;
    let mut ordinary = None;
    let mut strings = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let mut table = vec![Placement { out_sec: DROPPED, offset: 0 }; file.sections.len()];
        for (section, header) in file.sections.iter().enumerate() {
            let name = file.section_name(header);
            if !name.starts_with(b".rodata") {
                continue;
            }
            let (size, align) = file.section_geometry(section);
            offset = bald_arithmetic::align_up_pow2(offset, align);
            table[section] = Placement { out_sec: output.into(), offset };
            offset += size;
            let id = InputSectionId::from_usize_unchecked(index, section);
            if name == b".rodata" {
                ordinary = Some(id);
            } else if name == b".rodata.str1.1" {
                strings.push(id);
            }
        }
        tables.push(table);
    }
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { .vectors : { ASSERT(vector_table != 0, \"native offset\"); } } INSERT AFTER .text;",
        None,
        false,
        false,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut placements: Vec<_> = tables.iter_mut().map(Vec::as_mut_slice).collect();
    let mut plans = Vec::new();
    let blocks = plan(
        &storage,
        &files,
        &mut outsecs.secs,
        &mut plans,
        &mut placements,
        0,
        Policy { script: Some(&script), ordered_orphans: true, tails: true },
    )
    .unwrap();
    assert_eq!(plans.len(), 1);
    let replayed = replay_script_section(&plans[0], 0, &[], &mut placements, None).unwrap();
    let ordinary = ordinary.unwrap();
    let actual = placements[ordinary.file().index()][ordinary.section().index()].offset;
    assert_eq!(actual, expected);
    assert_eq!(replayed.size, 48);
    assert_eq!(outsecs.secs[output].flags & SHF_MERGE, 0);
    outsecs.secs[output].size = replayed.size;
    let mut maps = Vec::new();
    let mut inputs = Vec::new();
    finish(&storage, blocks, &replayed.merged, &outsecs.secs, &mut maps, &mut inputs, &mut MergeWritePlan::default())
        .unwrap();
    let string = |id| {
        let index = inputs.iter().position(|input| *input == id).unwrap();
        maps[index].map_offset(0).unwrap()
    };
    assert_eq!(string(strings[0]), string(strings[1]), "the common string is still deduplicated");
}
