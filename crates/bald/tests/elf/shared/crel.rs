use super::*;

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn uleb(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        out.push(byte | if value == 0 { 0 } else { 128 });
        if value == 0 {
            break;
        }
    }
}
fn sleb(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        let done = (value == 0 && byte & 64 == 0) || (value == -1 && byte & 64 != 0);
        out.push(byte | if done { 0 } else { 128 });
        if done {
            break;
        }
    }
}

// Encode ordinary assembler output into LLVM's delta-coded CREL format so
// the runtime test also works on hosts with older LLVM/binutils tools.
fn compact_relocations(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let shoff = u64_at(&bytes, 40) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    for index in 0..shnum {
        let header = shoff + index * 64;
        if u32_at(&bytes, header + 4) != 4 {
            continue;
        }
        let begin = u64_at(&bytes, header + 24) as usize;
        let len = u64_at(&bytes, header + 32) as usize;
        let mut encoded = Vec::new();
        uleb(((len / 24) as u64) * 8 + 4, &mut encoded);
        let (mut offset, mut symbol, mut kind, mut addend) = (0u64, 0i64, 0i64, 0i64);
        for record in bytes[begin..begin + len].as_chunks::<24>().0 {
            let next_offset = u64_at(record, 0);
            let info = u64_at(record, 8);
            let next_symbol = (info >> 32) as i64;
            let next_kind = (info as u32) as i64;
            let next_addend = u64_at(record, 16) as i64;
            let delta = next_offset.wrapping_sub(offset);
            encoded.push(((delta & 15) as u8) << 3 | 7 | if delta >= 16 { 128 } else { 0 });
            if delta >= 16 {
                uleb(delta >> 4, &mut encoded);
            }
            sleb(next_symbol - symbol, &mut encoded);
            sleb(next_kind - kind, &mut encoded);
            sleb(next_addend.wrapping_sub(addend), &mut encoded);
            (offset, symbol, kind, addend) = (next_offset, next_symbol, next_kind, next_addend);
        }
        let offset = bytes.len() as u64;
        bytes.extend_from_slice(&encoded);
        bytes[header + 4..header + 8].copy_from_slice(&bald_elf_types::SHT_CREL.to_le_bytes());
        bytes[header + 24..header + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&(encoded.len() as u64).to_le_bytes());
        bytes[header + 48..header + 56].copy_from_slice(&1u64.to_le_bytes());
        bytes[header + 56..header + 64].copy_from_slice(&1u64.to_le_bytes());
    }
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn compact_relocations_match_rela_bytes_and_runtime() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let entry = t.compile(
        "entry.s",
        ".text\n.globl _start\n_start: movabs $wide,%rcx\nmov (%rcx),%rdx\n\
         lea _start(%rip),%rax\nmovabs $0x100000000,%rsi\nadd %rsi,%rax\n\
         cmp %rax,%rdx\njne fail\ncall answer\nmov %eax,%edi\njmp done\n\
         fail: mov $99,%edi\ndone: mov $60,%eax\nsyscall\n\
         .data\n.globl wide\nwide: .quad _start+0x100000000\n",
        &["-g"],
    );
    let data = t.compile("answer.c", "static int data[] = {3, 19}; int *pointer = data + 1; int answer(void) { return *pointer; }", &["-g", "-fno-pic", "-ffunction-sections", "-fdata-sections"]);
    let baseline = t.link_ok(&["--gc-sections", "--no-fork"]);
    let expected = std::fs::read(baseline).unwrap();
    compact_relocations(&entry);
    compact_relocations(&data);
    let output = t.link_ok(&["--gc-sections", "--no-fork"]);
    assert_eq!(run(&output).status.code(), Some(19));
    assert_eq!(std::fs::read(&output).unwrap(), expected);
    // The relocation-preserving path must emit regular RELA for downstream tools.
    let partial = t.link_ok(&["-r", "--no-fork"]);
    let exe = t.path("final");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "-o"])
            .arg(&exe)
            .arg(partial),
        "bald",
    );
    assert_eq!(run(&exe).status.code(), Some(19));
}

#[test]
fn deferred_debug_crel_is_not_an_empty_relocation_table() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let input = t.compile(
        "deferred.s",
        ".text\n.globl _start\n_start: mov $42,%edi\nmov $60,%eax\nsyscall\n\
         .section .debug_refs,\"\",@progbits\n.quad _start\n",
        &[],
    );
    compact_relocations(&input);
    let valid = t.link_ok(&["--no-fork"]);
    assert_eq!(run(&valid).status.code(), Some(42));

    let mut bytes = std::fs::read(&input).unwrap();
    let shoff = u64_at(&bytes, 40) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let header = (0..shnum)
        .map(|index| shoff + index * 64)
        .find(|&header| u32_at(&bytes, header + 4) == bald_elf_types::SHT_CREL)
        .unwrap();
    let begin = u64_at(&bytes, header + 24) as usize;
    let len = u64_at(&bytes, header + 32) as usize;
    let mut encoded = bytes[begin..begin + len].to_vec();
    encoded.push(0); // Valid record count; complete decoding must reject this tail.
    let offset = bytes.len() as u64;
    bytes.extend_from_slice(&encoded);
    bytes[header + 24..header + 32].copy_from_slice(&offset.to_le_bytes());
    bytes[header + 32..header + 40].copy_from_slice(&(encoded.len() as u64).to_le_bytes());
    std::fs::write(&input, bytes).unwrap();
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for program in [bald_executable(), lld] {
        for threads in ["--threads=1", "--threads=4"] {
            let result = Command::new(&program)
                .env("BALD_CACHE", "0")
                .args(["--no-fork", threads, "-o"])
                .arg(t.path("invalid"))
                .arg(&input)
                .output()
                .unwrap();
            assert!(!result.status.success());
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(error.contains("invalid CREL relocation table"), "{error}");
            assert!(error.contains("trailing bytes"), "{error}");
        }
    }
}
