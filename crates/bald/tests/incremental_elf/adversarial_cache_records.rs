use bald_test_support_host_tools::asm_links::AsmLinks;

/// The incremental cache's prefix ends at this offset; 1026 eight-byte
/// name-hash keys follow, then 152-byte input descriptors.
const PREFIX: usize = 216;
const DESCRIPTOR: usize = 152;

fn link(t: &AsmLinks, inputs: &[&str], output: &str, warm: bool, success: bool) -> String {
    let args = [&["--threads=1", "--stats", "--incremental"], inputs].concat();
    let result = t.link_to(&t.bald("bald"), output, &args, warm);
    let log = String::from_utf8_lossy(&result.stderr).into_owned();
    assert_eq!(result.status.success(), success, "{args:?}:\n{log}");
    log
}

fn compile(t: &AsmLinks, value: u32) {
    t.obj("a", &format!(".globl _start\n_start: mov ${value},%edi\nmov $60,%eax\nsyscall\n.globl label{value}\nlabel{value}: .quad {value}\n"));
}

/// Truncated, spliced and field-swapped on-disk cache records either rebuild
/// or keep cold semantics; the wire-format geometry is pinned on purpose.
#[test]
fn damaged_cache_records_rebuild_to_the_cold_image() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.obj("b", ".globl other\nother: .quad 123\n");
    let inputs = ["a.o", "b.o"];
    compile(&t, 17);
    link(&t, &inputs, "out", true, true);
    let old = std::fs::read(t.path("cache")).unwrap();
    compile(&t, 23);
    link(&t, &inputs, "out", true, true);
    let new = std::fs::read(t.path("cache")).unwrap();
    link(&t, &inputs, "fresh", false, true);
    let expected = std::fs::read(t.path("fresh")).unwrap();
    assert!(link(&t, &inputs, "out", true, true).contains("null-link:"));
    let first = PREFIX + 1026 * 8;
    let path = u64::from_le_bytes(new[first..first + 8].try_into().unwrap()) as usize;
    assert_eq!(&new[path..path + 3], b"a.o");
    let mut mutations: Vec<(String, Vec<u8>)> = Vec::new();
    for cut in [0, 8, 44, 52, 60, 120, 160, 200, PREFIX, first, first + 76, new.len() - 1] {
        mutations.push((format!("truncate-{cut}"), new[..cut].to_vec()));
    }
    for end in [44, 52, 60, 120, 160, 200, PREFIX, first, first + DESCRIPTOR, new.len() / 2] {
        mutations.push((format!("old-prefix-{end}"), [&old[..end], &new[end..]].concat()));
        mutations.push((format!("new-prefix-{end}"), [&new[..end], &old[end..]].concat()));
    }
    for field in (0..DESCRIPTOR).step_by(8).filter(|field| *field != 24) {
        let mut data = new.clone();
        data.copy_within(first + DESCRIPTOR + field..first + DESCRIPTOR + field + 4, first + field);
        mutations.push((format!("descriptor-field-{field}"), data));
    }
    let mut data = new.clone();
    let (head, tail) = data[first..].split_at_mut(DESCRIPTOR);
    head.swap_with_slice(&mut tail[..DESCRIPTOR]);
    mutations.push(("ordered-descriptor-swap".into(), data));
    for (name, damaged) in mutations {
        std::fs::write(t.path("cache"), damaged).unwrap();
        link(&t, &inputs, "out", true, true);
        assert!(std::fs::read(t.path("out")).unwrap() == expected, "{name}: warm output differs from cold");
        assert_eq!(t.exit_code("out"), Some(23), "{name}");
    }
}

/// Repeated positional renames keep descriptor/path bindings, and recovery
/// from a malformed cache keeps duplicate-symbol diagnostics.
#[test]
fn renamed_inputs_and_malformed_cache_recovery_keep_cold_semantics() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.obj("b", ".globl other\nother: .quad 123\n");
    compile(&t, 17);
    link(&t, &["a.o", "b.o"], "out", true, true);
    let old = std::fs::read(t.path("cache")).unwrap();
    compile(&t, 23);
    link(&t, &["a.o", "b.o"], "out", true, true);
    let new = std::fs::read(t.path("cache")).unwrap();
    let mut previous = "a.o";
    for name in ["c.o", "d.o", "a.o"] {
        std::fs::rename(t.path(previous), t.path(name)).unwrap();
        previous = name;
        let inputs = [name, "b.o"];
        link(&t, &inputs, "out", true, true);
        link(&t, &inputs, "fresh", false, true);
        assert!(std::fs::read(t.path("out")).unwrap() == std::fs::read(t.path("fresh")).unwrap(), "{name}");
        assert!(link(&t, &inputs, "out", true, true).contains("null-link:"), "{name}");
    }
    t.obj("b", ".globl _start\n_start: ret\n");
    std::fs::write(t.path("cache"), [&old[..200], &new[200..]].concat()).unwrap();
    for log in [link(&t, &["a.o", "b.o"], "out", true, false), link(&t, &["a.o", "b.o"], "fresh", false, false)] {
        assert!(log.contains("duplicate") && log.contains("_start"), "{log}");
    }
}
