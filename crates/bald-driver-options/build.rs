use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

#[derive(Default)]
struct Branch {
    children: BTreeMap<u8, usize>,
    exact: u8,
    joined: u8,
    separate: u8,
    operands: u8,
}

fn table(groups: &[(&str, bool)]) -> String {
    let mut trie = vec![Branch::default()];
    for (flavor, &(driver, coff)) in groups.iter().enumerate() {
        let source = std::fs::read_to_string(format!("src/{driver}.txt")).unwrap();
        for line in source.lines().filter(|line| !line.starts_with('#')) {
            let (kind, name) = line.split_once(' ').unwrap();
            let kind: u8 = kind.parse().unwrap();
            let mut index = 0;
            for byte in name.bytes() {
                index = if let Some(&child) = trie[index].children.get(&byte) {
                    child
                } else {
                    let child = trie.len();
                    trie.push(Branch::default());
                    trie[index].children.insert(byte, child);
                    child
                };
            }
            let bit = 1 << flavor;
            trie[index].exact |= bit;
            let operands = match kind {
                1 | 3 => 1,
                6..=8 => kind - 4,
                _ => 0,
            };
            trie[index].operands = trie[index].operands.max(operands);
            let separator = if coff && !name.starts_with("--") { ':' } else { '=' };
            if matches!(kind, 2 | 3) && (!name.ends_with(['=', ':']) || name.ends_with(separator)) {
                trie[index].joined |= bit;
            }
            if (!coff || name.starts_with("--")) && matches!(kind, 1 | 3) {
                trie[index].separate |= bit;
            }
        }
    }
    // A double-array trie has only integers in read-only data: no per-option
    // pointers, dynamic relocations, allocation or initialization at startup.
    let mut slots = vec![(u16::MAX, 0u16, 0u8, 0u8, 0u8, 0u8)];
    let mut pending = VecDeque::from([(0, 0)]);
    while let Some((branch, at)) = pending.pop_front() {
        let node = &trie[branch];
        let mut base = 0;
        if !node.children.is_empty() {
            base = 1;
            while node.children.keys().any(|&byte| slots.get(base + byte as usize).is_some_and(|slot| slot.0 != 0)) {
                base += 1;
            }
            for (&byte, &child) in &node.children {
                let next = base + byte as usize;
                if next >= slots.len() {
                    slots.resize(next + 1, (0, 0, 0, 0, 0, 0));
                }
                slots[next].0 = u16::try_from(at + 1).unwrap();
                pending.push_back((child, next));
            }
        }
        slots[at].1 = u16::try_from(base).unwrap();
        slots[at].2 = node.exact;
        slots[at].3 = node.joined;
        slots[at].4 = node.separate;
        slots[at].5 = node.operands;
    }
    format!("&{slots:?}")
}

fn main() {
    let mut output = String::new();
    for driver in ["elf", "macho", "coff", "mingw"] {
        println!("cargo:rerun-if-changed=src/{driver}.txt");
        output.push_str(&format!(
            "const {}:&[Node]={};\n",
            driver.to_ascii_uppercase(),
            table(&[(driver, driver == "coff")])
        ));
    }
    println!("cargo:rerun-if-changed=src/native.txt");
    output.push_str(&format!("const GNU:&[Node]={};\n", table(&[("elf", false), ("macho", false), ("mingw", false)])));
    // Keep the existing driver indexes unchanged. Native-only operands need
    // one small string blob and integer offsets, without pointer relocations.
    let mut native = BTreeMap::<String, bool>::new();
    for line in std::fs::read_to_string("src/native.txt").unwrap().lines().filter(|line| !line.starts_with('#')) {
        let (kind, name) = line.split_once(' ').unwrap();
        assert_eq!(kind, "1", "native catalog contains only required operands");
        *native.entry(name.trim_start_matches('-').to_owned()).or_default() |= !name.starts_with("--");
    }
    let mut names = String::new();
    let entries = native
        .into_iter()
        .map(|(name, alias)| {
            let start = u16::try_from(names.len()).unwrap();
            let len = u8::try_from(name.len()).unwrap();
            names.push_str(&name);
            (start, len, alias)
        })
        .collect::<Vec<_>>();
    output.push_str(&format!("const NATIVE_NAMES:&str={names:?};\nconst NATIVE:&[(u16,u8,bool)]=&{entries:?};\n"));
    let path = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("schema.rs");
    std::fs::write(path, output).unwrap();
}
