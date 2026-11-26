// The port's half of the dump that tests/llvm/oracle.cpp prints for LLVM:
// a full node walk with every scalar value and the first diagnostic.
// Shared by tests/llvm_cases.rs and examples/dump.rs through include!.

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\0'..='\x1f' | '\x7f' => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn offset(stream: &bald_llvm_yaml::Stream<'_>, node: bald_llvm_yaml::NodeId) -> String {
    stream.offset(node).map_or("?".to_owned(), |at| at.to_string())
}

fn dump_node(stream: &mut bald_llvm_yaml::Stream<'_>, node: Option<bald_llvm_yaml::NodeId>, depth: usize, out: &mut String) {
    use bald_llvm_yaml::NodeKind;
    let pad = format!("{depth}|");
    let Some(node) = node else {
        out.push_str(&format!("{pad}nullptr\n"));
        return;
    };
    let (anchor, tag) = (escape(stream.anchor(node)), escape(stream.tag(node)));
    out.push_str(&format!("{pad}@{} a={anchor} t={tag} ", offset(stream, node)));
    match stream.kind(node) {
        NodeKind::Null => out.push_str("null\n"),
        NodeKind::Scalar => {
            out.push_str(&format!("scalar raw={}\n", escape(stream.raw(node).unwrap())));
            let value = stream.scalar(node).unwrap();
            out.push_str(&format!("{pad}  value={}\n", escape(&value)));
        }
        NodeKind::BlockScalar => out.push_str(&format!("block value={}\n", escape(stream.block_scalar(node).unwrap()))),
        NodeKind::Alias => out.push_str(&format!("alias {}\n", escape(stream.raw(node).unwrap()))),
        NodeKind::Mapping => {
            out.push_str("map\n");
            while let Some(entry) = stream.next(node) {
                out.push_str(&format!("{pad}  kv @{}\n", offset(stream, entry)));
                let key = stream.key(entry);
                dump_node(stream, key, depth + 2, out);
                let value = stream.value(entry);
                dump_node(stream, value, depth + 2, out);
            }
            out.push_str(&format!("{pad}end\n"));
        }
        NodeKind::Sequence => {
            out.push_str("seq\n");
            while let Some(entry) = stream.next(node) {
                dump_node(stream, Some(entry), depth + 1, out);
            }
            out.push_str(&format!("{pad}end\n"));
        }
        NodeKind::KeyValue => out.push_str("kind?\n"),
    }
}

/// Like the oracle, this stops after 50 documents (having skipped the 50th).
pub fn dump(text: &str) -> String {
    let mut stream = bald_llvm_yaml::Stream::new(text).with_max_depth(usize::MAX);
    let mut out = String::new();
    let mut documents = 0;
    while stream.next_document() {
        if documents == 50 {
            break;
        }
        out.push_str("doc\n");
        let root = stream.root();
        dump_node(&mut stream, root, 1, &mut out);
        documents += 1;
    }
    let error = stream.error().map_or(String::new(), |error| {
        format!("{}@{}", error.message, error.offset.map_or("?".to_owned(), |at| at.to_string()))
    });
    out.push_str(&format!("failed={} {error}\n", u8::from(stream.failed())));
    out
}
