#![no_main]
use bald_llvm_yaml::{NodeId, NodeKind, Stream};
use libfuzzer_sys::fuzz_target;

// Walk every node, as LLVM readers do, reading each scalar.
fn walk(stream: &mut Stream<'_>, node: Option<NodeId>) {
    let Some(node) = node else { return };
    match stream.kind(node) {
        NodeKind::Scalar => {
            let _ = stream.scalar(node);
        }
        NodeKind::Mapping => {
            while let Some(entry) = stream.next(node) {
                let key = stream.key(entry);
                walk(stream, key);
                let value = stream.value(entry);
                walk(stream, value);
            }
        }
        NodeKind::Sequence => {
            while let Some(entry) = stream.next(node) {
                walk(stream, Some(entry));
            }
        }
        NodeKind::Null | NodeKind::BlockScalar | NodeKind::Alias | NodeKind::KeyValue => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut stream = Stream::new(text);
    let mut documents = 0;
    while documents < 64 && stream.next_document() {
        let root = stream.root();
        // Alternate walking and skipping, which consume a tree differently.
        if documents % 2 == 0 {
            walk(&mut stream, root);
        }
        documents += 1;
    }
    let _ = stream.error();
    if let Ok(overlay) = bald_vfs_overlay::Overlay::parse(text, std::path::Path::new("overlay.yaml")) {
        let _ = overlay.resolve(std::path::Path::new("a/b.obj"), |_| true);
    }
});
