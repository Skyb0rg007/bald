//! Rare YAML node-property route; ordinary SDK records keep the streaming path.
use crate::schema::Section;
use crate::{Lexical, Quote};
use anyhow::{Context, Result, bail, ensure};
use bald_llvm_yaml::{NodeId, NodeKind, Stream};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug)]
enum Node {
    /// An empty node, such as the value of `key:`. LLVM's YAMLIO reads it as
    /// an empty sequence, and not as a scalar.
    Null,
    Scalar(String),
    Sequence(Vec<Arc<Node>>),
    Mapping(Vec<Arc<Node>>),
}
impl Node {
    fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Self::Mapping(nodes) => nodes.as_chunks::<2>().0.iter().find_map(|pair| {
                matches!(pair[0].as_ref(), Self::Scalar(name) if name == key).then_some(pair[1].as_ref())
            }),
            Self::Null | Self::Scalar(_) | Self::Sequence(_) => None,
        }
    }
    fn validate_keys(&self, version: u32, section: Result<Section, &str>) -> Result<()> {
        if let Self::Mapping(nodes) = self {
            for pair in nodes.as_chunks::<2>().0 {
                let key = pair[0].scalar()?;
                match section {
                    Ok(section) => super::schema::key(version, section, key)?,
                    Err(parent) => return Err(super::schema::unexpected(version, parent, key)),
                }
                if section == Ok(Section::Root)
                    && let Self::Sequence(entries) = pair[1].as_ref()
                {
                    for entry in entries {
                        entry.validate_keys(version, Section::of(key).ok_or(key))?;
                    }
                }
            }
        }
        Ok(())
    }
    fn scalar(&self) -> Result<&str> {
        match self {
            Self::Scalar(value) => Ok(value),
            Self::Null | Self::Sequence(_) | Self::Mapping(_) => bail!("text stub expected scalar"),
        }
    }
    fn sequence(&self) -> Result<&[Arc<Node>]> {
        match self {
            Self::Sequence(value) => Ok(value),
            Self::Null => Ok(&[]),
            Self::Scalar(_) | Self::Mapping(_) => bail!("text stub expected sequence"),
        }
    }
}

/// Containers deeper than this fail the stub.
const MAX_DEPTH: usize = 128;

/// Each non-empty document's root, with the version its tag implies. A walk
/// LLVM ends without a diagnostic leaves the next document no root, which
/// fails the stub as it fails LLVM's YAMLIO.
fn documents(text: &str) -> Result<Vec<(Arc<Node>, u32)>> {
    let mut stream = Stream::new(text).with_max_depth(MAX_DEPTH);
    let mut documents = Vec::new();
    while stream.next_document() {
        let root = stream.root();
        let node = tree(&mut stream, root, &mut HashMap::new());
        if let Some(error) = stream.error() {
            bail!("invalid text stub YAML: {error}");
        }
        let node = node.context("invalid text stub YAML aliases or nesting")?;
        // LLVM's YAMLIO skips an empty document.
        if !matches!(node.as_ref(), Node::Null) {
            let tag = root.map_or("", |root| stream.tag(root));
            let version = if tag.is_empty() {
                1
            } else {
                tag.strip_prefix("!tapi-tbd-v").and_then(|n| n.parse().ok()).unwrap_or(4)
            };
            documents.push((node, version));
        }
    }
    if let Some(error) = stream.error() {
        bail!("invalid text stub YAML: {error}");
    }
    Ok(documents)
}

/// A node's tree; None after a YAML error or an alias to no complete node.
/// An anchor names its node once the node is complete, so an alias can never
/// form a cycle, nor be expanded repeatedly.
fn tree<'a>(
    stream: &mut Stream<'a>,
    node: Option<NodeId>,
    anchors: &mut HashMap<&'a str, Arc<Node>>,
) -> Option<Arc<Node>> {
    let node = node?;
    let tree = match stream.kind(node) {
        NodeKind::Null => Arc::new(Node::Null),
        NodeKind::Scalar => Arc::new(Node::Scalar(stream.scalar(node)?.into_owned())),
        NodeKind::BlockScalar => Arc::new(Node::Scalar(stream.block_scalar(node)?.to_owned())),
        NodeKind::Alias => return anchors.get(stream.raw(node)?).cloned(),
        NodeKind::Sequence => {
            let mut entries = Vec::new();
            while let Some(entry) = stream.next(node) {
                entries.push(tree(stream, Some(entry), anchors)?);
            }
            Arc::new(Node::Sequence(entries))
        }
        NodeKind::Mapping => {
            let mut pairs = Vec::new();
            while let Some(entry) = stream.next(node) {
                let key = stream.key(entry);
                pairs.push(tree(stream, key, anchors)?);
                let value = stream.value(entry);
                pairs.push(tree(stream, value, anchors)?);
            }
            Arc::new(Node::Mapping(pairs))
        }
        NodeKind::KeyValue => return None,
    };
    let anchor = stream.anchor(node);
    if !anchor.is_empty() {
        anchors.insert(anchor, Arc::clone(&tree));
    }
    Some(tree)
}

/// Node properties only start after YAML separation or flow punctuation.
/// A single vectorized scan handles SDK lists; their only `!` is the header.
pub fn has_properties(text: &str) -> bool {
    let bytes = text.as_bytes();
    // The usual document tag cannot be a scalar property. Skip its known
    // spelling without running the candidate-only context scanner over it.
    let header = b"--- !tapi-tbd";
    let begin = if bytes.starts_with(header) && bytes.get(header.len()).is_some_and(u8::is_ascii_whitespace) {
        header.len()
    } else {
        0
    };
    let header_tag = |at: usize| {
        text[at..].starts_with("!tapi-tbd")
            && text[..at].rsplit(['\n', '\r']).next().is_some_and(|prefix| prefix.trim_ascii() == "---")
    };
    // Only a candidate that is not a document tag can answer true; the
    // lexical state matters for nothing else. Multi-document SDK stubs have
    // no other candidate, so they skip the context scan entirely.
    if memchr::memchr3_iter(b'&', b'*', b'!', &bytes[begin..]).all(|relative| header_tag(begin + relative)) {
        return false;
    }
    let (mut start, mut checked, mut lexical, mut scalar_start) = (begin, begin, Lexical::Plain, true);
    let mut flow = 0usize;
    while let Some(relative) = memchr::memchr3(b'&', b'*', b'!', &bytes[start..]) {
        let at = start + relative;
        // Only inspect lexical context when the vector scan finds a candidate.
        // Ordinary SDK symbol lists therefore do not pay a byte-at-a-time pass.
        while checked < at {
            let byte = bytes[checked];
            if lexical == Lexical::Comment {
                if matches!(byte, b'\n' | b'\r') {
                    lexical = Lexical::Plain;
                    scalar_start = true;
                }
            } else if let Lexical::Quoted(quote) = lexical {
                let (after, closed) = quote.step(bytes, checked);
                if closed {
                    lexical = Lexical::Plain;
                    scalar_start = false;
                }
                checked = after;
                continue;
            } else {
                match byte {
                    b'#' if checked == 0 || bytes[checked - 1].is_ascii_whitespace() => lexical = Lexical::Comment,
                    b'\'' if scalar_start => lexical = Lexical::Quoted(Quote::Single),
                    b'"' if scalar_start => lexical = Lexical::Quoted(Quote::Double),
                    b' ' | b'\t' => {}
                    b'[' | b'{' => {
                        flow += 1;
                        scalar_start = true;
                    }
                    b']' | b'}' => {
                        flow = flow.saturating_sub(1);
                        scalar_start = false;
                    }
                    b',' if flow != 0 => scalar_start = true,
                    b':' | b'\n' | b'\r' => scalar_start = true,
                    b'-' if scalar_start => {}
                    _ => scalar_start = false,
                }
            }
            checked += 1;
        }
        let header_tag = header_tag(at);
        if lexical == Lexical::Plain
            && scalar_start
            && (at == 0 || bytes[at - 1].is_ascii_whitespace() || b"[,{".contains(&bytes[at - 1]))
            && !header_tag
        {
            return true;
        }
        if lexical == Lexical::Plain && scalar_start && header_tag {
            // Document tags are properties too; a following anchor still
            // precedes the root mapping rather than continuing a plain scalar.
            checked = at + text[at..].find(char::is_whitespace).unwrap_or(text.len() - at);
            scalar_start = true;
        }
        start = at + 1;
    }
    false
}

fn strings(node: Option<&Node>) -> Result<Vec<Value>> {
    node.map_or_else(
        || Ok(Vec::new()),
        |node| node.sequence()?.iter().map(|n| Ok(Value::String(n.scalar()?.to_owned()))).collect(),
    )
}
fn entries(node: Option<&Node>) -> Result<&[Arc<Node>]> {
    node.map_or(Ok(&[]), Node::sequence)
}
fn targets(node: &Node) -> Result<Vec<Value>> {
    strings(node.get("targets").or_else(|| node.get("archs")))
}
fn version(node: &Node, key: &str) -> Result<Option<Value>> {
    node.get(key)
        .map(|value| {
            let text = value.scalar()?;
            ensure!(super::parse_dotted(text).is_some(), "invalid {key}");
            Ok(json!([{ "version": text }]))
        })
        .transpose()
}

pub fn as_json_with_policy(
    text: &str,
    arch: Option<&str>,
    relaxed: impl Fn(usize, &str, &str) -> bool,
) -> Result<Value> {
    let documents = documents(text)?;
    ensure!(!documents.is_empty(), "text stub has no documents");
    let mut libraries = Vec::new();
    for (index, (node, initial_version)) in documents.into_iter().enumerate() {
        ensure!(matches!(node.as_ref(), Node::Mapping(_)), "text stub expected document mapping");
        let format = node
            .get("tbd-version")
            .map(|n| n.scalar()?.parse::<u32>().context("invalid tbd-version"))
            .transpose()?
            .unwrap_or(initial_version);
        node.validate_keys(format, Ok(Section::Root))?;
        let selected = targets(&node)?;
        let install = node.get("install-name").context("text stub has no install-name")?.scalar()?;
        let live = arch.is_none_or(|arch| {
            (selected.is_empty()
                || selected.iter().any(|t| {
                    super::matches_target(arch, t.as_str().unwrap()) || relaxed(index, install, t.as_str().unwrap())
                }))
                && node.get("platform").is_none_or(|p| {
                    arch.split_once('-').is_none_or(|_| {
                        p.scalar().is_ok_and(|p| {
                            super::matches_legacy_platform(arch, p)
                                || relaxed(
                                    index,
                                    install,
                                    &format!("{}-{p}", arch.split_once('-').map_or(arch, |(cpu, _)| cpu)),
                                )
                        })
                    })
                })
        });
        let mut library = json!({"install_names": [{"name": node.get("install-name").context("text stub has no install-name")?.scalar()?}]});
        if !live {
            library["target_info"] = json!([{ "target": "__excluded__" }]);
        }
        for (from, to) in [("current-version", "current_versions"), ("compatibility-version", "compatibility_versions")]
        {
            if let Some(version) = version(&node, from)? {
                library[to] = version;
            }
        }
        library["flags"] = json!([{ "attributes": strings(node.get("flags"))? }]);
        let mut symbols = Vec::new();
        let mut clients = Vec::new();
        let mut client_policy = false;
        let mut reexports = Vec::new();
        for key in ["exports", "reexports"] {
            for entry in entries(node.get(key))? {
                let mut data = json!({});
                for (from, to) in [
                    ("symbols", "global"),
                    ("thread-local-symbols", "thread_local"),
                    ("weak-symbols", "weak"),
                    ("weak-def-symbols", "weak"),
                    ("objc-classes", "objc_class"),
                    ("objc-ivars", "objc_ivar"),
                    ("objc-eh-types", "objc_eh_type"),
                ] {
                    let mut names = strings(entry.get(from))?;
                    if format <= 2 && from.starts_with("objc-") {
                        for name in &mut names {
                            *name = Value::String(
                                name.as_str().unwrap().strip_prefix('_').unwrap_or(name.as_str().unwrap()).to_owned(),
                            );
                        }
                    }
                    data.as_object_mut()
                        .unwrap()
                        .entry(to)
                        .or_insert_with(|| json!([]))
                        .as_array_mut()
                        .unwrap()
                        .extend(names);
                }
                let selected = targets(entry)?;
                symbols.push(json!({"targets": selected, "data": data}));
                for key in ["allowable-clients", "allowed-clients"] {
                    if client_record_live(entry)? {
                        client_policy |= entry.get(key).is_some();
                        clients.extend(strings(entry.get(key))?);
                    }
                }
                if let Some(names) = entry.get("re-exports") {
                    reexports.push(json!({"targets": targets(entry)?, "names": strings(Some(names))?}));
                }
            }
        }
        // Missing selectors apply everywhere; omit the empty `targets` array.
        for entry in &mut symbols {
            if entry["targets"].as_array().is_some_and(Vec::is_empty) {
                entry.as_object_mut().unwrap().remove("targets");
            }
        }
        for key in ["allowable-clients", "allowed-clients"] {
            if let Some(value) = node.get(key) {
                let records = value.sequence()?;
                client_policy |= records.is_empty();
                for entry in records {
                    if matches!(entry.as_ref(), Node::Scalar(_)) {
                        client_policy = true;
                        clients.push(json!(entry.scalar()?));
                    } else if client_record_live(entry)? {
                        client_policy = true;
                        clients.extend(strings(entry.get("clients"))?);
                    }
                }
            }
        }
        for entry in entries(node.get("reexported-libraries"))? {
            let mut record = json!({"names": strings(entry.get("libraries"))?});
            let selected = targets(entry)?;
            if !selected.is_empty() {
                record["targets"] = json!(selected);
            }
            reexports.push(record);
        }
        for entry in &mut reexports {
            if entry["targets"].as_array().is_some_and(Vec::is_empty) {
                entry.as_object_mut().unwrap().remove("targets");
            }
        }
        library["exported_symbols"] = json!(symbols);
        library["allowable_clients"] =
            if clients.is_empty() && !client_policy { json!([]) } else { json!([{ "clients": clients }]) };
        library["reexported_libraries"] = json!(reexports);
        libraries.push(library);
    }
    let main = libraries.remove(0);
    Ok(json!({"tapi_tbd_version": 5, "main_library": main, "libraries": libraries}))
}

// Client selectors are library-wide, but an explicit empty target list is inactive.
fn client_record_live(entry: &Node) -> Result<bool> {
    entry.get("targets").or_else(|| entry.get("archs")).map_or(Ok(true), |targets| Ok(!targets.sequence()?.is_empty()))
}
