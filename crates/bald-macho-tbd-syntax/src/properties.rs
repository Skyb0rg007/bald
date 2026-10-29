//! Rare YAML node-property route; ordinary SDK records keep the streaming path.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;

#[derive(Debug)]
enum Node {
    Scalar(String),
    Sequence(Vec<Arc<Node>>),
    Mapping(Vec<Arc<Node>>),
}
impl Node {
    fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Self::Mapping(nodes) => nodes.as_chunks::<2>().0.iter().find_map(|pair| {
                matches!(pair[0].as_ref(), Self::Scalar(name) if name == key)
                    .then_some(pair[1].as_ref())
            }),
            Self::Scalar(_) | Self::Sequence(_) => None,
        }
    }
    fn validate_keys(&self, version: u32, section: &str) -> Result<()> {
        if let Self::Mapping(nodes) = self {
            for pair in nodes.as_chunks::<2>().0 {
                let key = pair[0].scalar()?;
                super::schema::key(version, section, key)?;
                if section.is_empty()
                    && let Self::Sequence(entries) = pair[1].as_ref()
                {
                    for entry in entries {
                        entry.validate_keys(version, key)?;
                    }
                }
            }
        }
        Ok(())
    }
    fn scalar(&self) -> Result<&str> {
        match self {
            Self::Scalar(value) => Ok(value),
            Self::Sequence(_) | Self::Mapping(_) => bail!("text stub expected scalar"),
        }
    }
    fn sequence(&self) -> Result<&[Arc<Node>]> {
        match self {
            Self::Sequence(value) => Ok(value),
            Self::Scalar(_) | Self::Mapping(_) => bail!("text stub expected sequence"),
        }
    }
}

#[derive(Default)]
struct Tree {
    documents: Vec<(Arc<Node>, u32)>,
    stack: Vec<(Vec<Arc<Node>>, usize, bool)>,
    anchors: HashMap<usize, Arc<Node>>,
    root: Option<Arc<Node>>,
    version: u32,
    invalid: bool,
}
impl Tree {
    fn insert(&mut self, node: Arc<Node>, anchor: usize) {
        if anchor != 0 {
            self.anchors.insert(anchor, Arc::clone(&node));
        }
        if let Some((children, _, _)) = self.stack.last_mut() {
            children.push(node);
        } else {
            self.root = Some(node);
        }
    }
}
impl MarkedEventReceiver for Tree {
    fn on_event(&mut self, event: Event, _: Marker) {
        if self.invalid {
            return;
        }
        match event {
            Event::DocumentStart => {
                self.anchors.clear();
                self.version = 1;
            }
            Event::DocumentEnd => {
                if let Some(root) = self.root.take() {
                    self.documents.push((root, self.version));
                }
            }
            Event::Scalar(value, _, anchor, _) => {
                self.insert(Arc::new(Node::Scalar(value)), anchor);
            }
            Event::Alias(anchor) => {
                if let Some(node) = self.anchors.get(&anchor) {
                    self.insert(Arc::clone(node), 0);
                } else {
                    // A container is published only when complete: self/cyclic
                    // references never create a recursive graph or expand it.
                    self.invalid = true;
                }
            }
            Event::SequenceStart(anchor, _) => self.stack.push((Vec::new(), anchor, false)),
            Event::MappingStart(anchor, tag) => {
                if self.stack.is_empty() {
                    self.version = tag.as_ref().map_or(1, |tag| {
                        tag.suffix
                            .strip_prefix("tapi-tbd-v")
                            .and_then(|n| n.parse().ok())
                            .unwrap_or(4)
                    });
                }
                self.stack.push((Vec::new(), anchor, true));
            }
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some((nodes, anchor, mapping)) = self.stack.pop() {
                    if mapping && nodes.len() % 2 != 0 {
                        self.invalid = true;
                    } else {
                        self.insert(
                            Arc::new(if mapping {
                                Node::Mapping(nodes)
                            } else {
                                Node::Sequence(nodes)
                            }),
                            anchor,
                        );
                    }
                }
            }
            Event::Nothing | Event::StreamStart | Event::StreamEnd => {}
        }
        self.invalid |= self.stack.len() > 128;
    }
}

/// Node properties only start after YAML separation or flow punctuation.
/// A single vectorized scan handles SDK lists; their only `!` is the header.
pub fn has_properties(text: &str) -> bool {
    let bytes = text.as_bytes();
    // The usual document tag cannot be a scalar property. Skip its known
    // spelling without running the candidate-only context scanner over it.
    let header = b"--- !tapi-tbd";
    let begin = if bytes.starts_with(header)
        && bytes.get(header.len()).is_some_and(u8::is_ascii_whitespace)
    {
        header.len()
    } else {
        0
    };
    let (mut start, mut checked, mut quote, mut comment, mut scalar_start) =
        (begin, begin, 0, false, true);
    let mut flow = 0usize;
    while let Some(relative) = memchr::memchr3(b'&', b'*', b'!', &bytes[start..]) {
        let at = start + relative;
        // Only inspect lexical context when the vector scan finds a candidate.
        // Ordinary SDK symbol lists therefore do not pay a byte-at-a-time pass.
        while checked < at {
            let byte = bytes[checked];
            if comment {
                comment = !matches!(byte, b'\n' | b'\r');
                if !comment {
                    scalar_start = true;
                }
            } else if quote != 0 {
                if quote == b'"' && byte == b'\\' {
                    checked += 1;
                } else if byte == quote {
                    if quote == b'\'' && bytes.get(checked + 1) == Some(&quote) {
                        checked += 1;
                    } else {
                        quote = 0;
                        scalar_start = false;
                    }
                }
            } else {
                match byte {
                    b'#' if checked == 0 || bytes[checked - 1].is_ascii_whitespace() => {
                        comment = true
                    }
                    b'\'' | b'"' if scalar_start => quote = byte,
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
        let header_tag = text[at..].starts_with("!tapi-tbd")
            && text[..at]
                .rsplit(['\n', '\r'])
                .next()
                .is_some_and(|prefix| prefix.trim_ascii() == "---");
        if !comment
            && quote == 0
            && scalar_start
            && (at == 0 || bytes[at - 1].is_ascii_whitespace() || b"[,{".contains(&bytes[at - 1]))
            && !header_tag
        {
            return true;
        }
        if !comment && quote == 0 && scalar_start && header_tag {
            // Document tags are properties too; a following anchor still
            // precedes the root mapping rather than continuing a plain scalar.
            checked = at
                + text[at..]
                    .find(char::is_whitespace)
                    .unwrap_or(text.len() - at);
            scalar_start = true;
        }
        start = at + 1;
    }
    false
}

fn strings(node: Option<&Node>) -> Result<Vec<Value>> {
    node.map_or_else(
        || Ok(Vec::new()),
        |node| {
            node.sequence()?
                .iter()
                .map(|n| Ok(Value::String(n.scalar()?.to_owned())))
                .collect()
        },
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

/// Convert resolved YAML to the existing v5 representation, retaining exact
/// scalar bytes. Alias references share nodes rather than cloning subtrees.
#[cold]
#[inline(never)]
pub fn as_json(text: &str, arch: Option<&str>) -> Result<Value> {
    as_json_with_policy(text, arch, |_, _, _| false)
}

pub fn as_json_with_policy(
    text: &str,
    arch: Option<&str>,
    relaxed: impl Fn(usize, &str, &str) -> bool,
) -> Result<Value> {
    let mut tree = Tree::default();
    Parser::new(text.chars())
        .load(&mut tree, true)
        .context("invalid text stub YAML")?;
    ensure!(
        !tree.invalid && !tree.documents.is_empty(),
        "invalid text stub YAML aliases or nesting"
    );
    let mut libraries = Vec::new();
    for (index, (node, initial_version)) in tree.documents.into_iter().enumerate() {
        ensure!(
            matches!(node.as_ref(), Node::Mapping(_)),
            "text stub expected document mapping"
        );
        let format = node
            .get("tbd-version")
            .map(|n| n.scalar()?.parse::<u32>().context("invalid tbd-version"))
            .transpose()?
            .unwrap_or(initial_version);
        node.validate_keys(format, "")?;
        let selected = targets(&node)?;
        let install = node
            .get("install-name")
            .context("text stub has no install-name")?
            .scalar()?;
        let live = arch.is_none_or(|arch| {
            (selected.is_empty()
                || selected.iter().any(|t| {
                    super::matches_target(arch, t.as_str().unwrap())
                        || relaxed(index, install, t.as_str().unwrap())
                }))
                && node.get("platform").is_none_or(|p| {
                    arch.split_once('-').is_none_or(|(_, platform)| {
                        p.scalar().is_ok_and(|p| {
                            super::matches_platform(platform, p)
                                || relaxed(
                                    index,
                                    install,
                                    &format!(
                                        "{}-{p}",
                                        arch.split_once('-').map_or(arch, |(cpu, _)| cpu)
                                    ),
                                )
                        })
                    })
                })
        });
        let mut library = json!({"install_names": [{"name": node.get("install-name").context("text stub has no install-name")?.scalar()?}]});
        if !live {
            library["target_info"] = json!([{ "target": "__excluded__" }]);
        }
        for (from, to) in [
            ("current-version", "current_versions"),
            ("compatibility-version", "compatibility_versions"),
        ] {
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
                                name.as_str()
                                    .unwrap()
                                    .strip_prefix('_')
                                    .unwrap_or(name.as_str().unwrap())
                                    .to_owned(),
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
                    reexports
                        .push(json!({"targets": targets(entry)?, "names": strings(Some(names))?}));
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
        library["allowable_clients"] = if clients.is_empty() && !client_policy {
            json!([])
        } else {
            json!([{ "clients": clients }])
        };
        library["reexported_libraries"] = json!(reexports);
        libraries.push(library);
    }
    let main = libraries.remove(0);
    Ok(json!({"tapi_tbd_version": 5, "main_library": main, "libraries": libraries}))
}

// Client selectors are library-wide, but an explicit empty target list is inactive.
fn client_record_live(entry: &Node) -> Result<bool> {
    entry
        .get("targets")
        .or_else(|| entry.get("archs"))
        .map_or(Ok(true), |targets| Ok(!targets.sequence()?.is_empty()))
}
