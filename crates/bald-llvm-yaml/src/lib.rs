//! LLVM's YAML parser (`llvm/Support/YAMLParser.h`), ported for readers that
//! must accept, reject and stop on exactly what LLVM tools do.
//!
//! This is not a YAML 1.2 implementation. It is LLVM's: a lazy reader whose
//! documents, collections and key/value pairs are parsed only as a caller
//! walks them. Errors are part of that contract. Some leave a diagnostic and
//! stop every iterator ([`Stream::failed`]); others, such as a verbatim tag
//! without its closing `>`, end the walk silently at that point, so whatever
//! was read before it is all the caller sees. There is no implicit typing:
//! every scalar is text, and the schema reading it decides what it means.
//!
//! Nodes live in an arena owned by the [`Stream`] and are named by
//! [`NodeId`]s, valid until the next [`Stream::next_document`].
#![forbid(unsafe_code)]

mod values;

use bald_llvm_yaml_scanner::{Kind as Tok, NOWHERE, Scanner};
use std::borrow::Cow;
use std::fmt;

/// LLVM has no nesting limit; this bounds the recursion of skipping a tree.
pub const DEFAULT_MAX_DEPTH: usize = 1024;

/// A node of the current document.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NodeId(u32);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeKind {
    /// An empty node, such as the value of `key:`.
    Null,
    /// A plain, single- or double-quoted scalar.
    Scalar,
    /// A `|` or `>` scalar.
    BlockScalar,
    Alias,
    /// An entry of a mapping.
    KeyValue,
    Mapping,
    Sequence,
}

/// The first diagnostic of a stream.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Error {
    pub message: String,
    /// The byte offset LLVM reports, when the error has one.
    pub offset: Option<usize>,
    /// One-based line and column (in characters) of `offset`.
    pub line: usize,
    pub column: usize,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.offset {
            Some(_) => write!(f, "{}:{}: {}", self.line, self.column, self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Block,
    Flow,
    /// The one-pair mapping LLVM opens where a node starts with a key, as in
    /// `[a: b]`.
    Inline,
    /// A block sequence at its parent's indentation, with no end token.
    Indentless,
}

struct Collection {
    style: Style,
    at_beginning: bool,
    done: bool,
    current: Option<NodeId>,
    after_flow_entry: bool,
}

enum Data<'a> {
    Null,
    Scalar(&'a str),
    BlockScalar(Box<str>),
    Alias(&'a str),
    KeyValue { key: Option<NodeId>, value: Option<NodeId> },
    Mapping(Collection),
    Sequence(Collection),
}

/// Kept small: a document can hold millions. Most nodes have no anchor or
/// tag, so those are an index into `Stream::properties`, 0 for neither.
struct Node<'a> {
    data: Data<'a>,
    properties: u32,
    depth: u32,
    start: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Document,
    End,
}

/// A YAML stream: a sequence of documents, read lazily.
pub struct Stream<'a> {
    text: &'a str,
    scanner: Scanner<'a>,
    nodes: Vec<Node<'a>>,
    root: Option<NodeId>,
    state: State,
    max_depth: usize,
    block_start: usize,
    properties: Vec<(&'a str, &'a str)>,
}

impl<'a> Stream<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            scanner: Scanner::new(text),
            nodes: Vec::new(),
            root: None,
            state: State::Start,
            max_depth: DEFAULT_MAX_DEPTH,
            block_start: 0,
            properties: vec![("", "")],
        }
    }

    /// Fail, with a diagnostic, at a collection nested deeper than `depth`.
    pub fn with_max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    /// Whether a diagnostic was reported. A silent stop is not a failure.
    pub fn failed(&self) -> bool {
        self.scanner.failed
    }

    pub fn error(&self) -> Option<Error> {
        let (message, offset) = self.scanner.error.clone()?;
        let offset = (offset != NOWHERE).then_some(offset);
        let before = &self.text.as_bytes()[..offset.unwrap_or(0)];
        let line_start = before.iter().rposition(|&b| b == b'\n').map_or(0, |at| at + 1);
        let column = String::from_utf8_lossy(&before[line_start..]).chars().count() + 1;
        let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
        Some(Error { message, offset, line, column })
    }

    /// Move to the next document, finishing the current one. The first call
    /// opens the first document, which every stream has, even an empty one.
    pub fn next_document(&mut self) -> bool {
        let open = match self.state {
            State::Start => {
                self.scanner.take();
                true
            }
            State::Document => self.skip_document(),
            State::End => false,
        };
        if !open {
            self.state = State::End;
            return false;
        }
        self.state = State::Document;
        self.nodes.clear();
        self.properties.truncate(1);
        self.root = None;
        let mut directives = false;
        while matches!(self.peek(), Tok::TagDirective | Tok::VersionDirective) {
            self.scanner.take();
            directives = true;
        }
        if directives {
            let token = self.scanner.take();
            if token.kind != Tok::DocumentStart {
                self.scanner.set_error("Unexpected token", token.start);
            }
        }
        if self.peek() == Tok::DocumentStart {
            self.scanner.take();
        }
        true
    }

    fn skip_document(&mut self) -> bool {
        loop {
            if self.failed() {
                return false;
            }
            let Some(root) = self.root() else { return false };
            self.skip(root);
            let kind = self.peek();
            if kind != Tok::DocumentEnd {
                return kind != Tok::StreamEnd;
            }
            self.scanner.take();
        }
    }

    /// The root of the current document; None after an error.
    pub fn root(&mut self) -> Option<NodeId> {
        if self.root.is_none() {
            self.root = self.parse_block_node(1);
        }
        self.root
    }

    pub fn kind(&self, node: NodeId) -> NodeKind {
        match self.node(node).data {
            Data::Null => NodeKind::Null,
            Data::Scalar(_) => NodeKind::Scalar,
            Data::BlockScalar(_) => NodeKind::BlockScalar,
            Data::Alias(_) => NodeKind::Alias,
            Data::KeyValue { .. } => NodeKind::KeyValue,
            Data::Mapping(_) => NodeKind::Mapping,
            Data::Sequence(_) => NodeKind::Sequence,
        }
    }

    /// The anchor's name, without `&`; empty if none.
    pub fn anchor(&self, node: NodeId) -> &'a str {
        self.properties[self.node(node).properties as usize].0
    }

    /// The tag as written, such as `!!str` or `!<tag:x>`; empty if none.
    pub fn tag(&self, node: NodeId) -> &'a str {
        self.properties[self.node(node).properties as usize].1
    }

    /// Where the token after the node's start was, as LLVM records it.
    pub fn offset(&self, node: NodeId) -> Option<usize> {
        Some(self.node(node).start).filter(|&start| start != NOWHERE)
    }

    /// A scalar's source text, quotes included, or an alias's name.
    pub fn raw(&self, node: NodeId) -> Option<&'a str> {
        match self.node(node).data {
            Data::Scalar(raw) | Data::Alias(raw) => Some(raw),
            Data::Null | Data::BlockScalar(_) | Data::KeyValue { .. } | Data::Mapping(_) | Data::Sequence(_) => None,
        }
    }

    /// A scalar's value, unquoted, unescaped and line-folded. A bad escape
    /// reports an error and yields the empty string, as in LLVM.
    pub fn scalar(&mut self, node: NodeId) -> Option<Cow<'a, str>> {
        let Data::Scalar(raw) = self.node(node).data else { return None };
        let (value, error) = values::scalar(raw);
        if let Some(at) = error {
            let offset = raw.as_ptr() as usize - self.text.as_ptr() as usize + at;
            self.scanner.set_error("Unrecognized escape code", offset);
        }
        Some(value)
    }

    /// A block scalar's folded value.
    pub fn block_scalar(&self, node: NodeId) -> Option<&str> {
        match &self.node(node).data {
            Data::BlockScalar(value) => Some(value),
            Data::Null
            | Data::Scalar(_)
            | Data::Alias(_)
            | Data::KeyValue { .. }
            | Data::Mapping(_)
            | Data::Sequence(_) => None,
        }
    }

    /// LLVM can end an unterminated quoted scalar inside a character; the
    /// stream then fails at the bytes left over. Round up to keep a `str`.
    fn slice(&self, start: usize, mut end: usize) -> &'a str {
        while !self.text.is_char_boundary(end) {
            end += 1;
        }
        &self.text[start..end]
    }

    fn node(&self, node: NodeId) -> &Node<'a> {
        &self.nodes[node.0 as usize]
    }

    fn collection(&mut self, node: NodeId) -> &mut Collection {
        match &mut self.nodes[node.0 as usize].data {
            Data::Mapping(collection) | Data::Sequence(collection) => collection,
            Data::Null | Data::Scalar(_) | Data::BlockScalar(_) | Data::Alias(_) | Data::KeyValue { .. } => {
                panic!("not a collection")
            }
        }
    }

    fn peek(&mut self) -> Tok {
        self.scanner.peek().kind
    }

    /// Like LLVM's node constructor, this peeks at the next token, which may
    /// scan further. That token starts the node, except for a scalar.
    fn add(&mut self, data: Data<'a>, properties: (&'a str, &'a str), depth: usize) -> NodeId {
        let next = self.scanner.peek().start;
        let start = match &data {
            Data::Scalar(raw) => raw.as_ptr() as usize - self.text.as_ptr() as usize,
            Data::BlockScalar(_) => self.block_start,
            Data::Null | Data::Alias(_) | Data::KeyValue { .. } | Data::Mapping(_) | Data::Sequence(_) => next,
        };
        let properties = if properties == ("", "") {
            0
        } else {
            self.properties.push(properties);
            (self.properties.len() - 1) as u32
        };
        self.nodes.push(Node { data, properties, depth: u32::try_from(depth).unwrap_or(u32::MAX), start });
        NodeId((self.nodes.len() - 1) as u32)
    }

    fn null(&mut self, depth: usize) -> NodeId {
        self.add(Data::Null, ("", ""), depth)
    }

    fn parse_block_node(&mut self, depth: usize) -> Option<NodeId> {
        let (mut anchor, mut tag) = (None, None);
        loop {
            let token = self.scanner.peek();
            let (kind, start, end) = (token.kind, token.start, token.end);
            if kind == Tok::Alias {
                self.scanner.take();
                return Some(self.add(Data::Alias(self.slice(start + 1, end)), ("", ""), depth));
            }
            let slot = if kind == Tok::Anchor {
                &mut anchor
            } else if kind == Tok::Tag {
                &mut tag
            } else {
                break;
            };
            if slot.is_some() {
                let what = if kind == Tok::Anchor { "an anchor" } else { "a tag" };
                self.scanner.set_error(format!("Already encountered {what} for this node!"), start);
                return None;
            }
            *slot = Some((start, end));
            self.scanner.take();
        }
        let anchor = anchor.map_or("", |(start, end)| self.slice(start + 1, end));
        let properties = (anchor, tag.map_or("", |(start, end)| self.slice(start, end)));
        let collection =
            |style| Collection { style, at_beginning: true, done: false, current: None, after_flow_entry: true };
        let kind = self.peek();
        let data = match kind {
            Tok::BlockEntry => Data::Sequence(collection(Style::Indentless)),
            Tok::BlockSequenceStart => Data::Sequence(collection(Style::Block)),
            Tok::BlockMappingStart => Data::Mapping(collection(Style::Block)),
            Tok::FlowSequenceStart => Data::Sequence(collection(Style::Flow)),
            Tok::FlowMappingStart => Data::Mapping(collection(Style::Flow)),
            Tok::Key => Data::Mapping(collection(Style::Inline)),
            Tok::Scalar => {
                let token = self.scanner.take();
                Data::Scalar(self.slice(token.start, token.end))
            }
            Tok::BlockScalar => {
                let token = self.scanner.take();
                self.block_start = token.start;
                Data::BlockScalar(token.value.into_boxed_str())
            }
            Tok::FlowMappingEnd | Tok::FlowSequenceEnd | Tok::FlowEntry => {
                if self.root.is_some_and(|root| matches!(self.kind(root), NodeKind::Mapping | NodeKind::Sequence)) {
                    return Some(self.null(depth));
                } else {
                    let start = self.scanner.peek().start;
                    self.scanner.set_error("Unexpected token", start);
                    return None;
                }
            }
            Tok::Error => return None,
            Tok::StreamStart
            | Tok::StreamEnd
            | Tok::VersionDirective
            | Tok::TagDirective
            | Tok::DocumentStart
            | Tok::DocumentEnd
            | Tok::BlockEnd
            | Tok::Value
            | Tok::Alias
            | Tok::Anchor
            | Tok::Tag => return Some(self.null(depth)),
        };
        if matches!(data, Data::Mapping(_) | Data::Sequence(_)) {
            if depth > self.max_depth {
                let start = self.scanner.peek().start;
                let message = format!("YAML nesting exceeds {} collections", self.max_depth);
                self.scanner.set_error(message, start);
                return None;
            }
            if !matches!(kind, Tok::BlockEntry | Tok::Key) {
                self.scanner.take();
            }
        }
        Some(self.add(data, properties, depth))
    }

    /// The next entry of a mapping (a [`NodeKind::KeyValue`]) or sequence,
    /// after skipping whatever of the previous entry was not read. Each
    /// collection can be walked once; skipping it walks it to its end.
    pub fn next(&mut self, collection: NodeId) -> Option<NodeId> {
        let entry = self.collection(collection);
        if entry.done {
            return None;
        }
        entry.at_beginning = false;
        let next = if matches!(self.node(collection).data, Data::Mapping(_)) {
            self.next_mapping_entry(collection)
        } else {
            self.next_sequence_entry(collection)
        };
        let entry = self.collection(collection);
        entry.current = next;
        entry.done = next.is_none();
        next
    }

    fn next_mapping_entry(&mut self, mapping: NodeId) -> Option<NodeId> {
        let (style, depth) = (self.collection(mapping).style, self.node(mapping).depth as usize);
        loop {
            if self.failed() {
                return None;
            }
            if let Some(current) = self.collection(mapping).current {
                self.skip(current);
                if style == Style::Inline {
                    return None;
                }
            }
            let (kind, start) = {
                let token = self.scanner.peek();
                (token.kind, token.start)
            };
            let block = style == Style::Block;
            let message = match (block, kind) {
                (_, Tok::Key | Tok::Scalar) => {
                    return Some(self.add(Data::KeyValue { key: None, value: None }, ("", ""), depth));
                }
                (_, Tok::Error) => return None,
                (true, Tok::BlockEnd) | (false, Tok::FlowMappingEnd) => {
                    self.scanner.take();
                    return None;
                }
                (true, _) => "Unexpected token. Expected Key or Block End",
                (false, Tok::FlowEntry) => {
                    self.scanner.take();
                    continue;
                }
                (false, _) => "Unexpected token. Expected Key, Flow Entry, or Flow Mapping End.",
            };
            self.scanner.set_error(message, start);
            return None;
        }
    }

    fn next_sequence_entry(&mut self, sequence: NodeId) -> Option<NodeId> {
        let (style, depth) = (self.collection(sequence).style, self.node(sequence).depth as usize + 1);
        loop {
            if self.failed() {
                return None;
            }
            if let Some(current) = self.collection(sequence).current {
                self.skip(current);
            }
            let (kind, start) = {
                let token = self.scanner.peek();
                (token.kind, token.start)
            };
            let message = match (style, kind) {
                (Style::Block | Style::Indentless, Tok::BlockEntry) => {
                    self.scanner.take();
                    return self.parse_block_node(depth);
                }
                (Style::Block, Tok::BlockEnd) | (Style::Flow, Tok::FlowSequenceEnd) => {
                    self.scanner.take();
                    return None;
                }
                (_, Tok::Error) | (Style::Indentless | Style::Inline, _) => return None,
                (Style::Block, _) => "Unexpected token. Expected Block Entry or Block End.",
                (Style::Flow, Tok::FlowEntry) => {
                    self.scanner.take();
                    self.collection(sequence).after_flow_entry = true;
                    continue;
                }
                (Style::Flow, Tok::StreamEnd | Tok::DocumentEnd | Tok::DocumentStart) => "Could not find closing ]!",
                (Style::Flow, _) if self.collection(sequence).after_flow_entry => {
                    self.collection(sequence).after_flow_entry = false;
                    return self.parse_block_node(depth);
                }
                (Style::Flow, _) => "Expected , between entries!",
            };
            self.scanner.set_error(message, start);
            return None;
        }
    }

    /// A mapping entry's key. None only after an error.
    pub fn key(&mut self, entry: NodeId) -> Option<NodeId> {
        let Data::KeyValue { key, .. } = self.node(entry).data else { panic!("not a key/value node") };
        if key.is_some() {
            return key;
        }
        let depth = self.node(entry).depth as usize + 1;
        let mut kind = self.peek();
        let key = if matches!(kind, Tok::BlockEnd | Tok::Value | Tok::Error) {
            Some(self.null(depth))
        } else {
            if kind == Tok::Key {
                self.scanner.take();
                kind = self.peek();
            }
            if matches!(kind, Tok::BlockEnd | Tok::Value) {
                Some(self.null(depth))
            } else {
                self.parse_block_node(depth)
            }
        };
        self.set_entry(entry, |k, _| *k = key);
        key
    }

    /// A mapping entry's value, after skipping its key. None after an error.
    pub fn value(&mut self, entry: NodeId) -> Option<NodeId> {
        let Data::KeyValue { value, .. } = self.node(entry).data else { panic!("not a key/value node") };
        if value.is_some() {
            return value;
        }
        let depth = self.node(entry).depth as usize + 1;
        let value = match self.key(entry) {
            None => {
                let start = self.scanner.peek().start;
                self.scanner.set_error("Null key in Key Value.", start);
                Some(self.null(depth))
            }
            Some(key) => {
                self.skip(key);
                let (kind, start) = {
                    let token = self.scanner.peek();
                    (token.kind, token.start)
                };
                if self.failed()
                    || matches!(kind, Tok::BlockEnd | Tok::FlowMappingEnd | Tok::Key | Tok::FlowEntry | Tok::Error)
                {
                    Some(self.null(depth))
                } else if kind != Tok::Value {
                    self.scanner.set_error("Unexpected token in Key Value.", start);
                    Some(self.null(depth))
                } else {
                    self.scanner.take();
                    if matches!(self.peek(), Tok::BlockEnd | Tok::Key) {
                        Some(self.null(depth))
                    } else {
                        self.parse_block_node(depth)
                    }
                }
            }
        };
        self.set_entry(entry, |_, v| *v = value);
        value
    }

    fn set_entry(&mut self, entry: NodeId, set: impl FnOnce(&mut Option<NodeId>, &mut Option<NodeId>)) {
        if let Data::KeyValue { key, value } = &mut self.nodes[entry.0 as usize].data {
            set(key, value);
        }
    }

    /// Consume the rest of a node. A collection already being walked is left
    /// as it is, like LLVM's release builds do.
    pub fn skip(&mut self, node: NodeId) {
        match self.kind(node) {
            NodeKind::Null | NodeKind::Scalar | NodeKind::BlockScalar | NodeKind::Alias => {}
            NodeKind::KeyValue => {
                if let Some(key) = self.key(node) {
                    self.skip(key);
                    if let Some(value) = self.value(node) {
                        self.skip(value);
                    }
                }
            }
            NodeKind::Mapping | NodeKind::Sequence => {
                if self.collection(node).at_beginning {
                    while let Some(entry) = self.next(node) {
                        self.skip(entry);
                    }
                }
            }
        }
    }
}
