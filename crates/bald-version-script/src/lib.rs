//! Parsing and matching for GNU ld version scripts (`--version-script`).
//!
//! We support the grammar compilers and real libraries actually use: one or
//! more version nodes, each optionally named, each with `global:` and `local:`
//! symbol lists, an optional parent version, and `*`/glob wildcard patterns.
//! `extern "C++" { ... }` blocks match Itanium C++ names after demangling.

use bald_symbol_pattern::Pattern;
use rustc_hash::{FxHashMap, FxHashSet};

/// The symbol set named by `--dynamic-list` and `--export-dynamic-symbol` and
/// their variants.
///
/// Both families contribute to one set. They differ only in whether the flag
/// also puts a shared library into symbolic-with-exceptions binding, which is
/// the caller's business (`Args::dynamic_list_symbolic`), not this type's.
/// `--dynamic-list-data` is a predicate rather than a name list, and the two
/// C++ options are fixed families: GNU spells them as demangled `operator
/// new*` / `typeinfo for*` patterns, which are exactly these mangled prefixes.
#[derive(Debug, Clone, Default)]
pub struct DynamicList {
    /// Literal names, for an O(1) answer on the common case.
    exact: FxHashSet<Vec<u8>>,
    /// Wildcard patterns, scanned in order.
    globs: Vec<Pattern>,
    /// `--dynamic-list-data`: every global data symbol is in the set.
    all_data: bool,
}

impl DynamicList {
    /// Parse a dynamic-list file. The grammar is a version script's without
    /// version nodes — `{ name; name; };` — and an unlabelled body defaults to
    /// `global:`, so the version-script parser reads one as it stands.
    pub fn parse_file(text: &str) -> bald_error::Result<Vec<Pattern>> {
        let script = VersionScript::parse_inner(text)
            .map_err(|error| bald_error::message(error.kind(), error.message()))?;
        Ok(script
            .nodes
            .into_iter()
            .flat_map(|node| node.globals)
            .collect())
    }

    pub fn add(&mut self, pattern: Pattern) {
        match pattern {
            Pattern::Exact(s) => {
                self.exact.insert(s.into_bytes());
            }
            glob => self.globs.push(glob),
        }
    }

    pub fn add_str(&mut self, pattern: &str) {
        self.add(Pattern::parse(pattern));
    }

    pub fn add_all_data(&mut self) {
        self.all_data = true;
    }

    /// `--dynamic-list-cpp-new`: the global `operator new`/`operator delete`
    /// family, including the sized and `nothrow_t` spellings.
    pub fn add_cpp_new(&mut self) {
        for prefix in ["_Znw*", "_Zna*", "_Zdl*", "_Zda*"] {
            self.add_str(prefix);
        }
    }

    /// `--dynamic-list-cpp-typeinfo`: `typeinfo for X` and `typeinfo name for
    /// X`. Vtables are deliberately absent — GNU ld does not list them.
    pub fn add_cpp_typeinfo(&mut self) {
        for prefix in ["_ZTI*", "_ZTS*"] {
            self.add_str(prefix);
        }
    }

    pub fn matches(&self, name: &[u8], is_data: bool) -> bool {
        (self.all_data && is_data)
            || self.exact.contains(name)
            || self.globs.iter().any(|g| g.matches(name))
    }
}

/// One version node: `NAME { global: ...; local: ...; } PARENT;`
#[derive(Debug, Clone, Default)]
pub struct VersionNode {
    /// Node name; `None` for an anonymous `{ ... };` node.
    pub name: Option<String>,
    /// Parent version name (`} PARENT;`), if any.
    pub parent: Option<String>,
    globals: Vec<Pattern>,
    locals: Vec<Pattern>,
    /// Patterns inside `extern "C++"`, matched against demangled names.
    cpp_globals: Vec<Pattern>,
    cpp_locals: Vec<Pattern>,
}

#[derive(Debug, Clone, Default)]
pub struct VersionScript {
    pub nodes: Vec<VersionNode>,
    /// Exact `global:` name → first node index that lists it. Lets `classify`
    /// answer the common exact-match case with one hash lookup instead of
    /// scanning every node's pattern list (real scripts export hundreds to
    /// thousands of names explicitly).
    exact_global: FxHashMap<Vec<u8>, usize>,
    /// Exact `local:` names (hidden). Same purpose for the local phase.
    exact_local: FxHashSet<Vec<u8>>,
    has_cpp: bool,
    /// `--default-symver`'s node: the version of globals no node matches.
    default_node: Option<usize>,
    memo: GlobalMemo,
}

/// [`VersionScript::classify_global`] answers (0 unknown, 1 hidden, 2 base,
/// 3 + node): GC roots and dynamic exports classify the same globals.
#[derive(Debug, Default)]
struct GlobalMemo(std::sync::OnceLock<(usize, Box<[AtomicU32]>)>);
use std::sync::atomic::AtomicU32;

impl Clone for GlobalMemo {
    fn clone(&self) -> Self {
        Self::default() // entries describe one link's table
    }
}

/// An exported symbol either belongs to a specific script node or keeps the
/// ELF base/global version. Hidden symbols are represented by `None` from
/// [`VersionScript::classify`], so no numeric value has two meanings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportVersion {
    Base,
    Node(usize),
}

/// Each exported global's version-script node, indexed by global. Large
/// shared links export over a million symbols, which a hash map took
/// 10 ms to collect on one thread.
#[derive(Default)]
pub struct ExportNodes {
    nodes: Vec<u32>,
}

impl ExportNodes {
    const NONE: u32 = u32::MAX;

    /// Record that `global`, one of `globals`, is exported under `node`.
    pub fn insert(&mut self, globals: usize, global: usize, node: usize) {
        if self.nodes.is_empty() {
            self.nodes = vec![Self::NONE; globals];
        }
        self.nodes[global] = u32::try_from(node).unwrap_or(Self::NONE);
    }

    #[inline]
    pub fn get(&self, global: usize) -> Option<usize> {
        self.nodes
            .get(global)
            .copied()
            .filter(|&node| node != Self::NONE)
            .map(|node| node as usize)
    }
}

impl VersionScript {
    pub fn parse(text: &str) -> bald_error::Result<VersionScript> {
        Self::parse_inner(text)
            .and_then(|script| script.validate().map(|()| script))
            .map_err(|error| bald_error::message(error.kind(), error.message()))
    }

    /// Check one file's grammar only: several scripts merge into one, and a
    /// node may inherit from a node of an earlier file, so the checks on
    /// the nodes as a whole wait for [`Self::parse`] of the merged text.
    pub fn check_syntax(text: &str) -> bald_error::Result<()> {
        Self::parse_inner(text)
            .map(drop)
            .map_err(|error| bald_error::message(error.kind(), error.message()))
    }

    /// GNU ld's checks on the nodes as a whole: an anonymous node stands
    /// alone, names are unique, a parent precedes its child, and no name
    /// is both global and local.
    fn validate(&self) -> Result<(), ParseError> {
        if self.nodes.len() > 1 && self.nodes.iter().any(|node| node.name.is_none()) {
            return Err("anonymous version tag cannot be combined with other version tags".into());
        }
        for (index, node) in self.nodes.iter().enumerate() {
            let earlier = &self.nodes[..index];
            let named = |name: &str| earlier.iter().any(|n| n.name.as_deref() == Some(name));
            if let Some(name) = node.name.as_deref().filter(|name| named(name)) {
                return Err(format!("duplicate version tag `{name}'").into());
            }
            if let Some(parent) = node.parent.as_deref().filter(|parent| !named(parent)) {
                return Err(format!("unable to find version dependency `{parent}'").into());
            }
        }
        // A pattern's identity: its text, wildcard-ness and language. GNU ld
        // compares each node with the nodes before it, so a name may be
        // both global and local within one node, but not across two.
        let key =
            |pattern: &Pattern, cpp: bool| (pattern.text().to_owned(), pattern.is_wildcard(), cpp);
        let mut locals: FxHashMap<_, (usize, usize)> = FxHashMap::default();
        for (index, node) in self.nodes.iter().enumerate() {
            let patterns = (node.locals.iter().map(|p| key(p, false)))
                .chain(node.cpp_locals.iter().map(|p| key(p, true)));
            for pattern in patterns {
                locals.entry(pattern).or_insert((index, index)).1 = index;
            }
        }
        for (index, node) in self.nodes.iter().enumerate() {
            let patterns = (node.globals.iter().map(|p| (p, false)))
                .chain(node.cpp_globals.iter().map(|p| (p, true)));
            for (pattern, cpp) in patterns {
                if locals
                    .get(&key(pattern, cpp))
                    .is_some_and(|&(first, last)| first != index || last != index)
                {
                    return Err(format!(
                        "duplicate expression `{}' in version information",
                        pattern.text()
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    fn parse_inner(text: &str) -> Result<VersionScript, ParseError> {
        let toks = tokenize(text);
        let mut p = Parser {
            toks: &toks,
            pos: 0,
        };
        let mut nodes = Vec::new();
        while p.peek().is_some() {
            nodes.push(p.node()?);
        }
        if nodes.is_empty() {
            return Err("empty version script".into());
        }
        // Index the exact (literal) patterns for O(1) lookup in `classify`.
        // The first node listing a global wins.
        let mut exact_global: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
        let mut exact_local: FxHashSet<Vec<u8>> = FxHashSet::default();
        let mut has_cpp = false;
        for (i, n) in nodes.iter().enumerate() {
            has_cpp |= !n.cpp_globals.is_empty() || !n.cpp_locals.is_empty();
            for p in &n.globals {
                if let Pattern::Exact(s) = p {
                    exact_global.entry(s.as_bytes().to_vec()).or_insert(i);
                }
            }
            for p in &n.locals {
                if let Pattern::Exact(s) = p {
                    exact_local.insert(s.as_bytes().to_vec());
                }
            }
        }
        Ok(VersionScript {
            nodes,
            exact_global,
            exact_local,
            has_cpp,
            default_node: None,
            memo: GlobalMemo::default(),
        })
    }

    /// Does this script name at least one version (i.e. need verdef records)?
    pub fn has_named_version(&self) -> bool {
        self.nodes.iter().any(|n| n.name.is_some())
    }

    /// [`Self::classify`] for global `index` of `globals` (`name` is its
    /// script name), reusing an answer remembered for the same table (address
    /// and length). Only `remember` calls create or fill the memo.
    pub fn classify_global<T>(
        &self,
        globals: &[T],
        index: usize,
        name: &[u8],
        remember: bool,
    ) -> Option<ExportVersion> {
        let key = globals.as_ptr() as usize;
        // SAFETY: AtomicU32 has u32's size, alignment and bit validity.
        let zeroed = || {
            (key, unsafe {
                std::mem::transmute::<Box<[u32]>, Box<[AtomicU32]>>(vec![0; globals.len()].into())
            })
        };
        let memo = remember
            .then(|| self.memo.0.get_or_init(zeroed))
            .or(self.memo.0.get());
        let Some(slot) = memo
            .filter(|m| m.0 == key && m.1.len() == globals.len())
            .and_then(|m| m.1.get(index))
        else {
            return self.classify(name);
        };
        let version = match slot.load(std::sync::atomic::Ordering::Relaxed) {
            0 => self.classify(name),
            1 => return None,
            2 => return Some(ExportVersion::Base),
            node => return Some(ExportVersion::Node(node as usize - 3)),
        };
        if remember {
            let code = version.map_or(1, |v| match v {
                ExportVersion::Base => 2,
                ExportVersion::Node(node) => u32::try_from(node + 3).unwrap_or(0),
            });
            slot.store(code, std::sync::atomic::Ordering::Relaxed);
        }
        version
    }

    /// The node whose `global:` list names `name` literally, not by a
    /// wildcard.
    pub fn exact_global_node(&self, name: &[u8]) -> Option<usize> {
        self.exact_global.get(name).copied()
    }

    /// Resolve a defined global's fate: `Some` if the symbol is exported,
    /// distinguishing the base version from a named script node; `None` if it
    /// is local/hidden.
    ///
    /// Precedence follows ld: an exact `global:` match wins over any wildcard;
    /// then exact `local:`; then non-catch-all global wildcards, non-catch-all
    /// local wildcards, `global: *`, and finally `local: *`. For matching
    /// non-catch-all global wildcards, the last node wins; wildcard textual
    /// specificity is not considered.
    ///
    /// A `.symver` name (`base@VER`, `base@@VER`) is matched only against the
    /// node naming VER: see [`Self::classify_versioned`].
    pub fn classify(&self, name: &[u8]) -> Option<ExportVersion> {
        // Exact matches first, across all nodes, global beating local.
        if let Some(&i) = self.exact_global.get(name) {
            return Some(ExportVersion::Node(i));
        }
        if let Some(at) = memchr::memchr(b'@', name) {
            let version = name[at + 1..].strip_prefix(b"@").unwrap_or(&name[at + 1..]);
            return self
                .classify_versioned(&name[..at], version)
                .unwrap_or(Some(ExportVersion::Base));
        }
        let demangled = self.demangle(name);
        if let Some(demangled) = demangled.as_deref() {
            for (i, node) in self.nodes.iter().enumerate() {
                if node
                    .cpp_globals
                    .iter()
                    .any(|p| !p.is_wildcard() && p.matches(demangled))
                {
                    return Some(ExportVersion::Node(i));
                }
            }
        }
        if self.exact_local.contains(name) {
            return None;
        }
        if let Some(demangled) = demangled.as_deref()
            && self.nodes.iter().any(|node| {
                node.cpp_locals
                    .iter()
                    .any(|p| !p.is_wildcard() && p.matches(demangled))
            })
        {
            return None;
        }
        // GNU treats bare `*` as a deferred catch-all. Any other matching
        // global wildcard beats any matching local wildcard; if only the two
        // catch-alls match, global wins. The last non-star global match owns
        // the version.
        let mut global = None;
        let mut local = false;
        let mut star_global = None;
        let mut star_local = false;
        let demangled = demangled.as_deref();
        for (i, node) in self.nodes.iter().enumerate() {
            for (globals, locals, name) in [
                (&node.globals, &node.locals, Some(name)),
                (&node.cpp_globals, &node.cpp_locals, demangled),
            ] {
                let Some(name) = name else {
                    continue;
                };
                let (specific, star) = wildcard_matches(globals, name);
                if specific {
                    global = Some(i);
                }
                if star {
                    star_global = Some(i);
                }
                let (specific, star) = wildcard_matches(locals, name);
                local |= specific;
                star_local |= star;
            }
        }
        if let Some(i) = global.or(star_global.filter(|_| !local)) {
            return Some(ExportVersion::Node(i));
        }
        if local || star_local {
            return None;
        }
        // Matched nothing: default is to export (ld keeps unmatched globals
        // visible unless a `local: *` says otherwise).
        Some(
            self.default_node
                .map_or(ExportVersion::Base, ExportVersion::Node),
        )
    }

    /// The `--default-symver` node, if any: what unversioned exports take.
    pub fn default_node(&self) -> Option<usize> {
        self.default_node
    }

    /// `--default-symver`: add version `name` (the soname) ahead of the
    /// script's nodes, as GNU ld numbers it, for the globals no node matches
    /// instead of the base version. It has no patterns of its own.
    pub fn with_default_version(mut self, name: &str) -> VersionScript {
        self.nodes.insert(
            0,
            VersionNode {
                name: Some(name.to_owned()),
                ..VersionNode::default()
            },
        );
        self.exact_global.values_mut().for_each(|node| *node += 1);
        self.default_node = Some(0);
        self
    }
}

impl VersionScript {
    /// The fate of a `.symver` definition `base@version`, or `None` when no
    /// node is named `version` (an error in a shared library). GNU ld matches
    /// the base name against that node alone: its `global:` patterns keep the
    /// symbol, and only failing those may its `local:` ones hide it. Patterns
    /// in other nodes — a `local: *` beside the exports — never reach it.
    pub fn classify_versioned(&self, base: &[u8], version: &[u8]) -> Option<Option<ExportVersion>> {
        let index = self
            .nodes
            .iter()
            .position(|node| node.name.as_deref().map(str::as_bytes) == Some(version))?;
        let node = &self.nodes[index];
        let demangled = self.demangle(base);
        let hits = |plain: &[Pattern], cpp: &[Pattern]| {
            plain.iter().any(|p| p.matches(base))
                || demangled
                    .as_deref()
                    .is_some_and(|name| cpp.iter().any(|p| p.matches(name)))
        };
        let hidden =
            !hits(&node.globals, &node.cpp_globals) && hits(&node.locals, &node.cpp_locals);
        Some((!hidden).then_some(ExportVersion::Node(index)))
    }

    /// The text `extern "C++"` patterns match: the demangled name, spelled as
    /// GNU ld's libiberty spells it (`vtable for A`, `std::string`), or the
    /// name itself when it does not demangle (GNU ld and lld both fall back,
    /// so `extern "C++" { main; }` matches `main`).
    fn demangle(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.has_cpp.then(|| {
            bald_itanium_demangle::demangle(name).map_or_else(|| name.to_vec(), String::into_bytes)
        })
    }

    /// Every exact `global:` name with its node's version name, for
    /// `--no-undefined-version`, and whether a plain definition of the name
    /// takes this node's version (the first node listing it does). Glob
    /// patterns are exempt by GNU semantics — they may match nothing.
    pub fn exact_globals(&self) -> impl Iterator<Item = (&[u8], Option<&str>, bool)> {
        self.nodes
            .iter()
            .enumerate()
            .flat_map(move |(index, node)| {
                node.globals
                    .iter()
                    .filter_map(move |pattern| match pattern {
                        Pattern::Exact(name) => Some((
                            name.as_bytes(),
                            node.name.as_deref(),
                            self.exact_global.get(name.as_bytes()) == Some(&index),
                        )),
                        _ => None,
                    })
            })
    }
}

/// Whether a wildcard in `patterns` matches `name`: (a specific wildcard, the
/// bare `*` catch-all). Scanning stops at the first specific match.
fn wildcard_matches(patterns: &[Pattern], name: &[u8]) -> (bool, bool) {
    let mut star = false;
    for pattern in patterns {
        if pattern.is_wildcard() && pattern.matches(name) {
            if matches!(pattern, Pattern::Any) {
                star = true;
            } else {
                return (true, star);
            }
        }
    }
    (false, star)
}

enum ParseError {
    Malformed(String),
    Unsupported(String),
}

impl ParseError {
    fn kind(&self) -> bald_error::ErrorKind {
        match self {
            Self::Malformed(_) => bald_error::ErrorKind::MalformedInput,
            Self::Unsupported(_) => bald_error::ErrorKind::UnsupportedFeature,
        }
    }

    fn message(self) -> String {
        match self {
            Self::Malformed(message) | Self::Unsupported(message) => message,
        }
    }
}

impl From<String> for ParseError {
    fn from(message: String) -> Self {
        Self::Malformed(message)
    }
}

impl From<&str> for ParseError {
    fn from(message: &str) -> Self {
        Self::Malformed(message.to_owned())
    }
}

// --- tokenizer + recursive-descent parser -------------------------------

#[derive(Debug, PartialEq)]
enum Tok {
    LBrace,
    RBrace,
    Semi,
    Colon,
    Word(String),
    /// A double-quoted symbol expression: GNU treats wildcard bytes inside it
    /// literally rather than passing them to fnmatch.
    Literal(String),
}

fn tokenize(text: &str) -> Vec<Tok> {
    let b = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            }
            b'{' => {
                toks.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                toks.push(Tok::RBrace);
                i += 1;
            }
            b';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            b':' if b.get(i + 1) != Some(&b':') => {
                toks.push(Tok::Colon);
                i += 1;
            }
            b'"' => {
                i += 1;
                // Bytes, not chars: a UTF-8 name must keep its encoding.
                let mut word = Vec::new();
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                    }
                    word.push(b[i]);
                    i += 1;
                }
                if i < b.len() {
                    i += 1;
                }
                toks.push(Tok::Literal(String::from_utf8_lossy(&word).into_owned()));
            }
            _ => {
                let start = i;
                while i < b.len() {
                    if matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'}' | b';') {
                        break;
                    }
                    if b[i] == b':' {
                        // `global:` is grammar; `namespace::name` is one C++
                        // pattern token. Consume a double colon as content.
                        if b.get(i + 1) == Some(&b':') {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                toks.push(Tok::Word(
                    String::from_utf8_lossy(&b[start..i]).into_owned(),
                ));
            }
        }
    }
    toks
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<&Tok> {
        let t = self.toks.get(self.pos);
        self.pos += 1;
        t
    }

    fn push_pattern(node: &mut VersionNode, global: bool, cpp: bool, pattern: Pattern) {
        match (global, cpp) {
            (true, false) => node.globals.push(pattern),
            (false, false) => node.locals.push(pattern),
            (true, true) => node.cpp_globals.push(pattern),
            (false, true) => node.cpp_locals.push(pattern),
        }
    }

    fn extern_block(
        &mut self,
        node: &mut VersionNode,
        current_global: bool,
    ) -> Result<(), ParseError> {
        // `extern` is still at self.pos.
        self.pos += 1;
        let cpp = match self.next() {
            Some(Tok::Literal(language)) if language == "C++" => true,
            Some(Tok::Literal(language)) if language == "C" => false,
            Some(Tok::Literal(language)) => {
                return Err(ParseError::Unsupported(format!(
                    "unsupported extern language {language:?}"
                )));
            }
            _ => return Err("expected quoted language after extern".into()),
        };
        if self.next() != Some(&Tok::LBrace) {
            return Err("expected '{' after extern language".into());
        }
        loop {
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.pos += 1;
                    break;
                }
                Some(Tok::Word(word)) => {
                    Self::push_pattern(node, current_global, cpp, Pattern::parse(word));
                    self.pos += 1;
                }
                Some(Tok::Literal(word)) => {
                    Self::push_pattern(node, current_global, cpp, Pattern::Exact(word.clone()));
                    self.pos += 1;
                }
                Some(Tok::Semi) => self.pos += 1,
                _ => return Err("unexpected token in extern version-script block".into()),
            }
        }
        if self.peek() == Some(&Tok::Semi) {
            self.pos += 1;
        }
        Ok(())
    }

    fn node(&mut self) -> Result<VersionNode, ParseError> {
        let mut node = VersionNode::default();
        // Optional node name before the brace.
        if let Some(Tok::Word(w)) = self.peek() {
            node.name = Some(w.clone());
            self.pos += 1;
        }
        match self.next() {
            Some(Tok::LBrace) => {}
            _ => return Err("expected '{' in version script".into()),
        }
        // Default visibility bucket when no `global:`/`local:` label appears.
        let mut current_global = true;
        loop {
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.pos += 1;
                    break;
                }
                Some(Tok::Word(w)) => {
                    // `global:` / `local:` labels are a Word followed by Colon.
                    if self.toks.get(self.pos + 1) == Some(&Tok::Colon)
                        && (w == "global" || w == "local")
                    {
                        current_global = w == "global";
                        self.pos += 2; // word + colon
                        continue;
                    }
                    if w == "extern" {
                        self.extern_block(&mut node, current_global)?;
                        continue;
                    }
                    Self::push_pattern(&mut node, current_global, false, Pattern::parse(w));
                    self.pos += 1;
                    // optional trailing semicolon
                    if self.peek() == Some(&Tok::Semi) {
                        self.pos += 1;
                    }
                }
                Some(Tok::Literal(w)) => {
                    Self::push_pattern(&mut node, current_global, false, Pattern::Exact(w.clone()));
                    self.pos += 1;
                    if self.peek() == Some(&Tok::Semi) {
                        self.pos += 1;
                    }
                }
                Some(Tok::Semi) => {
                    self.pos += 1;
                }
                _ => return Err("unexpected token in version node body".into()),
            }
        }
        // Optional parent version name, then the terminating ';'.
        if let Some(Tok::Word(w)) = self.peek() {
            node.parent = Some(w.clone());
            self.pos += 1;
        }
        if self.peek() == Some(&Tok::Semi) {
            self.pos += 1;
        }
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(index: usize) -> Option<ExportVersion> {
        Some(ExportVersion::Node(index))
    }

    #[test]
    fn global_memo_repeats_and_keys_on_the_table() {
        let vs = VersionScript::parse("V { global: a; local: *; };").unwrap();
        let globals = [0u8; 3];
        assert_eq!(vs.classify_global(&globals, 0, b"a", false), node(0));
        assert!(vs.memo.0.get().is_none(), "readers do not create the memo");
        assert_eq!(vs.classify_global(&globals, 1, b"b", true), None);
        // Readers reuse the remembered answer; another table ignores it.
        assert_eq!(vs.classify_global(&globals, 1, b"a", false), None);
        assert_eq!(vs.classify_global(&[0u8; 2], 1, b"a", false), node(0));
    }

    #[test]
    fn unsupported_extern_language_is_categorized() {
        let error = VersionScript::parse("V { global: extern \"Rust\" { api; }; };").unwrap_err();

        assert_eq!(
            bald_error::kind(&error),
            bald_error::ErrorKind::UnsupportedFeature
        );
    }

    #[test]
    fn hide_internals() {
        let vs =
            VersionScript::parse("LIBV_1.0 { global: public_api; foo_*; local: *; };").unwrap();
        assert!(vs.has_named_version());
        assert_eq!(vs.classify(b"public_api"), node(0));
        assert_eq!(vs.classify(b"foo_bar"), node(0)); // glob global
        assert_eq!(vs.classify(b"internal_helper"), None); // local: *
    }

    #[test]
    fn anonymous_node() {
        let vs = VersionScript::parse("{ global: a; b; local: *; };").unwrap();
        assert!(!vs.has_named_version());
        assert_eq!(vs.classify(b"a"), node(0));
        assert_eq!(vs.classify(b"zzz"), None);
    }

    #[test]
    fn unmatched_symbol_uses_explicit_base_version() {
        let vs = VersionScript::parse("V { global: named; };").unwrap();
        assert_eq!(vs.classify(b"other"), Some(ExportVersion::Base));
    }

    #[test]
    fn exact_beats_local_wildcard() {
        let vs = VersionScript::parse("V { global: keep; local: *; };").unwrap();
        assert_eq!(vs.classify(b"keep"), node(0));
        assert_eq!(vs.classify(b"drop"), None);
    }

    #[test]
    fn equally_specific_global_wildcard_beats_local_wildcard() {
        let vs = VersionScript::parse("V { global: helper_???; local: *; helper_*; };").unwrap();
        assert_eq!(vs.classify(b"helper_one"), node(0));
        assert_eq!(vs.classify(b"helper_two"), node(0));
    }

    #[test]
    fn global_wildcard_beats_more_specific_local_wildcard() {
        let vs = VersionScript::parse("V { global: api_*; local: api_a*; *; };").unwrap();
        assert_eq!(vs.classify(b"api_alpha"), node(0));
        assert_eq!(vs.classify(b"api_beta"), node(0));
    }

    #[test]
    fn later_global_wildcard_selects_version() {
        let vs =
            VersionScript::parse("V1 { global: api_a*; }; V2 { global: api_*; local: *; } V1;")
                .unwrap();
        assert_eq!(vs.classify(b"api_alpha"), node(1));
        assert_eq!(vs.classify(b"api_beta"), node(1));
    }

    #[test]
    fn specific_local_wildcard_beats_global_star() {
        let vs = VersionScript::parse(
            "V1 { global: *; }; V2 { global: helper_one; local: [ahp]*; } V1;",
        )
        .unwrap();
        assert_eq!(vs.classify(b"helper_one"), node(1));
        assert_eq!(vs.classify(b"helper_two"), None);
        assert_eq!(vs.classify(b"private_hidden"), None);
    }

    #[test]
    fn specific_global_wildcard_beats_local_star() {
        let vs =
            VersionScript::parse("V1 { global: api_*; }; V2 { global: api_a*; local: *; } V1;")
                .unwrap();
        assert_eq!(vs.classify(b"api_alpha"), node(1));
        assert_eq!(vs.classify(b"api_beta"), node(0));
        assert_eq!(vs.classify(b"api_gamma"), node(0));
    }

    #[test]
    fn quoted_patterns_are_literal() {
        let vs = VersionScript::parse(r#"V { global: "api_alpha"; "api_*"; local: *; };"#).unwrap();
        assert_eq!(vs.classify(b"api_alpha"), node(0));
        assert_eq!(vs.classify(b"api_*"), node(0));
        assert_eq!(vs.classify(b"api_beta"), None);
    }

    #[test]
    fn two_nodes_with_parent() {
        let vs =
            VersionScript::parse("V1 { global: a; local: *; }; V2 { global: b; } V1;").unwrap();
        assert_eq!(vs.nodes.len(), 2);
        assert_eq!(vs.classify(b"a"), node(0));
        assert_eq!(vs.classify(b"b"), node(1));
        assert_eq!(vs.nodes[1].parent.as_deref(), Some("V1"));
    }

    #[test]
    fn extern_cpp_patterns_match_demangled_itanium_names() {
        let vs = VersionScript::parse(
            r#"V {
                global: extern "C++" { ns::api*; "ns::exact(int)"; };
                local: *;
            };"#,
        )
        .unwrap();
        assert_eq!(vs.classify(b"_ZN2ns3apiEi"), node(0));
        assert_eq!(vs.classify(b"_ZN2ns5exactEi"), node(0));
        assert_eq!(vs.classify(b"_ZN2ns6hiddenEi"), None);
        assert_eq!(vs.classify(b"plain_c_name"), None);
    }

    #[test]
    fn extern_cpp_patterns_match_names_that_do_not_demangle() {
        let vs = VersionScript::parse(
            r#"V { global: extern "C++" { main; "c_api"; plain_*; }; local: *; };"#,
        )
        .unwrap();
        assert_eq!(vs.classify(b"main"), node(0));
        assert_eq!(vs.classify(b"c_api"), node(0));
        assert_eq!(vs.classify(b"plain_one"), node(0));
        assert_eq!(vs.classify(b"other"), None);
    }

    #[test]
    fn symver_names_match_only_their_own_node() {
        let vs =
            VersionScript::parse("V1 { global: bar; local: *; }; V2 { local: f*; } V1;").unwrap();
        assert_eq!(vs.classify(b"foo@V1"), None);
        assert_eq!(vs.classify(b"foo@@V2"), None);
        assert_eq!(vs.classify(b"bar@@V2"), node(1));
        assert_eq!(vs.classify_versioned(b"foo", b"V3"), None);
    }

    #[test]
    fn malformed_node_sets_are_refused_like_gnu_ld() {
        for (script, message) in [
            ("V1 { foo; }; V1 { };", "duplicate version tag `V1'"),
            (
                "V1 { foo; }; V2 { } V9;",
                "unable to find version dependency `V9'",
            ),
            (
                "V2 { } V1; V1 { foo; };",
                "unable to find version dependency `V1'",
            ),
            ("V1 { foo; }; { local: *; };", "anonymous version tag"),
            (
                "V1 { foo; }; V2 { local: foo; };",
                "duplicate expression `foo'",
            ),
        ] {
            let error = VersionScript::parse(script).err().unwrap();
            assert!(error.to_string().contains(message), "{script}: {error}");
        }
        // One node may list a name both ways; GNU ld compares nodes only.
        assert!(VersionScript::parse("V1 { global: foo; local: foo; };").is_ok());
    }

    #[test]
    fn quoted_utf8_names_keep_their_encoding() {
        let vs = VersionScript::parse("V { global: \"caf\u{e9}\"; local: *; };").unwrap();
        assert_eq!(vs.classify("caf\u{e9}".as_bytes()), node(0));
    }

    #[test]
    fn default_version_takes_unmatched_globals_only() {
        let vs = VersionScript::parse("V1 { global: foo; }; V2 { local: h*; } V1;")
            .unwrap()
            .with_default_version("libx.so");
        assert_eq!(vs.classify(b"foo"), node(1));
        assert_eq!(vs.classify(b"hidden"), None);
        assert_eq!(vs.classify(b"other"), node(0));
    }

    #[test]
    fn extern_c_patterns_still_match_raw_names() {
        let vs =
            VersionScript::parse(r#"V { global: extern "C" { api_*; }; local: *; };"#).unwrap();
        assert_eq!(vs.classify(b"api_one"), node(0));
        assert_eq!(vs.classify(b"_Z7api_onev"), None);
    }
}
