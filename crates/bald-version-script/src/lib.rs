//! Parsing and matching for GNU ld version scripts (`--version-script`).
//!
//! We support the grammar compilers and real libraries actually use: one or
//! more version nodes, each optionally named, each with `global:` and `local:`
//! symbol lists, an optional parent version, and `*`/glob wildcard patterns.
//! `extern "C++" { ... }` blocks match Itanium C++ names after demangling.
use bald_symbol_pattern::Pattern;
use bald_version_script_lex::{Tok, tokenize};
use rustc_hash::{FxHashMap, FxHashSet};
mod filter;
use filter::Wildcards;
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
    /// `extern "C++"` patterns, matched against demangled names.
    cpp: Vec<Pattern>,
}
impl DynamicList {
    /// Parse `{ name; ... };` blocks, without version tags, parents or scopes.
    pub fn parse_file(text: &str) -> bald_error::Result<Vec<Pattern>> {
        // DynamicList has no frontend selector; retain its existing bracket
        // policy while sharing the lexical identity fixes.
        let script = VersionScript::parse_inner(text, true, true)
            .map_err(|error| bald_error::message(error.kind(), error.message()))?;
        Ok(script
            .nodes
            .into_iter()
            .flat_map(|node| node.globals)
            .collect())
    }
    /// Add a dynamic-list file's names, its `extern "C++"` ones included.
    pub fn add_file(&mut self, text: &str) -> bald_error::Result<()> {
        // DynamicList has no frontend selector; retain its existing bracket
        // policy while sharing the lexical identity fixes.
        let script = VersionScript::parse_inner(text, true, true)
            .map_err(|error| bald_error::message(error.kind(), error.message()))?;
        for node in script.nodes {
            node.globals
                .into_iter()
                .for_each(|pattern| self.add(pattern));
            self.cpp.extend(node.cpp_globals);
        }
        Ok(())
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
            || (!self.cpp.is_empty() && {
                let demangled = bald_itanium_demangle::demangle(name)
                    .map_or_else(|| name.to_vec(), String::into_bytes);
                self.cpp.iter().any(|p| p.matches(&demangled))
            })
    }
}
/// One version node: `NAME { global: ...; local: ...; } PARENT;`
#[derive(Debug, Clone, Default)]
pub struct VersionNode {
    /// Node name; `None` for an anonymous `{ ... };` node.
    pub name: Option<String>,
    /// Parent version names (`} PARENT...;`), in source order.
    pub parents: Vec<String>,
    globals: Vec<Pattern>,
    locals: Vec<Pattern>,
    /// Patterns inside `extern "C++"`, matched against demangled names.
    cpp_globals: Vec<Pattern>,
    cpp_locals: Vec<Pattern>,
    filters: [Wildcards; 4],
}
impl VersionNode {
    pub fn patterns(&self, cpp: bool, local: bool) -> &[Pattern] {
        match (cpp, local) {
            (false, false) => &self.globals,
            (false, true) => &self.locals,
            (true, false) => &self.cpp_globals,
            (true, true) => &self.cpp_locals,
        }
    }
}
#[derive(Debug, Clone, Default)]
pub struct VersionScript {
    pub lld: bool,
    pub nodes: Vec<VersionNode>,
    /// Exact global name to its first version node.
    exact_global: FxHashMap<Vec<u8>, usize>,
    /// Exact local name to its first version node.
    exact_local: FxHashMap<Vec<u8>, usize>,
    exact_cpp_global: FxHashMap<Vec<u8>, usize>,
    exact_cpp_local: FxHashSet<Vec<u8>>,
    exact_global_max: usize,
    exact_local_max: usize,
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
/// Each exported global's version-script node, indexed by global.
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
        Self::parse_with(text, false)
    }
    /// [`Self::parse`] for GNU ld or, with `lld`, ld.lld, which warns about a
    /// name both global and local where GNU ld refuses the script.
    pub fn parse_with(text: &str, lld: bool) -> bald_error::Result<VersionScript> {
        Self::parse_inner(text, false, lld)
            .map(|script| VersionScript { lld, ..script })
            .and_then(|script| script.validate().map(|()| script))
            .map_err(|error| bald_error::message(error.kind(), error.message()))
    }
    /// Check one file's grammar only: several scripts merge into one, and a
    /// node may inherit from a node of an earlier file, so the checks on
    /// frontend policy and node checks wait for the merged script's parse.
    pub fn check_syntax(text: &str) -> bald_error::Result<()> {
        Self::parse_inner(text, false, true)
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
        // LLD 23 accepts repeated tags and forward parent dependencies too.
        if self.lld {
            return Ok(());
        }
        // Validate dependencies in linear time, including large scripts.
        let mut earlier: FxHashSet<&str> = FxHashSet::default();
        for node in &self.nodes {
            if let Some(name) = node.name.as_deref().filter(|name| earlier.contains(name)) {
                return Err(format!("duplicate version tag `{name}'").into());
            }
            for parent in &node.parents {
                if !earlier.contains(parent.as_str()) {
                    return Err(format!("unable to find version dependency `{parent}'").into());
                }
            }
            earlier.extend(node.name.as_deref());
        }
        // A pattern's identity: its text, wildcard-ness and language. GNU ld
        // compares each node with the nodes before it, so a name may be
        // both global and local within one node, but not across two.
        let key = |pattern: &Pattern, cpp: bool| {
            (
                pattern.expression().into_owned(),
                pattern.is_wildcard(),
                cpp,
            )
        };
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
                        pattern.expression()
                    )
                    .into());
                }
            }
        }
        Ok(())
    }
    fn parse_inner(text: &str, dynamic_list: bool, lld: bool) -> Result<VersionScript, ParseError> {
        let mut toks = tokenize(text)?;
        if !lld && (text.contains("[.") || text.contains("[=")) {
            bald_version_collating::normalize(&mut toks);
        }
        let mut p = Parser {
            toks: &toks,
            pos: 0,
            dynamic_list,
            lld,
        };
        let mut nodes = Vec::new();
        while p.peek().is_some() {
            let mut node = p.node()?;
            node.filters = [
                Wildcards::new(&node.globals),
                Wildcards::new(&node.locals),
                Wildcards::new(&node.cpp_globals),
                Wildcards::new(&node.cpp_locals),
            ];
            nodes.push(node);
        }
        if nodes.is_empty() {
            return Err("empty version script".into());
        }
        Ok(Self::indexed(nodes))
    }
    fn indexed(nodes: Vec<VersionNode>) -> Self {
        // Index exact patterns, with the first node winning.
        let mut exact_global: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
        let mut exact_local: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
        let mut exact_cpp_global = FxHashMap::default();
        let mut exact_cpp_local = FxHashSet::default();
        let mut has_cpp = false;
        for (i, n) in nodes.iter().enumerate() {
            has_cpp |= !n.cpp_globals.is_empty() || !n.cpp_locals.is_empty();
            for pattern in &n.cpp_globals {
                if let Pattern::Exact(name) = pattern {
                    exact_cpp_global
                        .entry(name.as_bytes().to_vec())
                        .or_insert(i);
                }
            }
            for pattern in &n.cpp_locals {
                if let Pattern::Exact(name) = pattern {
                    exact_cpp_local.insert(name.as_bytes().to_vec());
                }
            }
            for p in &n.globals {
                if let Pattern::Exact(s) = p {
                    exact_global.entry(s.as_bytes().to_vec()).or_insert(i);
                }
            }
            for p in &n.locals {
                if let Pattern::Exact(s) = p {
                    exact_local.entry(s.as_bytes().to_vec()).or_insert(i);
                }
            }
        }
        VersionScript {
            lld: false,
            nodes,
            exact_global_max: exact_global.keys().map(Vec::len).max().unwrap_or(0),
            exact_local_max: exact_local.keys().map(Vec::len).max().unwrap_or(0),
            exact_global,
            exact_local,
            exact_cpp_global,
            exact_cpp_local,
            has_cpp,
            default_node: None,
            memo: GlobalMemo::default(),
        }
    }
    /// Append an input script's VERSION nodes, including dependencies on earlier nodes.
    pub fn append_text(&mut self, text: &str) -> bald_error::Result<()> {
        let extra = Self::parse_inner(text, false, self.lld)
            .map_err(|error| bald_error::message(error.kind(), error.message()))?;
        let default_node = self.default_node;
        let lld = self.lld;
        self.nodes.extend(extra.nodes);
        *self = Self::indexed(std::mem::take(&mut self.nodes));
        self.default_node = default_node;
        self.lld = lld;
        self.validate()
            .map_err(|error| bald_error::message(error.kind(), error.message()))
    }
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
        // Amortize a shared searcher's construction only across large tables.
        let classify = || self.classify_with(name, globals.len() >= 4096);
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
            return classify();
        };
        let version = match slot.load(std::sync::atomic::Ordering::Relaxed) {
            0 => classify(),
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
    /// LLD's matching script exports override archive exclusion.
    /// Unmatched symbols and GNU scripts retain ordinary exclusion policy.
    pub fn overrides_archive_exclusion(&self, name: &[u8]) -> bool {
        self.lld && matches!(self.classify(name), Some(ExportVersion::Node(_)))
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
        self.classify_with(name, false)
    }
    fn classify_with(&self, name: &[u8], accelerate: bool) -> Option<ExportVersion> {
        // Exact matches first, across all nodes, global beating local.
        if name.len() <= self.exact_global_max
            && let Some(&i) = self.exact_global.get(name)
        {
            // LLD assigns exact names in node order: an earlier `local:` wins.
            let local_first = self.lld && self.exact_local_node(name).is_some_and(|l| l < i);
            return (!local_first).then_some(ExportVersion::Node(i));
        }
        if let Some(at) = bald_byte_search::find(b'@', name) {
            let version = name[at + 1..].strip_prefix(b"@");
            let default = version.is_some();
            let version = version.unwrap_or(&name[at + 1..]);
            return self
                .classify_versioned(&name[..at], version, default)
                .unwrap_or(Some(ExportVersion::Base));
        }
        let demangled = self.demangle(name);
        if let Some(demangled) = demangled.as_deref()
            && let Some(&node) = self.exact_cpp_global.get(demangled)
        {
            return Some(ExportVersion::Node(node));
        }
        if self.exact_local_node(name).is_some() {
            return None;
        }
        if demangled
            .as_deref()
            .is_some_and(|name| self.exact_cpp_local.contains(name))
        {
            return None;
        }
        // GNU treats bare `*` as a deferred catch-all. Any other matching
        // global wildcard beats any matching local wildcard; if only the two
        // catch-alls match, global wins. The last non-star global match owns
        // the version.
        let mut global = None;
        let mut local = None;
        let mut star_global = None;
        let mut star_local = None;
        let demangled = demangled.as_deref();
        for (i, node) in self.nodes.iter().enumerate() {
            for (globals, locals, name, filters) in [
                (&node.globals, &node.locals, Some(name), &node.filters[..2]),
                (
                    &node.cpp_globals,
                    &node.cpp_locals,
                    demangled,
                    &node.filters[2..],
                ),
            ] {
                let Some(name) = name else {
                    continue;
                };
                let (specific, star) = filters[0].matches(globals, name, accelerate);
                if specific {
                    global = Some(i);
                }
                if star {
                    star_global = Some(i);
                }
                let (specific, star) = filters[1].matches(locals, name, accelerate);
                if specific {
                    local = Some(i);
                }
                star_local = star.then_some(i).or(star_local);
            }
        }
        // LLD applies specific wildcards in node order, with globals winning
        // within a node. Bare stars retain their lower-priority fallback.
        if self.lld && global.zip(local).is_some_and(|(g, l)| l > g) {
            return None;
        }
        // So do their bare stars: the last node's wins.
        let lld_star_local = |g| self.lld && star_local.is_some_and(|l| l > g);
        if let Some(i) = global.or(star_global.filter(|&g| local.is_none() && !lld_star_local(g))) {
            return Some(ExportVersion::Node(i));
        }
        if local.is_some() || star_local.is_some() {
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
        self.exact_cpp_global
            .values_mut()
            .for_each(|node| *node += 1);
        self.exact_local.values_mut().for_each(|node| *node += 1);
        self.default_node = Some(0);
        self
    }
}
impl VersionScript {
    /// The fate of a `.symver` definition `base@version` (`base@@version`
    /// when `default`), or `None` when no node is named `version` (an error
    /// in a shared library). GNU ld matches the base name against that node
    /// alone: its `global:` patterns keep the symbol, and only failing those
    /// may its `local:` ones hide it. Patterns in other nodes — a `local: *`
    /// beside the exports — never reach it.
    pub fn classify_versioned(
        &self,
        base: &[u8],
        version: &[u8],
        default: bool,
    ) -> Option<Option<ExportVersion>> {
        let index = self
            .nodes
            .iter()
            .position(|node| node.name.as_deref().map(str::as_bytes) == Some(version))?;
        let node = &self.nodes[index];
        let demangled = self.demangle(base);
        let hits = |plain: &[Pattern], cpp: &[Pattern], pick: &dyn Fn(&Pattern) -> bool| {
            plain.iter().any(|p| pick(p) && p.matches(base))
                || (demangled.as_deref())
                    .is_some_and(|name| cpp.iter().any(|p| pick(p) && p.matches(name)))
        };
        let node_version = Some(ExportVersion::Node(index));
        if self.lld && default {
            // LLD files `base@@version` under `base`, which only an exact
            // `local:` of any node takes; versions in names beat `global:`.
            let local = |n: &VersionNode| hits(&[], &n.cpp_locals, &|p| !p.is_wildcard());
            let hidden = self.exact_local_node(base).is_some() || self.nodes.iter().any(local);
            return Some(node_version.filter(|_| !hidden));
        }
        if self.lld {
            // `base@version` is `version`'s alone: exact names, then other
            // wildcards, then `*`, with `global:` first at each step.
            let steps: [&dyn Fn(&Pattern) -> bool; 3] = [
                &|p| !p.is_wildcard(),
                &|p| p.is_wildcard() && !matches!(p, Pattern::Any),
                &|p| matches!(p, Pattern::Any),
            ];
            for pick in steps {
                if hits(&node.globals, &node.cpp_globals, pick) {
                    return Some(node_version);
                }
                if hits(&node.locals, &node.cpp_locals, pick) {
                    return Some(None);
                }
            }
            return Some(node_version);
        }
        let hidden = !hits(&node.globals, &node.cpp_globals, &|_| true)
            && hits(&node.locals, &node.cpp_locals, &|_| true);
        Some(node_version.filter(|_| !hidden))
    }
    /// The first node whose `local:` list names `name` literally.
    pub fn exact_local_node(&self, name: &[u8]) -> Option<usize> {
        (name.len() <= self.exact_local_max)
            .then(|| self.exact_local.get(name).copied())
            .flatten()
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
    /// First exact assignment's node name, for duplicate-assignment warnings.
    pub fn first_exact_version(&self, name: &[u8]) -> Option<&str> {
        self.nodes
            .get(*self.exact_global.get(name)?)?
            .name
            .as_deref()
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
// --- recursive-descent parser -------------------------------------------
struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    dynamic_list: bool,
    lld: bool,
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
    fn semicolon(&mut self) -> Result<(), ParseError> {
        if self.next() == Some(&Tok::Semi) {
            Ok(())
        } else {
            Err("expected ';' in version script".into())
        }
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
                    if self.peek() != Some(&Tok::RBrace) {
                        self.semicolon()?;
                    }
                }
                Some(Tok::Literal(word)) => {
                    Self::push_pattern(node, current_global, cpp, Pattern::Exact(word.clone()));
                    self.pos += 1;
                    if self.peek() != Some(&Tok::RBrace) {
                        self.semicolon()?;
                    }
                }
                Some(Tok::Semi) => self.pos += 1,
                _ => return Err("unexpected token in extern version-script block".into()),
            }
        }
        self.semicolon()?;
        Ok(())
    }
    fn node(&mut self) -> Result<VersionNode, ParseError> {
        let mut node = VersionNode::default();
        if !self.dynamic_list {
            match self.peek() {
                Some(Tok::Word(w)) => {
                    node.name = Some(w.clone());
                    self.pos += 1;
                }
                Some(Tok::Literal(w)) if self.lld => {
                    node.name = Some(format!("\"{w}\""));
                    self.pos += 1;
                }
                _ => {}
            }
        }
        match self.next() {
            Some(Tok::LBrace) => {}
            _ => return Err("expected '{' in version script".into()),
        }
        let mut current_global = true;
        loop {
            match self.peek() {
                Some(Tok::RBrace) => {
                    self.pos += 1;
                    break;
                }
                Some(Tok::Word(w)) => {
                    if self.toks.get(self.pos + 1) == Some(&Tok::Colon)
                        && (w == "global" || w == "local")
                    {
                        if self.dynamic_list {
                            return Err(
                                "syntax error in dynamic list: scope labels are not allowed".into(),
                            );
                        }
                        current_global = w == "global";
                        self.pos += 2; // word + colon
                        continue;
                    }
                    if w == "extern" && self.toks.get(self.pos + 1) != Some(&Tok::Semi) {
                        self.extern_block(&mut node, current_global)?;
                        continue;
                    }
                    Self::push_pattern(&mut node, current_global, false, Pattern::parse(w));
                    self.pos += 1;
                    self.semicolon()?;
                }
                Some(Tok::Literal(w)) => {
                    let pattern = if self.lld && !self.dynamic_list {
                        // Quoting preserves backslash bytes; the shared matcher
                        // otherwise interprets them as escapes.
                        Pattern::parse(&w.replace('\\', "\\\\"))
                    } else {
                        Pattern::Exact(w.clone())
                    };
                    Self::push_pattern(&mut node, current_global, false, pattern);
                    self.pos += 1;
                    self.semicolon()?;
                }
                Some(Tok::Semi) => {
                    self.pos += 1;
                }
                _ => return Err("unexpected token in version node body".into()),
            }
        }
        while !self.dynamic_list {
            match self.peek() {
                Some(Tok::Word(w)) => node.parents.push(w.clone()),
                Some(Tok::Literal(w)) if self.lld => node.parents.push(format!("\"{w}\"")),
                _ => break,
            }
            self.pos += 1;
        }
        self.semicolon()?;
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
    fn cpp_exact_precedence_survives_default_nodes_and_appends() {
        let script = VersionScript::parse(
            r#"A { global: extern "C++" { "f()"; }; local: _Z*; }; B { global: *; };"#,
        )
        .unwrap();
        assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(0)));
        let mut script = script.with_default_version("D");
        assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(1)));
        script.append_text("C { global: _Z1fv; };").unwrap();
        assert_eq!(script.classify(b"_Z1fv"), Some(ExportVersion::Node(3)));
        let local =
            VersionScript::parse(r#"A { local: extern "C++" { "f()"; }; }; B { global: *; };"#)
                .unwrap();
        assert_eq!(local.classify(b"_Z1fv"), None);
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
    fn many_chained_nodes_validate_quickly() {
        // Each node names the one before it; the checks once scanned every
        // earlier node, which took seconds at this size.
        let count = 50_000;
        let mut text = String::from("V0 { global: s0; };\n");
        for i in 1..count {
            text.push_str(&format!("V{i} {{ global: s{i}; }} V{};\n", i - 1));
        }
        let start = std::time::Instant::now();
        let vs = VersionScript::parse(&text).unwrap();
        assert_eq!(vs.nodes.len(), count);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        text.push_str("V7 { global: dup; };\n");
        let error = VersionScript::parse(&text).unwrap_err().to_string();
        assert!(error.contains("duplicate version tag `V7'"), "{error}");
        let error = VersionScript::parse("A { } B;").unwrap_err().to_string();
        assert!(
            error.contains("unable to find version dependency `B'"),
            "{error}"
        );
    }
}
