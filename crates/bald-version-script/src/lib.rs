//! Parsing and matching for GNU ld version scripts (`--version-script`).
//!
//! We support the grammar compilers and real libraries actually use: one or
//! more version nodes, each optionally named, each with `global:` and `local:`
//! symbol lists, an optional parent version, and `*`/glob wildcard patterns.
//! `extern "C++" { ... }` blocks match Itanium C++ names after demangling.
use bald_symbol_pattern::Pattern;
use bald_version_script_lex::{Tok, tokenize_bytes_for};
use bstr::{BStr, BString, ByteSlice};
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
    lld: bool,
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
        Self::parse_file_for(text, false)
    }
    pub fn parse_file_for(text: &str, lld: bool) -> bald_error::Result<Vec<Pattern>> {
        let script = VersionScript::parse_inner(text.as_bytes(), true, lld)
            .map_err(|error| bald_error::message(error.kind(), error.message()))?;
        Ok(script
            .nodes
            .into_iter()
            .flat_map(|node| node.globals)
            .collect())
    }
    /// Add a dynamic-list file's names, its `extern "C++"` ones included.
    pub fn add_file(&mut self, text: &str) -> bald_error::Result<()> {
        self.add_file_for(text, false)
    }
    pub fn add_file_for(&mut self, text: &str, lld: bool) -> bald_error::Result<()> {
        self.add_bytes_for(text.as_bytes(), lld)
    }
    pub fn add_bytes_for(&mut self, text: &[u8], lld: bool) -> bald_error::Result<()> {
        let script = VersionScript::parse_inner(text, true, lld)
            .map_err(|error| bald_error::message(error.kind(), error.message()))?;
        self.lld = lld;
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
            Pattern::Exact(name) => {
                self.exact.insert(name.into_bytes());
            }
            Pattern::Raw(raw) if raw.exact => {
                self.exact.insert(raw.bytes);
            }
            glob => self.globs.push(glob),
        }
    }
    pub fn add_str(&mut self, pattern: &str) {
        self.add(Pattern::parse(pattern));
    }
    pub fn add_str_for(&mut self, pattern: &str, lld: bool) -> bald_error::Result<()> {
        self.add(if lld {
            Pattern::parse_lld(pattern).map_err(|error| {
                bald_error::message(bald_error::ErrorKind::MalformedInput, error)
            })?
        } else {
            Pattern::parse(pattern)
        });
        self.lld = lld;
        Ok(())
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
            || (!self.cpp.is_empty()
                && bald_version_script_quoted::matches_cpp(&self.cpp, name, self.lld))
    }
}
/// One version node: `NAME { global: ...; local: ...; } PARENT;`
#[derive(Debug, Clone, Default)]
pub struct VersionNode {
    /// Node name; `None` for an anonymous `{ ... };` node.
    pub name: Option<BString>,
    /// Parent version names (`} PARENT...;`), in source order.
    pub parents: Vec<BString>,
    globals: Vec<Pattern>,
    locals: Vec<Pattern>,
    /// Patterns inside `extern "C++"`, matched against demangled names.
    cpp_globals: Vec<Pattern>,
    cpp_locals: Vec<Pattern>,
    filters: [Wildcards; 4],
}
impl VersionNode {
    pub fn name(&self) -> Option<&BStr> {
        self.name.as_ref().map(|n| n.as_bstr())
    }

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
        Self::parse_bytes_with(text.as_bytes(), lld)
    }
    pub fn parse_bytes_with(text: &[u8], lld: bool) -> bald_error::Result<VersionScript> {
        Self::parse_inner(text, false, lld)
            .map(|script| VersionScript { lld, ..script })
            .and_then(|script| script.validate().map(|()| script))
            .map_err(|error| bald_error::message(error.kind(), error.message()))
    }
    /// Check one file's grammar only: several scripts merge into one, and a
    /// node may inherit from a node of an earlier file, so the checks on
    /// frontend policy and node checks wait for the merged script's parse.
    pub fn check_syntax(text: &str) -> bald_error::Result<()> {
        Self::check_syntax_bytes(text.as_bytes())
    }
    pub fn check_syntax_bytes(text: &[u8]) -> bald_error::Result<()> {
        Self::parse_inner(text, false, false)
            .or_else(|_| Self::parse_inner(text, false, true))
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
        let mut earlier: FxHashSet<&BStr> = FxHashSet::default();
        for node in &self.nodes {
            if let Some(name) = node.name().filter(|name| earlier.contains(name)) {
                return Err(format!("duplicate version tag `{name}'").into());
            }
            for parent in &node.parents {
                if !earlier.contains(parent.as_bstr()) {
                    return Err(format!("unable to find version dependency `{parent}'").into());
                }
            }
            earlier.extend(node.name());
        }
        // A pattern's identity: its text, wildcard-ness and language. GNU ld
        // compares each node with the nodes before it, so a name may be
        // both global and local within one node, but not across two.
        let key = |pattern: &Pattern, cpp: bool| {
            (
                pattern.expression_bytes().into_owned(),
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
    fn parse_inner(
        text: &[u8],
        dynamic_list: bool,
        lld: bool,
    ) -> Result<VersionScript, ParseError> {
        let mut toks = tokenize_bytes_for(text, lld)?;
        if !lld && bald_version_collating::needed_bytes(text) {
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
                if let Some(name) = pattern.exact_name() {
                    exact_cpp_global.entry(name.to_vec()).or_insert(i);
                }
            }
            for pattern in &n.cpp_locals {
                if let Some(name) = pattern.exact_name() {
                    exact_cpp_local.insert(name.to_vec());
                }
            }
            for p in &n.globals {
                if let Some(s) = p.exact_name() {
                    exact_global.entry(s.to_vec()).or_insert(i);
                }
            }
            for p in &n.locals {
                if let Some(s) = p.exact_name() {
                    exact_local.entry(s.to_vec()).or_insert(i);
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
        self.append_bytes(text.as_bytes())
    }
    pub fn append_bytes(&mut self, text: &[u8]) -> bald_error::Result<()> {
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
                name: Some(name.into()),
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
            .position(|node| node.name().map(|n| n.as_ref()) == Some(version))?;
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
    /// The text `extern "C++"` patterns match: the frontend's GNU or LLVM
    /// demangled spelling, or the original name when it does not demangle
    /// (GNU ld and lld both fall back,
    /// so `extern "C++" { main; }` matches `main`).
    fn demangle(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.has_cpp.then(|| {
            (if self.lld {
                bald_itanium_demangle::demangle_llvm(name)
            } else {
                bald_itanium_demangle::demangle(name)
            })
            .map_or_else(|| name.to_vec(), String::into_bytes)
        })
    }
    /// First exact assignment's node name, for duplicate-assignment warnings.
    pub fn first_exact_version(&self, name: &[u8]) -> Option<&BStr> {
        self.nodes.get(*self.exact_global.get(name)?)?.name()
    }
    /// Every exact `global:` name with its node's version name, for
    /// `--no-undefined-version`, and whether a plain definition of the name
    /// takes this node's version (the first node listing it does). Glob
    /// patterns are exempt by GNU semantics — they may match nothing.
    pub fn exact_globals(&self) -> impl Iterator<Item = (&[u8], Option<&BStr>, bool)> {
        self.nodes
            .iter()
            .enumerate()
            .flat_map(move |(index, node)| {
                node.globals.iter().filter_map(move |pattern| {
                    let name = pattern.exact_name()?;
                    Some((
                        name,
                        node.name(),
                        self.exact_global.get(name) == Some(&index),
                    ))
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
    #[inline]
    fn word_pattern(&self, word: &[u8]) -> Result<Pattern, ParseError> {
        // The lexer emits ASCII word runs or one isolated high byte. GNU
        // collating normalization preserves that invariant. Quoted byte names
        // take the separate literal path and are never decoded unchecked.
        if matches!(word, [byte] if !byte.is_ascii()) {
            return Pattern::parse_bytes(word, self.lld).map_err(Into::into);
        }
        debug_assert!(word.is_ascii());
        // SAFETY: only ASCII word runs reach this branch, as established above.
        let text = unsafe { std::str::from_utf8_unchecked(word) };
        if self.lld {
            Pattern::parse_lld(text).map_err(Into::into)
        } else {
            Ok(Pattern::parse(text))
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
        let mut items = 0;
        loop {
            match self.peek() {
                Some(Tok::RBrace) => {
                    if items == 0 && !self.lld {
                        return Err("empty extern version-script block".into());
                    }
                    self.pos += 1;
                    break;
                }
                Some(Tok::Word(word)) => {
                    items += 1;
                    Self::push_pattern(node, current_global, cpp, self.word_pattern(word)?);
                    self.pos += 1;
                    if self.peek() != Some(&Tok::RBrace) {
                        self.semicolon()?;
                    }
                }
                Some(Tok::Literal(word)) => {
                    items += 1;
                    Self::push_pattern(node, current_global, cpp, Pattern::exact_bytes(word));
                    self.pos += 1;
                    if self.peek() != Some(&Tok::RBrace) {
                        self.semicolon()?;
                    }
                }
                Some(Tok::Semi) if self.lld => self.pos += 1,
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
                    node.name = Some(bald_version_script_quoted::node_name_bytes(w));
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
        // GNU permits one global list followed by one local list, or one
        // unscoped list. LLD permits empty, repeated and reordered scopes.
        let mut scope = 0;
        let mut scope_items = 0;
        loop {
            match self.peek() {
                Some(Tok::RBrace) => {
                    if !self.lld && scope >= 2 && scope_items == 0 {
                        return Err("empty version-script scope".into());
                    }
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
                        let next_scope = if w == "global" { 2 } else { 3 };
                        if !self.lld
                            && (scope != 0 && (scope != 2 || next_scope != 3)
                                || scope != 0 && scope_items == 0)
                        {
                            return Err("invalid version-script scope order".into());
                        }
                        scope = next_scope;
                        scope_items = 0;
                        current_global = w == "global";
                        self.pos += 2; // word + colon
                        continue;
                    }
                    scope = scope.max(1);
                    scope_items += 1;
                    if w == "extern" && self.toks.get(self.pos + 1) != Some(&Tok::Semi) {
                        self.extern_block(&mut node, current_global)?;
                        continue;
                    }
                    Self::push_pattern(&mut node, current_global, false, self.word_pattern(w)?);
                    self.pos += 1;
                    self.semicolon()?;
                }
                Some(Tok::Literal(w)) => {
                    scope = scope.max(1);
                    scope_items += 1;
                    let pattern = bald_version_script_quoted::pattern_bytes(w, self.lld)?;
                    Self::push_pattern(&mut node, current_global, false, pattern);
                    self.pos += 1;
                    self.semicolon()?;
                }
                _ => return Err("unexpected token in version node body".into()),
            }
        }
        while !self.dynamic_list {
            match self.peek() {
                Some(Tok::Word(w)) => node.parents.push(w.clone()),
                Some(Tok::Literal(w)) if self.lld => node
                    .parents
                    .push(bald_version_script_quoted::node_name_bytes(w)),
                _ => break,
            }
            self.pos += 1;
        }
        self.semicolon()?;
        Ok(node)
    }
}
