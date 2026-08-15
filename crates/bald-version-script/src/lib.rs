//! Parsing and matching for GNU ld version scripts (`--version-script`).
//!
//! We support the grammar compilers and real libraries actually use: one or
//! more version nodes, each optionally named, each with `global:` and `local:`
//! symbol lists, an optional parent version, and `*`/glob wildcard patterns.
//! `extern "C++" { ... }` blocks and symbol demangling are not supported.

use rustc_hash::{FxHashMap, FxHashSet};

/// A symbol-name pattern from a `global:`/`local:` list.
#[derive(Debug, Clone)]
pub enum Pattern {
    /// A literal name, matched exactly (the common case).
    Exact(String),
    /// A glob with `*`/`?`/`[...]`; `*` alone catches everything.
    Glob(String),
}

impl Pattern {
    fn parse(s: &str) -> Pattern {
        if s.bytes().any(|b| matches!(b, b'*' | b'?' | b'[')) {
            Pattern::Glob(s.to_string())
        } else {
            Pattern::Exact(s.to_string())
        }
    }
    fn matches(&self, name: &[u8]) -> bool {
        match self {
            Pattern::Exact(s) => s.as_bytes() == name,
            Pattern::Glob(g) => glob_match(g.as_bytes(), name),
        }
    }
}

/// One version node: `NAME { global: ...; local: ...; } PARENT;`
#[derive(Debug, Clone, Default)]
pub struct VersionNode {
    /// Node name; `None` for an anonymous `{ ... };` node.
    pub name: Option<String>,
    /// Parent version name (`} PARENT;`), if any.
    pub parent: Option<String>,
    pub globals: Vec<Pattern>,
    pub locals: Vec<Pattern>,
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
}

impl VersionScript {
    /// Every EXACT (non-glob) `global:` name in the script, for
    /// --no-undefined-version enforcement. Glob patterns are exempt by
    /// GNU semantics — they may legitimately match nothing.
    pub fn exact_global_names(&self) -> impl Iterator<Item = &[u8]> {
        self.exact_global.keys().map(|k| k.as_slice())
    }

    pub fn parse(text: &str) -> Result<VersionScript, String> {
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
        // First node wins for a global, matching the ordered scan it replaces.
        let mut exact_global: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
        let mut exact_local: FxHashSet<Vec<u8>> = FxHashSet::default();
        for (i, n) in nodes.iter().enumerate() {
            for p in &n.globals {
                if let Pattern::Exact(s) = p {
                    exact_global.entry(s.clone().into_bytes()).or_insert(i);
                }
            }
            for p in &n.locals {
                if let Pattern::Exact(s) = p {
                    exact_local.insert(s.clone().into_bytes());
                }
            }
        }
        Ok(VersionScript {
            nodes,
            exact_global,
            exact_local,
        })
    }

    /// Does this script name at least one version (i.e. need verdef records)?
    pub fn has_named_version(&self) -> bool {
        self.nodes.iter().any(|n| n.name.is_some())
    }

    /// Resolve a defined global's fate: `Some(node_index)` if the symbol is
    /// exported (bound to that node's version), `None` if it is local/hidden.
    /// Precedence follows ld: an exact `global:` match wins over any wildcard;
    /// then exact `local:`; then global wildcards; then local wildcards. GNU ld
    /// lets any matching global wildcard beat a local wildcard, including a
    /// textually more specific one; `local: *` remains the usual catch-all.
    pub fn classify(&self, name: &[u8]) -> Option<usize> {
        // Exact matches first, across all nodes, global beating local. Answered
        // by the precomputed indexes (was a scan over every node's patterns).
        if let Some(&i) = self.exact_global.get(name) {
            return Some(i);
        }
        if self.exact_local.contains(name) {
            return None;
        }
        // Then wildcards. Any matching global wildcard beats any matching
        // local wildcard in GNU ld. The last matching global wildcard selects
        // the version node; wildcard textual specificity is not considered.
        let mut wildcard_global = None;
        let mut matched_local = false;
        for (i, n) in self.nodes.iter().enumerate() {
            for p in &n.globals {
                if let Pattern::Glob(_) = p
                    && p.matches(name)
                {
                    wildcard_global = Some(i);
                }
            }
            for p in &n.locals {
                if let Pattern::Glob(_) = p
                    && p.matches(name)
                {
                    matched_local = true;
                }
            }
        }
        match wildcard_global {
            Some(i) => Some(i),
            None if matched_local => None,
            // Matched nothing: default is to export (ld keeps unmatched globals
            // visible unless a `local: *` says otherwise).
            None => Some(usize::MAX), // exported, but no specific node → base version
        }
    }
}

/// Shell-style glob match supporting `*`, `?`, and `[...]` classes.
fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    // Iterative backtracking matcher (handles `*` without recursion blowups).
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s): (Option<usize>, usize) = (None, 0);
    while si < s.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < pat.len() && pat[pi] == b'[' {
            if let Some((matched, next)) = match_class(&pat[pi..], s[si]) {
                if matched {
                    pi += next;
                    si += 1;
                } else if let Some(sp) = star_p {
                    pi = sp + 1;
                    star_s += 1;
                    si = star_s;
                } else {
                    return false;
                }
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            star_s = si;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Match a `[...]` class at the front of `pat` against byte `c`. Returns
/// `(matched, bytes_consumed)` or None if the class is malformed.
fn match_class(pat: &[u8], c: u8) -> Option<(bool, usize)> {
    debug_assert_eq!(pat[0], b'[');
    let mut i = 1;
    let negate = pat.get(i) == Some(&b'!') || pat.get(i) == Some(&b'^');
    if negate {
        i += 1;
    }
    let mut matched = false;
    let start = i;
    while i < pat.len() && (pat[i] != b']' || i == start) {
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            if pat[i] <= c && c <= pat[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if pat[i] == c {
                matched = true;
            }
            i += 1;
        }
    }
    if i >= pat.len() {
        return None; // unterminated class
    }
    Some((matched ^ negate, i + 1))
}

// --- tokenizer + recursive-descent parser -------------------------------

#[derive(Debug, PartialEq)]
enum Tok {
    LBrace,
    RBrace,
    Semi,
    Colon,
    Word(String),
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
            b':' => {
                toks.push(Tok::Colon);
                i += 1;
            }
            _ => {
                let start = i;
                while i < b.len()
                    && !matches!(
                        b[i],
                        b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'}' | b';' | b':'
                    )
                {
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

    fn node(&mut self) -> Result<VersionNode, String> {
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
                    let pat = Pattern::parse(w);
                    if current_global {
                        node.globals.push(pat);
                    } else {
                        node.locals.push(pat);
                    }
                    self.pos += 1;
                    // optional trailing semicolon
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

    #[test]
    fn hide_internals() {
        let vs =
            VersionScript::parse("LIBV_1.0 { global: public_api; foo_*; local: *; };").unwrap();
        assert!(vs.has_named_version());
        assert_eq!(vs.classify(b"public_api"), Some(0));
        assert_eq!(vs.classify(b"foo_bar"), Some(0)); // glob global
        assert_eq!(vs.classify(b"internal_helper"), None); // local: *
    }

    #[test]
    fn anonymous_node() {
        let vs = VersionScript::parse("{ global: a; b; local: *; };").unwrap();
        assert!(!vs.has_named_version());
        assert_eq!(vs.classify(b"a"), Some(0));
        assert_eq!(vs.classify(b"zzz"), None);
    }

    #[test]
    fn exact_beats_local_wildcard() {
        let vs = VersionScript::parse("V { global: keep; local: *; };").unwrap();
        assert_eq!(vs.classify(b"keep"), Some(0));
        assert_eq!(vs.classify(b"drop"), None);
    }

    #[test]
    fn equally_specific_global_wildcard_beats_local_wildcard() {
        let vs = VersionScript::parse("V { global: helper_???; local: *; helper_*; };").unwrap();
        assert_eq!(vs.classify(b"helper_one"), Some(0));
        assert_eq!(vs.classify(b"helper_two"), Some(0));
    }

    #[test]
    fn global_wildcard_beats_more_specific_local_wildcard() {
        let vs = VersionScript::parse("V { global: api_*; local: api_a*; *; };").unwrap();
        assert_eq!(vs.classify(b"api_alpha"), Some(0));
        assert_eq!(vs.classify(b"api_beta"), Some(0));
    }

    #[test]
    fn later_global_wildcard_selects_version() {
        let vs =
            VersionScript::parse("V1 { global: api_a*; }; V2 { global: api_*; local: *; } V1;")
                .unwrap();
        assert_eq!(vs.classify(b"api_alpha"), Some(1));
        assert_eq!(vs.classify(b"api_beta"), Some(1));
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match(b"*", b"anything"));
        assert!(glob_match(b"foo_*", b"foo_bar"));
        assert!(!glob_match(b"foo_*", b"bar_foo"));
        assert!(glob_match(b"a?c", b"abc"));
        assert!(glob_match(b"[a-c]x", b"bx"));
        assert!(!glob_match(b"[a-c]x", b"dx"));
        assert!(glob_match(b"_ZN*", b"_ZN3fooEv"));
    }

    #[test]
    fn two_nodes_with_parent() {
        let vs =
            VersionScript::parse("V1 { global: a; local: *; }; V2 { global: b; } V1;").unwrap();
        assert_eq!(vs.nodes.len(), 2);
        assert_eq!(vs.classify(b"a"), Some(0));
        assert_eq!(vs.classify(b"b"), Some(1));
        assert_eq!(vs.nodes[1].parent.as_deref(), Some("V1"));
    }
}
