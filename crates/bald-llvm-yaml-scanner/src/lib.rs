//! LLVM's `yaml::Scanner` (llvm/lib/Support/YAMLParser.cpp), ported line for
//! line for `bald-llvm-yaml`. Readers depend on when an error surfaces, not
//! only whether one does: simple-key lookahead, the token queue and LLVM's
//! silent failures (an error token without a diagnostic) are all reproduced,
//! including the places where LLVM's line and column bookkeeping is inexact.
#![forbid(unsafe_code)]
use std::collections::VecDeque;

/// The kind of a YAML token, as LLVM names them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// What LLVM's peek returns after a failed fetch. It stays at the front
    /// of the queue: every later peek sees it again.
    Error,
    StreamStart,
    StreamEnd,
    VersionDirective,
    TagDirective,
    DocumentStart,
    DocumentEnd,
    BlockEntry,
    BlockEnd,
    BlockSequenceStart,
    BlockMappingStart,
    FlowEntry,
    FlowSequenceStart,
    FlowSequenceEnd,
    FlowMappingStart,
    FlowMappingEnd,
    Key,
    Value,
    Scalar,
    BlockScalar,
    Alias,
    Anchor,
    Tag,
}

/// The position of a token with no source text: LLVM's null `StringRef`.
pub const NOWHERE: usize = usize::MAX;

#[derive(Debug)]
pub struct Token {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    id: u64,
    /// The folded content of a block scalar; empty for every other token.
    pub value: String,
}

struct SimpleKey {
    token: u64,
    column: usize,
    line: usize,
    flow_level: usize,
}

pub struct Scanner<'a> {
    text: &'a str,
    src: &'a [u8],
    cur: usize,
    indent: isize,
    column: usize,
    line: usize,
    flow_level: usize,
    start_of_stream: bool,
    simple_key_allowed: bool,
    adjacent_value_allowed_in_flow: bool,
    pub failed: bool,
    /// The first diagnostic, as LLVM prints only that one.
    pub error: Option<(String, usize)>,
    queue: VecDeque<Token>,
    indents: Vec<isize>,
    simple_keys: Vec<SimpleKey>,
    next_id: u64,
}

fn decode(src: &[u8], at: usize) -> (u32, usize) {
    let b = |i: usize| u32::from(src[at + i]);
    let len = src.len();
    if at < len && src[at] & 0x80 == 0 {
        return (b(0), 1);
    }
    let continuation = |i: usize| src[at + i] & 0xC0 == 0x80;
    if at + 1 < len && src[at] & 0xE0 == 0xC0 && continuation(1) {
        let cp = (b(0) & 0x1F) << 6 | (b(1) & 0x3F);
        if cp >= 0x80 {
            return (cp, 2);
        }
    }
    if at + 2 < len && src[at] & 0xF0 == 0xE0 && continuation(1) && continuation(2) {
        let cp = (b(0) & 0x0F) << 12 | (b(1) & 0x3F) << 6 | (b(2) & 0x3F);
        if cp >= 0x800 && !(0xD800..=0xDFFF).contains(&cp) {
            return (cp, 3);
        }
    }
    if at + 3 < len && src[at] & 0xF8 == 0xF0 && continuation(1) && continuation(2) && continuation(3) {
        let cp = (b(0) & 0x07) << 18 | (b(1) & 0x3F) << 12 | (b(2) & 0x3F) << 6 | (b(3) & 0x3F);
        if (0x10000..=0x10FFFF).contains(&cp) {
            return (cp, 4);
        }
    }
    (0, 0)
}

type SkipFn<'a> = fn(&Scanner<'a>, usize) -> usize;

impl<'a> Scanner<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            src: text.as_bytes(),
            cur: 0,
            indent: -1,
            column: 0,
            line: 0,
            flow_level: 0,
            start_of_stream: true,
            simple_key_allowed: true,
            adjacent_value_allowed_in_flow: false,
            failed: false,
            error: None,
            queue: VecDeque::new(),
            indents: Vec::new(),
            simple_keys: Vec::new(),
            next_id: 0,
        }
    }

    pub fn set_error(&mut self, message: impl Into<String>, position: usize) {
        // LLVM prints only while no failure is recorded, even a silent one.
        if !self.failed {
            let position = if position == NOWHERE { NOWHERE } else { position.min(self.src.len().saturating_sub(1)) };
            self.error = Some((message.into(), position));
        }
        self.failed = true;
    }

    /// The front token, scanning further while it may still become a key.
    #[inline]
    pub fn peek(&mut self) -> &Token {
        // With no candidate pending, LLVM's loop in fill() only re-checks an
        // empty list: the front token is final.
        if self.queue.is_empty() || !self.simple_keys.is_empty() {
            self.fill();
        }
        &self.queue[0]
    }

    #[inline(never)]
    fn fill(&mut self) {
        let mut need_more = false;
        loop {
            if (self.queue.is_empty() || need_more) && !self.fetch_more_tokens() {
                self.queue.clear();
                self.simple_keys.clear();
                self.push(Kind::Error, NOWHERE, NOWHERE);
                return;
            }
            self.remove_stale_simple_key_candidates();
            let front = self.queue[0].id;
            if !self.simple_keys.iter().any(|key| key.token == front) {
                return;
            }
            need_more = true;
        }
    }

    /// Pop the front token, LLVM's `getNext`.
    pub fn take(&mut self) -> Token {
        self.peek();
        self.queue.pop_front().unwrap()
    }

    fn make(&mut self, kind: Kind, start: usize, end: usize) -> Token {
        self.next_id += 1;
        Token { kind, start, end: end.min(self.src.len()), id: self.next_id, value: String::new() }
    }

    fn push(&mut self, kind: Kind, start: usize, end: usize) -> u64 {
        let token = self.make(kind, start, end);
        let id = token.id;
        self.queue.push_back(token);
        id
    }

    fn at(&self, position: usize) -> Option<u8> {
        self.src.get(position).copied()
    }

    fn skip_nb_char(&self, p: usize) -> usize {
        let Some(byte) = self.at(p) else { return p };
        if byte == b'\t' || (0x20..=0x7E).contains(&byte) {
            return p + 1;
        }
        if byte & 0x80 != 0 {
            let (cp, len) = decode(self.src, p);
            if len != 0
                && cp != 0xFEFF
                && (cp == 0x85
                    || (0xA0..=0xD7FF).contains(&cp)
                    || (0xE000..=0xFFFD).contains(&cp)
                    || (0x10000..=0x10FFFF).contains(&cp))
            {
                return p + len;
            }
        }
        p
    }

    fn skip_b_break(&self, p: usize) -> usize {
        match self.at(p) {
            Some(b'\r') if self.at(p + 1) == Some(b'\n') => p + 2,
            Some(b'\r' | b'\n') => p + 1,
            Some(_) | None => p,
        }
    }

    fn skip_s_space(&self, p: usize) -> usize {
        if self.at(p) == Some(b' ') { p + 1 } else { p }
    }

    fn skip_s_white(&self, p: usize) -> usize {
        if matches!(self.at(p), Some(b' ' | b'\t')) { p + 1 } else { p }
    }

    fn skip_ns_char(&self, p: usize) -> usize {
        if matches!(self.at(p), Some(b' ' | b'\t')) { p } else { self.skip_nb_char(p) }
    }

    fn skip_while(&self, skip: SkipFn<'a>, mut p: usize) -> usize {
        loop {
            let next = skip(self, p);
            if next == p {
                return p;
            }
            p = next;
        }
    }

    /// Like LLVM, this counts code units, not code points, into the column.
    fn advance_while(&mut self, skip: SkipFn<'a>) {
        let end = self.skip_while(skip, self.cur);
        self.column += end - self.cur;
        self.cur = end;
    }

    fn scan_ns_uri_char(&mut self) {
        let src = self.src;
        while let Some(&c) = src.get(self.cur) {
            let escape = c == b'%'
                && self.cur + 2 < src.len()
                && src[self.cur + 1].is_ascii_alphanumeric()
                && src[self.cur + 2].is_ascii_alphanumeric();
            // LLVM steps over only the '%' of an escape, so a decimal digit
            // that follows it, or appears anywhere, ends the URI.
            if !(escape || c == b'-' || c.is_ascii_alphabetic() || b"#;/?:@&=+$,_.!~*'()[]".contains(&c)) {
                break;
            }
            self.cur += 1;
            self.column += 1;
        }
    }

    fn consume(&mut self, expected: u8) -> bool {
        let Some(byte) = self.at(self.cur) else { return false };
        if byte >= 0x80 {
            self.set_error("Cannot consume non-ascii characters", self.cur);
            return false;
        }
        if byte == expected {
            self.cur += 1;
            self.column += 1;
            return true;
        }
        false
    }

    fn skip(&mut self, distance: usize) {
        self.cur += distance;
        self.column += distance;
    }

    fn is_blank_or_break(&self, p: usize) -> bool {
        matches!(self.at(p), Some(b' ' | b'\t' | b'\r' | b'\n'))
    }

    fn is_plain_safe_non_blank(&self, p: usize) -> bool {
        match self.at(p) {
            None => false,
            Some(_) if self.is_blank_or_break(p) => false,
            Some(c) => !(self.flow_level != 0 && b",[]{}".contains(&c)),
        }
    }

    fn consume_line_break_if_present(&mut self) -> bool {
        let next = self.skip_b_break(self.cur);
        if next == self.cur {
            return false;
        }
        self.column = 0;
        self.line += 1;
        self.cur = next;
        true
    }

    fn save_simple_key_candidate(&mut self, token: u64, column: usize) {
        if self.simple_key_allowed {
            let (line, flow_level) = (self.line, self.flow_level);
            self.simple_keys.push(SimpleKey { token, column, line, flow_level });
        }
    }

    // Every candidate LLVM saves is optional, so stale ones go silently.
    fn remove_stale_simple_key_candidates(&mut self) {
        if self.simple_keys.is_empty() {
            return;
        }
        let (line, column) = (self.line, self.column);
        self.simple_keys.retain(|key| key.line == line && key.column + 1024 >= column);
    }

    fn remove_simple_key_candidates_on_flow_level(&mut self, level: usize) {
        if self.simple_keys.last().is_some_and(|key| key.flow_level == level) {
            self.simple_keys.pop();
        }
    }

    #[inline]
    fn unroll_indent(&mut self, to_column: isize) {
        if self.flow_level != 0 {
            return;
        }
        while self.indent > to_column {
            self.push(Kind::BlockEnd, self.cur, self.cur + 1);
            self.indent = self.indents.pop().unwrap();
        }
    }

    /// Open a block collection at `to_column`, inserting its start token at
    /// queue index `at` (the end of the queue when None).
    fn roll_indent(&mut self, to_column: usize, kind: Kind, at: Option<usize>) {
        if self.flow_level != 0 || self.indent >= to_column as isize {
            return;
        }
        self.indents.push(self.indent);
        self.indent = to_column as isize;
        let token = self.make(kind, self.cur, self.cur);
        self.queue.insert(at.unwrap_or(self.queue.len()), token);
    }

    fn skip_comment(&mut self) {
        if self.at(self.cur) != Some(b'#') {
            return;
        }
        loop {
            let next = self.skip_nb_char(self.cur);
            if next == self.cur {
                return;
            }
            self.cur = next;
            self.column += 1;
        }
    }

    fn scan_to_next_token(&mut self) {
        loop {
            while matches!(self.at(self.cur), Some(b' ' | b'\t')) {
                self.skip(1);
            }
            self.skip_comment();
            let next = self.skip_b_break(self.cur);
            if next == self.cur {
                return;
            }
            self.cur = next;
            self.line += 1;
            self.column = 0;
            if self.flow_level == 0 {
                self.simple_key_allowed = true;
            }
        }
    }

    fn reset_keys(&mut self) {
        self.unroll_indent(-1);
        self.simple_keys.clear();
        self.simple_key_allowed = false;
        self.adjacent_value_allowed_in_flow = false;
    }

    fn fetch_more_tokens(&mut self) -> bool {
        if self.start_of_stream {
            self.start_of_stream = false;
            // Only a UTF-8 byte order mark can begin valid UTF-8 text.
            let bom = if self.src.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 };
            self.push(Kind::StreamStart, 0, bom);
            self.cur = bom;
            return true;
        }
        self.scan_to_next_token();
        let Some(c) = self.at(self.cur) else {
            if self.column != 0 {
                self.column = 0;
                self.line += 1;
            }
            self.reset_keys();
            self.push(Kind::StreamEnd, self.cur, self.cur);
            return true;
        };
        self.remove_stale_simple_key_candidates();
        self.unroll_indent(self.column as isize);
        let at_line_start = self.column == 0;
        let next = self.at(self.cur + 1);
        if at_line_start && c == b'%' {
            return self.scan_directive();
        }
        if at_line_start && matches!(c, b'-' | b'.') {
            let src = &self.src[self.cur..];
            let marker = if c == b'-' { b"---" } else { b"..." };
            if src.len() >= 4 && src.starts_with(marker) && self.is_blank_or_break(self.cur + 3) {
                self.reset_keys();
                let kind = if c == b'-' { Kind::DocumentStart } else { Kind::DocumentEnd };
                self.push(kind, self.cur, self.cur + 3);
                self.skip(3);
                return true;
            }
        }
        let blank_after = next.is_none() || self.is_blank_or_break(self.cur + 1);
        match c {
            b'[' | b'{' => self.scan_flow_collection_start(c == b'['),
            b']' | b'}' => self.scan_flow_collection_end(c == b']'),
            b',' => self.scan_flow_entry(),
            b'-' if blank_after => self.scan_block_entry(),
            b'?' if blank_after => self.scan_key(),
            b':' if !self.is_plain_safe_non_blank(self.cur + 1) || self.adjacent_value_allowed_in_flow => {
                self.scan_value()
            }
            b'*' | b'&' => self.scan_alias_or_anchor(c == b'*'),
            b'!' => self.scan_tag(),
            b'|' | b'>' if self.flow_level == 0 => self.scan_block_scalar(),
            b'\'' | b'"' => self.scan_flow_scalar(c == b'"'),
            _ if (!self.is_blank_or_break(self.cur) && !b"-?:,[]{}#&*!|>'\"%@`".contains(&c))
                || (b"?:-".contains(&c) && self.is_plain_safe_non_blank(self.cur + 1)) =>
            {
                self.scan_plain_scalar()
            }
            _ => {
                self.set_error("Unrecognized character while tokenizing.", self.cur);
                false
            }
        }
    }

    /// LLVM does not track the column across a directive.
    fn scan_directive(&mut self) -> bool {
        self.reset_keys();
        let start = self.cur;
        self.consume(b'%');
        let name_start = self.cur;
        self.cur = self.skip_while(Self::skip_ns_char, self.cur);
        let name = &self.src[name_start..self.cur];
        self.cur = self.skip_while(Self::skip_s_white, self.cur);
        let kind = match name {
            b"YAML" => Kind::VersionDirective,
            b"TAG" => {
                self.cur = self.skip_while(Self::skip_ns_char, self.cur);
                self.cur = self.skip_while(Self::skip_s_white, self.cur);
                Kind::TagDirective
            }
            _ => return false,
        };
        self.cur = self.skip_while(Self::skip_ns_char, self.cur);
        self.push(kind, start, self.cur);
        true
    }

    fn scan_flow_collection_start(&mut self, sequence: bool) -> bool {
        let kind = if sequence { Kind::FlowSequenceStart } else { Kind::FlowMappingStart };
        let id = self.push(kind, self.cur, self.cur + 1);
        self.skip(1);
        self.save_simple_key_candidate(id, self.column - 1);
        self.simple_key_allowed = true;
        self.adjacent_value_allowed_in_flow = false;
        self.flow_level += 1;
        true
    }

    fn scan_flow_collection_end(&mut self, sequence: bool) -> bool {
        self.remove_simple_key_candidates_on_flow_level(self.flow_level);
        self.simple_key_allowed = false;
        self.adjacent_value_allowed_in_flow = true;
        let kind = if sequence { Kind::FlowSequenceEnd } else { Kind::FlowMappingEnd };
        self.push(kind, self.cur, self.cur + 1);
        self.skip(1);
        self.flow_level = self.flow_level.saturating_sub(1);
        true
    }

    fn scan_indicator(&mut self, kind: Kind, simple_key_allowed: bool) -> bool {
        self.remove_simple_key_candidates_on_flow_level(self.flow_level);
        self.simple_key_allowed = simple_key_allowed;
        self.adjacent_value_allowed_in_flow = false;
        self.push(kind, self.cur, self.cur + 1);
        self.skip(1);
        true
    }

    fn scan_flow_entry(&mut self) -> bool {
        self.scan_indicator(Kind::FlowEntry, true)
    }

    fn scan_block_entry(&mut self) -> bool {
        self.roll_indent(self.column, Kind::BlockSequenceStart, None);
        self.scan_indicator(Kind::BlockEntry, true)
    }

    fn scan_key(&mut self) -> bool {
        self.roll_indent(self.column, Kind::BlockMappingStart, None);
        self.scan_indicator(Kind::Key, self.flow_level == 0)
    }

    fn scan_value(&mut self) -> bool {
        if let Some(key) = self.simple_keys.pop() {
            let Some(at) = self.queue.iter().position(|token| token.id == key.token) else {
                self.failed = true;
                return false;
            };
            let range = (self.queue[at].start, self.queue[at].end);
            let token = self.make(Kind::Key, range.0, range.1);
            self.queue.insert(at, token);
            self.roll_indent(key.column, Kind::BlockMappingStart, Some(at));
            self.simple_key_allowed = false;
        } else {
            self.roll_indent(self.column, Kind::BlockMappingStart, None);
            self.simple_key_allowed = self.flow_level == 0;
        }
        self.adjacent_value_allowed_in_flow = false;
        self.push(Kind::Value, self.cur, self.cur + 1);
        self.skip(1);
        true
    }

    fn finish_scalar(&mut self, kind: Kind, start: usize, column: usize, adjacent_value: bool) -> bool {
        let id = self.push(kind, start, self.cur);
        self.save_simple_key_candidate(id, column);
        self.simple_key_allowed = false;
        self.adjacent_value_allowed_in_flow = adjacent_value;
        true
    }

    /// LLVM leaves the column and line untouched across a double-quoted scalar.
    fn scan_flow_scalar(&mut self, double: bool) -> bool {
        let (start, column) = (self.cur, self.column);
        if double {
            loop {
                self.cur += 1;
                self.cur = memchr::memchr(b'"', &self.src[self.cur..]).map_or(self.src.len(), |i| self.cur + i);
                let backslashes = self.src[start + 1..self.cur].iter().rev().take_while(|&&b| b == b'\\').count();
                if self.cur == self.src.len() || backslashes % 2 == 0 {
                    break;
                }
            }
        } else {
            self.skip(1);
            while let Some(byte) = self.at(self.cur) {
                if byte == b'\'' {
                    if self.at(self.cur + 1) != Some(b'\'') {
                        break;
                    }
                    self.skip(2);
                    continue;
                }
                // Printable ASCII is one character a byte. LLVM never steps
                // onto the end of the input, so it stops before a last one.
                let run = self.src[self.cur..]
                    .iter()
                    .position(|&b| b == b'\'' || !(b == b'\t' || (0x20..=0x7E).contains(&b)))
                    .unwrap_or(self.src.len() - self.cur);
                if run > 0 {
                    let at_end = self.cur + run == self.src.len();
                    self.skip(run - usize::from(at_end));
                    if at_end {
                        break;
                    }
                    continue;
                }
                let next = self.skip_nb_char(self.cur);
                if next != self.cur {
                    if next == self.src.len() {
                        break;
                    }
                    self.cur = next;
                    self.column += 1;
                } else if !self.consume_line_break_if_present() {
                    break;
                }
            }
        }
        if self.cur == self.src.len() {
            self.set_error("Expected quote at end of scalar", self.cur);
            return false;
        }
        self.skip(1);
        self.finish_scalar(Kind::Scalar, start, column, true)
    }

    fn scan_plain_scalar(&mut self) -> bool {
        let (start, column) = (self.cur, self.column);
        let mut leading_blanks = false;
        let indent = (self.indent + 1) as usize;
        while let Some(byte) = self.at(self.cur) {
            if byte == b'#' {
                break;
            }
            while let Some(c) = self.at(self.cur) {
                // A run of printable ASCII other than ':' and, in flow, the
                // flow indicators is plain-safe, one character a byte.
                let flow = self.flow_level != 0;
                let run = self.src[self.cur..]
                    .iter()
                    .position(|&b| {
                        !(0x21..=0x7E).contains(&b)
                            || b == b':'
                            || (flow && matches!(b, b',' | b'[' | b']' | b'{' | b'}'))
                    })
                    .unwrap_or(self.src.len() - self.cur);
                if run > 0 {
                    self.skip(run);
                    continue;
                }
                let safe = if c == b':' {
                    self.is_plain_safe_non_blank(self.cur + 1)
                } else {
                    self.is_plain_safe_non_blank(self.cur)
                };
                let next = if safe { self.skip_nb_char(self.cur) } else { self.cur };
                if next == self.cur {
                    break;
                }
                self.cur = next;
                self.column += 1;
            }
            if !self.is_blank_or_break(self.cur) {
                break;
            }
            // LLVM keeps the column and line past these blanks even when the
            // scalar ends before them.
            let mut tmp = self.cur;
            while self.is_blank_or_break(tmp) {
                let next = self.skip_s_white(tmp);
                if next != tmp {
                    if leading_blanks && self.column < indent && self.src[tmp] == b'\t' {
                        self.set_error("Found invalid tab character in indentation", tmp);
                        return false;
                    }
                    tmp = next;
                    self.column += 1;
                } else {
                    leading_blanks = true;
                    tmp = self.skip_b_break(tmp);
                    self.column = 0;
                    self.line += 1;
                }
            }
            if self.flow_level == 0 && self.column < indent {
                break;
            }
            self.cur = tmp;
        }
        if start == self.cur {
            self.set_error("Got empty plain scalar", start);
            return false;
        }
        self.finish_scalar(Kind::Scalar, start, column, false)
    }

    fn scan_alias_or_anchor(&mut self, alias: bool) -> bool {
        let (start, column) = (self.cur, self.column);
        self.skip(1);
        while let Some(c) = self.at(self.cur) {
            let next = if b"[]{},:".contains(&c) { self.cur } else { self.skip_ns_char(self.cur) };
            if next == self.cur {
                break;
            }
            self.cur = next;
            self.column += 1;
        }
        if start + 1 == self.cur {
            self.set_error("Got empty alias or anchor", start);
            return false;
        }
        self.finish_scalar(if alias { Kind::Alias } else { Kind::Anchor }, start, column, false)
    }

    fn scan_tag(&mut self) -> bool {
        let (start, column) = (self.cur, self.column);
        self.skip(1);
        if self.at(self.cur).is_none() || self.is_blank_or_break(self.cur) {
            // An empty tag.
        } else if self.at(self.cur) == Some(b'<') {
            self.skip(1);
            self.scan_ns_uri_char();
            // A missing '>' fails the fetch without a diagnostic.
            if !self.consume(b'>') {
                return false;
            }
        } else {
            self.cur = self.skip_while(Self::skip_ns_char, self.cur);
        }
        self.finish_scalar(Kind::Tag, start, column, false)
    }

    fn scan_block_indicator(&mut self, indicators: &[u8]) -> u8 {
        match self.at(self.cur) {
            Some(c) if indicators.contains(&c) => {
                self.skip(1);
                c
            }
            Some(_) | None => b' ',
        }
    }

    fn scan_block_scalar(&mut self) -> bool {
        let folded = self.scan_block_indicator(b">|") == b'>';
        let header = self.cur;
        let mut chomping = self.scan_block_indicator(b"+-");
        let mut block_indent = match self.at(self.cur) {
            Some(c @ b'1'..=b'9') => {
                self.skip(1);
                usize::from(c - b'0')
            }
            Some(_) | None => 0,
        };
        if chomping == b' ' {
            chomping = self.scan_block_indicator(b"+-");
        }
        self.cur = self.skip_while(Self::skip_s_white, self.cur);
        self.skip_comment();
        if self.cur == self.src.len() {
            self.push(Kind::BlockScalar, header, self.cur);
            return true;
        }
        if !self.consume_line_break_if_present() {
            self.set_error("Expected a line break after block scalar header", self.cur);
            return false;
        }
        let start = self.cur;
        let exit_indent = self.indent.max(0) as usize;
        let mut line_breaks = 0usize;
        let mut done = false;
        if block_indent == 0 {
            let mut longest_spaces = (0, 0);
            loop {
                self.advance_while(Self::skip_s_space);
                if self.skip_nb_char(self.cur) != self.cur {
                    if self.column <= exit_indent {
                        done = true;
                    } else if longest_spaces.0 > self.column {
                        self.set_error(
                            "Leading all-spaces line must be smaller than the block indent",
                            longest_spaces.1,
                        );
                        return false;
                    }
                    block_indent = self.column;
                    break;
                }
                if self.skip_b_break(self.cur) != self.cur && self.column > longest_spaces.0 {
                    longest_spaces = (self.column, self.cur);
                }
                if !self.consume_line_break_if_present() {
                    done = true;
                    break;
                }
                line_breaks += 1;
            }
        }
        let mut text = String::new();
        if !done {
            loop {
                while self.column < block_indent && self.at(self.cur) == Some(b' ') {
                    self.skip(1);
                }
                if self.skip_nb_char(self.cur) != self.cur {
                    if self.column <= exit_indent {
                        break;
                    }
                    if self.column < block_indent {
                        if self.at(self.cur) == Some(b'#') {
                            break;
                        }
                        self.set_error("A text line is less indented than the block scalar", self.cur);
                        return false;
                    }
                }
                let line_start = self.cur;
                self.advance_while(Self::skip_nb_char);
                if line_start != self.cur {
                    let line = &self.text[line_start..self.cur];
                    let blank = |s: &str| s.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
                    if line_breaks > 0 && folded && !blank(&text) {
                        // A single break between content lines folds to a space;
                        // the first of several only signals the rest.
                        if line_breaks == 1 {
                            text.push(if blank(line) { '\n' } else { ' ' });
                        }
                        line_breaks -= 1;
                    }
                    text.extend(std::iter::repeat_n('\n', line_breaks));
                    text.push_str(line);
                    line_breaks = 0;
                }
                if self.cur == self.src.len() || !self.consume_line_break_if_present() {
                    break;
                }
                line_breaks += 1;
            }
        }
        if self.cur == self.src.len() && line_breaks == 0 {
            line_breaks = 1;
        }
        let kept = match chomping {
            b'-' => 0,
            b'+' => line_breaks,
            _ => usize::from(!text.is_empty()),
        };
        text.extend(std::iter::repeat_n('\n', kept));
        if self.flow_level == 0 {
            self.simple_key_allowed = true;
        }
        self.adjacent_value_allowed_in_flow = false;
        let mut token = self.make(Kind::BlockScalar, start, self.cur);
        token.value = text;
        self.queue.push_back(token);
        true
    }
}
