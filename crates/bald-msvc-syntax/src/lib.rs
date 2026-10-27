//! Reusable bounded type/name arenas and Microsoft declarator rendering.
use std::fmt::Write;
use std::ops::Range;

pub type Id = usize;
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u32,
    pub len: u32,
}
impl Span {
    pub fn new(start: usize, len: usize) -> Self {
        Self {
            start: start as u32,
            len: len as u32,
        }
    }
    pub fn range(self) -> Range<usize> {
        self.start as usize..(self.start + self.len) as usize
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name {
    Input(Span),
    Text(Span),
    Static(&'static str),
}
impl Name {
    pub fn len(self) -> usize {
        match self {
            Self::Input(s) | Self::Text(s) => s.len as usize,
            Self::Static(s) => s.len(),
        }
    }
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }
}
#[derive(Clone, Copy, Default, Debug)]
pub struct Suffix {
    pub cv: u8,
    pub reference: u8,
    pub restrict: bool,
    pub unaligned: bool,
    pub noexcept: bool,
}
#[derive(Clone, Copy, Debug)]
pub struct Type {
    pub kind: Kind,
    pub cv: u8,
}
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Atom {
        prefix: &'static str,
        name: Name,
    },
    Pointer {
        inner: Id,
        op: &'static str,
        member: Name,
        restrict: bool,
        unaligned: bool,
    },
    Array {
        inner: Id,
        dims: Span,
    },
    Function {
        ret: Option<Id>,
        args: Span,
        call: &'static str,
        suffix: Suffix,
        void: bool,
    },
}
#[derive(Default)]
pub struct Arena {
    pub nodes: Vec<Type>,
    pub args: Vec<Id>,
    pub dims: Vec<u64>,
    pub text: String,
}
impl Arena {
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.args.clear();
        self.dims.clear();
        self.text.clear();
    }
    #[inline]
    pub fn name<'a>(&'a self, input: &'a str, name: Name) -> &'a str {
        match name {
            Name::Input(s) => &input[s.range()],
            Name::Text(s) => &self.text[s.range()],
            Name::Static(s) => s,
        }
    }
    #[inline]
    pub fn push(&mut self, input: &str, name: Name) -> Option<()> {
        if self.text.len() + name.len() > 2_000_000 {
            return None;
        }
        match name {
            Name::Input(s) => self.text.push_str(&input[s.range()]),
            Name::Text(s) => self.text.extend_from_within(s.range()),
            Name::Static(s) => self.text.push_str(s),
        }
        Some(())
    }
    pub fn finish(&self, start: usize) -> Option<Name> {
        let len = self.text.len() - start;
        (len <= 65536 && self.text.len() <= 2_000_000).then_some(Name::Text(Span::new(start, len)))
    }
    pub fn concat(&mut self, input: &str, parts: &[Name]) -> Option<Name> {
        let start = self.text.len();
        for p in parts {
            self.push(input, *p)?;
        }
        self.finish(start)
    }
    pub fn number(&mut self, n: i64) -> Name {
        let start = self.text.len();
        write!(self.text, "{n}").expect("string writes cannot fail");
        Name::Text(Span::new(start, self.text.len() - start))
    }
    pub fn node(&mut self, kind: Kind, cv: u8) -> Id {
        let id = self.nodes.len();
        self.nodes.push(Type { kind, cv });
        id
    }
    pub fn atom(&mut self, name: Name) -> Id {
        self.node(Kind::Atom { prefix: "", name }, 0)
    }
    pub fn qualify(&mut self, id: Id, cv: u8) -> Id {
        let t = self.nodes[id];
        if t.cv & cv == cv {
            id
        } else {
            self.node(t.kind, t.cv | cv)
        }
    }
    // Each argument expansion creates at most 256 type/declarator frames.
    // Charge branching in shared graphs rather than each linear frame.
    pub fn render(&self, input: &str, id: Id, name: &str, out: &mut String) -> Option<()> {
        self.render_type(
            input,
            (id, 0),
            &Decl::Text(name),
            out,
            0,
            false,
            &mut 262144,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn render_type(
        &self,
        input: &str,
        (id, extra_cv): (Id, u8),
        name: &Decl<'_>,
        out: &mut String,
        depth: usize,
        no_call: bool,
        work: &mut usize,
    ) -> Option<()> {
        if depth > 256 || out.len() > 65536 {
            return None;
        }
        let t = &self.nodes[id];
        let cv = t.cv | extra_cv;
        match t.kind {
            Kind::Atom { prefix, name: base } => {
                out.push_str(prefix);
                out.push_str(self.name(input, base));
                out.push_str(cv_text(cv));
                let lead = name.lead(self, input);
                if lead[0] != 0 {
                    let no_space = lead[0] == b'['
                        || (out
                            .as_bytes()
                            .last()
                            .is_some_and(|b| !b.is_ascii_alphanumeric() && *b != b'>')
                            && matches!(lead[0], b'*' | b'&'));
                    if !no_space {
                        out.push(' ');
                    }
                    name.emit(self, input, out, depth + 1, work)?;
                }
            }
            Kind::Pointer { inner, .. } => {
                let p = Decl::Pointer(id, cv, name);
                match self.nodes[inner].kind {
                    Kind::Function { call, .. } => self.render_type(
                        input,
                        (inner, 0),
                        &Decl::Wrapped(call, &p),
                        out,
                        depth + 1,
                        true,
                        work,
                    )?,
                    Kind::Array { .. } => self.render_type(
                        input,
                        (inner, 0),
                        &Decl::Wrapped("", &p),
                        out,
                        depth + 1,
                        false,
                        work,
                    )?,
                    Kind::Atom { .. } | Kind::Pointer { .. } => {
                        self.render_type(input, (inner, 0), &p, out, depth + 1, false, work)?
                    }
                }
            }
            Kind::Array { inner, dims } => {
                let n = Decl::Array(dims, name);
                self.render_type(input, (inner, cv), &n, out, depth + 1, false, work)?;
            }
            Kind::Function { ret, .. } => {
                let n = Decl::Function(id, no_call, name);
                if let Some(r) = ret {
                    self.render_type(input, (r, 0), &n, out, depth + 1, false, work)?;
                } else {
                    n.emit(self, input, out, depth + 1, work)?;
                }
            }
        }
        (out.len() <= 65536).then_some(())
    }
}
pub fn cv_text(cv: u8) -> &'static str {
    match cv & 3 {
        1 => " const",
        2 => " volatile",
        3 => " const volatile",
        _ => "",
    }
}
enum Decl<'a> {
    Text(&'a str),
    Pointer(Id, u8, &'a Decl<'a>),
    Wrapped(&'static str, &'a Decl<'a>),
    Array(Span, &'a Decl<'a>),
    Function(Id, bool, &'a Decl<'a>),
}
impl Decl<'_> {
    fn lead(&self, a: &Arena, input: &str) -> [u8; 2] {
        fn first(s: &str) -> [u8; 2] {
            [
                s.as_bytes().first().copied().unwrap_or(0),
                s.as_bytes().get(1).copied().unwrap_or(0),
            ]
        }
        match self {
            Self::Text(s) => first(s),
            Self::Pointer(id, _, _) => {
                let Kind::Pointer {
                    op,
                    member,
                    unaligned,
                    ..
                } = a.nodes[*id].kind
                else {
                    return [0, 0];
                };
                if unaligned {
                    *b"__"
                } else if !member.is_empty() {
                    first(a.name(input, member))
                } else {
                    first(op)
                }
            }
            Self::Wrapped(_, _) => [b'(', 0],
            Self::Array(_, n) => {
                let lead = n.lead(a, input);
                if lead[0] == 0 { [b'[', 0] } else { lead }
            }
            Self::Function(id, no_call, n) => {
                let Kind::Function { call, .. } = a.nodes[*id].kind else {
                    return [0, 0];
                };
                if !no_call && !call.is_empty() {
                    first(call)
                } else {
                    let lead = n.lead(a, input);
                    if lead[0] != 0 { lead } else { [b'(', 0] }
                }
            }
        }
    }
    fn emit(
        &self,
        a: &Arena,
        input: &str,
        out: &mut String,
        depth: usize,
        work: &mut usize,
    ) -> Option<()> {
        if depth > 256 || out.len() > 65536 {
            return None;
        }
        match self {
            Self::Text(s) => out.push_str(s),
            Self::Pointer(id, cv, n) => {
                let t = &a.nodes[*id];
                let Kind::Pointer {
                    op,
                    member,
                    restrict,
                    unaligned,
                    ..
                } = t.kind
                else {
                    return None;
                };
                if unaligned {
                    out.push_str("__unaligned ");
                }
                if !member.is_empty() {
                    out.push_str(a.name(input, member));
                    out.push_str("::");
                }
                out.push_str(op);
                out.push_str(cv_text(*cv).trim_start());
                if restrict {
                    out.push_str("__restrict");
                }
                if n.lead(a, input)[0] != 0 {
                    if *cv != 0
                        || restrict
                        || matches!(n, Self::Function(_, _, _) | Self::Wrapped(_, _))
                    {
                        out.push(' ');
                    }
                    n.emit(a, input, out, depth + 1, work)?;
                }
            }
            Self::Wrapped(call, n) => {
                out.push('(');
                out.push_str(call);
                if !call.is_empty()
                    || matches!(n,Self::Pointer(id,_,_) if matches!(a.nodes[*id].kind,Kind::Pointer { inner,.. } if matches!(a.nodes[inner].kind,Kind::Function { .. })))
                {
                    out.push(' ');
                }
                n.emit(a, input, out, depth + 1, work)?;
                out.push(')');
            }
            Self::Array(dims, n) => {
                n.emit(a, input, out, depth + 1, work)?;
                for d in &a.dims[dims.range()] {
                    out.push('[');
                    if *d != 0 {
                        write!(out, "{d}").ok()?;
                    }
                    out.push(']');
                }
            }
            Self::Function(id, no_call, n) => {
                let Kind::Function {
                    args,
                    call,
                    suffix,
                    void,
                    ..
                } = a.nodes[*id].kind
                else {
                    return None;
                };
                if !no_call && !call.is_empty() {
                    out.push_str(call);
                    if n.lead(a, input)[0] != 0 {
                        out.push(' ');
                    }
                }
                n.emit(a, input, out, depth + 1, work)?;
                out.push('(');
                if void {
                    out.push_str("void");
                }
                let count = args.range().len();
                if count > *work {
                    *work = 0;
                    return None;
                }
                *work -= count;
                for (i, id) in a.args[args.range()].iter().enumerate() {
                    if i != 0 {
                        out.push_str(", ");
                    }
                    a.render_type(
                        input,
                        (*id, 0),
                        &Self::Text(""),
                        out,
                        depth + 1,
                        false,
                        work,
                    )?;
                }
                out.push(')');
                out.push_str(cv_text(suffix.cv));
                out.push_str(match suffix.reference {
                    1 => " &",
                    2 => " &&",
                    _ => "",
                });
                if suffix.restrict {
                    out.push_str(" __restrict");
                }
                if suffix.unaligned {
                    out.push_str(" __unaligned");
                }
                if suffix.noexcept {
                    out.push_str(" noexcept");
                }
            }
        }
        (out.len() <= 65536).then_some(())
    }
}
/// Render decoded string-literal bytes using the executable oracle's conventions.
pub fn literal(bytes: &mut Vec<u8>, size: i64, wide: bool, arena: &mut Arena) -> Option<Name> {
    if wide && bytes.len() as i64 > size {
        return None;
    }
    let complete = bytes.len() as i64 >= size;
    let zero_tail = bytes.iter().rev().take_while(|b| **b == 0).count();
    let zeros = bytes.iter().filter(|b| **b == 0).count();
    let width = if wide {
        2
    } else if size % 4 == 0
        && (if complete {
            zero_tail >= 4
        } else {
            !bytes.is_empty() && zeros * 3 >= bytes.len() * 2
        })
    {
        4
    } else if size % 2 == 0
        && (if complete {
            zero_tail >= 2
        } else {
            !bytes.is_empty() && zeros * 2 >= bytes.len()
        })
    {
        2
    } else {
        1
    };
    if !bytes.len().is_multiple_of(width) {
        return None;
    }
    if complete && bytes.len() >= width {
        bytes.truncate(bytes.len() - width);
    }
    let start = arena.text.len();
    let out = &mut arena.text;
    out.push_str(if wide {
        "L"
    } else {
        match width {
            2 => "u",
            4 => "U",
            _ => "",
        }
    });
    out.push('"');
    for p in bytes.chunks(width) {
        let c = if wide {
            u32::from(p[0]) * 256 + u32::from(p[1])
        } else {
            p.iter().rev().fold(0u32, |a, b| a * 256 + u32::from(*b))
        };
        match c {
            0 => out.push_str("\\0"),
            7 => out.push_str("\\a"),
            8 => out.push_str("\\b"),
            9 => out.push_str("\\t"),
            10 => out.push_str("\\n"),
            11 => out.push_str("\\v"),
            12 => out.push_str("\\f"),
            13 => out.push_str("\\r"),
            34 => out.push_str("\\\""),
            92 => out.push_str("\\\\"),
            32..=126 => out.push(char::from_u32(c)?),
            _ => {
                let digits = ((32 - c.leading_zeros()) as usize).div_ceil(8) * 2;
                write!(out, "\\x{c:0digits$X}").ok()?;
            }
        }
    }
    out.push('"');
    if if wide { size > 64 } else { !complete } {
        out.push_str("...");
    }
    arena.finish(start)
}
pub fn operator(code: &str) -> Option<&'static str> {
    Some(match code {
        "0" => "{ctor}",
        "1" => "{dtor}",
        "2" => "operator new",
        "3" => "operator delete",
        "4" => "operator=",
        "5" => "operator>>",
        "6" => "operator<<",
        "7" => "operator!",
        "8" => "operator==",
        "9" => "operator!=",
        "A" => "operator[]",
        "B" => "{conversion}",
        "C" => "operator->",
        "D" => "operator*",
        "E" => "operator++",
        "F" => "operator--",
        "G" => "operator-",
        "H" => "operator+",
        "I" => "operator&",
        "J" => "operator->*",
        "K" => "operator/",
        "L" => "operator%",
        "M" => "operator<",
        "N" => "operator<=",
        "O" => "operator>",
        "P" => "operator>=",
        "Q" => "operator,",
        "R" => "operator()",
        "S" => "operator~",
        "T" => "operator^",
        "U" => "operator|",
        "V" => "operator&&",
        "W" => "operator||",
        "X" => "operator*=",
        "Y" => "operator+=",
        "Z" => "operator-=",
        "_0" => "operator/=",
        "_1" => "operator%=",
        "_2" => "operator>>=",
        "_3" => "operator<<=",
        "_4" => "operator&=",
        "_5" => "operator|=",
        "_6" => "operator^=",
        "_7" => "`vftable'",
        "_8" => "`vbtable'",
        "_9" => "`vcall'",
        "_A" => "`typeof'",
        "_B" => "`local static guard'",
        "_D" => "`vbase dtor'",
        "_E" => "`vector deleting dtor'",
        "_F" => "`default ctor closure'",
        "_G" => "`scalar deleting dtor'",
        "_H" => "`vector ctor iterator'",
        "_I" => "`vector dtor iterator'",
        "_J" => "`vector vbase ctor iterator'",
        "_K" => "`virtual displacement map'",
        "_L" => "`eh vector ctor iterator'",
        "_M" => "`eh vector dtor iterator'",
        "_N" => "`eh vector vbase ctor iterator'",
        "_O" => "`copy ctor closure'",
        "_S" => "`local vftable'",
        "_T" => "`local vftable ctor closure'",
        "_U" => "operator new[]",
        "_V" => "operator delete[]",
        "_X" => "`placement delete closure'",
        "_Y" => "`placement delete[] closure'",
        "__A" => "`managed vector ctor iterator'",
        "__B" => "`managed vector dtor iterator'",
        "__C" => "`eh vector copy ctor iterator'",
        "__D" => "`eh vector vbase copy ctor iterator'",
        "__G" => "`vector copy ctor iterator'",
        "__H" => "`vector vbase copy ctor iterator'",
        "__I" => "`managed vector copy ctor iterator'",
        "__J" => "`local static thread guard'",
        "__L" => "operator co_await",
        "__M" => "operator<=>",
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
