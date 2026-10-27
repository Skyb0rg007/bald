//! Bounded grammar reader with reusable scratch storage, without result caching.
use bald_msvc_syntax::{Arena, Id, Kind, Name, Span, Suffix, operator};
use std::fmt::Write;
type Result<T> = Option<T>;
const EMPTY: Name = Name::Static("");
#[derive(Default)]
pub struct State {
    arena: Arena,
    parts: Vec<Name>,
    params: Vec<Id>,
    scratch: String,
    bytes: Vec<u8>,
}
impl State {
    pub fn parse<'a>(&'a mut self, input: &'a [u8]) -> Result<&'a str> {
        self.arena.clear();
        self.parts.clear();
        self.params.clear();
        self.scratch.clear();
        self.bytes.clear();
        if input.len() > 16384 {
            return None;
        }
        let valid = match std::str::from_utf8(input) {
            Ok(s) => s,
            Err(e) => std::str::from_utf8(&input[..e.valid_up_to()]).ok()?,
        };
        let mut p = Reader {
            input: valid,
            full_len: input.len(),
            pos: 0,
            state: self,
            names: [EMPTY; 10],
            name_len: 0,
            types: [0; 10],
            type_len: 0,
            depth: 0,
            work: 0,
            error: false,
        };
        let name = p.symbol()?;
        if p.error || name.len() > 65536 || input[..p.pos].iter().any(|c| *c < 32 || *c == 127) {
            return None;
        }
        let state = p.state;
        Some(state.arena.name(valid, name))
    }
}
struct Reader<'a, 's> {
    input: &'a str,
    full_len: usize,
    pos: usize,
    state: &'s mut State,
    names: [Name; 10],
    name_len: usize,
    types: [Id; 10],
    type_len: usize,
    depth: usize,
    work: usize,
    error: bool,
}
impl Reader<'_, '_> {
    fn peek(&self) -> u8 {
        self.input.as_bytes().get(self.pos).copied().unwrap_or(0)
    }
    fn take(&mut self) -> Result<u8> {
        let b = *self.input.as_bytes().get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn eat(&mut self, s: &[u8]) -> bool {
        if self.input.as_bytes()[self.pos..].starts_with(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }
    fn expect(&mut self, s: &[u8]) -> Result<()> {
        self.eat(s).then_some(())
    }
    fn text(&self, name: Name) -> &str {
        self.state.arena.name(self.input, name)
    }
    fn concat(&mut self, parts: &[Name]) -> Result<Name> {
        self.state.arena.concat(self.input, parts)
    }
    fn numeric(&mut self, n: i64) -> Name {
        self.state.arena.number(n)
    }
    fn charge(&mut self, name: Name) -> Result<Name> {
        self.work = self.work.checked_add(name.len())?;
        (name.len() <= 65536 && self.work <= 2_000_000).then_some(name)
    }
    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        (self.depth <= 80).then_some(())
    }
    fn number(&mut self) -> Result<i64> {
        let saved = self.pos;
        if let Some(n) = self.strict_number() {
            return Some(n);
        }
        self.pos = saved;
        self.error = true;
        Some(0)
    }
    fn strict_number(&mut self) -> Result<i64> {
        let negative = self.eat(b"?");
        let b = self.take()?;
        let mut n = 0i64;
        if b.is_ascii_digit() {
            n = i64::from(b - b'0') + 1;
        } else if b != b'@' {
            if !(b'A'..=b'P').contains(&b) {
                return None;
            }
            n = i64::from(b - b'A');
            while !self.eat(b"@") {
                let b = self.take()?;
                if !(b'A'..=b'P').contains(&b) {
                    return None;
                }
                n = n.checked_mul(16)?.checked_add(i64::from(b - b'A'))?;
            }
        }
        Some(if negative { -n } else { n })
    }
    fn raw(&mut self) -> Result<Name> {
        let start = self.pos;
        while self.peek() != b'@' {
            self.take()?;
        }
        if start == self.pos {
            return None;
        }
        self.input.get(start..self.pos)?;
        let n = Name::Input(Span::new(start, self.pos - start));
        self.pos += 1;
        Some(n)
    }
    fn memo_name(&mut self, name: Name) {
        if self.name_len < 10
            && !self.names[..self.name_len]
                .iter()
                .any(|n| n.len() == name.len() && self.text(*n) == self.text(name))
        {
            self.names[self.name_len] = name;
            self.name_len += 1;
        }
    }
    fn fragment(&mut self, special: bool, scope: bool) -> Result<Name> {
        self.enter()?;
        let n = self.fragment_inner(special, scope);
        self.depth -= 1;
        self.charge(n?)
    }
    fn fragment_inner(&mut self, special: bool, scope: bool) -> Result<Name> {
        if self.peek().is_ascii_digit() {
            let i = usize::from(self.take()? - b'0');
            return (i < self.name_len).then(|| self.names[i]);
        }
        if self.eat(b"?$") {
            let names = self.names;
            let name_len = self.name_len;
            let types = self.types;
            let type_len = self.type_len;
            self.name_len = 0;
            self.type_len = 0;
            let base = self.fragment(true, false)?;
            let mark = self.state.parts.len();
            while !self.eat(b"@") {
                if self.eat(b"$$V") || self.eat(b"$$Z") || self.eat(b"$S") {
                    continue;
                }
                let arg = self.template_arg()?;
                self.state.parts.push(arg);
                if self.state.parts.len() - mark > 256 {
                    return None;
                }
            }
            self.names = names;
            self.name_len = name_len;
            self.types = types;
            self.type_len = type_len;
            let start = self.state.arena.text.len();
            self.state.arena.push(self.input, base)?;
            self.state.arena.text.push('<');
            for i in mark..self.state.parts.len() {
                if i != mark {
                    self.state.arena.text.push_str(", ");
                }
                self.state.arena.push(self.input, self.state.parts[i])?;
            }
            self.state.arena.text.push('>');
            self.state.parts.truncate(mark);
            let n = self.state.arena.finish(start)?;
            if !special {
                self.memo_name(n);
            }
            return Some(n);
        }
        if scope && self.eat(b"?A") {
            let hash = if self.eat(b"@") { EMPTY } else { self.raw()? };
            self.memo_name(hash);
            return Some(Name::Static("`anonymous namespace'"));
        }
        if self.peek() == b'?'
            && scope
            && self
                .input
                .as_bytes()
                .get(self.pos + 1)
                .is_some_and(|b| b.is_ascii_digit() || (b'A'..=b'P').contains(b))
        {
            let saved = self.pos;
            let error = self.error;
            self.pos += 1;
            if let Some(n) = self.number()
                && self.peek() == b'?'
            {
                self.pos += 1;
                let scope = self.symbol()?;
                let n = self.numeric(n);
                return self.concat(&[
                    Name::Static("`"),
                    scope,
                    Name::Static("'::`"),
                    n,
                    Name::Static("'"),
                ]);
            }
            self.pos = saved;
            self.error = error;
            let n = self.raw()?;
            self.memo_name(n);
            return Some(n);
        }
        if special && self.eat(b"?") {
            let start = self.pos;
            let b = self.take()?;
            if b == b'_' {
                let b = self.take()?;
                if b == b'_' {
                    self.take()?;
                }
            }
            let code = self.input.get(start..self.pos)?;
            if code == "__K" {
                let n = self.raw()?;
                return self.concat(&[Name::Static("operator \"\""), n]);
            }
            return match operator(code) {
                Some(s) => Some(Name::Static(s)),
                None if code.starts_with("__") => {
                    self.error = true;
                    Some(EMPTY)
                }
                _ => None,
            };
        }
        let n = self.raw()?;
        self.memo_name(n);
        Some(n)
    }
    fn qname(&mut self, special: bool) -> Result<Name> {
        let mark = self.state.parts.len();
        let n = self.fragment(special, false)?;
        self.state.parts.push(n);
        while !self.eat(b"@") {
            let n = self.fragment(false, true)?;
            self.state.parts.push(n);
            if self.state.parts.len() - mark > 256 {
                return None;
            }
        }
        let n = self.state.parts[mark];
        let text = self.text(n);
        if text.starts_with("{ctor}") || text.starts_with("{dtor}") {
            let class = *self.state.parts.get(mark + 1)?;
            let dtor = text.starts_with("{dtor}");
            let remainder = match n {
                Name::Input(s) => Name::Input(Span::new(s.start as usize + 6, s.len as usize - 6)),
                Name::Text(s) => Name::Text(Span::new(s.start as usize + 6, s.len as usize - 6)),
                Name::Static(s) => Name::Static(&s[6..]),
            };
            let n = self.concat(&[
                if dtor { Name::Static("~") } else { EMPTY },
                class,
                remainder,
            ])?;
            self.state.parts[mark] = n;
        }
        if self.state.parts.len() == mark + 1 {
            self.state.parts.truncate(mark);
            return self.charge(n);
        }
        let start = self.state.arena.text.len();
        for i in (mark..self.state.parts.len()).rev() {
            if i + 1 != self.state.parts.len() {
                self.state.arena.text.push_str("::");
            }
            self.state.arena.push(self.input, self.state.parts[i])?;
        }
        self.state.parts.truncate(mark);
        let n = self.state.arena.finish(start)?;
        self.charge(n)
    }
    fn template_arg(&mut self) -> Result<Name> {
        let auto = self.eat(b"$M");
        if auto {
            self.ty()?;
        }
        if self.eat(if auto { b"0" } else { b"$0" }) {
            let n = self.number()?;
            return Some(self.numeric(n));
        }
        let value_start = self.pos;
        let marker = if auto { true } else { self.eat(b"$") };
        if marker && matches!(self.peek(), b'1' | b'H' | b'I' | b'J' | b'F' | b'G') {
            let marker = self.take()?;
            let count = match marker {
                b'1' => 0,
                b'H' => 1,
                b'I' | b'F' => 2,
                _ => 3,
            };
            let mut parts = [EMPTY; 10];
            parts[0] = Name::Static(if count == 0 { "&" } else { "{" });
            let mut used = 1;
            if !matches!(marker, b'F' | b'G') && self.peek() == b'?' {
                parts[used] = self.symbol()?;
                used += 1;
                if count != 0 {
                    parts[used] = Name::Static(", ");
                    used += 1;
                }
            }
            for index in 0..count {
                if index != 0 {
                    parts[used] = Name::Static(", ");
                    used += 1;
                }
                let number = self.number()?;
                parts[used] = self.numeric(number);
                used += 1;
            }
            if count != 0 {
                parts[used] = Name::Static("}");
                used += 1;
            }
            return self.concat(&parts[..used]);
        }
        self.pos = value_start;
        if self.eat(b"$E") {
            return self.symbol();
        }
        if self.eat(b"$D") {
            let n = self.number()?;
            let n = self.numeric(n);
            return self.concat(&[Name::Static("`template-parameter"), n, Name::Static("'")]);
        }
        let t = self.ty()?;
        self.render(t, EMPTY)
    }
    fn render(&mut self, id: Id, name: Name) -> Result<Name> {
        let State { arena, scratch, .. } = &mut *self.state;
        scratch.clear();
        arena.render(self.input, id, arena.name(self.input, name), scratch)?;
        let start = arena.text.len();
        arena.text.push_str(scratch);
        arena.finish(start)
    }
    fn cv(&mut self) -> Result<u8> {
        Some(match self.take()? {
            b'A' | b'Q' => 0,
            b'B' | b'R' => 1,
            b'C' | b'S' => 2,
            b'D' | b'T' => 3,
            _ => {
                self.error = true;
                0
            }
        })
    }
    fn extensions(&mut self) -> (bool, bool) {
        self.eat(b"E");
        let restrict = self.eat(b"I");
        let unaligned = self.eat(b"F");
        (restrict, unaligned)
    }
    fn this_suffix(&mut self) -> Result<Suffix> {
        let (restrict, unaligned) = self.extensions();
        let reference = if self.eat(b"G") {
            1
        } else if self.eat(b"H") {
            2
        } else {
            0
        };
        let cv = self.cv()?;
        Some(Suffix {
            cv,
            reference,
            restrict,
            unaligned,
            noexcept: false,
        })
    }
    fn ty(&mut self) -> Result<Id> {
        self.enter()?;
        let t = self.type_inner();
        self.depth -= 1;
        t
    }
    fn type_inner(&mut self) -> Result<Id> {
        if self.eat(b"$$A") {
            self.expect(b"6")?;
            return self.function(Suffix::default());
        }
        if self.eat(b"$$B") {
            return self.ty();
        }
        if self.eat(b"$$C") {
            let cv = self.cv()?;
            let t = self.ty()?;
            return Some(self.state.arena.qualify(t, cv));
        }
        if self.eat(b"?") {
            let n = self.raw()?;
            self.memo_name(n);
            self.expect(b"@")?;
            return Some(self.state.arena.atom(n));
        }
        let b = if self.eat(b"$$Q") {
            b'&'
        } else if self.eat(b"$$R") {
            b'%'
        } else {
            self.take()?
        };
        let label = match b {
            b'X' => "void",
            b'C' => "signed char",
            b'D' => "char",
            b'E' => "unsigned char",
            b'F' => "short",
            b'G' => "unsigned short",
            b'H' => "int",
            b'I' => "unsigned int",
            b'J' => "long",
            b'K' => "unsigned long",
            b'M' => "float",
            b'N' => "double",
            b'O' => "long double",
            b'_' => match self.take()? {
                b'J' => "__int64",
                b'K' => "unsigned __int64",
                b'P' => "auto",
                b'T' => "decltype(auto)",
                b'N' => "bool",
                b'Q' => "char8_t",
                b'S' => "char16_t",
                b'U' => "char32_t",
                b'W' => "wchar_t",
                _ => return None,
            },
            b'T' | b'U' | b'V' | b'W' => {
                let prefix = match b {
                    b'T' => "union ",
                    b'U' => "struct ",
                    b'V' => "class ",
                    _ => {
                        self.expect(b"4")?;
                        "enum "
                    }
                };
                let name = self.qname(false)?;
                return Some(self.state.arena.node(Kind::Atom { prefix, name }, 0));
            }
            b'Y' => {
                let count = usize::try_from(self.number()?).ok()?;
                if count == 0 || count > 64 {
                    return None;
                }
                let start = self.state.arena.dims.len();
                for _ in 0..count {
                    let n = u64::try_from(self.number()?).ok()?;
                    self.state.arena.dims.push(n);
                }
                let dims = Span::new(start, count);
                let inner = self.ty()?;
                return Some(self.state.arena.node(Kind::Array { inner, dims }, 0));
            }
            b'P' | b'Q' | b'R' | b'S' | b'A' | b'&' => {
                let cv = match b {
                    b'Q' => 1,
                    b'R' => 2,
                    b'S' => 3,
                    _ => 0,
                };
                let op = match b {
                    b'A' => "&",
                    b'&' => "&&",
                    _ => "*",
                };
                self.error = false;
                let (restrict, unaligned) = self.extensions();
                let mut member = EMPTY;
                let inner = if self.eat(b"6") {
                    self.function(Suffix::default())?
                } else if self.eat(b"8") {
                    member = self.qname(false)?;
                    let s = self.this_suffix()?;
                    self.function(s)?
                } else {
                    let cv = if op == "*" && (b'Q'..=b'T').contains(&self.peek()) {
                        let cv = self.take()? - b'Q';
                        member = self.qname(false)?;
                        cv
                    } else {
                        self.cv()?
                    };
                    if op == "*" && self.error {
                        return None;
                    }
                    let inner = self.ty()?;
                    self.state.arena.qualify(inner, cv)
                };
                return Some(self.state.arena.node(
                    Kind::Pointer {
                        inner,
                        op,
                        member,
                        restrict,
                        unaligned,
                    },
                    cv,
                ));
            }
            b'$' => {
                self.expect(b"$T")?;
                "std::nullptr_t"
            }
            _ => return None,
        };
        Some(self.state.arena.atom(Name::Static(label)))
    }
    fn call(&mut self) -> Result<&'static str> {
        Some(match self.take()? {
            b'A' | b'B' => "__cdecl",
            b'C' | b'D' => "__pascal",
            b'E' | b'F' => "__thiscall",
            b'G' | b'H' => "__stdcall",
            b'I' | b'J' => "__fastcall",
            b'K' | b'L' => "",
            b'M' | b'N' => "__clrcall",
            b'O' | b'P' => "__eabi",
            b'S' => "__attribute__((__swiftcall__))",
            b'W' => "__attribute__((__swiftasynccall__))",
            b'Q' => "__vectorcall",
            _ => "",
        })
    }
    fn function(&mut self, mut suffix: Suffix) -> Result<Id> {
        let call = self.call()?;
        let ret = if self.eat(b"@") {
            None
        } else {
            let cv = if self.eat(b"?") { self.cv()? } else { 0 };
            let t = self.ty()?;
            Some(self.state.arena.qualify(t, cv))
        };
        if self.error {
            return None;
        }
        let mark = self.state.params.len();
        let void = self.eat(b"X");
        if !void {
            while !self.eat(b"@") {
                if self.eat(b"Z") {
                    let t = self.state.arena.atom(Name::Static("..."));
                    self.state.params.push(t);
                    break;
                }
                let start = self.pos;
                let t = if self.peek().is_ascii_digit() {
                    let i = usize::from(self.take()? - b'0');
                    if i >= self.type_len {
                        return None;
                    }
                    self.types[i]
                } else {
                    self.ty()?
                };
                if self.error {
                    return None;
                }
                if self.pos - start > 1 && self.type_len < 10 {
                    self.types[self.type_len] = t;
                    self.type_len += 1;
                }
                self.state.params.push(t);
                if self.state.params.len() - mark > 256 {
                    return None;
                }
            }
        }
        if self.eat(b"_E") {
            suffix.noexcept = true;
        } else {
            self.expect(b"Z")?;
        }
        let start = self.state.arena.args.len();
        self.state
            .arena
            .args
            .extend_from_slice(&self.state.params[mark..]);
        let args = Span::new(start, self.state.params.len() - mark);
        self.state.params.truncate(mark);
        Some(self.state.arena.node(
            Kind::Function {
                ret,
                args,
                call,
                suffix,
                void,
            },
            0,
        ))
    }
    fn symbol(&mut self) -> Result<Name> {
        self.enter()?;
        let n = self.symbol_inner();
        self.depth -= 1;
        self.charge(n?)
    }
    fn symbol_inner(&mut self) -> Result<Name> {
        if self.eat(b".?") {
            let cv = self.cv()?;
            let ty = self.ty()?;
            if self.pos != self.full_len {
                return None;
            }
            let ty = self.state.arena.qualify(ty, cv);
            return self.render(ty, Name::Static("`RTTI Type Descriptor Name'"));
        }
        self.expect(b"?")?;
        if self.eat(b"?@") {
            let start = self.pos - 3;
            while !self.eat(b"@") {
                self.take()?;
            }
            self.input.get(start..self.pos)?;
            return Some(Name::Input(Span::new(start, self.pos - start)));
        }
        if self.eat(b"?_C@_") {
            return self.string_literal();
        }
        if self.eat(b"?_R0") {
            let cv = if self.eat(b"?") { self.cv()? } else { 0 };
            let t = self.ty()?;
            let t = self.state.arena.qualify(t, cv);
            self.expect(b"@8")?;
            if self.pos != self.full_len {
                return None;
            }
            return self.render(t, Name::Static("`RTTI Type Descriptor'"));
        }
        let mut rtti = EMPTY;
        let mut rtti_kind = 0;
        if self.eat(b"?_R") {
            rtti_kind = self.take()?;
            rtti = match rtti_kind {
                b'1' => {
                    let a = self.number()?;
                    let b = self.number()?;
                    let c = self.number()?;
                    let d = self.number()?;
                    let start = self.state.arena.text.len();
                    write!(
                        self.state.arena.text,
                        "`RTTI Base Class Descriptor at ({a}, {b}, {c}, {d})'"
                    )
                    .ok()?;
                    self.state.arena.finish(start)?
                }
                b'2' => Name::Static("`RTTI Base Class Array'"),
                b'3' => Name::Static("`RTTI Class Hierarchy Descriptor'"),
                b'4' => Name::Static("`RTTI Complete Object Locator'"),
                _ => return None,
            };
        }
        let dynamic = if self.eat(b"?__E") {
            Name::Static("initializer")
        } else if self.eat(b"?__F") {
            Name::Static("atexit destructor")
        } else {
            EMPTY
        };
        let dynamic_template = self.input.as_bytes()[self.pos..].starts_with(b"?$");
        let mut nested_dynamic = !dynamic.is_empty() && self.peek() == b'?' && !dynamic_template;
        let table_symbol = rtti_kind == b'4'
            || [b"?_7".as_slice(), b"?_8", b"?_S"]
                .iter()
                .any(|s| self.input.as_bytes()[self.pos..].starts_with(s));
        let mut name = if nested_dynamic {
            let n = self.symbol()?;
            self.expect(b"@@")?;
            n
        } else if rtti_kind != 0 && self.eat(b"@") {
            EMPTY
        } else {
            self.qname(rtti_kind == 0 && dynamic.is_empty())?
        };
        if rtti_kind != 0 {
            name = if name.is_empty() {
                rtti
            } else {
                self.concat(&[name, Name::Static("::"), rtti])?
            };
        }
        if !dynamic.is_empty() {
            if !nested_dynamic && matches!(self.peek(), b'0'..=b'4') {
                let k = self.take()?;
                name = self.variable(k, name)?;
                self.expect(b"@")?;
                nested_dynamic = true;
            }
            if !nested_dynamic && dynamic_template {
                return None;
            }
            name = self.concat(&[
                Name::Static("`dynamic "),
                dynamic,
                Name::Static(" for "),
                if nested_dynamic {
                    Name::Static("`")
                } else {
                    Name::Static("'")
                },
                name,
                Name::Static("''"),
            ])?;
        }
        if rtti_kind == b'1' {
            return Some(name);
        }
        if matches!(rtti_kind, b'2' | b'3') {
            self.expect(b"8")?;
            return Some(name);
        }
        if table_symbol && !matches!(self.peek(), b'6' | b'7') {
            return None;
        }
        let mut k = self.take()?;
        if k == b'8' && rtti_kind != 0 {
            return Some(name);
        }
        if k == b'9' {
            return self.concat(&[Name::Static("extern \"C\" "), name]);
        }
        if matches!(k, b'6' | b'7') && table_symbol {
            let cv = self.cv()?;
            let prefix = match cv {
                1 => "const ",
                2 => "volatile ",
                3 => "const volatile ",
                _ => "",
            };
            let mut n = self.concat(&[Name::Static(prefix), name])?;
            if !self.eat(b"@") {
                let target = self.qname(false)?;
                n = self.concat(&[n, Name::Static("{for `"), target, Name::Static("'}")])?;
                self.expect(b"@")?;
            }
            return Some(n);
        }
        if (b'0'..=b'4').contains(&k) {
            return self.variable(k, name);
        }
        let mut vtordisp = false;
        if k == b'$' {
            if self.eat(b"B") {
                let n = self.number()?;
                self.expect(b"A")?;
                let call = self.call()?;
                let number = self.numeric(n);
                return self.concat(&[
                    Name::Static("[thunk]: "),
                    Name::Static(call),
                    Name::Static(" "),
                    name,
                    Name::Static("{"),
                    number,
                    Name::Static(", {flat}}"),
                ]);
            }
            let access = self.take()?;
            k = match access {
                b'0' | b'1' => b'E',
                b'2' | b'3' => b'M',
                b'4' | b'5' => b'U',
                _ => {
                    self.error = true;
                    b'Q'
                }
            };
            if access.is_ascii_digit() && access <= b'5' {
                let a = self.number()? as u32 as i32;
                let b = self.number()?;
                let a = self.numeric(i64::from(a));
                let b = self.numeric(b);
                name = self.concat(&[
                    name,
                    Name::Static("`vtordisp{"),
                    a,
                    Name::Static(", "),
                    b,
                    Name::Static("}'"),
                ])?;
                vtordisp = true;
            }
        }
        let access = match k {
            b'A'..=b'H' => "private: ",
            b'I'..=b'P' => "protected: ",
            b'Q'..=b'X' => "public: ",
            b'Y' | b'Z' => "",
            _ => {
                self.error = true;
                "public: "
            }
        };
        let group = if (b'A'..=b'X').contains(&k) {
            (k - b'A') % 8
        } else {
            0
        };
        let is_static = !access.is_empty() && matches!(group, 2 | 3);
        let virtual_fn = !access.is_empty() && group >= 4;
        let adjust = if !access.is_empty() && group >= 6 {
            Some(self.number()?)
        } else {
            None
        };
        let suffix = if !access.is_empty() && !is_static {
            self.this_suffix()?
        } else {
            Suffix::default()
        };
        let t = self.function(suffix)?;
        if let Some(n) = adjust {
            let n = self.numeric(n);
            name = self.concat(&[name, Name::Static("`adjustor{"), n, Name::Static("}'")])?;
        }
        if self.text(name).contains("{conversion}")
            && let Kind::Function { ret: Some(ret), .. } = self.state.arena.nodes[t].kind
        {
            let ret = self.render(ret, EMPTY)?;
            let replacement = self.concat(&[Name::Static("operator "), ret])?;
            name = self.replace(name, "{conversion}", replacement)?;
        }
        let rendered = self.render(t, name)?;
        if access.is_empty() {
            return Some(rendered);
        }
        self.concat(&[
            if adjust.is_some() || vtordisp {
                Name::Static("[thunk]: ")
            } else {
                EMPTY
            },
            Name::Static(access),
            Name::Static(if is_static {
                "static "
            } else if virtual_fn {
                "virtual "
            } else {
                ""
            }),
            rendered,
        ])
    }
    fn replace(&mut self, name: Name, needle: &str, replacement: Name) -> Result<Name> {
        fn part(name: Name, start: usize, len: usize) -> Name {
            match name {
                Name::Input(s) => Name::Input(Span::new(s.start as usize + start, len)),
                Name::Text(s) => Name::Text(Span::new(s.start as usize + start, len)),
                Name::Static(s) => Name::Static(&s[start..start + len]),
            }
        }
        let start = self.state.arena.text.len();
        let mut cursor = 0;
        while let Some(i) = self.text(name)[cursor..].find(needle) {
            let i = cursor + i;
            self.state
                .arena
                .push(self.input, part(name, cursor, i - cursor))?;
            self.state.arena.push(self.input, replacement)?;
            cursor = i + needle.len();
        }
        self.state
            .arena
            .push(self.input, part(name, cursor, name.len() - cursor))?;
        self.state.arena.finish(start)
    }
    fn variable(&mut self, k: u8, name: Name) -> Result<Name> {
        let mut t = self.ty()?;
        let node = self.state.arena.nodes[t];
        if matches!(node.kind, Kind::Pointer { .. }) {
            self.extensions();
        }
        let cv =
            if matches!(node.kind, Kind::Pointer { .. }) && (b'Q'..=b'T').contains(&self.peek()) {
                let cv = self.take()? - b'Q';
                self.qname(false)?;
                cv
            } else {
                self.cv()?
            };
        if cv != 0 {
            t = match node.kind {
                Kind::Pointer {
                    inner,
                    op,
                    member,
                    restrict,
                    unaligned,
                } => {
                    let inner = self.state.arena.qualify(inner, cv);
                    self.state.arena.node(
                        Kind::Pointer {
                            inner,
                            op,
                            member,
                            restrict,
                            unaligned,
                        },
                        node.cv,
                    )
                }
                Kind::Atom { .. } | Kind::Array { .. } | Kind::Function { .. } => {
                    self.state.arena.qualify(t, cv)
                }
            };
        }
        let prefix = match k {
            b'0' => "private: static ",
            b'1' => "protected: static ",
            b'2' => "public: static ",
            _ => "",
        };
        let rendered = self.render(t, name)?;
        if prefix.is_empty() {
            return Some(rendered);
        }
        self.concat(&[Name::Static(prefix), rendered])
    }
    fn string_literal(&mut self) -> Result<Name> {
        let wide = match self.take()? {
            b'0' => false,
            b'1' => true,
            _ => return None,
        };
        let size = self.number()?;
        if size <= 0 || (wide && size % 2 != 0) {
            return None;
        }
        while !self.eat(b"@") {
            self.take()?;
        }
        self.state.bytes.clear();
        while !self.eat(b"@") {
            let mut b = self.take()?;
            if b == b'?' {
                b = self.take()?;
                b = match b {
                    b'$' => {
                        let a = self.take()?;
                        let b = self.take()?;
                        if !(b'A'..=b'P').contains(&a) || !(b'A'..=b'P').contains(&b) {
                            return None;
                        }
                        (a - b'A') * 16 + (b - b'A')
                    }
                    b'0'..=b'9' => b",/\\:. \n\t'-"[usize::from(b - b'0')],
                    b'a'..=b'z' | b'A'..=b'Z' => b.wrapping_add(128),
                    _ => return None,
                };
            }
            self.state.bytes.push(b);
        }
        bald_msvc_syntax::literal(&mut self.state.bytes, size, wide, &mut self.state.arena)
    }
}
