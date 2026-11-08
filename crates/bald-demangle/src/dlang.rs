//! LLVM's D identifier, backreference and scalar-type grammar.
pub(super) fn demangle(input: &[u8]) -> Option<String> {
    if input == b"_Dmain" {
        return Some("D main".into());
    }
    let mut p = Parser { input, at: 2 };
    let mut output = String::new();
    loop {
        while p.peek() == b'0' {
            p.at += 1;
        }
        if !output.is_empty() {
            output.push('.');
        }
        p.identifier(&mut output, 0)?;
        if p.peek().is_ascii_digit() || p.symbol_ref() {
            continue;
        }
        break;
    }
    if p.peek() == b'Z' {
        p.at += 1;
    } else {
        output.insert_str(0, p.ty(input.len())?);
    }
    (p.at == input.len() && !output.is_empty()).then_some(output)
}
struct Parser<'a> {
    input: &'a [u8],
    at: usize,
}
impl Parser<'_> {
    fn peek(&self) -> u8 {
        self.input.get(self.at).copied().unwrap_or(0)
    }
    fn number(&mut self) -> Option<usize> {
        let start = self.at;
        let mut n = 0u32;
        while self.peek().is_ascii_digit() {
            n = n.checked_mul(10)?.checked_add(u32::from(self.peek() - b'0'))?;
            self.at += 1;
        }
        (self.at != start && self.at < self.input.len()).then_some(n as usize)
    }
    fn backref(&mut self) -> Option<usize> {
        if self.peek() != b'Q' {
            return None;
        }
        let origin = self.at;
        self.at += 1;
        let mut n = 0usize;
        loop {
            let b = self.peek();
            self.at += 1;
            n = n.checked_mul(26)?;
            if b.is_ascii_lowercase() {
                n = n.checked_add(usize::from(b - b'a'))?;
                return (n != 0).then(|| origin.checked_sub(n)).flatten();
            }
            if !b.is_ascii_uppercase() {
                return None;
            }
            n = n.checked_add(usize::from(b - b'A'))?;
        }
    }
    fn symbol_ref(&self) -> bool {
        let mut copy = Self { input: self.input, at: self.at };
        copy.backref().is_some_and(|at| self.input[at].is_ascii_digit())
    }
    fn identifier(&mut self, out: &mut String, depth: usize) -> Option<()> {
        if depth >= 128 {
            return None;
        }
        if self.peek() == b'Q' {
            let at = self.backref()?;
            return Self { input: self.input, at }.lname(out);
        }
        let len = self.number()?;
        let name = self.input.get(self.at..self.at.checked_add(len)?)?;
        if len == 0 {
            return None;
        }
        if name.starts_with(b"__S") && len >= 4 && name[3..].iter().all(u8::is_ascii_digit) {
            self.at += len;
            return self.identifier(out, depth + 1);
        }
        self.print_name(out, len)
    }
    fn lname(&mut self, out: &mut String) -> Option<()> {
        let len = self.number()?;
        if len == 0 {
            return None;
        }
        self.print_name(out, len)
    }
    fn print_name(&mut self, out: &mut String, len: usize) -> Option<()> {
        let name = self.input.get(self.at..self.at.checked_add(len)?)?;
        let special = match (name, self.input.get(self.at + len)) {
            (b"__init", Some(b'Z')) => Some("initializer for "),
            (b"__vtbl", Some(b'Z')) => Some("vtable for "),
            (b"__Class", Some(b'Z')) => Some("ClassInfo for "),
            (b"__Interface", Some(b'Z')) => Some("Interface for "),
            (b"__ModuleInfo", Some(b'Z')) => Some("ModuleInfo for "),
            _ => None,
        };
        if let Some(prefix) = special {
            out.pop();
            out.insert_str(0, prefix);
        } else {
            out.push_str(std::str::from_utf8(name).ok()?);
        }
        self.at += len;
        Some(())
    }
    fn ty(&mut self, last: usize) -> Option<&'static str> {
        let scalar = match self.peek() {
            b'a' => "char ",
            b'b' => "bool ",
            b'c' => "creal ",
            b'd' => "double ",
            b'e' => "real ",
            b'f' => "float ",
            b'g' => "byte ",
            b'h' => "ubyte ",
            b'i' => "int ",
            b'j' => "ireal ",
            b'k' => "uint ",
            b'l' => "long ",
            b'm' => "ulong ",
            b'n' => "",
            b'o' => "ifloat ",
            b'p' => "idouble ",
            b'q' => "cfloat ",
            b'r' => "cdouble ",
            b's' => "short ",
            b't' => "ushort ",
            b'u' => "wchar ",
            b'v' => "void ",
            b'w' => "dchar ",
            _ => return self.ty_backref(last),
        };
        self.at += 1;
        Some(scalar)
    }
    fn ty_backref(&mut self, last: usize) -> Option<&'static str> {
        if self.at >= last {
            return None;
        }
        let origin = self.at;
        let target = self.backref()?;
        let end = self.at;
        self.at = target;
        let ty = self.ty(origin)?;
        self.at = end;
        Some(ty)
    }
}
