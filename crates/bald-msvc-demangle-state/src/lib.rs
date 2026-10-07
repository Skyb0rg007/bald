//! The parser state of LLVM's Microsoft (MSVC) C++ demangler and the parts of
//! its grammar that do not recurse: numbers, simple names, back references,
//! qualifiers, calling conventions, primitive types and operator codes.
//!
//! Ported from LLVM 23.1.1 (`llvmorg-23.1.1`):
//! `llvm/lib/Demangle/MicrosoftDemangle.cpp`,
//! `llvm/include/llvm/Demangle/MicrosoftDemangle.h` and
//! `llvm/include/llvm/Demangle/StringViewExtras.h`. Part of the LLVM Project,
//! under the Apache License v2.0 with LLVM Exceptions; see
//! https://llvm.org/LICENSE.txt.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//!
//! LLVM threads one `std::string_view &MangledName` through the parser; here
//! it is the cursor `State::pos` into `State::input`. The `Error` flag keeps
//! LLVM's semantics exactly, including the places that reset it. `fatal`
//! is ours: it marks a recursion-depth or output-budget overrun, which LLVM
//! does not limit, and always makes demangling fail.

use bald_msvc_demangle_nodes::{
    Ast, Budget, Data, List, NodeId, PointerAffinity, Printer, RefQualifier, StorageClass, Text,
    func_class as fc, quals,
};

/// Deepest nesting of types, symbols and template names parsed.
pub const MAX_DEPTH: u32 = 192;

/// `QualifierMangleMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qmm {
    Drop,
    Mangle,
    Result,
}

/// `NameBackrefBehavior` bits.
pub const NBB_TEMPLATE: u8 = 1 << 0;
pub const NBB_SIMPLE: u8 = 1 << 1;

/// `SpecialIntrinsicKind`, as `consumeSpecialIntrinsicKind` returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special {
    None,
    Vftable,
    Vbtable,
    Typeof,
    VcallThunk,
    LocalStaticGuard,
    StringLiteralSymbol,
    UdtReturning,
    DynamicInitializer,
    DynamicAtexitDestructor,
    RttiTypeDescriptor,
    RttiBaseClassDescriptor,
    RttiBaseClassArray,
    RttiClassHierarchyDescriptor,
    RttiCompleteObjLocator,
    LocalVftable,
    LocalStaticThreadGuard,
}

/// `BackrefContext`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Backrefs {
    pub params: [NodeId; 10],
    pub param_count: usize,
    pub names: [NodeId; 10],
    pub name_count: usize,
}

/// Reusable allocations for demangling many names.
#[derive(Default)]
pub struct Workspace {
    pub ast: Ast,
    scratch: Vec<Option<NodeId>>,
    render: Vec<u8>,
}

/// The `Demangler`'s state while parsing one name.
pub struct State<'a> {
    pub input: &'a [u8],
    pub pos: usize,
    pub ast: &'a mut Ast,
    scratch: &'a mut Vec<Option<NodeId>>,
    render: &'a mut Vec<u8>,
    pub budget: Budget,
    pub error: bool,
    pub fatal: bool,
    depth: u32,
    pub backrefs: Backrefs,
}

impl<'a> State<'a> {
    pub fn new(input: &'a [u8], workspace: &'a mut Workspace) -> Self {
        workspace.ast.clear();
        workspace.scratch.clear();
        State {
            input,
            pos: 0,
            ast: &mut workspace.ast,
            scratch: &mut workspace.scratch,
            render: &mut workspace.render,
            budget: Budget::default(),
            error: false,
            fatal: false,
            depth: 0,
            backrefs: Backrefs::default(),
        }
    }

    /// What is left of the mangled name.
    pub fn rest(&self) -> &'a [u8] {
        &self.input[self.pos..]
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.input.len()
    }

    pub fn front(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    pub fn starts(&self, prefix: &[u8]) -> bool {
        self.rest().starts_with(prefix)
    }

    pub fn starts_with_digit(&self) -> bool {
        self.front().is_some_and(|c| c.is_ascii_digit())
    }

    /// `consumeFront` of one character.
    pub fn eat(&mut self, c: u8) -> bool {
        let found = self.front() == Some(c);
        self.pos += usize::from(found);
        found
    }

    /// `consumeFront` of a string.
    pub fn eat_str(&mut self, prefix: &[u8]) -> bool {
        let found = self.starts(prefix);
        if found {
            self.pos += prefix.len();
        }
        found
    }

    /// `front()` then `remove_prefix(1)`.
    pub fn pop_front(&mut self) -> Option<u8> {
        let c = self.front()?;
        self.pos += 1;
        Some(c)
    }

    /// Sets `Error` and returns nothing.
    pub fn fail<T>(&mut self) -> Option<T> {
        self.error = true;
        None
    }

    /// Enters one level of recursion; false (and fatal) past `MAX_DEPTH`.
    pub fn enter(&mut self) -> bool {
        if self.fatal || self.depth >= MAX_DEPTH {
            self.fatal = true;
            self.error = true;
            return false;
        }
        self.depth += 1;
        true
    }

    pub fn leave(&mut self) {
        self.depth -= 1;
    }

    pub fn push(&mut self, data: Data) -> NodeId {
        self.ast.push(data)
    }

    pub fn data(&self, id: NodeId) -> Data {
        self.ast.node(id).data
    }

    pub fn data_mut(&mut self, id: NodeId) -> &mut Data {
        &mut self.ast.node_mut(id).data
    }

    /// Where a list being built starts in the scratch stack.
    pub fn list_start(&self) -> usize {
        self.scratch.len()
    }

    /// Appends an entry to the list at `start` that has `count` entries.
    /// Entries a nested list abandoned on an error are dropped first.
    pub fn list_push(&mut self, start: usize, count: usize, id: Option<NodeId>) {
        self.scratch.truncate(start + count);
        self.scratch.push(id);
    }

    /// Moves the list at `start` into the arena, optionally reversed (for
    /// lists LLVM builds by prepending).
    pub fn list_finish(&mut self, start: usize, count: usize, reverse: bool) -> List {
        let first = self.ast.lists.len();
        self.ast
            .lists
            .extend_from_slice(&self.scratch[start..start + count]);
        if reverse {
            self.ast.lists[first..].reverse();
        }
        self.scratch.truncate(start);
        List {
            start: first as u32,
            len: count as u32,
        }
    }

    pub fn list_of(&mut self, items: &[Option<NodeId>]) -> List {
        let first = self.ast.lists.len();
        self.ast.lists.extend_from_slice(items);
        List {
            start: first as u32,
            len: items.len() as u32,
        }
    }

    /// Renders `id` into the string pool, as `Node::toString` does.
    pub fn render(&mut self, id: NodeId) -> Option<Text> {
        self.render.clear();
        self.render_tail(id)?;
        Some(self.pool())
    }

    /// The name of a locally scoped piece: "`scope'::`number'".
    pub fn render_local_scope(&mut self, scope: NodeId, number: u64) -> Option<Text> {
        self.render.clear();
        self.render.push(b'`');
        self.render_tail(scope)?;
        self.render.extend_from_slice(b"'::`");
        self.render.extend_from_slice(number.to_string().as_bytes());
        self.render.push(b'\'');
        Some(self.pool())
    }

    /// Renders `id` at the end of the render buffer.
    fn render_tail(&mut self, id: NodeId) -> Option<()> {
        let printer = Printer::new(&*self.ast, self.input, &mut *self.render, &mut self.budget);
        if printer.render(id) {
            return Some(());
        }
        self.fatal = true;
        self.fail()
    }

    /// Moves the render buffer into the string pool.
    fn pool(&mut self) -> Text {
        let start = self.ast.pool.len();
        self.ast.pool.extend_from_slice(self.render);
        Text::Pool {
            start: start as u32,
            len: (self.ast.pool.len() - start) as u32,
        }
    }

    /// Copies `bytes` into the string pool.
    pub fn pool_text(&mut self, bytes: &[u8]) -> Text {
        let start = self.ast.pool.len();
        self.ast.pool.extend_from_slice(bytes);
        Text::Pool {
            start: start as u32,
            len: bytes.len() as u32,
        }
    }

    /// `demangleNumber`.
    pub fn number(&mut self) -> (u64, bool) {
        let negative = self.eat(b'?');
        if let Some(c @ b'0'..=b'9') = self.front() {
            self.pos += 1;
            return (u64::from(c - b'0') + 1, negative);
        }
        let mut value: u64 = 0;
        for (at, &c) in self.rest().iter().enumerate() {
            if c == b'@' {
                self.pos += at + 1;
                return (value, negative);
            }
            if !(b'A'..=b'P').contains(&c) {
                break;
            }
            value = (value << 4).wrapping_add(u64::from(c - b'A'));
        }
        self.error = true;
        (0, false)
    }

    /// `demangleUnsigned`.
    pub fn unsigned(&mut self) -> u64 {
        let (value, negative) = self.number();
        if negative {
            self.error = true;
        }
        value
    }

    /// `demangleSigned`.
    pub fn signed(&mut self) -> i64 {
        let (value, negative) = self.number();
        if value > i64::MAX as u64 {
            self.error = true;
        }
        let value = value as i64;
        if negative {
            value.wrapping_neg()
        } else {
            value
        }
    }

    /// `memorizeString`.
    pub fn memorize_string(&mut self, text: Text) {
        let count = self.backrefs.name_count;
        if count >= self.backrefs.names.len() {
            return;
        }
        let bytes = self.ast.text(self.input, text);
        for &name in &self.backrefs.names[..count] {
            if let Data::Named(existing) = self.ast.node(name).data
                && self.ast.text(self.input, existing) == bytes
            {
                return;
            }
        }
        let id = self.push(Data::Named(text));
        self.backrefs.names[count] = id;
        self.backrefs.name_count += 1;
    }

    /// `memorizeIdentifier`.
    pub fn memorize_identifier(&mut self, id: NodeId) {
        if let Some(text) = self.render(id) {
            self.memorize_string(text);
        }
    }

    /// `demangleBackRefName`; the input starts with a digit.
    pub fn back_ref_name(&mut self) -> Option<NodeId> {
        let index = usize::from(self.input[self.pos] - b'0');
        if index >= self.backrefs.name_count {
            return self.fail();
        }
        self.pos += 1;
        Some(self.backrefs.names[index])
    }

    /// `demangleSimpleString`: the text before the next `@`, which must not
    /// be empty.
    pub fn simple_string(&mut self, memorize: bool) -> Option<Text> {
        match self.rest().iter().position(|&c| c == b'@') {
            Some(len) if len > 0 => {
                let text = Text::Input {
                    start: self.pos as u32,
                    len: len as u32,
                };
                self.pos += len + 1;
                if memorize {
                    self.memorize_string(text);
                }
                Some(text)
            }
            _ => self.fail(),
        }
    }

    /// `demangleSimpleName`.
    pub fn simple_name(&mut self, memorize: bool) -> Option<NodeId> {
        let text = self.simple_string(memorize);
        if self.error {
            return None;
        }
        Some(self.push(Data::Named(text?)))
    }

    /// `demangleAnonymousNamespaceName`; the input starts with `?A`.
    pub fn anonymous_namespace_name(&mut self) -> Option<NodeId> {
        self.pos += 2;
        let node = self.push(Data::Named(Text::Static("`anonymous namespace'")));
        let Some(end) = self.rest().iter().position(|&c| c == b'@') else {
            return self.fail();
        };
        self.memorize_string(Text::Input {
            start: self.pos as u32,
            len: end as u32,
        });
        self.pos += end + 1;
        Some(node)
    }

    /// `synthesizeQualifiedName` of an identifier.
    pub fn qualified(&mut self, identifier: NodeId) -> NodeId {
        let list = self.list_of(&[Some(identifier)]);
        self.push(Data::QualifiedName(list))
    }

    /// `synthesizeQualifiedName` of a name.
    pub fn qualified_named(&mut self, name: Text) -> NodeId {
        let identifier = self.push(Data::Named(name));
        self.qualified(identifier)
    }

    /// `synthesizeType`: a `TypeSymbolNode`.
    pub fn type_symbol(&mut self, ty: Option<NodeId>, description: &'static str) -> NodeId {
        let symbol = self.push(Data::VariableSymbol {
            storage: StorageClass::None,
            ty,
        });
        let name = self.qualified_named(Text::Static(description));
        self.ast.node_mut(symbol).name = Some(name);
        symbol
    }

    /// `consumeSpecialIntrinsicKind`.
    pub fn special_intrinsic_kind(&mut self) -> Special {
        const KINDS: [(&[u8], Special); 16] = [
            (b"?_7", Special::Vftable),
            (b"?_8", Special::Vbtable),
            (b"?_9", Special::VcallThunk),
            (b"?_A", Special::Typeof),
            (b"?_B", Special::LocalStaticGuard),
            (b"?_C", Special::StringLiteralSymbol),
            (b"?_P", Special::UdtReturning),
            (b"?_R0", Special::RttiTypeDescriptor),
            (b"?_R1", Special::RttiBaseClassDescriptor),
            (b"?_R2", Special::RttiBaseClassArray),
            (b"?_R3", Special::RttiClassHierarchyDescriptor),
            (b"?_R4", Special::RttiCompleteObjLocator),
            (b"?_S", Special::LocalVftable),
            (b"?__E", Special::DynamicInitializer),
            (b"?__F", Special::DynamicAtexitDestructor),
            (b"?__J", Special::LocalStaticThreadGuard),
        ];
        for (prefix, kind) in KINDS {
            if self.eat_str(prefix) {
                return kind;
            }
        }
        Special::None
    }

    /// `startsWithLocalScopePattern`: `?` and a discriminator, then `?`.
    pub fn starts_with_local_scope_pattern(&self) -> bool {
        let Some(s) = self.rest().strip_prefix(b"?") else {
            return false;
        };
        let Some(end) = s.iter().position(|&c| c == b'?') else {
            return false;
        };
        let candidate = &s[..end];
        match candidate {
            [] => false,
            [c] => *c == b'@' || c.is_ascii_digit(),
            [first, digits @ .., b'@'] => {
                (b'B'..=b'P').contains(first) && digits.iter().all(|c| (b'A'..=b'P').contains(c))
            }
            _ => false,
        }
    }

    /// `demangleFunctionClass`; the input is not empty.
    pub fn function_class(&mut self) -> u16 {
        use fc::{
            EXTERN_C, FAR, GLOBAL, NO_PARAMETER_LIST, PRIVATE, PROTECTED, PUBLIC, STATIC,
            STATIC_THIS_ADJUST, VIRTUAL, VIRTUAL_THIS_ADJUST, VIRTUAL_THIS_ADJUST_EX,
        };
        let c = self.pop_front().unwrap_or(0);
        match c {
            b'9' => return EXTERN_C | NO_PARAMETER_LIST,
            b'A'..=b'X' => {
                let at = c - b'A';
                let access = [PRIVATE, PROTECTED, PUBLIC][usize::from(at / 8)];
                let far = if at % 2 == 1 { FAR } else { 0 };
                let kind = [0, STATIC, VIRTUAL, STATIC_THIS_ADJUST][usize::from(at % 8 / 2)];
                // Protected and public `G`/`H` analogs are virtual adjustors.
                let kind = if kind == STATIC_THIS_ADJUST && access != PRIVATE {
                    VIRTUAL | STATIC_THIS_ADJUST
                } else {
                    kind
                };
                return access | kind | far;
            }
            b'Y' => return GLOBAL,
            b'Z' => return GLOBAL | FAR,
            b'$' => {
                let mut flag = VIRTUAL_THIS_ADJUST;
                if self.eat(b'R') {
                    flag |= VIRTUAL_THIS_ADJUST_EX;
                }
                if let Some(c @ b'0'..=b'5') = self.pop_front() {
                    let at = c - b'0';
                    let access = [PRIVATE, PROTECTED, PUBLIC][usize::from(at / 2)];
                    let far = if at % 2 == 1 { FAR } else { 0 };
                    return access | VIRTUAL | flag | far;
                }
            }
            _ => {}
        }
        self.error = true;
        PUBLIC
    }

    /// `demangleCallingConvention`, as the convention's spelling.
    pub fn calling_convention(&mut self) -> &'static str {
        let Some(c) = self.pop_front() else {
            self.error = true;
            return "";
        };
        match c {
            b'A' | b'B' => "__cdecl",
            b'C' | b'D' => "__pascal",
            b'E' | b'F' => "__thiscall",
            b'G' | b'H' => "__stdcall",
            b'I' | b'J' => "__fastcall",
            b'M' | b'N' => "__clrcall",
            b'O' | b'P' => "__eabi",
            b'Q' => "__vectorcall",
            b'S' => "__attribute__((__swiftcall__)) ",
            b'W' => "__attribute__((__swiftasynccall__)) ",
            _ => "",
        }
    }

    /// `demangleVariableStorageClass`; the input starts with `0`-`4`.
    pub fn storage_class(&mut self) -> StorageClass {
        match self.pop_front() {
            Some(b'0') => StorageClass::PrivateStatic,
            Some(b'1') => StorageClass::ProtectedStatic,
            Some(b'2') => StorageClass::PublicStatic,
            Some(b'3') => StorageClass::Global,
            _ => StorageClass::FunctionLocalStatic,
        }
    }

    /// `demangleQualifiers`: the qualifiers and whether they are a member's.
    pub fn qualifiers(&mut self) -> (u8, bool) {
        const CV: u8 = quals::CONST | quals::VOLATILE;
        match self.pop_front() {
            Some(b'Q') => (0, true),
            Some(b'R') => (quals::CONST, true),
            Some(b'S') => (quals::VOLATILE, true),
            Some(b'T') => (CV, true),
            Some(b'A') => (0, false),
            Some(b'B') => (quals::CONST, false),
            Some(b'C') => (quals::VOLATILE, false),
            Some(b'D') => (CV, false),
            _ => {
                self.error = true;
                (0, false)
            }
        }
    }

    /// `demanglePointerExtQualifiers`.
    pub fn pointer_ext_qualifiers(&mut self) -> u8 {
        let mut q = 0;
        if self.eat(b'E') {
            q |= quals::POINTER64;
        }
        if self.eat(b'I') {
            q |= quals::RESTRICT;
        }
        if self.eat(b'F') {
            q |= quals::UNALIGNED;
        }
        q
    }

    /// `demanglePointerCVQualifiers`; `isPointerType` holds.
    pub fn pointer_cv_qualifiers(&mut self) -> (u8, PointerAffinity) {
        if self.eat_str(b"$$Q") {
            return (0, PointerAffinity::RValueReference);
        }
        match self.pop_front() {
            Some(b'A') => (0, PointerAffinity::Reference),
            Some(b'Q') => (quals::CONST, PointerAffinity::Pointer),
            Some(b'R') => (quals::VOLATILE, PointerAffinity::Pointer),
            Some(b'S') => (quals::CONST | quals::VOLATILE, PointerAffinity::Pointer),
            _ => (0, PointerAffinity::Pointer),
        }
    }

    /// `demangleFunctionRefQualifier`.
    pub fn function_ref_qualifier(&mut self) -> RefQualifier {
        if self.eat(b'G') {
            RefQualifier::Reference
        } else if self.eat(b'H') {
            RefQualifier::RValueReference
        } else {
            RefQualifier::None
        }
    }

    /// `demangleThrowSpecification`: whether the function is noexcept.
    pub fn throw_specification(&mut self) -> bool {
        if self.eat_str(b"_E") {
            return true;
        }
        if !self.eat(b'Z') {
            self.error = true;
        }
        false
    }

    /// `demanglePointerAuthQualifier`.
    pub fn pointer_auth_values(&mut self) -> Option<[u64; 3]> {
        if !self.eat_str(b"__ptrauth") {
            return None;
        }
        let mut values = [0; 3];
        for value in &mut values {
            let (number, negative) = self.number();
            if negative {
                return None;
            }
            *value = number;
        }
        Some(values)
    }

    /// `createPointerAuthQualifier`.
    pub fn pointer_auth_qualifier(&mut self) -> Option<NodeId> {
        let values = self.pointer_auth_values()?;
        let items = values.map(|value| {
            Some(self.push(Data::IntegerLiteral {
                value,
                negative: false,
            }))
        });
        let list = self.list_of(&items);
        Some(self.push(Data::PointerAuthQualifier(list)))
    }

    /// `demanglePrimitiveType`; the input is not empty.
    pub fn primitive_type(&mut self) -> Option<NodeId> {
        if self.eat_str(b"$$T") {
            return Some(self.push(Data::Primitive("std::nullptr_t")));
        }
        let name = match self.pop_front() {
            Some(b'X') => "void",
            Some(b'D') => "char",
            Some(b'C') => "signed char",
            Some(b'E') => "unsigned char",
            Some(b'F') => "short",
            Some(b'G') => "unsigned short",
            Some(b'H') => "int",
            Some(b'I') => "unsigned int",
            Some(b'J') => "long",
            Some(b'K') => "unsigned long",
            Some(b'M') => "float",
            Some(b'N') => "double",
            Some(b'O') => "long double",
            Some(b'_') => match self.pop_front() {
                Some(b'N') => "bool",
                Some(b'J') => "__int64",
                Some(b'K') => "unsigned __int64",
                Some(b'W') => "wchar_t",
                Some(b'Q') => "char8_t",
                Some(b'S') => "char16_t",
                Some(b'U') => "char32_t",
                Some(b'P') => "auto",
                Some(b'T') => "decltype(auto)",
                _ => return self.fail(),
            },
            _ => return self.fail(),
        };
        Some(self.push(Data::Primitive(name)))
    }

    /// `demangleFunctionIdentifierCode`; the input starts with `?`.
    pub fn function_identifier_code(&mut self) -> Option<NodeId> {
        self.pos += 1;
        if self.is_empty() {
            return self.fail();
        }
        let group = if self.eat_str(b"__") {
            2
        } else {
            usize::from(self.eat(b'_'))
        };
        let Some(c) = self.pop_front() else {
            return self.fail();
        };
        let operator = match (group, c) {
            (0, b'0' | b'1') => {
                return Some(self.push(Data::Structor {
                    class: None,
                    destructor: c == b'1',
                }));
            }
            (0, b'B') => return Some(self.push(Data::ConversionOperator { target: None })),
            (2, b'K') => {
                let name = self.simple_string(false).unwrap_or(Text::Static(""));
                return Some(self.push(Data::LiteralOperator(name)));
            }
            _ => self.intrinsic_function(c, group),
        };
        Some(self.push(Data::IntrinsicFunction(operator)))
    }

    /// `translateIntrinsicFunctionCode`, as the operator's spelling ("" for
    /// `IFK::None`).
    fn intrinsic_function(&mut self, c: u8, group: usize) -> &'static str {
        const BASIC: [&str; 36] = [
            "",
            "",
            "operator new",
            "operator delete",
            "operator=",
            "operator>>",
            "operator<<",
            "operator!",
            "operator==",
            "operator!=",
            "operator[]",
            "",
            "operator->",
            "operator*",
            "operator++",
            "operator--",
            "operator-",
            "operator+",
            "operator&",
            "operator->*",
            "operator/",
            "operator%",
            "operator<",
            "operator<=",
            "operator>",
            "operator>=",
            "operator,",
            "operator()",
            "operator~",
            "operator^",
            "operator|",
            "operator&&",
            "operator||",
            "operator*=",
            "operator+=",
            "operator-=",
        ];
        const UNDER: [&str; 36] = [
            "operator/=",
            "operator%=",
            "operator>>=",
            "operator<<=",
            "operator&=",
            "operator|=",
            "operator^=",
            "",
            "",
            "",
            "",
            "",
            "",
            "`vbase dtor'",
            "`vector deleting dtor'",
            "`default ctor closure'",
            "`scalar deleting dtor'",
            "`vector ctor iterator'",
            "`vector dtor iterator'",
            "`vector vbase ctor iterator'",
            "`virtual displacement map'",
            "`eh vector ctor iterator'",
            "`eh vector dtor iterator'",
            "`eh vector vbase ctor iterator'",
            "`copy ctor closure'",
            "",
            "",
            "",
            "",
            "`local vftable ctor closure'",
            "operator new[]",
            "operator delete[]",
            "",
            "",
            "",
            "",
        ];
        const DOUBLE_UNDER: [&str; 36] = [
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "`managed vector ctor iterator'",
            "`managed vector dtor iterator'",
            "`EH vector copy ctor iterator'",
            "`EH vector vbase copy ctor iterator'",
            "",
            "",
            "`vector copy ctor iterator'",
            "`vector vbase copy constructor iterator'",
            "`managed vector vbase copy constructor iterator'",
            "",
            "",
            "operator co_await",
            "operator<=>",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        ];
        let index = match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'Z' => c - b'A' + 10,
            _ => {
                self.error = true;
                return "";
            }
        };
        [BASIC, UNDER, DOUBLE_UNDER][group][usize::from(index)]
    }
}
