//! The syntax tree of LLVM's Microsoft (MSVC) C++ demangler and its printer.
//!
//! Ported from LLVM 23.1.1 (`llvmorg-23.1.1`):
//! `llvm/include/llvm/Demangle/MicrosoftDemangleNodes.h`,
//! `llvm/lib/Demangle/MicrosoftDemangleNodes.cpp` and the `OutputBuffer` of
//! `llvm/include/llvm/Demangle/Utility.h`. Part of the LLVM Project, under the
//! Apache License v2.0 with LLVM Exceptions; see https://llvm.org/LICENSE.txt.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//!
//! LLVM allocates its nodes in a bump arena and links them by pointer; here
//! they live in one `Vec` and refer to each other by index, and node arrays
//! are ranges of a shared index vector. Only the output flags lld-link can
//! reach are kept: it demangles with no flags, and the printer itself only
//! ever adds "no calling convention" (for a function pointer's pointee).
//! A printer that would dereference a missing node in LLVM (which crashes
//! there) reports failure instead, and every render runs against a shared
//! [`Budget`] so hostile names cannot make output explode.

/// A node's index in [`Ast::nodes`].
pub type NodeId = u32;

/// A node array: `len` entries of [`Ast::lists`] from `start`.
#[derive(Clone, Copy, Debug)]
pub struct List {
    pub start: u32,
    pub len: u32,
}

/// A string a node holds: a constant, a span of the mangled name, or a span
/// of [`Ast::pool`] (text the parser rendered itself).
#[derive(Clone, Copy, Debug)]
pub enum Text {
    Static(&'static str),
    Input { start: u32, len: u32 },
    Pool { start: u32, len: u32 },
}

/// `Qualifiers` bits.
pub mod quals {
    pub const CONST: u8 = 1 << 0;
    pub const VOLATILE: u8 = 1 << 1;
    pub const FAR: u8 = 1 << 2;
    pub const HUGE: u8 = 1 << 3;
    pub const UNALIGNED: u8 = 1 << 4;
    pub const RESTRICT: u8 = 1 << 5;
    pub const POINTER64: u8 = 1 << 6;
}

/// `FuncClass` bits.
pub mod func_class {
    pub const PUBLIC: u16 = 1 << 0;
    pub const PROTECTED: u16 = 1 << 1;
    pub const PRIVATE: u16 = 1 << 2;
    pub const GLOBAL: u16 = 1 << 3;
    pub const STATIC: u16 = 1 << 4;
    pub const VIRTUAL: u16 = 1 << 5;
    pub const FAR: u16 = 1 << 6;
    pub const EXTERN_C: u16 = 1 << 7;
    pub const NO_PARAMETER_LIST: u16 = 1 << 8;
    pub const VIRTUAL_THIS_ADJUST: u16 = 1 << 9;
    pub const VIRTUAL_THIS_ADJUST_EX: u16 = 1 << 10;
    pub const STATIC_THIS_ADJUST: u16 = 1 << 11;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageClass {
    None,
    PrivateStatic,
    ProtectedStatic,
    PublicStatic,
    Global,
    FunctionLocalStatic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerAffinity {
    None,
    Pointer,
    Reference,
    RValueReference,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefQualifier {
    None,
    Reference,
    RValueReference,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharKind {
    Char,
    Char16,
    Char32,
    Wchar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagKind {
    Class,
    Struct,
    Union,
    Enum,
}

/// `ThunkSignatureNode::ThisAdjustor`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThisAdjust {
    pub static_offset: u32,
    pub vbptr_offset: i32,
    pub vboffset_offset: i32,
    pub vtordisp_offset: i32,
}

/// `FunctionSignatureNode`, and with `thunk` a `ThunkSignatureNode`.
#[derive(Clone, Copy, Debug)]
pub struct Signature {
    /// The calling convention's spelling ("" for none).
    pub call_conv: &'static str,
    pub class: u16,
    pub ref_qualifier: RefQualifier,
    pub return_type: Option<NodeId>,
    pub variadic: bool,
    pub params: Option<List>,
    pub noexcept: bool,
    pub thunk: Option<ThisAdjust>,
}

impl Default for Signature {
    fn default() -> Self {
        Signature {
            call_conv: "",
            class: func_class::GLOBAL,
            ref_qualifier: RefQualifier::None,
            return_type: None,
            variadic: false,
            params: None,
            noexcept: false,
            thunk: None,
        }
    }
}

/// What a node is; one variant per LLVM node class.
#[derive(Clone, Copy, Debug)]
pub enum Data {
    // Symbols; their name is `Node::name`.
    Md5Symbol,
    EncodedStringLiteral {
        decoded: Text,
        truncated: bool,
        char_kind: CharKind,
    },
    FunctionSymbol {
        signature: Option<NodeId>,
    },
    LocalStaticGuardVariable,
    /// Qualifiers are `Node::quals`.
    SpecialTableSymbol {
        targets: Option<List>,
    },
    /// Also `TypeSymbolNode`, which prints the same with lld's flags.
    VariableSymbol {
        storage: StorageClass,
        ty: Option<NodeId>,
    },
    // Identifiers; their template parameters are `Node::template_params`.
    ConversionOperator {
        target: Option<NodeId>,
    },
    DynamicStructor {
        variable: Option<NodeId>,
        name: Option<NodeId>,
        destructor: bool,
    },
    /// An `IntrinsicFunctionIdentifierNode` by its spelling.
    IntrinsicFunction(&'static str),
    LiteralOperator(Text),
    LocalStaticGuard {
        thread: bool,
        scope_index: u32,
    },
    Named(Text),
    RttiBaseClassDescriptor {
        nv_offset: u32,
        vbptr_offset: i32,
        vbtable_offset: u32,
        flags: u32,
    },
    Structor {
        class: Option<NodeId>,
        destructor: bool,
    },
    VcallThunk(u64),
    // Types; their qualifiers are `Node::quals`.
    ArrayType {
        dimensions: List,
        element: Option<NodeId>,
    },
    Custom(Option<NodeId>),
    Signature(Signature),
    Pointer {
        affinity: PointerAffinity,
        class_parent: Option<NodeId>,
        auth: Option<NodeId>,
        pointee: Option<NodeId>,
    },
    /// A `PrimitiveTypeNode` by its spelling.
    Primitive(&'static str),
    Tag {
        kind: TagKind,
        name: Option<NodeId>,
    },
    // Everything else.
    PointerAuthQualifier(List),
    IntegerLiteral {
        value: u64,
        negative: bool,
    },
    QualifiedName(List),
    TemplateParameterReference {
        symbol: Option<NodeId>,
        offsets: [i64; 3],
        offset_count: u8,
        affinity: PointerAffinity,
    },
}

/// A node: its class data and the members LLVM keeps in base classes.
#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub data: Data,
    /// `TypeNode::Quals` (and `SpecialTableSymbolNode::Quals`).
    pub quals: u8,
    /// `IdentifierNode::TemplateParams`.
    pub template_params: Option<List>,
    /// `SymbolNode::Name`.
    pub name: Option<NodeId>,
}

/// The node arena of one demangling.
#[derive(Default)]
pub struct Ast {
    pub nodes: Vec<Node>,
    pub lists: Vec<Option<NodeId>>,
    pub pool: Vec<u8>,
}

impl Ast {
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.lists.clear();
        self.pool.clear();
    }

    pub fn push(&mut self, data: Data) -> NodeId {
        self.nodes.push(Node {
            data,
            quals: 0,
            template_params: None,
            name: None,
        });
        (self.nodes.len() - 1) as NodeId
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id as usize]
    }

    pub fn node_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id as usize]
    }

    pub fn list(&self, list: List) -> &[Option<NodeId>] {
        &self.lists[list.start as usize..][..list.len as usize]
    }

    /// The bytes of `text`, given the mangled name the spans index.
    pub fn text<'s>(&'s self, input: &'s [u8], text: Text) -> &'s [u8] {
        match text {
            Text::Static(s) => s.as_bytes(),
            Text::Input { start, len } => &input[start as usize..][..len as usize],
            Text::Pool { start, len } => &self.pool[start as usize..][..len as usize],
        }
    }

    /// `QualifiedNameNode::getUnqualifiedIdentifier`: the last component.
    pub fn unqualified(&self, qualified: NodeId) -> Option<NodeId> {
        match self.node(qualified).data {
            Data::QualifiedName(list) => self.list(list).last().copied().flatten(),
            _ => None,
        }
    }
}

/// What all renders of one demangling may still spend: node visits and
/// output bytes. LLVM has no such limit; real names stay far below it.
pub struct Budget {
    pub steps: usize,
    pub bytes: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            steps: 1 << 21,
            bytes: 8 << 20,
        }
    }
}

/// Renders nodes as `Node::output` does, appending to `out`. Rendering
/// starts at `out`'s current end, which counts as an empty buffer.
pub struct Printer<'p> {
    ast: &'p Ast,
    input: &'p [u8],
    out: &'p mut Vec<u8>,
    base: usize,
    budget: &'p mut Budget,
    /// Set when LLVM would have crashed or the budget ran out.
    pub failed: bool,
}

impl<'p> Printer<'p> {
    pub fn new(
        ast: &'p Ast,
        input: &'p [u8],
        out: &'p mut Vec<u8>,
        budget: &'p mut Budget,
    ) -> Self {
        let base = out.len();
        Printer {
            ast,
            input,
            out,
            base,
            budget,
            failed: false,
        }
    }

    /// Renders `id`; false if rendering failed.
    pub fn render(mut self, id: NodeId) -> bool {
        self.output(Some(id), false);
        !self.failed
    }

    fn step(&mut self) -> bool {
        if self.failed || self.budget.steps == 0 {
            self.failed = true;
            return false;
        }
        self.budget.steps -= 1;
        true
    }

    fn put(&mut self, bytes: &[u8]) {
        if self.failed || bytes.len() > self.budget.bytes {
            self.failed = true;
            return;
        }
        self.budget.bytes -= bytes.len();
        self.out.extend_from_slice(bytes);
    }

    fn s(&mut self, text: &str) {
        self.put(text.as_bytes());
    }

    fn text(&mut self, text: Text) {
        let ast = self.ast;
        let input = self.input;
        self.put(ast.text(input, text));
    }

    fn unsigned(&mut self, value: u64) {
        let mut buffer = [0u8; 20];
        let mut at = buffer.len();
        let mut value = value;
        loop {
            at -= 1;
            buffer[at] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.put(&buffer[at..]);
    }

    fn signed(&mut self, value: i64) {
        if value < 0 {
            self.s("-");
        }
        self.unsigned(value.unsigned_abs());
    }

    fn back(&self) -> Option<u8> {
        (self.out.len() > self.base).then(|| self.out[self.out.len() - 1])
    }

    /// `outputSpaceIfNecessary`.
    fn space_if_necessary(&mut self) {
        if let Some(c) = self.back()
            && (c.is_ascii_alphanumeric() || c == b'>')
        {
            self.s(" ");
        }
    }

    /// `outputQualifiers`.
    fn qualifiers(&mut self, q: u8, mut space_before: bool, space_after: bool) {
        if q == 0 {
            return;
        }
        let start = self.out.len();
        for (mask, text) in [
            (quals::CONST, "const"),
            (quals::VOLATILE, "volatile"),
            (quals::RESTRICT, "__restrict"),
        ] {
            if q & mask != 0 {
                if space_before {
                    self.s(" ");
                }
                self.s(text);
                space_before = true;
            }
        }
        if space_after && self.out.len() > start {
            self.s(" ");
        }
    }

    /// `outputCallingConvention`.
    fn calling_convention(&mut self, call_conv: &'static str) {
        self.space_if_necessary();
        self.s(call_conv);
    }

    /// `NodeArrayNode::output`: a missing first entry prints nothing, as in
    /// LLVM; a missing later one is a crash there.
    fn list(&mut self, list: List, separator: &str, no_cc: bool) {
        let ast = self.ast;
        for (at, &id) in ast.list(list).iter().enumerate() {
            if at > 0 {
                self.s(separator);
                if id.is_none() {
                    self.failed = true;
                }
            }
            self.output(id, no_cc);
        }
    }

    fn template_params(&mut self, node: &Node, no_cc: bool) {
        if let Some(list) = node.template_params {
            self.s("<");
            self.list(list, ", ", no_cc);
            self.s(">");
        }
    }

    /// A node LLVM dereferences unconditionally.
    fn required(&mut self, id: Option<NodeId>) -> Option<NodeId> {
        if id.is_none() {
            self.failed = true;
        }
        id
    }

    /// `Node::output`; `no_cc` is `OF_NoCallingConvention`.
    fn output(&mut self, id: Option<NodeId>, no_cc: bool) {
        let Some(id) = id else { return };
        if !self.step() {
            return;
        }
        let ast = self.ast;
        let node = ast.node(id);
        match node.data {
            Data::ArrayType { .. }
            | Data::Custom(_)
            | Data::Signature(_)
            | Data::Pointer { .. }
            | Data::Primitive(_)
            | Data::Tag { .. } => {
                self.pre(Some(id), no_cc);
                self.post(Some(id), no_cc);
            }
            Data::Md5Symbol | Data::LocalStaticGuardVariable => {
                let name = self.required(node.name);
                self.output(name, no_cc);
            }
            Data::EncodedStringLiteral {
                decoded,
                truncated,
                char_kind,
            } => {
                self.s(match char_kind {
                    CharKind::Wchar => "L\"",
                    CharKind::Char => "\"",
                    CharKind::Char16 => "u\"",
                    CharKind::Char32 => "U\"",
                });
                self.text(decoded);
                self.s("\"");
                if truncated {
                    self.s("...");
                }
            }
            Data::FunctionSymbol { signature } => {
                let signature = self.required(signature);
                self.pre(signature, no_cc);
                self.space_if_necessary();
                let name = self.required(node.name);
                self.output(name, no_cc);
                self.post(signature, no_cc);
            }
            Data::SpecialTableSymbol { targets } => {
                self.qualifiers(node.quals, false, true);
                let name = self.required(node.name);
                self.output(name, no_cc);
                if let Some(targets) = targets {
                    self.s("{for `");
                    self.list(targets, "'s `", no_cc);
                    self.s("'}");
                }
            }
            Data::VariableSymbol { storage, ty } => {
                let access = match storage {
                    StorageClass::PrivateStatic => Some("private"),
                    StorageClass::PublicStatic => Some("public"),
                    StorageClass::ProtectedStatic => Some("protected"),
                    _ => None,
                };
                if let Some(access) = access {
                    self.s(access);
                    self.s(": static ");
                }
                self.pre(ty, no_cc);
                self.space_if_necessary();
                let name = self.required(node.name);
                self.output(name, no_cc);
                self.post(ty, no_cc);
            }
            Data::ConversionOperator { target } => {
                self.s("operator");
                self.template_params(node, no_cc);
                self.s(" ");
                let target = self.required(target);
                self.output(target, no_cc);
            }
            Data::DynamicStructor {
                variable,
                name,
                destructor,
            } => {
                self.s(if destructor {
                    "`dynamic atexit destructor for "
                } else {
                    "`dynamic initializer for "
                });
                if variable.is_some() {
                    self.s("`");
                    self.output(variable, no_cc);
                } else {
                    self.s("'");
                    let name = self.required(name);
                    self.output(name, no_cc);
                }
                self.s("''");
            }
            Data::IntrinsicFunction(text) => {
                self.s(text);
                self.template_params(node, no_cc);
            }
            Data::LiteralOperator(text) => {
                self.s("operator \"\"");
                self.text(text);
                self.template_params(node, no_cc);
            }
            Data::LocalStaticGuard {
                thread,
                scope_index,
            } => {
                self.s(if thread {
                    "`local static thread guard'"
                } else {
                    "`local static guard'"
                });
                if scope_index > 0 {
                    self.s("{");
                    self.unsigned(scope_index.into());
                    self.s("}");
                }
            }
            Data::Named(text) => {
                self.text(text);
                self.template_params(node, no_cc);
            }
            Data::RttiBaseClassDescriptor {
                nv_offset,
                vbptr_offset,
                vbtable_offset,
                flags,
            } => {
                self.s("`RTTI Base Class Descriptor at (");
                self.unsigned(nv_offset.into());
                self.s(", ");
                self.signed(vbptr_offset.into());
                self.s(", ");
                self.unsigned(vbtable_offset.into());
                self.s(", ");
                self.unsigned(flags.into());
                self.s(")'");
            }
            Data::Structor { class, destructor } => {
                if destructor {
                    self.s("~");
                }
                let class = self.required(class);
                self.output(class, no_cc);
                self.template_params(node, no_cc);
            }
            Data::VcallThunk(offset) => {
                self.s("`vcall'{");
                self.unsigned(offset);
                self.s(", {flat}}");
            }
            Data::PointerAuthQualifier(list) => {
                self.s("__ptrauth(");
                self.list(list, ", ", no_cc);
                self.s(")");
            }
            Data::IntegerLiteral { value, negative } => {
                if negative {
                    self.s("-");
                }
                self.unsigned(value);
            }
            Data::QualifiedName(list) => self.list(list, "::", no_cc),
            Data::TemplateParameterReference {
                symbol,
                offsets,
                offset_count,
                affinity,
            } => {
                let count = usize::from(offset_count);
                if count > 0 {
                    self.s("{");
                } else if affinity == PointerAffinity::Pointer {
                    self.s("&");
                }
                if symbol.is_some() {
                    self.output(symbol, no_cc);
                    if count > 0 {
                        self.s(", ");
                    }
                }
                for (at, &offset) in offsets[..count].iter().enumerate() {
                    if at > 0 {
                        self.s(", ");
                    }
                    self.signed(offset);
                }
                if count > 0 {
                    self.s("}");
                }
            }
        }
    }

    fn is_signature(&self, id: Option<NodeId>) -> bool {
        id.is_some_and(|id| matches!(self.ast.node(id).data, Data::Signature(_)))
    }

    fn is_array(&self, id: Option<NodeId>) -> bool {
        id.is_some_and(|id| matches!(self.ast.node(id).data, Data::ArrayType { .. }))
    }

    /// `TypeNode::outputPre`.
    fn pre(&mut self, id: Option<NodeId>, no_cc: bool) {
        let Some(id) = id else { return };
        if !self.step() {
            return;
        }
        let ast = self.ast;
        let node = ast.node(id);
        match node.data {
            Data::Primitive(text) => {
                self.s(text);
                self.qualifiers(node.quals, true, false);
            }
            Data::Signature(sig) => {
                if sig.thunk.is_some() {
                    self.s("[thunk]: ");
                }
                use func_class as fc;
                if sig.class & fc::PUBLIC != 0 {
                    self.s("public: ");
                }
                if sig.class & fc::PROTECTED != 0 {
                    self.s("protected: ");
                }
                if sig.class & fc::PRIVATE != 0 {
                    self.s("private: ");
                }
                if sig.class & fc::GLOBAL == 0 && sig.class & fc::STATIC != 0 {
                    self.s("static ");
                }
                if sig.class & fc::VIRTUAL != 0 {
                    self.s("virtual ");
                }
                if sig.class & fc::EXTERN_C != 0 {
                    self.s("extern \"C\" ");
                }
                if sig.return_type.is_some() {
                    self.pre(sig.return_type, no_cc);
                    self.s(" ");
                }
                if !no_cc {
                    self.calling_convention(sig.call_conv);
                }
            }
            Data::Pointer {
                affinity,
                class_parent,
                auth,
                pointee,
            } => {
                let pointee = self.required(pointee);
                let to_function = self.is_signature(pointee);
                // A function pointer's calling convention goes inside the
                // parentheses.
                self.pre(pointee, no_cc || to_function);
                self.space_if_necessary();
                if node.quals & quals::UNALIGNED != 0 {
                    self.s("__unaligned ");
                }
                if self.is_array(pointee) {
                    self.s("(");
                } else if to_function {
                    self.s("(");
                    if let Some(Data::Signature(sig)) = pointee.map(|p| ast.node(p).data) {
                        self.calling_convention(sig.call_conv);
                    }
                    self.s(" ");
                }
                if class_parent.is_some() {
                    self.output(class_parent, no_cc);
                    self.s("::");
                }
                match affinity {
                    PointerAffinity::Pointer => self.s("*"),
                    PointerAffinity::Reference => self.s("&"),
                    PointerAffinity::RValueReference => self.s("&&"),
                    PointerAffinity::None => {}
                }
                self.qualifiers(node.quals, false, false);
                self.output(auth, no_cc);
            }
            Data::Tag { kind, name } => {
                self.s(match kind {
                    TagKind::Class => "class ",
                    TagKind::Struct => "struct ",
                    TagKind::Union => "union ",
                    TagKind::Enum => "enum ",
                });
                let name = self.required(name);
                self.output(name, no_cc);
                self.qualifiers(node.quals, true, false);
            }
            Data::ArrayType { element, .. } => {
                let element = self.required(element);
                self.pre(element, no_cc);
                self.qualifiers(node.quals, true, false);
            }
            Data::Custom(identifier) => {
                let identifier = self.required(identifier);
                self.output(identifier, no_cc);
            }
            _ => self.output(Some(id), no_cc),
        }
    }

    /// `TypeNode::outputPost`.
    fn post(&mut self, id: Option<NodeId>, no_cc: bool) {
        let Some(id) = id else { return };
        if !self.step() {
            return;
        }
        let ast = self.ast;
        let node = ast.node(id);
        match node.data {
            Data::Signature(sig) => {
                use func_class as fc;
                if let Some(adjust) = sig.thunk {
                    if sig.class & fc::STATIC_THIS_ADJUST != 0 {
                        self.s("`adjustor{");
                        self.unsigned(adjust.static_offset.into());
                        self.s("}'");
                    } else if sig.class & fc::VIRTUAL_THIS_ADJUST != 0 {
                        if sig.class & fc::VIRTUAL_THIS_ADJUST_EX != 0 {
                            self.s("`vtordispex{");
                            self.signed(adjust.vbptr_offset.into());
                            self.s(", ");
                            self.signed(adjust.vboffset_offset.into());
                            self.s(", ");
                        } else {
                            self.s("`vtordisp{");
                        }
                        self.signed(adjust.vtordisp_offset.into());
                        self.s(", ");
                        self.unsigned(adjust.static_offset.into());
                        self.s("}'");
                    }
                }
                if sig.class & fc::NO_PARAMETER_LIST == 0 {
                    self.s("(");
                    match sig.params {
                        Some(params) => self.list(params, ", ", no_cc),
                        None => self.s("void"),
                    }
                    if sig.variadic {
                        if self.back() != Some(b'(') {
                            self.s(", ");
                        }
                        self.s("...");
                    }
                    self.s(")");
                }
                for (mask, text) in [
                    (quals::CONST, " const"),
                    (quals::VOLATILE, " volatile"),
                    (quals::RESTRICT, " __restrict"),
                    (quals::UNALIGNED, " __unaligned"),
                ] {
                    if node.quals & mask != 0 {
                        self.s(text);
                    }
                }
                if sig.noexcept {
                    self.s(" noexcept");
                }
                match sig.ref_qualifier {
                    RefQualifier::Reference => self.s(" &"),
                    RefQualifier::RValueReference => self.s(" &&"),
                    RefQualifier::None => {}
                }
                self.post(sig.return_type, no_cc);
            }
            Data::Pointer { pointee, .. } => {
                let pointee = self.required(pointee);
                if self.is_array(pointee) || self.is_signature(pointee) {
                    self.s(")");
                }
                self.post(pointee, no_cc);
            }
            Data::ArrayType {
                dimensions,
                element,
            } => {
                self.s("[");
                for (at, &dimension) in ast.list(dimensions).iter().enumerate() {
                    if at > 0 {
                        self.s("][");
                    }
                    match dimension.map(|d| ast.node(d).data) {
                        Some(Data::IntegerLiteral { value: 0, .. }) => {}
                        Some(Data::IntegerLiteral { .. }) => self.output(dimension, no_cc),
                        _ => self.failed = true,
                    }
                }
                self.s("]");
                self.post(element, no_cc);
            }
            _ => {}
        }
    }
}
