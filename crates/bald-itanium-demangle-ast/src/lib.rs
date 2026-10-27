//! The component tree an Itanium C++ mangled name parses into, shaped like
//! GNU libiberty's so the printer can reproduce `c++filt`'s spelling, which
//! GNU ld's `extern "C++"` version-script patterns are written against.

/// A component's index in its [`Tree`].
pub type Id = u32;

/// What a component is. Unary components use `left`; binary ones `left`
/// and `right`, as libiberty's do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    SyntheticParam,
    SyntheticParamPack,
    ParameterPack,
    BitInt,
    /// A source name or other literal text.
    Name,
    QualName,
    LocalName,
    /// A function: its name and its function type.
    TypedName,
    Template,
    TemplateParam,
    FunctionParam,
    Ctor,
    Dtor,
    Vtable,
    Vtt,
    /// `left` is the base type, `right` the derived one.
    ConstructionVtable,
    Typeinfo,
    TypeinfoName,
    TypeinfoFn,
    Thunk,
    VirtualThunk,
    CovariantThunk,
    JavaClass,
    Guard,
    TlsInit,
    TlsWrapper,
    /// `left` names the object, `right` is a `Number`.
    Reftemp,
    HiddenAlias,
    TransactionClone,
    NonTransactionClone,
    TparmObj,
    /// A standard abbreviation's expansion (`Ss`, `Sa`, ...).
    SubStd,
    Restrict,
    Volatile,
    Const,
    RestrictThis,
    VolatileThis,
    ConstThis,
    ReferenceThis,
    RvalueReferenceThis,
    TransactionSafe,
    Noexcept,
    ThrowSpec,
    VendorTypeQual,
    Pointer,
    Reference,
    RvalueReference,
    Complex,
    Imaginary,
    /// `num` indexes [`builtin_info`].
    Builtin,
    /// `_Float<num>` with an optional `x` suffix (`text`).
    ExtendedBuiltin,
    VendorType,
    FunctionType,
    ArrayType,
    PtrmemType,
    VectorType,
    ArgList,
    TemplateArgList,
    InitializerList,
    /// `num` indexes [`operator_info`].
    Operator,
    /// `num` is the argument count, `left` the name.
    ExtendedOperator,
    Conversion,
    Cast,
    Nullary,
    Unary,
    Binary,
    BinaryArgs,
    Trinary,
    TrinaryArg1,
    TrinaryArg2,
    Literal,
    LiteralNeg,
    Number,
    Decltype,
    PackExpansion,
    GlobalConstructors,
    GlobalDestructors,
    /// `left` is the parameter list, `num` the discriminator.
    Lambda,
    UnnamedType,
    Clone,
    /// `left` is the entity, `num` the argument index.
    DefaultArg,
    TaggedName,
    StructuredBinding,
    /// A friend declaration's name, printed with `[friend]`.
    Friend,
    /// `u <source-name> <template-args>`: a vendor extended expression,
    /// `left` the name and `right` the arguments.
    VendorExpr,
    /// A module (`left` the enclosing one, if dotted) and its next `right`
    /// source name; a partition prints with `:`.
    ModuleName,
    ModulePartition,
    /// `left` attached to module `right`: `f@M`.
    ModuleEntity,
    ModuleInit,
    /// An explicit object member function (`this` parameter).
    XobjMemberFunction,
    /// `left` with requires-clause `right`.
    Constraints,
    /// A generic lambda's template parameters: `left` the first, each
    /// chained through `right`; the head's own `right` is the lambda's
    /// parameter list.
    TemplateHead,
    TemplateTypeParm,
    /// `left` is the parameter's type.
    TemplateNonTypeParm,
    /// `left` is the template's own head.
    TemplateTemplateParm,
    /// `left` is the parameter packed.
    TemplatePackParm,
}

impl Kind {
    /// A qualifier on a member function's `this` or its type, printed after
    /// the parameter list.
    pub fn is_function_qualifier(self) -> bool {
        matches!(
            self,
            Kind::RestrictThis
                | Kind::VolatileThis
                | Kind::ConstThis
                | Kind::ReferenceThis
                | Kind::RvalueReferenceThis
                | Kind::XobjMemberFunction
                | Kind::TransactionSafe
                | Kind::Noexcept
                | Kind::ThrowSpec
        )
    }

    /// A module name, which a substitution can name too.
    pub fn is_module(self) -> bool {
        matches!(self, Kind::ModuleName | Kind::ModulePartition)
    }

    /// A cv-qualifier on a type.
    pub fn is_cv(self) -> bool {
        matches!(self, Kind::Restrict | Kind::Volatile | Kind::Const)
    }
}

/// Text a component carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Text {
    None,
    /// A byte range of the mangled name.
    Input(u32, u32),
    Static(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub kind: Kind,
    pub left: Option<Id>,
    pub right: Option<Id>,
    pub num: i64,
    pub text: Text,
}

/// All components of one mangled name, and the name they slice.
pub struct Tree<'a> {
    pub input: &'a [u8],
    pub nodes: Vec<Node>,
}

impl<'a> Tree<'a> {
    pub fn new(input: &'a [u8]) -> Tree<'a> {
        Tree {
            input,
            nodes: Vec::new(),
        }
    }

    pub fn add(&mut self, kind: Kind, left: Option<Id>, right: Option<Id>) -> Id {
        self.push(Node {
            kind,
            left,
            right,
            num: 0,
            text: Text::None,
        })
    }

    pub fn name_from(&mut self, start: usize, len: usize) -> Id {
        self.push(Node {
            kind: Kind::Name,
            left: None,
            right: None,
            num: 0,
            text: Text::Input(start as u32, len as u32),
        })
    }

    pub fn static_name(&mut self, kind: Kind, text: &'static str) -> Id {
        self.push(Node {
            kind,
            left: None,
            right: None,
            num: 0,
            text: Text::Static(text),
        })
    }

    pub fn numbered(&mut self, kind: Kind, left: Option<Id>, num: i64) -> Id {
        self.push(Node {
            kind,
            left,
            right: None,
            num,
            text: Text::None,
        })
    }

    pub fn list(&mut self, kind: Kind, items: Vec<Id>) -> Id {
        let mut list = None;
        for item in items.into_iter().rev() {
            list = Some(self.add(kind, Some(item), list));
        }
        list.expect("a list has an item")
    }

    pub fn is_builtin(&self, id: Id, letter: u8) -> bool {
        let node = self.node(id);
        node.kind == Kind::Builtin && node.num == i64::from(letter - b'a')
    }

    pub fn push(&mut self, node: Node) -> Id {
        self.nodes.push(node);
        (self.nodes.len() - 1) as Id
    }

    pub fn node(&self, id: Id) -> &Node {
        &self.nodes[id as usize]
    }

    pub fn node_mut(&mut self, id: Id) -> &mut Node {
        &mut self.nodes[id as usize]
    }

    pub fn kind(&self, id: Id) -> Kind {
        self.node(id).kind
    }

    pub fn left(&self, id: Id) -> Option<Id> {
        self.node(id).left
    }

    pub fn right(&self, id: Id) -> Option<Id> {
        self.node(id).right
    }

    /// A component's text, as bytes.
    pub fn text(&self, id: Id) -> &[u8] {
        match self.node(id).text {
            Text::None => b"",
            Text::Input(start, len) => &self.input[start as usize..(start + len) as usize],
            Text::Static(s) => s.as_bytes(),
        }
    }
}

/// How a builtin type's literals print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiteralStyle {
    Default,
    Int,
    Unsigned,
    Long,
    UnsignedLong,
    LongLong,
    UnsignedLongLong,
    Bool,
    Float,
    Void,
}

// The generated records contain integer spans into one ASCII pool.
type NameSpan = (u16, u16);
type OperatorRecord = (u16, NameSpan, NameSpan, u8);
type SubstitutionRecord = (u8, NameSpan, NameSpan, NameSpan);
include!(concat!(env!("OUT_DIR"), "/tables.rs"));

#[inline]
fn table_text(span: NameSpan) -> &'static str {
    let start = usize::from(span.0);
    &TABLE_NAMES[start..start + usize::from(span.1)]
}

/// A builtin type's printed name and literal policy.
#[inline]
pub fn builtin_info(index: usize) -> (&'static str, LiteralStyle) {
    let (start, len, style) = BUILTIN_RECORDS[index];
    (table_text((start, len)), style)
}

/// Builtin indices of the `D` extensions.
pub const DECIMAL32: i64 = 26;
pub const HALF: i64 = 29;
pub const CHAR8: i64 = 30;
pub const NULLPTR: i64 = 33;
pub const FLOAT_N: i64 = 34;
pub const BFLOAT16: i64 = 35;

/// Operators: mangled code, printed name, operand count.
/// The operator spelled by its two-byte ABI code.
pub fn operator(code: &[u8]) -> Option<i64> {
    let bytes: [u8; 2] = code.try_into().ok()?;
    OPERATOR_RECORDS
        .binary_search_by_key(&u16::from_be_bytes(bytes), |row| row.0)
        .ok()
        .map(|index| index as i64)
}

/// (ABI code, printed name, operand count) of operator `index`.
#[inline]
pub fn operator_info(index: i64) -> (&'static str, &'static str, u8) {
    let (_, code, name, arity) = OPERATOR_RECORDS[index as usize];
    (table_text(code), table_text(name), arity)
}

/// Plain, constructor/destructor, and final-name spellings of an abbreviation.
pub fn standard_substitution(code: u8) -> Option<(&'static str, &'static str, &'static str)> {
    let (_, plain, full, last) = SUBSTITUTION_RECORDS.iter().find(|row| row.0 == code)?;
    Some((table_text(*plain), table_text(*full), table_text(*last)))
}

/// Parentheses protect template argument expressions from `>`/`>>` tokens.
#[derive(Clone, Copy, Default)]
pub struct ExpressionContext {
    pub template: bool,
    pub parentheses: u32,
}
