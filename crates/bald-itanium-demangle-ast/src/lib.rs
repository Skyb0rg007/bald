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
    /// `num` indexes [`BUILTINS`].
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
    /// `num` indexes [`OPERATORS`].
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

/// Builtin types: `a`..`z` by letter, then the `D` extensions.
pub const BUILTINS: [(&str, LiteralStyle); 36] = {
    use LiteralStyle::{
        Bool, Default, Float, Int, Long, LongLong, Unsigned, UnsignedLong, UnsignedLongLong, Void,
    };
    [
        ("signed char", Default),
        ("bool", Bool),
        ("char", Default),
        ("double", Float),
        ("long double", Float),
        ("float", Float),
        ("__float128", Float),
        ("unsigned char", Default),
        ("int", Int),
        ("unsigned int", Unsigned),
        ("", Default),
        ("long", Long),
        ("unsigned long", UnsignedLong),
        ("__int128", Default),
        ("unsigned __int128", Default),
        ("", Default),
        ("", Default),
        ("", Default),
        ("short", Default),
        ("unsigned short", Default),
        ("", Default),
        ("void", Void),
        ("wchar_t", Default),
        ("long long", LongLong),
        ("unsigned long long", UnsignedLongLong),
        ("...", Default),
        ("decimal32", Default),
        ("decimal64", Default),
        ("decimal128", Default),
        ("half", Float),
        ("char8_t", Default),
        ("char16_t", Default),
        ("char32_t", Default),
        ("decltype(nullptr)", Default),
        ("_Float", Float),
        ("std::bfloat16_t", Float),
    ]
};

/// Builtin indices of the `D` extensions.
pub const DECIMAL32: i64 = 26;
pub const HALF: i64 = 29;
pub const CHAR8: i64 = 30;
pub const NULLPTR: i64 = 33;
pub const FLOAT_N: i64 = 34;
pub const BFLOAT16: i64 = 35;

/// Operators: mangled code, printed name, operand count.
pub const OPERATORS: [(&str, &str, u8); 73] = [
    ("aN", "&=", 2),
    ("aS", "=", 2),
    ("aa", "&&", 2),
    ("ad", "&", 1),
    ("an", "&", 2),
    ("at", "alignof ", 1),
    ("aw", "co_await ", 1),
    ("az", "alignof ", 1),
    ("cc", "const_cast", 2),
    ("cl", "()", 2),
    ("cm", ",", 2),
    ("co", "~", 1),
    ("dV", "/=", 2),
    ("dX", "[...]=", 3),
    ("da", "delete[] ", 1),
    ("dc", "dynamic_cast", 2),
    ("de", "*", 1),
    ("di", "=", 2),
    ("dl", "delete ", 1),
    ("ds", ".*", 2),
    ("dt", ".", 2),
    ("dv", "/", 2),
    ("dx", "]=", 2),
    ("eO", "^=", 2),
    ("eo", "^", 2),
    ("eq", "==", 2),
    ("fL", "...", 3),
    ("fR", "...", 3),
    ("fl", "...", 2),
    ("fr", "...", 2),
    ("ge", ">=", 2),
    ("gs", "::", 1),
    ("gt", ">", 2),
    ("ix", "[]", 2),
    ("lS", "<<=", 2),
    ("le", "<=", 2),
    ("li", "operator\"\" ", 1),
    ("ls", "<<", 2),
    ("lt", "<", 2),
    ("mI", "-=", 2),
    ("mL", "*=", 2),
    ("mi", "-", 2),
    ("ml", "*", 2),
    ("mm", "--", 1),
    ("na", "new[]", 3),
    ("ne", "!=", 2),
    ("ng", "-", 1),
    ("nt", "!", 1),
    ("nw", "new", 3),
    ("nx", "noexcept", 1),
    ("oR", "|=", 2),
    ("oo", "||", 2),
    ("or", "|", 2),
    ("pL", "+=", 2),
    ("pl", "+", 2),
    ("pm", "->*", 2),
    ("pp", "++", 1),
    ("ps", "+", 1),
    ("pt", "->", 2),
    ("qu", "?", 3),
    ("rM", "%=", 2),
    ("rS", ">>=", 2),
    ("rc", "reinterpret_cast", 2),
    ("rm", "%", 2),
    ("rs", ">>", 2),
    ("sP", "sizeof...", 1),
    ("sZ", "sizeof...", 1),
    ("sc", "static_cast", 2),
    ("ss", "<=>", 2),
    ("st", "sizeof ", 1),
    ("sz", "sizeof ", 1),
    ("tr", "throw", 0),
    ("tw", "throw ", 1),
];

/// The operator spelled `code`, as an index into [`OPERATORS`].
pub fn operator(code: &[u8]) -> Option<i64> {
    OPERATORS
        .iter()
        .position(|(c, _, _)| c.as_bytes() == code)
        .map(|index| index as i64)
}

/// (code, name, operand count) of operator `index`.
pub fn operator_info(index: i64) -> (&'static str, &'static str, u8) {
    OPERATORS[index as usize]
}

/// Standard abbreviations: letter, plain expansion, expansion before a
/// constructor or destructor, and the name constructors take from it.
pub const STANDARD_SUBSTITUTIONS: [(u8, &str, &str, &str); 7] = [
    (b't', "std", "std", ""),
    (b'a', "std::allocator", "std::allocator", "allocator"),
    (
        b'b',
        "std::basic_string",
        "std::basic_string",
        "basic_string",
    ),
    (
        b's',
        "std::string",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >",
        "basic_string",
    ),
    (
        b'i',
        "std::istream",
        "std::basic_istream<char, std::char_traits<char> >",
        "basic_istream",
    ),
    (
        b'o',
        "std::ostream",
        "std::basic_ostream<char, std::char_traits<char> >",
        "basic_ostream",
    ),
    (
        b'd',
        "std::iostream",
        "std::basic_iostream<char, std::char_traits<char> >",
        "basic_iostream",
    ),
];

/// Parentheses protect template argument expressions from `>`/`>>` tokens.
#[derive(Clone, Copy, Default)]
pub struct ExpressionContext {
    pub template: bool,
    pub parentheses: u32,
}
