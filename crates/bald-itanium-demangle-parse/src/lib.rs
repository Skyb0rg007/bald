//! Itanium names and types, with GNU and LLVM template binding rules.
use bald_itanium_demangle_ast::{
    BFLOAT16, CHAR8, DECIMAL32, FLOAT_N, HALF, Id, Kind, NULLPTR, Text, Tree, operator, standard_substitution,
};
/// Deeper nesting than this is refused rather than risking the stack.
const MAX_DEPTH: u32 = 256;
/// Recursive productions delegated to the expression and modern-grammar crates.
pub struct Hooks {
    pub expression: fn(&mut Parser<'_>) -> R<Id>,
    pub expr_primary: fn(&mut Parser<'_>) -> R<Id>,
    pub special_name: fn(&mut Parser<'_>) -> R<Id>,
    pub local_name: fn(&mut Parser<'_>) -> R<Id>,
    /// `W [P] <source-name>`... after `module`, if any.
    pub module_name: fn(&mut Parser<'_>, Option<Id>) -> R<Option<Id>>,
    /// `Ul` closure types and `Ut` unnamed types.
    pub unnamed: fn(&mut Parser<'_>) -> R<Id>,
    pub argument_decl: fn(&mut Parser<'_>) -> R<Id>,
}
pub struct Parser<'a> {
    pub tree: Tree<'a>,
    pub pos: usize,
    subs: Vec<Id>,
    last_name: Option<Id>,
    pub is_expression: bool,
    pub llvm: bool,
    pub context: bald_itanium_context::Context,
    pub tagging: bool,
    pub try_template_args: bool,
    is_conversion: bool,
    pub unresolved_spelling: UnresolvedSpelling,
    hooks: Hooks,
    pub budget: bald_stack_work::Budget,
}
/// Which spelling `sr` qualifiers are read with. libiberty tries the
/// current `sr1AE1x` first and retries with the old `sr1A1x` only when that
/// spelling was used and the name then failed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnresolvedSpelling {
    Current,
    /// The current spelling has been used by this attempt.
    CurrentUsed,
    Old,
}
/// The parse failed; the name is not demangled.
pub type R<T> = Option<T>;
impl<'a> Parser<'a> {
    pub fn new(input: &'a [u8], unresolved_spelling: UnresolvedSpelling, hooks: Hooks) -> Parser<'a> {
        Parser {
            tree: Tree::new(input),
            pos: 0,
            subs: Vec::new(),
            last_name: None,
            is_expression: false,
            llvm: false,
            context: bald_itanium_context::Context::default(),
            try_template_args: true,
            tagging: false,
            is_conversion: false,
            unresolved_spelling,
            budget: bald_stack_work::Budget::new(MAX_DEPTH),
            hooks,
        }
    }
    pub fn expression(&mut self) -> R<Id> {
        (self.hooks.expression)(self)
    }
    pub(crate) fn expr_primary(&mut self) -> R<Id> {
        (self.hooks.expr_primary)(self)
    }
    pub fn rest(&self) -> &'a [u8] {
        &self.tree.input[self.pos.min(self.tree.input.len())..]
    }
    pub fn peek(&self) -> u8 {
        self.tree.input.get(self.pos).copied().unwrap_or(0)
    }
    pub fn peek_next(&self) -> u8 {
        if self.peek() == 0 {
            return 0;
        }
        self.tree.input.get(self.pos + 1).copied().unwrap_or(0)
    }
    /// Take the next byte; 0 at the end, which stays put.
    pub fn bump(&mut self) -> u8 {
        let c = self.peek();
        if c != 0 {
            self.pos += 1;
        }
        c
    }
    pub fn check(&mut self, c: u8) -> bool {
        if self.peek() == c {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    pub fn add(&mut self, kind: Kind, left: Option<Id>, right: Option<Id>) -> Id {
        self.tree.add(kind, left, right)
    }
    pub fn name_from(&mut self, start: usize, len: usize) -> Id {
        self.tree.name_from(start, len)
    }
    pub fn static_name(&mut self, kind: Kind, text: &'static str) -> Id {
        self.tree.static_name(kind, text)
    }
    pub fn numbered(&mut self, kind: Kind, left: Option<Id>, num: i64) -> Id {
        self.tree.numbered(kind, left, num)
    }
    pub fn add_substitution(&mut self, id: Id) {
        self.subs.push(id);
    }
    pub fn enter(&mut self) -> R<()> {
        self.budget.enter().then_some(())
    }
    pub fn leave<T>(&mut self, value: R<T>) -> R<T> {
        self.budget.leave();
        value
    }
    pub fn encoding(&mut self, top_level: bool) -> R<Id> {
        self.enter()?;
        let levels = (self.llvm && !self.context.levels.is_empty()).then(|| std::mem::take(&mut self.context.levels));
        let result = self.encoding_inner(top_level);
        if let Some(levels) = levels {
            self.context.levels = levels;
        } else if self.llvm {
            self.context.levels.clear();
        }
        self.leave(result)
    }
    fn encoding_inner(&mut self, top_level: bool) -> R<Id> {
        if matches!(self.peek(), b'G' | b'T') {
            return (self.hooks.special_name)(self);
        }
        let hold = std::mem::replace(&mut self.tagging, true);
        let forward_begin = self.context.forward_refs.len();
        let name = self.name();
        self.tagging = hold;
        let name = name?;
        if self.llvm && self.context.forward_refs.len() != forward_begin {
            self.context.resolve_forward(&mut self.tree, forward_begin)?;
        }

        if matches!(self.peek(), 0 | b'E') || (self.llvm && self.peek() == b'.') {
            let mut name = name;
            while self.llvm && self.tree.kind(name).is_function_qualifier() {
                name = self.tree.left(name)?;
            }
            return Some(name);
        }
        let mut function = self.bare_function_type(self.has_return_type(name))?;

        if !self.llvm
            && !top_level
            && self.tree.kind(name) == Kind::LocalName
            && self.tree.kind(function) == Kind::FunctionType
        {
            self.tree.node_mut(function).left = None;
        }
        if self.peek() == b'Q' {
            function = self.constraints(function)?;
        }
        Some(self.add(Kind::TypedName, Some(name), Some(function)))
    }
    /// `Q <expression>`: a requires-clause on `id`.
    fn constraints(&mut self, id: Id) -> R<Id> {
        self.pos += 1;
        let hold = self.context.incomplete;
        self.context.incomplete = self.llvm;
        let e = self.expression();
        self.context.incomplete = hold;
        if self.llvm && self.tree.kind(id) == Kind::TemplateArgList {
            e?;
            return Some(id);
        }
        Some(self.add(Kind::Constraints, Some(id), Some(e?)))
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn has_return_type(&self, id: Id) -> bool {
        match self.tree.kind(id) {
            Kind::LocalName => self.tree.right(id).is_some_and(|r| self.has_return_type(r)),
            Kind::Template => self.tree.left(id).is_some_and(|l| !self.is_ctor_dtor_or_conversion(l)),
            kind if kind.is_function_qualifier() => self.tree.left(id).is_some_and(|l| self.has_return_type(l)),
            _ => false,
        }
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn is_ctor_dtor_or_conversion(&self, id: Id) -> bool {
        match self.tree.kind(id) {
            Kind::QualName | Kind::LocalName => self.tree.right(id).is_some_and(|r| self.is_ctor_dtor_or_conversion(r)),
            Kind::Ctor | Kind::Dtor | Kind::Conversion => true,
            _ => false,
        }
    }
    pub fn name(&mut self) -> R<Id> {
        self.enter()?;
        let result = self.name_inner();
        self.leave(result)
    }
    fn name_inner(&mut self) -> R<Id> {
        match self.peek() {
            b'N' => self.nested_name(),
            b'Z' => (self.hooks.local_name)(self),
            b'U' => self.unqualified_name(None),
            b'S' => {
                let mut scope = None;
                if self.peek_next() == b't' {
                    self.pos += 2;
                    scope = Some(self.static_name(Kind::Name, "std"));
                }
                let mut module = None;
                let mut subst = false;
                if self.peek() == b'S' {
                    let sub = self.substitution(false)?;
                    if self.tree.kind(sub).is_module() {
                        module = Some(sub);
                    } else if scope.is_some() {
                        return None;
                    } else {
                        (scope, subst) = (Some(sub), true);
                    }
                }
                let dc = match scope {
                    Some(sub) if subst => sub,
                    _ => self.module_entity(scope, module)?,
                };
                if self.peek() != b'I' {
                    if self.llvm && subst {
                        return None;
                    }
                    return Some(dc);
                }
                if !subst {
                    self.add_substitution(dc);
                }
                let args = self.tagged_args()?;
                Some(self.add(Kind::Template, Some(dc), Some(args)))
            }
            _ => {
                let dc = self.unqualified_name(None)?;
                if self.peek() != b'I' {
                    return Some(dc);
                }
                self.add_substitution(dc);
                let args = self.tagged_args()?;
                Some(self.add(Kind::Template, Some(dc), Some(args)))
            }
        }
    }
    fn nested_name(&mut self) -> R<Id> {
        if !self.check(b'N') {
            return None;
        }
        if self.check(b'H') {
            let prefix = self.prefix(true)?;
            let ret = self.add(Kind::XobjMemberFunction, Some(prefix), None);
            return self.check(b'E').then_some(ret);
        }
        let qualifiers = self.cv_qualifiers(true)?;
        let ref_qualifier = self.ref_qualifier_kind();
        let prefix = self.prefix(true)?;
        let mut ret = self.wrap(qualifiers, prefix);
        if let Some(kind) = ref_qualifier {
            ret = self.add(kind, Some(ret), None);
        }
        self.check(b'E').then_some(ret)
    }
    /// Wrap `inner` in the qualifier chain `qualifiers`, outermost first.
    pub(crate) fn wrap(&mut self, qualifiers: Vec<(Kind, Option<Id>)>, inner: Id) -> Id {
        let mut ret = inner;
        for (kind, right) in qualifiers.into_iter().rev() {
            ret = self.add(kind, Some(ret), right);
        }
        ret
    }
    fn ref_qualifier_kind(&mut self) -> Option<Kind> {
        let kind = match self.peek() {
            b'R' => Kind::ReferenceThis,
            b'O' => Kind::RvalueReferenceThis,
            _ => return None,
        };
        self.pos += 1;
        Some(kind)
    }
    /// `[r] [V] [K]` and the `D` qualifiers, outermost first.
    #[expect(clippy::wildcard_enum_match_arm)]
    pub(crate) fn cv_qualifiers(&mut self, member_fn: bool) -> R<Vec<(Kind, Option<Id>)>> {
        let mut out = Vec::new();
        loop {
            let c = self.peek();
            let kind_and_right = match c {
                b'r' | b'V' | b'K' => {
                    self.pos += 1;
                    let kind = match (c, member_fn) {
                        (b'r', false) => Kind::Restrict,
                        (b'r', true) => Kind::RestrictThis,
                        (b'V', false) => Kind::Volatile,
                        (b'V', true) => Kind::VolatileThis,
                        (b'K', false) => Kind::Const,
                        _ => Kind::ConstThis,
                    };
                    (kind, None)
                }
                b'D' if matches!(self.peek_next(), b'x' | b'o' | b'O' | b'w') => {
                    self.pos += 1;
                    match self.bump() {
                        b'x' => (Kind::TransactionSafe, None),
                        b'o' => (Kind::Noexcept, None),
                        b'O' => {
                            let e = self.expression()?;
                            if !self.check(b'E') {
                                return None;
                            }
                            (Kind::Noexcept, Some(e))
                        }
                        _ => {
                            let list = self.parmlist()?;
                            if !self.check(b'E') {
                                return None;
                            }
                            (Kind::ThrowSpec, Some(list))
                        }
                    }
                }
                _ => break,
            };
            out.push(kind_and_right);
        }
        if !member_fn && self.peek() == b'F' {
            for (kind, _) in &mut out {
                *kind = match *kind {
                    Kind::Restrict => Kind::RestrictThis,
                    Kind::Volatile => Kind::VolatileThis,
                    Kind::Const => Kind::ConstThis,
                    other => other,
                };
            }
        }
        Some(out)
    }
    pub fn prefix(&mut self, substable: bool) -> R<Id> {
        let mut ret: Option<Id> = None;
        loop {
            let c = self.peek();
            if c == 0 {
                return None;
            }
            if c == b'D' && matches!(self.peek_next(), b'T' | b't') {
                if ret.is_some() {
                    return None;
                }
                ret = Some(self.ty()?);
            } else if c == b'I' {
                let left = ret?;
                let args = self.tagged_args()?;
                ret = Some(self.add(Kind::Template, Some(left), Some(args)));
            } else if c == b'T' {
                if ret.is_some() {
                    return None;
                }
                ret = Some(self.template_param()?);
            } else if c == b'M' {
                if self.llvm && ret.is_none() {
                    return None;
                }
                self.pos += 1;
                if self.llvm && self.peek() == b'E' {
                    break;
                }
                continue;
            } else if c == b'S' {
                let sub = self.substitution(true)?;
                if !self.tree.kind(sub).is_module() {
                    if ret.is_some() {
                        return None;
                    }
                    ret = Some(sub);
                    continue;
                }
                ret = Some(self.module_entity(ret, Some(sub))?);
            } else {
                ret = Some(self.unqualified_name(ret)?);
            }
            if self.peek() == b'E' {
                break;
            }
            if substable {
                self.add_substitution(ret?);
            }
        }
        ret
    }
    pub fn unqualified_name(&mut self, scope: Option<Id>) -> R<Id> {
        self.module_entity(scope, None)
    }
    /// An unqualified name, attached to `module` and any module named
    /// before it.
    fn module_entity(&mut self, scope: Option<Id>, mut module: Option<Id>) -> R<Id> {
        if self.peek() == b'W' {
            module = (self.hooks.module_name)(self, module)?;
        }
        let friend = self.check(b'F');
        if self.llvm && friend && scope.is_none() {
            return None;
        }
        if self.llvm {
            self.check(b'L');
        }
        let c = self.peek();
        let mut ret = if c.is_ascii_digit() {
            self.source_name()?
        } else if c.is_ascii_lowercase() {
            let was_expression = self.is_expression;
            if c == b'o' && self.peek_next() == b'n' {
                self.pos += 2;
                self.is_expression = false;
            }
            let op = self.operator_name();
            self.is_expression = was_expression;
            let op = op?;
            if self.tree.kind(op) == Kind::Operator
                && bald_itanium_demangle_ast::operator_info(self.tree.node(op).num).0 == "li"
            {
                let name = self.source_name()?;
                self.add(Kind::Unary, Some(op), Some(name))
            } else {
                op
            }
        } else if c == b'D' && self.peek_next() == b'C' {
            self.pos += 2;
            let mut list: Option<Id> = None;
            let mut names = Vec::new();
            loop {
                names.push(self.source_name()?);
                if self.check(b'E') {
                    break;
                }
            }
            for name in names.into_iter().rev() {
                list = Some(self.add(Kind::ArgList, Some(name), list));
            }
            self.add(Kind::StructuredBinding, list, None)
        } else if c == b'C' || c == b'D' {
            self.ctor_dtor_name()?
        } else if c == b'L' {
            self.pos += 1;
            let name = self.source_name()?;
            self.discriminator()?;
            name
        } else if c == b'U' {
            (self.hooks.unnamed)(self)?
        } else {
            return None;
        };
        if self.llvm && !matches!(self.tree.kind(ret), Kind::Ctor | Kind::Dtor) {
            self.last_name = Some(if matches!(self.tree.kind(ret), Kind::UnnamedType | Kind::Lambda) {
                self.static_name(Kind::Name, "")
            } else {
                ret
            });
        }
        if let Some(module) = module {
            ret = self.add(Kind::ModuleEntity, Some(ret), Some(module));
        }
        if self.peek() == b'B' {
            ret = self.abi_tags(ret)?;
        }
        if friend {
            ret = self.add(Kind::Friend, Some(ret), None);
        }
        Some(match scope {
            Some(scope) => self.add(Kind::QualName, Some(scope), Some(ret)),
            None => ret,
        })
    }
    fn abi_tags(&mut self, mut dc: Id) -> R<Id> {
        let hold = self.last_name;
        while self.check(b'B') {
            let tag = self.source_name()?;
            dc = self.add(Kind::TaggedName, Some(dc), Some(tag));
        }
        self.last_name = hold;
        Some(dc)
    }
    pub fn source_name(&mut self) -> R<Id> {
        if self.llvm && self.peek() == b'0' {
            return None;
        }
        let len = self.number()?;
        if len <= 0 {
            return None;
        }
        let ret = self.identifier(len as usize)?;
        self.last_name = Some(ret);
        Some(ret)
    }
    fn identifier(&mut self, len: usize) -> R<Id> {
        bald_itanium_context::identifier(&mut self.tree, &mut self.pos, len)
    }
    pub fn number(&mut self) -> R<i64> {
        bald_itanium_context::number(self.tree.input, &mut self.pos)
    }
    pub fn compact_number(&mut self) -> R<i64> {
        bald_itanium_context::compact_number(self.tree.input, &mut self.pos)
    }
    pub fn discriminator(&mut self) -> R<()> {
        bald_itanium_context::discriminator(self.tree.input, &mut self.pos, self.llvm)
    }
    fn ctor_dtor_name(&mut self) -> R<Id> {
        match self.peek() {
            b'C' => {
                let inheriting = self.peek_next() == b'I';
                if inheriting {
                    self.pos += 1;
                }
                if !matches!(self.peek_next(), b'1'..=b'5') {
                    return None;
                }
                self.pos += 2;
                // GNU uses the inherited base's name; LLVM keeps the enclosing class.
                let enclosing = self.last_name;
                if inheriting {
                    if self.llvm {
                        self.name()?;
                    } else {
                        let _ = self.ty();
                    }
                }
                if self.llvm {
                    self.last_name = enclosing;
                }
                Some(self.add(Kind::Ctor, Some(self.last_name?), None))
            }
            b'D' => {
                if !matches!(self.peek_next(), b'0' | b'1' | b'2' | b'4' | b'5') {
                    return None;
                }
                self.pos += 2;
                Some(self.add(Kind::Dtor, Some(self.last_name?), None))
            }
            _ => None,
        }
    }
    pub fn operator_name(&mut self) -> R<Id> {
        let (c1, c2) = (self.bump(), self.bump());
        if c1 == b'v' && c2.is_ascii_digit() {
            let name = self.source_name()?;
            return Some(self.numbered(Kind::ExtendedOperator, Some(name), i64::from(c2 - b'0')));
        }
        if c1 == b'c' && c2 == b'v' {
            let was_conversion = self.is_conversion;
            self.is_conversion = !self.is_expression;
            let hold = self.try_template_args;
            let forward = self.context.forward;
            self.context.forward |= self.llvm && self.is_conversion && self.tagging;
            if self.llvm {
                self.try_template_args = false;
            }
            let ty = self.ty();
            self.try_template_args = hold;
            self.context.forward = forward;
            let kind = if self.is_conversion { Kind::Conversion } else { Kind::Cast };
            self.is_conversion = was_conversion;
            return Some(self.add(kind, Some(ty?), None));
        }
        if self.llvm && !self.is_expression && !bald_itanium_context::nameable_operator([c1, c2]) {
            return None;
        }
        let spelling = if self.llvm && [c1, c2] == *b"cp" { *b"cl" } else { [c1, c2] };
        let index = operator(&spelling)?;
        Some(self.numbered(Kind::Operator, None, index))
    }
    pub fn parmlist(&mut self) -> R<Id> {
        if self.peek() == b'v'
            && (matches!(self.peek_next(), 0 | b'E' | b'.' | b'Q')
                || matches!(self.peek_next(), b'R' | b'O') && self.tree.input.get(self.pos + 2) == Some(&b'E'))
        {
            self.pos += 1;
            return Some(self.add(Kind::ArgList, None, None));
        }
        let mut types = Vec::new();
        loop {
            let c = self.peek();
            if matches!(c, 0 | b'E' | b'.' | b'Q') {
                break;
            }
            if matches!(c, b'R' | b'O') && self.peek_next() == b'E' {
                break;
            }
            types.push(self.ty()?);
        }
        if types.is_empty() {
            return None;
        }
        // A lone `void` is an empty parameter list.
        if types.len() == 1 && self.tree.is_builtin(types[0], b'v') {
            return Some(self.add(Kind::ArgList, None, None));
        }
        Some(self.list(Kind::ArgList, types))
    }
    pub fn list(&mut self, kind: Kind, items: Vec<Id>) -> Id {
        if items.is_empty() { self.add(kind, None, None) } else { self.tree.list(kind, items) }
    }
    fn bare_function_type(&mut self, mut has_return_type: bool) -> R<Id> {
        if !self.llvm && self.check(b'J') {
            has_return_type = true;
        }
        let ret = if has_return_type { Some(self.ty()?) } else { None };
        let params = if self.llvm && self.check(b'v') { self.add(Kind::ArgList, None, None) } else { self.parmlist()? };
        Some(self.add(Kind::FunctionType, ret, Some(params)))
    }
    fn function_type(&mut self) -> R<Id> {
        if !self.check(b'F') {
            return None;
        }
        self.check(b'Y');
        let mut ret = if self.llvm {
            let result = self.ty()?;
            let mut params = Vec::new();
            while !matches!(self.peek(), 0 | b'E') && !(matches!(self.peek(), b'R' | b'O') && self.peek_next() == b'E')
            {
                if !self.check(b'v') {
                    params.push(self.ty()?);
                }
            }
            let params = self.list(Kind::ArgList, params);
            self.add(Kind::FunctionType, Some(result), Some(params))
        } else {
            let result = self.bare_function_type(true);
            if result.is_none() {
                self.check(b'E');
            }
            result?
        };
        if let Some(kind) = self.ref_qualifier_kind() {
            ret = self.add(kind, Some(ret), None);
        }
        self.check(b'E').then_some(ret)
    }
    pub fn ty(&mut self) -> R<Id> {
        self.enter()?;
        let hold = std::mem::replace(&mut self.tagging, false);
        let params = (self.llvm && !self.context.levels.is_empty()).then(|| self.context.levels.clone());
        let result = self.ty_inner();
        self.tagging = hold;
        if let Some(params) = params {
            self.context.levels = params;
        }
        self.leave(result)
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn ty_inner(&mut self) -> R<Id> {
        let c = self.peek();
        if matches!(c, b'r' | b'V' | b'K') || (c == b'D' && matches!(self.peek_next(), b'x' | b'o' | b'O' | b'w')) {
            let qualifiers = self.cv_qualifiers(false)?;
            let inner = if self.peek() == b'F' { self.function_type()? } else { self.ty()? };
            // A ref-qualifier moves outside the cv-qualifiers, so they print
            // in the right order.
            let ret = match self.tree.kind(inner) {
                Kind::ReferenceThis | Kind::RvalueReferenceThis => {
                    let function = self.tree.left(inner)?;
                    let qualified = self.wrap(qualifiers, function);
                    self.tree.node_mut(inner).left = Some(qualified);
                    inner
                }
                _ => self.wrap(qualifiers, inner),
            };
            self.add_substitution(ret);
            return Some(ret);
        }
        let mut can_subst = true;
        let ret = match c {
            b'a'..=b'j' | b'l'..=b'o' | b's' | b't' | b'v'..=b'z' => {
                self.pos += 1;
                can_subst = false;
                self.numbered(Kind::Builtin, None, i64::from(c - b'a'))
            }
            b'u' => {
                self.pos += 1;
                let name = self.source_name()?;
                self.add(Kind::VendorType, Some(name), None)
            }
            b'F' => self.function_type()?,
            b'0'..=b'9' | b'N' | b'Z' => self.name()?,
            b'A' => self.array_type()?,
            b'M' => {
                self.pos += 1;
                let class = self.ty()?;
                let member = self.ty()?;
                self.add(Kind::PtrmemType, Some(class), Some(member))
            }
            b'T' if self.llvm && matches!(self.peek_next(), b's' | b'u' | b'e') => {
                self.pos += 1;
                let prefix = match self.bump() {
                    b's' => "struct ",
                    b'u' => "union ",
                    _ => "enum ",
                };
                let name = self.name()?;
                let ret = self.add(Kind::VendorType, Some(name), None);
                self.tree.node_mut(ret).text = Text::Static(prefix);
                ret
            }
            b'T' => {
                let mut ret = self.template_param()?;
                if self.peek() == b'I' && self.try_template_args {
                    if !self.is_conversion {
                        self.add_substitution(ret);
                        let args = self.template_args()?;
                        ret = self.add(Kind::Template, Some(ret), Some(args));
                    } else {
                        let (pos, subs, nodes, last) =
                            (self.pos, self.subs.len(), self.tree.nodes.len(), self.last_name);
                        let args = self.template_args();
                        if args.is_some() && self.peek() == b'I' {
                            self.add_substitution(ret);
                            ret = self.add(Kind::Template, Some(ret), args);
                        } else {
                            self.pos = pos;
                            self.subs.truncate(subs);
                            self.tree.nodes.truncate(nodes);
                            self.last_name = last;
                        }
                    }
                }
                ret
            }
            b'S' => {
                let next = self.peek_next();
                if next != b't' {
                    let mut ret = self.substitution(false)?;
                    let module = self.tree.kind(ret).is_module();
                    if module {
                        ret = self.module_entity(None, Some(ret))?;
                    }
                    if self.peek() == b'I' && self.try_template_args {
                        if module {
                            self.add_substitution(ret);
                        }
                        let args = self.template_args()?;
                        ret = self.add(Kind::Template, Some(ret), Some(args));
                    } else {
                        can_subst = module;
                    }
                    ret
                } else {
                    let ret = self.name()?;
                    if self.tree.kind(ret) == Kind::SubStd {
                        can_subst = false;
                    }
                    ret
                }
            }
            b'O' | b'P' | b'R' | b'C' | b'G' => {
                self.pos += 1;
                let kind = match c {
                    b'O' => Kind::RvalueReference,
                    b'P' => Kind::Pointer,
                    b'R' => Kind::Reference,
                    b'C' => Kind::Complex,
                    _ => Kind::Imaginary,
                };
                let inner = self.ty()?;
                self.add(kind, Some(inner), None)
            }
            b'U' => {
                self.pos += 1;
                let mut qualifier = self.source_name()?;
                if self.peek() == b'I' && self.try_template_args {
                    let args = self.template_args()?;
                    qualifier = self.add(Kind::Template, Some(qualifier), Some(args));
                }
                let inner = self.ty()?;
                self.add(Kind::VendorTypeQual, Some(inner), Some(qualifier))
            }
            b'D' => {
                self.pos += 1;
                can_subst = false;
                let builtin = |p: &mut Self, index: i64| p.numbered(Kind::Builtin, None, index);
                match self.bump() {
                    b'T' | b't' => {
                        let e = self.expression()?;
                        if self.bump() != b'E' {
                            return None;
                        }
                        can_subst = true;
                        self.add(Kind::Decltype, Some(e), None)
                    }
                    b'p' => {
                        let inner = self.ty()?;
                        can_subst = true;
                        self.add(Kind::PackExpansion, Some(inner), None)
                    }
                    b'k' | b'K' if self.llvm => {
                        let suffix = if self.tree.input[self.pos - 1] == b'k' { "auto" } else { "decltype(auto)" };
                        let constraint = self.name()?;
                        let suffix = self.static_name(Kind::Name, suffix);
                        self.add(Kind::VendorTypeQual, Some(constraint), Some(suffix))
                    }
                    b'a' => self.static_name(Kind::Name, "auto"),
                    b'c' => self.static_name(Kind::Name, "decltype(auto)"),
                    b'f' => builtin(self, DECIMAL32),
                    b'd' => builtin(self, DECIMAL32 + 1),
                    b'e' => builtin(self, DECIMAL32 + 2),
                    b'h' => builtin(self, HALF),
                    b'u' => builtin(self, CHAR8),
                    b's' => builtin(self, CHAR8 + 1),
                    b'i' => builtin(self, CHAR8 + 2),
                    b'n' => builtin(self, NULLPTR),
                    b'B' | b'U' if self.llvm => {
                        can_subst = true;
                        let unsigned = self.tree.input[self.pos - 1] == b'U';
                        let dim = self.dimension()??;
                        if !self.check(b'_') {
                            return None;
                        }
                        self.numbered(Kind::BitInt, Some(dim), i64::from(unsigned))
                    }
                    b'F' => {
                        let n = self.number()?;
                        if self.peek() == b'b' {
                            if n != 16 {
                                return None;
                            }
                            self.pos += 1;
                            builtin(self, BFLOAT16)
                        } else {
                            let suffix = match self.bump() {
                                b'x' => "x",
                                b'_' => "",
                                _ => return None,
                            };
                            let id = self.numbered(Kind::ExtendedBuiltin, None, n);
                            self.tree.node_mut(id).text = Text::Static(suffix);
                            let _ = FLOAT_N;
                            id
                        }
                    }
                    b'v' => {
                        can_subst = true;
                        self.vector_type()?
                    }
                    _ => return None,
                }
            }
            // Anything else is a class name, operators and all.
            _ => self.name()?,
        };
        if can_subst {
            self.add_substitution(ret);
        }
        Some(ret)
    }
    fn array_type(&mut self) -> R<Id> {
        self.pos += 1;
        let dim = self.dimension()?;
        if !self.check(b'_') {
            return None;
        }
        let element = self.ty()?;
        Some(self.add(Kind::ArrayType, dim, Some(element)))
    }
    /// An array or vector bound: none, digits, or an expression.
    fn dimension(&mut self) -> R<Option<Id>> {
        let c = self.peek();
        if c == b'_' {
            return Some(None);
        }
        if c.is_ascii_digit() {
            let start = self.pos;
            while self.peek().is_ascii_digit() {
                self.pos += 1;
            }
            return Some(Some(self.name_from(start, self.pos - start)));
        }
        Some(Some(self.expression()?))
    }
    fn vector_type(&mut self) -> R<Id> {
        // libiberty reads a number (printed by value) unless `_` precedes
        // an expression.
        let dim = if self.llvm {
            self.dimension()?
        } else if self.check(b'_') {
            Some(self.expression()?)
        } else {
            let n = self.number()?;
            Some(self.numbered(Kind::Number, None, n))
        };
        if !self.check(b'_') {
            return None;
        }
        let element = self.ty()?;
        Some(self.add(Kind::VectorType, dim, Some(element)))
    }
    pub fn template_param(&mut self) -> R<Id> {
        let start = self.pos;
        if !self.check(b'T') {
            return None;
        }
        let level = if self.llvm && self.check(b'L') {
            let level = self.number()?.checked_add(1)?;
            if !self.check(b'_') {
                return None;
            }
            usize::try_from(level).ok()?
        } else {
            0
        };
        let index = self.compact_number()?;
        if self.llvm {
            return self.context.resolve(&mut self.tree, start, self.pos, level, usize::try_from(index).ok()?);
        }
        Some(self.numbered(Kind::TemplateParam, None, index))
    }
    fn tagged_args(&mut self) -> R<Id> {
        self.enter()?;
        let result = self.template_args_inner(self.tagging);
        self.leave(result)
    }
    pub fn template_args(&mut self) -> R<Id> {
        self.enter()?;
        let result = self.template_args_inner(false);
        self.leave(result)
    }
    fn template_args_inner(&mut self, tagged: bool) -> R<Id> {
        if !matches!(self.peek(), b'I' | b'J') {
            return None;
        }
        self.pos += 1;
        self.template_args_list(tagged && self.llvm)
    }
    /// `<template-arg>* [Q <expression>] E`, after the `I`.
    pub fn template_args_1(&mut self) -> R<Id> {
        self.template_args_list(false)
    }
    fn template_args_list(&mut self, tagged: bool) -> R<Id> {
        if tagged {
            self.context.tag();
        }
        let hold = self.last_name;
        if self.check(b'E') {
            return Some(self.add(Kind::TemplateArgList, None, None));
        }
        let mut args = Vec::new();
        while args.is_empty() || !matches!(self.peek(), b'E' | b'Q') {
            let arg = self.template_arg()?;
            args.push(arg);
            if tagged {
                self.context.push(&mut self.tree, arg);
            }
        }
        let mut list = self.list(Kind::TemplateArgList, args);
        if self.peek() == b'Q' {
            list = self.constraints(list)?;
        }
        if !self.check(b'E') {
            return None;
        }
        self.last_name = hold;
        Some(list)
    }
    pub fn template_arg(&mut self) -> R<Id> {
        if self.llvm && self.peek() == b'T' && matches!(self.peek_next(), b'y' | b'n' | b't' | b'p' | b'k') {
            return (self.hooks.argument_decl)(self);
        }
        match self.peek() {
            b'X' => {
                self.pos += 1;
                let e = self.expression()?;
                self.check(b'E').then_some(e)
            }
            b'L' => self.expr_primary(),
            b'I' if !self.llvm => self.template_args(),
            b'J' => self.template_args(),
            _ => self.ty(),
        }
    }
    fn substitution(&mut self, prefix: bool) -> R<Id> {
        if !self.check(b'S') {
            return None;
        }
        let c = self.bump();
        if c == b'_' || c.is_ascii_digit() || c.is_ascii_uppercase() {
            let (id, length) = bald_itanium_context::substitution_number(&self.tree.input[self.pos - 1..])?;
            self.pos += length - 1;
            return self.subs.get(id).copied();
        }
        let verbose = prefix && matches!(self.peek(), b'C' | b'D');
        let (simple, full, last) = standard_substitution(c)?;
        if !last.is_empty() {
            self.last_name = Some(self.static_name(Kind::SubStd, last));
        }
        let mut dc = self.static_name(Kind::SubStd, if verbose { full } else { simple });
        if self.peek() == b'B' {
            dc = self.abi_tags(dc)?;
            self.add_substitution(dc);
        }
        Some(dc)
    }
}
