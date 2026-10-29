//! Print an Itanium name's component tree as GNU libiberty does: where
//! qualifiers, return types and pointers go, how template parameters and
//! packs resolve, and the special names' prefixes. Expressions print in
//! `bald-itanium-demangle`, reached through [`Printer::new`]'s hook.

use bald_itanium_demangle_ast::{Id, Kind, LiteralStyle, Tree, builtin_info, operator_info};

/// A modifier waiting to be printed: libiberty's `d_print_mod`.
#[derive(Clone, Copy)]
struct Mod {
    node: Id,
    printed: bool,
    templates: Option<usize>,
    next: Option<usize>,
}

/// A template whose arguments are in scope: libiberty's `d_print_template`.
/// A lambda's is its template head, if it has one.
#[derive(Clone, Copy)]
struct Scope {
    decl: Option<Id>,
    next: Option<usize>,
}

const MAX_RECURSION: usize = 1024;

/// Substitutions can make a short name print exponentially long; a name
/// past this is refused (real ones stay far below: LLVM's longest is 11 KB).
const MAX_OUTPUT: usize = 1 << 20;

pub struct Printer<'t, 'a> {
    /// Mutable as libiberty's is: a function template's requires-clause
    /// moves after its parameters when first printed.
    pub tree: &'t mut Tree<'a>,
    pub out: Vec<u8>,
    llvm: bool,
    pub expression_context: bald_itanium_demangle_ast::ExpressionContext,
    last_char: u8,
    pub failed: bool,
    expression: fn(&mut Printer<'t, 'a>, Id),
    modifiers: Option<usize>,
    mods: Vec<Mod>,
    templates: Option<usize>,
    scopes: Vec<Scope>,
    current_template: Option<Id>,
    pack_index: i64,
    lambda_arg: u32,
    stack: Vec<Id>,
    printing: Vec<u8>,
    saved: std::collections::HashMap<Id, Option<usize>>,
}

impl<'t, 'a> Printer<'t, 'a> {
    /// A printer for `tree`, printing expression components with
    /// `expression`.
    pub fn new(tree: &'t mut Tree<'a>, expression: fn(&mut Printer<'t, 'a>, Id)) -> Self {
        let nodes = tree.nodes.len();
        Printer {
            tree,
            out: Vec::new(),
            llvm: false,
            expression_context: bald_itanium_demangle_ast::ExpressionContext::default(),
            last_char: 0,
            failed: false,
            expression,
            modifiers: None,
            mods: Vec::new(),
            templates: None,
            scopes: Vec::new(),
            current_template: None,
            pack_index: 0,
            lambda_arg: 0,
            stack: Vec::new(),
            printing: vec![0; nodes],
            saved: std::collections::HashMap::new(),
        }
    }

    /// Use LLVM's spellings for diagnostics and WebAssembly name sections.
    pub fn is_llvm(&self) -> bool {
        self.llvm
    }
    pub fn llvm(mut self) -> Self {
        self.llvm = true;
        self
    }

    /// The printed text, or `None` if printing failed.
    pub fn finish(self) -> Option<String> {
        (!self.failed).then(|| String::from_utf8_lossy(&self.out).into_owned())
    }

    pub fn s(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    pub fn bytes(&mut self, text: &[u8]) {
        if let Some(&last) = text.last() {
            self.last_char = last;
        }
        self.out.extend_from_slice(text);
    }

    pub fn c(&mut self, c: u8) {
        self.last_char = c;
        self.out.push(c);
    }

    /// The last character appended. Like libiberty's, it survives dropping
    /// an empty pack's ", ", which is why `X<A, B<C>>` prints `>>` there.
    pub fn last(&self) -> u8 {
        self.last_char
    }

    pub fn num(&mut self, n: i64) {
        self.s(&n.to_string());
    }

    pub fn kind(&self, id: Id) -> Kind {
        self.tree.kind(id)
    }

    pub fn left(&self, id: Id) -> Option<Id> {
        self.tree.left(id)
    }

    pub fn right(&self, id: Id) -> Option<Id> {
        self.tree.right(id)
    }
    fn push_mod(&mut self, node: Id) -> usize {
        self.mods.push(Mod {
            node,
            printed: false,
            templates: self.templates,
            next: self.modifiers,
        });
        self.modifiers = Some(self.mods.len() - 1);
        self.mods.len() - 1
    }
    fn push_scope(&mut self, decl: Option<Id>) {
        self.scopes.push(Scope {
            decl,
            next: self.templates,
        });
        self.templates = Some(self.scopes.len() - 1);
    }
    pub fn comp(&mut self, id: Option<Id>) {
        let Some(id) = id else {
            self.failed = true;
            return;
        };
        if self.failed {
            return;
        }
        if self.printing[id as usize] > 1
            || self.stack.len() > MAX_RECURSION
            || self.out.len() > MAX_OUTPUT
        {
            self.failed = true;
            return;
        }
        self.printing[id as usize] += 1;
        self.stack.push(id);
        self.inner(id);
        self.stack.pop();
        self.printing[id as usize] -= 1;
    }
    fn special(&mut self, prefix: &str, id: Id) {
        self.s(prefix);
        self.comp(self.left(id));
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn inner(&mut self, id: Id) {
        let node = *self.tree.node(id);
        match node.kind {
            Kind::Name | Kind::SubStd => {
                let text = self.tree.text(id).to_vec();
                if self.llvm && node.kind == Kind::SubStd {
                    self.s(&String::from_utf8_lossy(&text).replace(" >", ">"));
                } else {
                    self.bytes(&text);
                }
            }
            Kind::TaggedName => {
                self.comp(node.left);
                self.s("[abi:");
                self.comp(node.right);
                self.c(b']');
            }
            Kind::StructuredBinding => {
                self.c(b'[');
                let mut list = node.left;
                while let Some(item) = list {
                    self.comp(self.left(item));
                    list = self.right(item);
                    if list.is_some() {
                        self.s(", ");
                    }
                }
                self.c(b']');
            }
            Kind::QualName | Kind::LocalName => {
                self.comp(node.left);
                self.s("::");
                let Some(mut local) = node.right else {
                    self.failed = true;
                    return;
                };
                if self.kind(local) == Kind::DefaultArg {
                    self.default_arg(local);
                    local = match self.left(local) {
                        Some(l) => l,
                        None => return self.fail(),
                    };
                }
                self.comp(Some(local));
            }
            Kind::TypedName => self.typed_name(id),
            Kind::Template => {
                let hold_current = self.current_template;
                self.current_template = Some(id);
                let hold = self.modifiers.take();
                self.comp(node.left);
                self.template_args(node.right);
                self.modifiers = hold;
                self.current_template = hold_current;
            }
            Kind::ParameterPack => self.comp(index_arg(self.tree, node.left, self.pack_index)),
            Kind::TemplateParam => {
                if i64::from(self.lambda_arg) > node.num + 1 {
                    return self.lambda_parm(node.num);
                }
                if self.lambda_arg > 0 {
                    self.s("auto:");
                    self.num(node.num + 1);
                    return;
                }
                let Some(arg) = self.lookup(id) else {
                    return self.fail();
                };
                let Some(scope) = self.templates else {
                    return self.fail();
                };
                let hold = self.templates;
                self.templates = self.scopes[scope].next;
                self.comp(Some(arg));
                self.templates = hold;
            }
            Kind::TparmObj => self.special("template parameter object for ", id),
            Kind::Ctor => self.comp(node.left),
            Kind::Dtor => {
                self.c(b'~');
                self.comp(node.left);
            }
            Kind::Vtable => self.special("vtable for ", id),
            Kind::Vtt => self.special("VTT for ", id),
            Kind::ConstructionVtable => {
                self.s("construction vtable for ");
                self.comp(node.left);
                self.s("-in-");
                self.comp(node.right);
            }
            Kind::Typeinfo => self.special("typeinfo for ", id),
            Kind::TypeinfoName => self.special("typeinfo name for ", id),
            Kind::TypeinfoFn => self.special("typeinfo fn for ", id),
            Kind::Thunk => self.special("non-virtual thunk to ", id),
            Kind::VirtualThunk => self.special("virtual thunk to ", id),
            Kind::CovariantThunk => self.special("covariant return thunk to ", id),
            Kind::JavaClass => self.special("java Class for ", id),
            Kind::Guard => self.special("guard variable for ", id),
            Kind::TlsInit => self.special(
                if self.llvm {
                    "thread-local initialization routine for "
                } else {
                    "TLS init function for "
                },
                id,
            ),
            Kind::TlsWrapper => self.special(
                if self.llvm {
                    "thread-local wrapper routine for "
                } else {
                    "TLS wrapper function for "
                },
                id,
            ),
            Kind::Reftemp if self.llvm => self.special("reference temporary for ", id),
            Kind::Reftemp => {
                self.s("reference temporary #");
                self.comp(node.right);
                self.s(" for ");
                self.comp(node.left);
            }
            Kind::HiddenAlias => self.special("hidden alias for ", id),
            Kind::TransactionClone if self.llvm => self.fail(),
            Kind::NonTransactionClone if self.llvm => self.fail(),
            Kind::TransactionClone => self.special("transaction clone for ", id),
            Kind::NonTransactionClone => self.special("non-transaction clone for ", id),
            Kind::GlobalConstructors => self.special("global constructors keyed to ", id),
            Kind::GlobalDestructors => self.special("global destructors keyed to ", id),
            Kind::Restrict | Kind::Volatile | Kind::Const => {
                // A qualifier already pending (an array's, or one a template
                // argument repeats: `const T` with `T = int const`) prints
                // once.
                let mut m = self.modifiers;
                while let Some(index) = m {
                    let entry = self.mods[index];
                    if !entry.printed {
                        if !self.kind(entry.node).is_cv() {
                            break;
                        }
                        if self.kind(entry.node) == node.kind {
                            self.comp(node.left);
                            return;
                        }
                    }
                    m = entry.next;
                }
                self.modifier(id, None);
            }
            Kind::Reference | Kind::RvalueReference => self.reference(id),
            Kind::VendorTypeQual
            | Kind::Pointer
            | Kind::Complex
            | Kind::Imaginary
            | Kind::RestrictThis
            | Kind::VolatileThis
            | Kind::ConstThis
            | Kind::ReferenceThis
            | Kind::RvalueReferenceThis
            | Kind::XobjMemberFunction
            | Kind::TransactionSafe
            | Kind::Noexcept
            | Kind::ThrowSpec => self.modifier(id, None),
            Kind::Builtin => {
                let text = builtin_info(node.num as usize).0;
                self.s(if self.llvm && text == "decltype(nullptr)" {
                    "std::nullptr_t"
                } else {
                    text
                });
            }
            Kind::ExtendedBuiltin => {
                if self.llvm && !self.tree.text(id).is_empty() {
                    return self.fail();
                }
                self.s("_Float");
                self.num(node.num);
                let suffix = self.tree.text(id).to_vec();
                self.bytes(&suffix);
            }
            Kind::VendorType => self.comp(node.left),
            Kind::FunctionType => {
                if let Some(ret) = node.left {
                    let m = self.push_mod(id);
                    self.comp(Some(ret));
                    self.modifiers = self.mods[m].next;
                    if self.mods[m].printed {
                        return;
                    }
                    self.c(b' ');
                }
                let mods = self.modifiers;
                self.function_type(id, mods);
            }
            Kind::ArrayType => self.array(id),
            Kind::PtrmemType | Kind::VectorType => {
                let m = self.push_mod(id);
                self.comp(node.right);
                if !self.mods[m].printed {
                    self.print_mod(id);
                }
                self.modifiers = self.mods[m].next;
            }
            Kind::ArgList | Kind::TemplateArgList => {
                if node.left.is_some() {
                    self.comp(node.left);
                }
                if node.right.is_some() {
                    self.s(", ");
                    let len = self.out.len();
                    self.comp(node.right);
                    // An empty pack prints nothing; drop its separator.
                    if self.out.len() == len {
                        self.out.truncate(len - 2);
                    }
                }
            }
            Kind::InitializerList => {
                if node.left.is_some() {
                    self.comp(node.left);
                }
                self.c(b'{');
                self.comp(node.right);
                self.c(b'}');
            }
            Kind::Operator => {
                let (_, name, _) = operator_info(node.num);
                self.s("operator");
                if name.as_bytes()[0].is_ascii_lowercase() {
                    self.c(b' ');
                }
                self.s(name.strip_suffix(' ').unwrap_or(name));
            }
            Kind::ExtendedOperator => {
                self.s("operator ");
                self.comp(node.left);
            }
            Kind::Conversion => {
                self.s("operator ");
                self.conversion(id);
            }
            Kind::Number => self.num(node.num),
            Kind::Decltype => {
                let mods = self.modifiers;
                if self.llvm {
                    self.modifiers = None;
                }
                self.s(if self.llvm { "decltype(" } else { "decltype (" });
                self.expression_context.parentheses += 1;
                self.comp(node.left);
                self.expression_context.parentheses -= 1;
                self.c(b')');
                self.modifiers = mods;
            }
            Kind::Lambda => self.lambda(id),
            Kind::UnnamedType => {
                if self.llvm {
                    self.s("'unnamed");
                    if node.num > 0 {
                        self.num(node.num - 1);
                    }
                    self.c(b'\'');
                } else {
                    self.s("{unnamed type#");
                    self.num(node.num + 1);
                    self.c(b'}');
                }
            }
            Kind::Friend => {
                self.comp(node.left);
                self.s("[friend]");
            }
            Kind::Clone => {
                self.comp(node.left);
                self.s(if self.llvm { " (" } else { " [clone " });
                self.comp(node.right);
                self.c(if self.llvm { b')' } else { b']' });
            }
            _ => (self.expression)(self, id),
        }
    }
    /// A closure type: its template head, if any, names its parameters
    /// `$T0`, `$N1`..., and its own synthesized ones print as `auto:N`.
    #[expect(clippy::wildcard_enum_match_arm)]
    fn lambda(&mut self, id: Id) {
        if self.llvm {
            self.s("'lambda");
            let num = self.tree.node(id).num;
            if num > 0 {
                self.num(num - 1);
            }
            self.c(b'\'');
        } else {
            self.s("{lambda");
        }
        let mut params = self.left(id);
        let saved = std::mem::replace(&mut self.lambda_arg, 0);
        let hold = self.templates;
        let head = params.filter(|&h| self.kind(h) == Kind::TemplateHead);
        self.push_scope(head);
        if let Some(head) = head {
            self.c(b'<');
            let mut parm = self.left(head);
            while let Some(id) = parm {
                if self.lambda_arg > 0 {
                    self.s(", ");
                }
                self.lambda_arg += 1;
                self.comp(Some(id));
                if !self.llvm {
                    self.c(b' ');
                }
                // Like libiberty, go on from a pack's own parameter, so
                // that any after the pack are not printed.
                let named = match self.kind(id) {
                    Kind::TemplatePackParm => self.left(id),
                    _ => Some(id),
                };
                if !self.llvm {
                    self.lambda_parm_name(named, self.lambda_arg - 1);
                }
                parm = named.and_then(|named| self.right(named));
            }
            self.c(b'>');
            params = self.right(head);
        }
        self.lambda_arg += 1;
        let requires = self.right(id);
        if let Some(before) = requires.and_then(|r| self.left(r)) {
            self.s(" requires ");
            self.comp(Some(before));
            self.c(b' ');
        }
        self.c(b'(');
        self.comp(params);
        self.lambda_arg = saved;
        self.templates = hold;
        if self.llvm {
            self.c(b')');
            if let Some(after) = requires.and_then(|r| self.right(r)) {
                self.s(" requires ");
                self.comp(Some(after));
            }
        } else {
            self.s(")#");
            self.num(self.tree.node(id).num + 1);
            self.c(b'}');
        }
    }
    /// Template parameter `index` of the lambda being printed.
    fn lambda_parm(&mut self, index: i64) {
        let decl = self.templates.and_then(|scope| self.scopes[scope].decl);
        let mut parm = decl.and_then(|decl| self.left(decl));
        for _ in 0..index {
            parm = parm.and_then(|p| self.right(p));
        }
        if let Some(pack) = parm.filter(|&p| self.kind(p) == Kind::TemplatePackParm) {
            parm = self.left(pack);
        }
        self.lambda_parm_name(parm, index as u32);
    }
    fn lambda_parm_name(&mut self, parm: Option<Id>, index: u32) {
        let prefix = match parm.map(|p| self.kind(p)) {
            Some(Kind::TemplateTypeParm) => "$T",
            Some(Kind::TemplateNonTypeParm) => "$N",
            Some(Kind::TemplateTemplateParm) => "$TT",
            _ => return self.fail(),
        };
        self.s(prefix);
        let index = if self.llvm {
            parm.map_or(index, |id| self.tree.node(id).num as u32)
        } else {
            index
        };
        if !self.llvm || index > 0 {
            self.num(i64::from(index) - i64::from(self.llvm));
        }
    }
    pub fn fail(&mut self) {
        self.failed = true;
    }
    fn default_arg(&mut self, id: Id) {
        self.s("{default arg#");
        self.num(self.tree.node(id).num + 1);
        self.s("}::");
    }
    fn template_args(&mut self, args: Option<Id>) {
        if !self.llvm && self.last() == b'<' {
            self.c(b' ');
        }
        self.c(b'<');
        let context = self.expression_context;
        self.expression_context.template = true;
        self.expression_context.parentheses = 0;
        self.comp(args);
        self.expression_context = context;
        // Avoid `>>`, which C++ once read as a shift.
        if !self.llvm && self.last() == b'>' {
            self.c(b' ');
        }
        self.c(b'>');
    }
    fn typed_name(&mut self, id: Id) {
        let hold = self.modifiers.take();
        let mut pushed = Vec::new();
        let mut typed = self.left(id);
        while let Some(t) = typed {
            pushed.push(self.push_mod(t));
            if !self.kind(t).is_function_qualifier() {
                break;
            }
            typed = self.left(t);
        }
        let Some(mut typed) = typed else {
            return self.fail();
        };
        // Qualifiers on a local class's member apply to the function too.
        if self.kind(typed) == Kind::LocalName {
            let Some(mut local) = self.right(typed) else {
                return self.fail();
            };
            if self.kind(local) == Kind::DefaultArg {
                local = match self.left(local) {
                    Some(l) => l,
                    None => return self.fail(),
                };
            }
            let mut current = Some(local);
            while let Some(q) = current.filter(|&q| self.kind(q).is_function_qualifier()) {
                let top = *pushed.last().expect("pushed the name");
                let copy = Mod {
                    next: Some(top),
                    ..self.mods[top]
                };
                self.mods.push(copy);
                let new = self.mods.len() - 1;
                self.modifiers = Some(new);
                self.mods[top].node = q;
                self.mods[top].printed = false;
                self.mods[top].templates = self.templates;
                pushed.push(new);
                current = self.left(q);
            }
            if current.is_none() {
                return self.fail();
            }
            typed = current.expect("checked");
        }
        let template = self.kind(typed) == Kind::Template;
        let hold_templates = self.templates;
        if template {
            self.push_scope(Some(typed));
            // The template's requires-clause wraps its arguments, where
            // parameters cannot be looked up: libiberty moves it onto the
            // function type, to print after the parameters.
            if let Some(args) = self.right(typed)
                && self.kind(args) == Kind::Constraints
            {
                let function = self.right(id);
                self.tree.node_mut(typed).right = self.left(args);
                self.tree.node_mut(args).left = function;
                self.tree.node_mut(id).right = Some(args);
            }
        }
        self.comp(self.right(id));
        if template {
            self.templates = hold_templates;
        }
        for &m in pushed.iter().rev() {
            if !self.mods[m].printed {
                self.c(b' ');
                let node = self.mods[m].node;
                self.print_mod(node);
            }
        }
        self.modifiers = hold;
    }
    fn reference(&mut self, id: Id) {
        let mut dc = id;
        let mut inner = None;
        let mut restore = None;
        let Some(mut sub) = self.left(dc) else {
            return self.fail();
        };
        if self.lambda_arg == 0 && self.kind(sub) == Kind::TemplateParam {
            match self.saved.get(&sub) {
                None => {
                    self.saved.insert(sub, self.templates);
                }
                Some(&scope) => {
                    // Reentered as a substitution outside its own subtree:
                    // resolve with the templates of its first traversal.
                    let top = self.stack.len() - 1;
                    let found = (self.stack.iter().enumerate())
                        .any(|(i, &d)| d == sub || (d == dc && i != top));
                    if !found {
                        restore = Some(self.templates);
                        self.templates = scope;
                    }
                }
            }
            let Some(arg) = self.lookup(sub) else {
                if let Some(t) = restore {
                    self.templates = t;
                }
                return self.fail();
            };
            sub = arg;
        }
        if self.kind(sub) == Kind::ParameterPack {
            let Some(arg) = index_arg(self.tree, self.left(sub), self.pack_index) else {
                return self.fail();
            };
            sub = arg;
        }
        // Reference collapsing: & + && = &.
        let sub_kind = self.kind(sub);
        if sub_kind == Kind::Reference || sub_kind == self.kind(dc) {
            dc = sub;
        } else if sub_kind == Kind::RvalueReference {
            inner = self.left(sub);
        }
        self.modifier(dc, inner);
        if let Some(t) = restore {
            self.templates = t;
        }
    }
    fn modifier(&mut self, id: Id, inner: Option<Id>) {
        let m = self.push_mod(id);
        let inner = inner.or(self.left(id));
        self.comp(inner);
        if !self.mods[m].printed {
            self.print_mod(id);
        }
        self.modifiers = self.mods[m].next;
    }
    /// The template argument a template parameter names, indexing into a
    /// pack by the expansion being printed.
    pub fn lookup(&mut self, param: Id) -> Option<Id> {
        let arg = self.lookup_raw(param)?;
        if self.kind(arg) == Kind::TemplateArgList {
            return index_arg(self.tree, Some(arg), self.pack_index);
        }
        Some(arg)
    }
    /// The argument a template parameter names, a whole pack for a pack.
    /// Naming one outside any template fails the name, as in libiberty.
    pub fn lookup_raw(&mut self, param: Id) -> Option<Id> {
        let Some(decl) = self.templates.and_then(|scope| self.scopes[scope].decl) else {
            self.failed = true;
            return None;
        };
        index_arg(self.tree, self.right(decl), self.tree.node(param).num)
    }
    fn array(&mut self, id: Id) {
        let hold = self.modifiers;
        let first = self.push_mod(id);
        let mut copies = Vec::new();
        let mut p = hold;
        while let Some(index) = p {
            let entry = self.mods[index];
            if !self.kind(entry.node).is_cv() {
                break;
            }
            if !entry.printed {
                let copy = Mod {
                    next: self.modifiers,
                    ..entry
                };
                self.mods.push(copy);
                self.modifiers = Some(self.mods.len() - 1);
                self.mods[index].printed = true;
                copies.push(self.mods.len() - 1);
            }
            p = entry.next;
        }
        self.comp(self.right(id));
        self.modifiers = hold;
        if self.mods[first].printed {
            return;
        }
        for &copy in copies.iter().rev() {
            let node = self.mods[copy].node;
            self.print_mod(node);
        }
        let mods = self.modifiers;
        self.array_type(id, mods);
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn mod_list(&mut self, mods: Option<usize>, suffix: bool) {
        let Some(index) = mods else { return };
        if self.failed {
            return;
        }
        let entry = self.mods[index];
        if entry.printed || (!suffix && self.kind(entry.node).is_function_qualifier()) {
            return self.mod_list(entry.next, suffix);
        }
        self.mods[index].printed = true;
        let hold = self.templates;
        self.templates = entry.templates;
        match self.kind(entry.node) {
            Kind::FunctionType => {
                self.function_type(entry.node, entry.next);
                self.templates = hold;
                return;
            }
            Kind::ArrayType => {
                self.array_type(entry.node, entry.next);
                self.templates = hold;
                return;
            }
            Kind::LocalName => {
                let hold_mods = self.modifiers.take();
                self.comp(self.left(entry.node));
                self.modifiers = hold_mods;
                self.s("::");
                let Some(mut dc) = self.right(entry.node) else {
                    return self.fail();
                };
                if self.kind(dc) == Kind::DefaultArg {
                    self.default_arg(dc);
                    dc = match self.left(dc) {
                        Some(l) => l,
                        None => return self.fail(),
                    };
                }
                while self.kind(dc).is_function_qualifier() {
                    dc = match self.left(dc) {
                        Some(l) => l,
                        None => return self.fail(),
                    };
                }
                self.comp(Some(dc));
                self.templates = hold;
                return;
            }
            _ => {}
        }
        self.print_mod(entry.node);
        self.templates = hold;
        self.mod_list(entry.next, suffix);
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn print_mod(&mut self, id: Id) {
        match self.kind(id) {
            Kind::Restrict | Kind::RestrictThis => self.s(" restrict"),
            Kind::Volatile | Kind::VolatileThis => self.s(" volatile"),
            Kind::Const | Kind::ConstThis => self.s(" const"),
            Kind::TransactionSafe => self.s(" transaction_safe"),
            Kind::Noexcept | Kind::ThrowSpec => {
                self.s(if self.kind(id) == Kind::Noexcept {
                    " noexcept"
                } else {
                    " throw"
                });
                if let Some(right) = self.right(id) {
                    self.c(b'(');
                    self.comp(Some(right));
                    self.c(b')');
                }
            }
            Kind::VendorTypeQual => {
                self.c(b' ');
                self.comp(self.right(id));
            }
            Kind::Pointer => self.c(b'*'),
            Kind::ReferenceThis => self.s(" &"),
            Kind::Reference => self.c(b'&'),
            Kind::RvalueReferenceThis => self.s(" &&"),
            Kind::RvalueReference => self.s("&&"),
            Kind::XobjMemberFunction => {}
            Kind::Complex => self.s(if self.llvm { " complex" } else { " _Complex" }),
            Kind::Imaginary => self.s(if self.llvm {
                " imaginary"
            } else {
                " _Imaginary"
            }),
            Kind::PtrmemType => {
                if self.last() != b'(' {
                    self.c(b' ');
                }
                self.comp(self.left(id));
                self.s("::*");
            }
            Kind::TypedName => self.comp(self.left(id)),
            Kind::VectorType => {
                self.s(if self.llvm { " vector[" } else { " __vector(" });
                self.comp(self.left(id));
                self.c(if self.llvm { b']' } else { b')' });
            }
            _ => self.comp(Some(id)),
        }
    }
    #[expect(clippy::wildcard_enum_match_arm)]
    fn function_type(&mut self, id: Id, mods: Option<usize>) {
        let (mut need_paren, mut need_space, mut xobj) = (false, false, false);
        let mut p = mods;
        while let Some(index) = p {
            let entry = self.mods[index];
            if entry.printed {
                break;
            }
            match self.kind(entry.node) {
                Kind::Pointer | Kind::Reference | Kind::RvalueReference => need_paren = true,
                Kind::Restrict
                | Kind::Volatile
                | Kind::Const
                | Kind::VendorTypeQual
                | Kind::Complex
                | Kind::Imaginary
                | Kind::PtrmemType => {
                    need_space = true;
                    need_paren = true;
                }
                Kind::XobjMemberFunction => xobj = true,
                _ => {}
            }
            if need_paren {
                break;
            }
            p = entry.next;
        }
        if need_paren {
            if !need_space && self.last() != b'(' && (self.llvm || self.last() != b'*') {
                need_space = true;
            }
            if need_space && self.last() != b' ' {
                self.c(b' ');
            }
            self.c(b'(');
        }
        let hold = self.modifiers.take();
        self.mod_list(mods, false);
        if need_paren {
            self.c(b')');
        }
        if self.llvm && self.last() == b'*' && self.left(id).is_some() {
            self.c(b' ');
        }
        self.c(b'(');
        if xobj {
            self.s("this ");
        }
        if let Some(params) = self.right(id) {
            self.comp(Some(params));
        }
        self.c(b')');
        self.mod_list(mods, true);
        self.modifiers = hold;
    }
    fn array_type(&mut self, id: Id, mods: Option<usize>) {
        let mut need_space = true;
        if mods.is_some() {
            let mut need_paren = false;
            let mut p = mods;
            while let Some(index) = p {
                let entry = self.mods[index];
                if !entry.printed {
                    if self.kind(entry.node) == Kind::ArrayType {
                        need_space = false;
                    } else {
                        need_paren = true;
                        need_space = true;
                    }
                    break;
                }
                p = entry.next;
            }
            if need_paren {
                self.s(" (");
            }
            self.mod_list(mods, false);
            if need_paren {
                self.c(b')');
            }
        }
        if need_space {
            self.c(b' ');
        }
        self.c(b'[');
        if let Some(dim) = self.left(id) {
            self.comp(Some(dim));
        }
        self.c(b']');
    }
    /// A conversion operator's type, with the enclosing template's
    /// arguments in scope.
    fn conversion(&mut self, id: Id) {
        let hold = self.templates;
        if let Some(current) = self.current_template {
            self.push_scope(Some(current));
        }
        self.comp(self.left(id));
        self.templates = hold;
    }
    /// Within a lambda's parameters, where template parameters print as
    /// `auto:N` rather than their arguments.
    pub fn in_lambda(&self) -> bool {
        self.lambda_arg > 0
    }
    /// Index packs by `index` while printing an expansion (-1 for whole
    /// packs), returning the previous index.
    pub fn with_pack_index(&mut self, index: i64) -> i64 {
        std::mem::replace(&mut self.pack_index, index)
    }
    pub fn literal_style(&self, ty: Id) -> Option<LiteralStyle> {
        let node = self.tree.node(ty);
        (node.kind == Kind::Builtin).then(|| builtin_info(node.num as usize).1)
    }
}
/// The `index`-th entry of a template argument list; a negative index
/// names the whole list.
pub fn index_arg(tree: &Tree<'_>, mut list: Option<Id>, index: i64) -> Option<Id> {
    if index < 0 {
        return list;
    }
    for _ in 0..index {
        list = tree.right(list?);
    }
    let list = list?;
    (tree.kind(list) == Kind::TemplateArgList).then_some(())?;
    tree.left(list)
}
