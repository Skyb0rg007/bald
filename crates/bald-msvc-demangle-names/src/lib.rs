//! The symbol and name grammar of LLVM's Microsoft (MSVC) C++ demangler:
//! the parser entry point, special symbols (vftables, RTTI, guards, string
//! literals, thunks, dynamic initializers), declarators and qualified names.
//!
//! Ported from LLVM 23.1.1 (`llvmorg-23.1.1`):
//! `llvm/lib/Demangle/MicrosoftDemangle.cpp`. Part of the LLVM Project, under
//! the Apache License v2.0 with LLVM Exceptions; see
//! https://llvm.org/LICENSE.txt.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//!
//! The grammar is mutually recursive with the type grammar, which lives in
//! `bald-msvc-demangle`; this crate states the type rules it needs as the
//! required methods of [`Grammar`] and implements its own rules as provided
//! methods. Each follows its LLVM function's control flow, including where
//! LLVM carries on after setting `Error`.

use bald_msvc_demangle_nodes::{
    Data, List, NodeId, Signature, StorageClass, Text, ThisAdjust, func_class as fc,
};
use bald_msvc_demangle_state::{NBB_SIMPLE, NBB_TEMPLATE, Qmm, Special, State};

mod string_literal;

pub trait Grammar<'a> {
    fn st(&mut self) -> &mut State<'a>;

    /// `demangleType`.
    fn demangle_type(&mut self, qmm: Qmm) -> Option<NodeId>;

    /// `demangleFunctionEncoding`.
    fn function_encoding(&mut self) -> Option<NodeId>;

    /// `demangleTemplateParameterList`.
    fn template_parameter_list(&mut self) -> Option<List>;

    /// `Demangler::parse`.
    fn parse(&mut self) -> Option<NodeId> {
        if !self.st().enter() {
            return None;
        }
        let symbol = self.parse_symbol();
        self.st().leave();
        symbol
    }

    fn parse_symbol(&mut self) -> Option<NodeId> {
        let st = self.st();
        // Typeinfo names are the only demangled entities starting with '.'.
        if st.starts(b".") {
            return self.typeinfo_name();
        }
        if st.starts(b"??@") {
            return self.md5_name();
        }
        if !st.eat(b'?') {
            return st.fail();
        }
        if let Some(symbol) = self.special_intrinsic() {
            return Some(symbol);
        }
        self.declarator()
    }

    /// `demangleTypeinfoName`.
    fn typeinfo_name(&mut self) -> Option<NodeId> {
        self.st().eat(b'.');
        let ty = self.demangle_type(Qmm::Result);
        let st = self.st();
        if st.error || !st.is_empty() {
            return st.fail();
        }
        Some(st.type_symbol(ty, "`RTTI Type Descriptor Name'"))
    }

    /// `demangleMD5Name`: `??@`, 32 characters and `@` are kept as they are.
    fn md5_name(&mut self) -> Option<NodeId> {
        let st = self.st();
        let start = st.pos;
        let Some(end) = st.rest()[3..].iter().position(|&c| c == b'@') else {
            return st.fail();
        };
        st.pos += 3 + end + 1;
        // A complete object locator of an MD5-named object.
        st.eat_str(b"??_R4@");
        let text = Text::Input {
            start: start as u32,
            len: (st.pos - start) as u32,
        };
        let symbol = st.push(Data::Md5Symbol);
        let name = st.qualified_named(text);
        st.ast.node_mut(symbol).name = Some(name);
        Some(symbol)
    }

    /// `demangleSpecialIntrinsic`.
    fn special_intrinsic(&mut self) -> Option<NodeId> {
        let kind = self.st().special_intrinsic_kind();
        match kind {
            Special::None => return None,
            Special::StringLiteralSymbol => return string_literal::string_literal(self.st()),
            Special::Vftable
            | Special::Vbtable
            | Special::LocalVftable
            | Special::RttiCompleteObjLocator => return self.special_table_symbol(kind),
            Special::VcallThunk => return self.vcall_thunk(),
            Special::LocalStaticGuard => return self.local_static_guard(false),
            Special::LocalStaticThreadGuard => return self.local_static_guard(true),
            Special::RttiTypeDescriptor => {
                let ty = self.demangle_type(Qmm::Result);
                let st = self.st();
                if !st.error && st.eat_str(b"@8") && st.is_empty() {
                    return Some(st.type_symbol(ty, "`RTTI Type Descriptor'"));
                }
            }
            Special::RttiBaseClassArray => {
                return self.untyped_variable("`RTTI Base Class Array'");
            }
            Special::RttiClassHierarchyDescriptor => {
                return self.untyped_variable("`RTTI Class Hierarchy Descriptor'");
            }
            Special::RttiBaseClassDescriptor => return self.rtti_base_class_descriptor(),
            Special::DynamicInitializer => return self.init_fini_stub(false),
            Special::DynamicAtexitDestructor => return self.init_fini_stub(true),
            // No known tool produces these; LLVM does not demangle them.
            Special::Typeof | Special::UdtReturning => {}
        }
        self.st().fail()
    }

    /// `demangleSpecialTableSymbolNode`.
    fn special_table_symbol(&mut self, kind: Special) -> Option<NodeId> {
        let name = match kind {
            Special::Vftable => "`vftable'",
            Special::Vbtable => "`vbtable'",
            Special::LocalVftable => "`local vftable'",
            _ => "`RTTI Complete Object Locator'",
        };
        let identifier = self.st().push(Data::Named(Text::Static(name)));
        let qualified = self.name_scope_chain(identifier);
        let st = self.st();
        let symbol = st.push(Data::SpecialTableSymbol { targets: None });
        st.ast.node_mut(symbol).name = qualified;
        if !matches!(st.pop_front(), Some(b'6' | b'7')) {
            return st.fail();
        }
        st.ast.node_mut(symbol).quals = st.qualifiers().0;
        let start = st.list_start();
        let mut count = 0;
        while !self.st().eat(b'@') {
            let target = self.fully_qualified_type_name();
            let st = self.st();
            if st.error {
                return None;
            }
            st.list_push(start, count, target);
            count += 1;
        }
        let st = self.st();
        let targets = st.list_finish(start, count, false);
        if count > 0 {
            *st.data_mut(symbol) = Data::SpecialTableSymbol {
                targets: Some(targets),
            };
        }
        Some(symbol)
    }

    /// `demangleLocalStaticGuard`.
    fn local_static_guard(&mut self, thread: bool) -> Option<NodeId> {
        let guard = self.st().push(Data::LocalStaticGuard {
            thread,
            scope_index: 0,
        });
        let qualified = self.name_scope_chain(guard);
        let st = self.st();
        let variable = st.push(Data::LocalStaticGuardVariable);
        st.ast.node_mut(variable).name = qualified;
        if !st.eat_str(b"4IA") && !st.eat(b'5') {
            return st.fail();
        }
        if !st.is_empty() {
            let scope_index = st.unsigned() as u32;
            *st.data_mut(guard) = Data::LocalStaticGuard {
                thread,
                scope_index,
            };
        }
        Some(variable)
    }

    /// `demangleUntypedVariable`.
    fn untyped_variable(&mut self, name: &'static str) -> Option<NodeId> {
        let identifier = self.st().push(Data::Named(Text::Static(name)));
        let qualified = self.name_scope_chain(identifier);
        let st = self.st();
        let variable = st.push(Data::VariableSymbol {
            storage: StorageClass::None,
            ty: None,
        });
        st.ast.node_mut(variable).name = qualified;
        if st.eat(b'8') {
            return Some(variable);
        }
        st.fail()
    }

    /// `demangleRttiBaseClassDescriptorNode`.
    fn rtti_base_class_descriptor(&mut self) -> Option<NodeId> {
        let st = self.st();
        let data = Data::RttiBaseClassDescriptor {
            nv_offset: st.unsigned() as u32,
            vbptr_offset: st.signed() as i32,
            vbtable_offset: st.unsigned() as u32,
            flags: st.unsigned() as u32,
        };
        if st.error {
            return None;
        }
        let descriptor = st.push(data);
        let variable = st.push(Data::VariableSymbol {
            storage: StorageClass::None,
            ty: None,
        });
        let qualified = self.name_scope_chain(descriptor);
        let st = self.st();
        st.ast.node_mut(variable).name = qualified;
        st.eat(b'8');
        Some(variable)
    }

    /// `demangleInitFiniStub`.
    fn init_fini_stub(&mut self, destructor: bool) -> Option<NodeId> {
        let st = self.st();
        let structor = st.push(Data::DynamicStructor {
            variable: None,
            name: None,
            destructor,
        });
        let static_member = st.eat(b'?');
        let symbol = self.declarator();
        let st = self.st();
        if st.error {
            return None;
        }
        let Some(symbol) = symbol else {
            return st.fail();
        };
        if matches!(st.data(symbol), Data::VariableSymbol { .. }) {
            *st.data_mut(structor) = Data::DynamicStructor {
                variable: Some(symbol),
                name: None,
                destructor,
            };
            // Older clangs wrote no leading `?` and a single trailing `@`.
            for _ in 0..if static_member { 2 } else { 1 } {
                if !st.eat(b'@') {
                    return st.fail();
                }
            }
            let function = self.function_encoding();
            if let Some(function) = function {
                let st = self.st();
                let name = st.qualified(structor);
                st.ast.node_mut(function).name = Some(name);
            }
            function
        } else {
            if static_member {
                // A static data member was expected, not a function.
                return st.fail();
            }
            *st.data_mut(structor) = Data::DynamicStructor {
                variable: None,
                name: st.ast.node(symbol).name,
                destructor,
            };
            let name = st.qualified(structor);
            st.ast.node_mut(symbol).name = Some(name);
            Some(symbol)
        }
    }

    /// `demangleVcallThunkNode`.
    fn vcall_thunk(&mut self) -> Option<NodeId> {
        let st = self.st();
        let function = st.push(Data::FunctionSymbol { signature: None });
        let thunk = st.push(Data::VcallThunk(0));
        let mut signature = Signature {
            class: fc::NO_PARAMETER_LIST,
            thunk: Some(ThisAdjust::default()),
            ..Signature::default()
        };
        let qualified = self.name_scope_chain(thunk);
        let st = self.st();
        st.ast.node_mut(function).name = qualified;
        if !st.error {
            st.error = !st.eat_str(b"$B");
        }
        if !st.error {
            let offset = st.unsigned();
            *st.data_mut(thunk) = Data::VcallThunk(offset);
        }
        if !st.error {
            st.error = !st.eat(b'A');
        }
        if !st.error {
            signature.call_conv = st.calling_convention();
        }
        let signature = st.push(Data::Signature(signature));
        *st.data_mut(function) = Data::FunctionSymbol {
            signature: Some(signature),
        };
        if st.error { None } else { Some(function) }
    }

    /// `demangleDeclarator`.
    fn declarator(&mut self) -> Option<NodeId> {
        if !self.st().enter() {
            return None;
        }
        let symbol = self.declarator_inner();
        self.st().leave();
        symbol
    }

    fn declarator_inner(&mut self) -> Option<NodeId> {
        let qualified = self.fully_qualified_symbol_name();
        if self.st().error {
            return None;
        }
        let symbol = self.encoded_symbol(qualified);
        let st = self.st();
        if st.error {
            return None;
        }
        let Some(symbol) = symbol else {
            return st.fail();
        };
        st.ast.node_mut(symbol).name = qualified;
        let unqualified = qualified.and_then(|q| st.ast.unqualified(q));
        if let Some(Data::ConversionOperator { target: None }) = unqualified.map(|u| st.data(u)) {
            return st.fail();
        }
        Some(symbol)
    }

    /// `demangleEncodedSymbol`.
    fn encoded_symbol(&mut self, name: Option<NodeId>) -> Option<NodeId> {
        let st = self.st();
        match st.front() {
            None => return st.fail(),
            Some(b'0'..=b'4') => {
                let storage = st.storage_class();
                return self.variable_encoding(storage);
            }
            Some(_) => {}
        }
        let function = self.function_encoding();
        let st = self.st();
        let unqualified = name.and_then(|q| st.ast.unqualified(q));
        if let Some(unqualified) = unqualified
            && let Data::ConversionOperator { .. } = st.data(unqualified)
            && let Some(function) = function
            && let Data::FunctionSymbol {
                signature: Some(signature),
            } = st.data(function)
            && let Data::Signature(signature) = st.data(signature)
        {
            *st.data_mut(unqualified) = Data::ConversionOperator {
                target: signature.return_type,
            };
        }
        function
    }

    /// `demangleVariableEncoding`.
    fn variable_encoding(&mut self, storage: StorageClass) -> Option<NodeId> {
        let variable = self.st().push(Data::VariableSymbol { storage, ty: None });
        let ty = self.demangle_type(Qmm::Drop);
        let st = self.st();
        *st.data_mut(variable) = Data::VariableSymbol { storage, ty };
        if st.error {
            return None;
        }
        let Some(ty) = ty else {
            return st.fail();
        };
        if let Data::Pointer {
            class_parent,
            pointee,
            ..
        } = st.data(ty)
        {
            st.ast.node_mut(ty).quals |= st.pointer_ext_qualifiers();
            let (extra, _) = st.qualifiers();
            if class_parent.is_some() {
                self.fully_qualified_type_name();
            }
            if let Some(pointee) = pointee {
                self.st().ast.node_mut(pointee).quals |= extra;
            }
        } else {
            st.ast.node_mut(ty).quals = st.qualifiers().0;
        }
        Some(variable)
    }

    /// `demangleTemplateInstantiationName`; the input starts with `?$`.
    fn template_instantiation_name(&mut self, nbb: u8) -> Option<NodeId> {
        if !self.st().enter() {
            return None;
        }
        let identifier = self.template_instantiation_name_inner(nbb);
        self.st().leave();
        identifier
    }

    fn template_instantiation_name_inner(&mut self, nbb: u8) -> Option<NodeId> {
        let st = self.st();
        st.pos += 2;
        let outer = std::mem::take(&mut st.backrefs);
        let identifier = self.unqualified_symbol_name(NBB_SIMPLE);
        if !self.st().error
            && let Some(identifier) = identifier
        {
            let params = self.template_parameter_list();
            self.st().ast.node_mut(identifier).template_params = params;
        }
        let st = self.st();
        st.backrefs = outer;
        if st.error {
            return None;
        }
        let Some(identifier) = identifier else {
            return st.fail();
        };
        if nbb & NBB_TEMPLATE != 0 {
            // Only leaf names can be structors or conversion operators.
            if matches!(
                st.data(identifier),
                Data::ConversionOperator { .. } | Data::Structor { .. }
            ) {
                return st.fail();
            }
            st.memorize_identifier(identifier);
        }
        Some(identifier)
    }

    /// `demangleLocallyScopedNamePiece`.
    fn locally_scoped_name_piece(&mut self) -> Option<NodeId> {
        let st = self.st();
        let identifier = st.push(Data::Named(Text::Static("")));
        st.eat(b'?');
        let (number, _) = st.number();
        st.eat(b'?');
        let scope = self.parse();
        let st = self.st();
        if st.error {
            return None;
        }
        let Some(scope) = scope else {
            return st.fail();
        };
        let name = st.render_local_scope(scope, number)?;
        *st.data_mut(identifier) = Data::Named(name);
        Some(identifier)
    }

    /// `demangleFullyQualifiedTypeName`: `A@B@C@@` is `C::B::A`.
    fn fully_qualified_type_name(&mut self) -> Option<NodeId> {
        let identifier = self.unqualified_type_name(true);
        let st = self.st();
        if st.error {
            return None;
        }
        let Some(identifier) = identifier else {
            return st.fail();
        };
        let qualified = self.name_scope_chain(identifier);
        if self.st().error {
            return None;
        }
        qualified
    }

    /// `demangleFullyQualifiedSymbolName`.
    fn fully_qualified_symbol_name(&mut self) -> Option<NodeId> {
        let identifier = self.unqualified_symbol_name(NBB_SIMPLE);
        let st = self.st();
        if st.error {
            return None;
        }
        let Some(identifier) = identifier else {
            return st.fail();
        };
        let qualified = self.name_scope_chain(identifier);
        let st = self.st();
        if st.error {
            return None;
        }
        let qualified = qualified?;
        if let Data::Structor { destructor, .. } = st.data(identifier) {
            let Data::QualifiedName(components) = st.data(qualified) else {
                return st.fail();
            };
            let components = st.ast.list(components);
            if components.len() < 2 {
                return st.fail();
            }
            let class = components[components.len() - 2];
            *st.data_mut(identifier) = Data::Structor { class, destructor };
        }
        Some(qualified)
    }

    /// `demangleUnqualifiedTypeName`.
    fn unqualified_type_name(&mut self, memorize: bool) -> Option<NodeId> {
        let st = self.st();
        if st.starts_with_digit() {
            return st.back_ref_name();
        }
        if st.starts(b"?$") {
            return self.template_instantiation_name(NBB_TEMPLATE);
        }
        st.simple_name(memorize)
    }

    /// `demangleUnqualifiedSymbolName`.
    fn unqualified_symbol_name(&mut self, nbb: u8) -> Option<NodeId> {
        let st = self.st();
        if st.starts_with_digit() {
            return st.back_ref_name();
        }
        if st.starts(b"?$") {
            return self.template_instantiation_name(nbb);
        }
        if st.starts(b"?") {
            return st.function_identifier_code();
        }
        st.simple_name(nbb & NBB_SIMPLE != 0)
    }

    /// `demangleNameScopePiece`.
    fn name_scope_piece(&mut self) -> Option<NodeId> {
        let st = self.st();
        if st.starts_with_digit() {
            return st.back_ref_name();
        }
        if st.starts(b"?$") {
            return self.template_instantiation_name(NBB_TEMPLATE);
        }
        if st.starts(b"?A") {
            return st.anonymous_namespace_name();
        }
        if st.starts_with_local_scope_pattern() {
            return self.locally_scoped_name_piece();
        }
        st.simple_name(true)
    }

    /// `demangleNameScopeChain`: the scopes after `unqualified`, to `@`.
    fn name_scope_chain(&mut self, unqualified: NodeId) -> Option<NodeId> {
        let st = self.st();
        let start = st.list_start();
        st.list_push(start, 0, Some(unqualified));
        let mut count = 1;
        while !self.st().eat(b'@') {
            if self.st().is_empty() {
                return self.st().fail();
            }
            let piece = self.name_scope_piece();
            let st = self.st();
            if st.error {
                return None;
            }
            st.list_push(start, count, piece);
            count += 1;
        }
        let st = self.st();
        let components = st.list_finish(start, count, true);
        Some(st.push(Data::QualifiedName(components)))
    }

    /// `demangleCustomType`; the input starts with `?`.
    fn custom_type(&mut self) -> Option<NodeId> {
        let st = self.st();
        st.pos += 1;
        let custom = st.push(Data::Custom(None));
        let identifier = self.unqualified_type_name(true);
        let st = self.st();
        *st.data_mut(custom) = Data::Custom(identifier);
        if !st.eat(b'@') {
            st.error = true;
        }
        if st.error { None } else { Some(custom) }
    }

    /// `demangleClassType`; `isTagType` holds.
    fn class_type(&mut self) -> Option<NodeId> {
        use bald_msvc_demangle_nodes::TagKind;
        let st = self.st();
        let kind = match st.pop_front() {
            Some(b'T') => TagKind::Union,
            Some(b'U') => TagKind::Struct,
            Some(b'V') => TagKind::Class,
            _ => {
                if !st.eat(b'4') {
                    return st.fail();
                }
                TagKind::Enum
            }
        };
        let tag = st.push(Data::Tag { kind, name: None });
        let name = self.fully_qualified_type_name();
        *self.st().data_mut(tag) = Data::Tag { kind, name };
        Some(tag)
    }
}
