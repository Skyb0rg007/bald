//! A port of LLVM's Microsoft (MSVC) C++ demangler, so link maps print MSVC
//! names exactly as lld-link does: `?f@ns@@YAHHPEAD@Z` is
//! `int __cdecl ns::f(int, char *)`.
//!
//! Ported from LLVM 23.1.1 (`llvmorg-23.1.1`), the version of the reference
//! lld-link: `llvm/lib/Demangle/MicrosoftDemangle.cpp` (the type grammar and
//! `microsoftDemangle`, here) together with the crates
//! `bald-msvc-demangle-nodes` (`MicrosoftDemangleNodes.{h,cpp}`),
//! `bald-msvc-demangle-state` and `bald-msvc-demangle-names`. Part of the
//! LLVM Project, under the Apache License v2.0 with LLVM Exceptions; see
//! https://llvm.org/LICENSE.txt.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//!
//! Differences from LLVM: only the default output flags (lld-link passes
//! none); and names nested deeper than `MAX_DEPTH` or whose output would
//! exceed the render budget fail (print raw) where LLVM would recurse or
//! allocate without bound. Where LLVM would dereference a missing node
//! (and crash), demangling fails.

use bald_msvc_demangle_names::Grammar;
use bald_msvc_demangle_nodes::{
    Budget, Data, List, NodeId, PointerAffinity, Printer, Signature, ThisAdjust, func_class as fc,
};
use bald_msvc_demangle_state::{Qmm, State, Workspace};

/// Demangles MSVC names, reusing its allocations from name to name.
#[derive(Default)]
pub struct Demangler {
    workspace: Workspace,
}

impl Demangler {
    pub fn new() -> Self {
        Self::default()
    }

    /// `microsoftDemangle` with no flags: appends the demangled `name` to
    /// `out`, or returns false (leaving `out` as it was) if it does not
    /// demangle.
    pub fn demangle(&mut self, name: &[u8], out: &mut Vec<u8>) -> bool {
        if name.len() >= (u32::MAX / 2) as usize {
            return false;
        }
        let mut parser = Parser {
            st: State::new(name, &mut self.workspace),
        };
        let symbol = parser.parse();
        let st = parser.st;
        let Some(symbol) = symbol.filter(|_| !st.error && !st.fatal) else {
            return false;
        };
        let mut budget = Budget::default();
        let start = out.len();
        if Printer::new(&*st.ast, name, out, &mut budget).render(symbol) {
            return true;
        }
        out.truncate(start);
        false
    }
}

/// [`Demangler::demangle`] into a new string.
pub fn demangle(name: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    Demangler::new().demangle(name, &mut out).then_some(out)
}

struct Parser<'a> {
    st: State<'a>,
}

impl<'a> Grammar<'a> for Parser<'a> {
    fn st(&mut self) -> &mut State<'a> {
        &mut self.st
    }

    fn demangle_type(&mut self, qmm: Qmm) -> Option<NodeId> {
        if !self.st.enter() {
            return None;
        }
        let ty = self.demangle_type_inner(qmm);
        self.st.leave();
        ty
    }

    fn function_encoding(&mut self) -> Option<NodeId> {
        let st = &mut self.st;
        let extra = if st.eat_str(b"$$J0") { fc::EXTERN_C } else { 0 };
        if st.is_empty() {
            return st.fail();
        }
        let class = st.function_class() | extra;
        let mut thunk = None;
        if class & fc::STATIC_THIS_ADJUST != 0 {
            thunk = Some(ThisAdjust {
                static_offset: st.signed() as u32,
                ..ThisAdjust::default()
            });
        } else if class & fc::VIRTUAL_THIS_ADJUST != 0 {
            let mut adjust = ThisAdjust::default();
            if class & fc::VIRTUAL_THIS_ADJUST_EX != 0 {
                adjust.vbptr_offset = st.signed() as i32;
                adjust.vboffset_offset = st.signed() as i32;
            }
            adjust.vtordisp_offset = st.signed() as i32;
            adjust.static_offset = st.signed() as u32;
            thunk = Some(adjust);
        }
        let signature = if class & fc::NO_PARAMETER_LIST != 0 {
            // An extern "C" function whose signature was not mangled.
            st.push(Data::Signature(Signature::default()))
        } else {
            self.function_type(class & (fc::GLOBAL | fc::STATIC) == 0)
        };
        let st = &mut self.st;
        if st.error {
            return None;
        }
        if let Data::Signature(sig) = st.data_mut(signature) {
            if thunk.is_some() {
                sig.thunk = thunk;
            }
            sig.class = class;
        }
        Some(st.push(Data::FunctionSymbol {
            signature: Some(signature),
        }))
    }

    fn template_parameter_list(&mut self) -> Option<List> {
        let start = self.st.list_start();
        let mut count = 0;
        while !self.st.starts(b"@") {
            let st = &mut self.st;
            if st.eat_str(b"$S") || st.eat_str(b"$$V") || st.eat_str(b"$$$V") || st.eat_str(b"$$Z")
            {
                // A parameter pack separator.
                continue;
            }
            // `$M <type>`: an auto non-type parameter, whose deduced type is
            // not printed.
            let auto = st.eat_str(b"$M");
            if auto {
                self.demangle_type(Qmm::Drop);
                if self.st.error {
                    return None;
                }
            }
            let st = &mut self.st;
            // Without `$M`, these codes start with `$`.
            let code = |prefix: &'static [u8; 2]| -> &'static [u8] {
                if auto { &prefix[1..] } else { prefix }
            };
            let parameter = if st.eat_str(b"$$Y") {
                // A template alias.
                self.fully_qualified_type_name()
            } else if st.eat_str(b"$$B") {
                // An array.
                self.demangle_type(Qmm::Drop)
            } else if st.eat_str(b"$$C") {
                // A type with qualifiers.
                self.demangle_type(Qmm::Mangle)
            } else if [b"$1", b"$H", b"$I", b"$J"]
                .iter()
                .any(|prefix| st.starts(code(prefix)))
            {
                self.member_pointer_parameter(auto)
            } else if st.starts(b"$E?") {
                // A reference to a symbol.
                st.pos += 2;
                let reference = st.push(Data::TemplateParameterReference {
                    symbol: None,
                    offsets: [0; 3],
                    offset_count: 0,
                    affinity: PointerAffinity::None,
                });
                let symbol = self.parse();
                *self.st.data_mut(reference) = Data::TemplateParameterReference {
                    symbol,
                    offsets: [0; 3],
                    offset_count: 0,
                    affinity: PointerAffinity::Reference,
                };
                Some(reference)
            } else if st.starts(code(b"$F")) || st.starts(code(b"$G")) {
                // A data member pointer.
                if !auto {
                    st.pos += 1;
                }
                let count = if st.pop_front() == Some(b'G') { 3 } else { 2 };
                let mut offsets = [0; 3];
                for offset in &mut offsets[..count] {
                    *offset = st.signed();
                }
                Some(st.push(Data::TemplateParameterReference {
                    symbol: None,
                    offsets,
                    offset_count: count as u8,
                    affinity: PointerAffinity::None,
                }))
            } else if st.eat_str(code(b"$0")) {
                // An integral non-type parameter.
                let (value, negative) = st.number();
                Some(st.push(Data::IntegerLiteral { value, negative }))
            } else {
                self.demangle_type(Qmm::Drop)
            };
            let st = &mut self.st;
            if st.error {
                return None;
            }
            st.list_push(start, count, parameter);
            count += 1;
        }
        // Template parameter lists end with `@`, never `Z`.
        self.st.eat(b'@');
        Some(self.st.list_finish(start, count, false))
    }
}

impl Parser<'_> {
    fn demangle_type_inner(&mut self, qmm: Qmm) -> Option<NodeId> {
        let st = &mut self.st;
        let mut quals = 0;
        if qmm == Qmm::Mangle || (qmm == Qmm::Result && st.eat(b'?')) {
            quals = st.qualifiers().0;
        }
        let rest = st.rest();
        let Some(&first) = rest.first() else {
            return st.fail();
        };
        let ty = if matches!(first, b'T' | b'U' | b'V' | b'W') {
            self.class_type()
        } else if rest.starts_with(b"$$Q") || matches!(first, b'A' | b'P' | b'Q' | b'R' | b'S') {
            if self.is_member_pointer() {
                self.member_pointer_type()
            } else if !self.st.error {
                self.pointer_type()
            } else {
                return None;
            }
        } else if first == b'Y' {
            self.array_type()
        } else if st.eat_str(b"$$A8@@") {
            Some(self.function_type(true))
        } else if st.eat_str(b"$$A6") {
            Some(self.function_type(false))
        } else if first == b'?' {
            self.custom_type()
        } else {
            st.primitive_type()
        };
        let st = &mut self.st;
        let ty = ty?;
        if !st.error {
            st.ast.node_mut(ty).quals |= quals;
        }
        Some(ty)
    }

    /// `isMemberPointer`: looks ahead without consuming. Like LLVM, it
    /// clears `Error` first.
    fn is_member_pointer(&mut self) -> bool {
        let st = &mut self.st;
        st.error = false;
        let saved = st.pos;
        let member = match st.pop_front() {
            Some(b'$' | b'A') => false,
            // `6` is a function pointer, `8` a member function pointer.
            _ if st.starts_with_digit() => match st.front() {
                Some(b'8') => true,
                Some(b'6') => false,
                _ => {
                    st.error = true;
                    false
                }
            },
            _ => {
                st.eat(b'E');
                st.eat(b'I');
                st.eat(b'F');
                st.pointer_auth_values();
                match st.front() {
                    Some(b'A'..=b'D') => false,
                    Some(b'Q'..=b'T') => true,
                    _ => {
                        st.error = true;
                        false
                    }
                }
            }
        };
        st.pos = saved;
        member
    }

    fn new_pointer(&mut self) -> NodeId {
        let st = &mut self.st;
        let pointer = st.push(Data::Pointer {
            affinity: PointerAffinity::None,
            class_parent: None,
            auth: None,
            pointee: None,
        });
        let (quals, affinity) = st.pointer_cv_qualifiers();
        st.ast.node_mut(pointer).quals = quals;
        *st.data_mut(pointer) = Data::Pointer {
            affinity,
            class_parent: None,
            auth: None,
            pointee: None,
        };
        pointer
    }

    fn set_pointer(
        &mut self,
        pointer: NodeId,
        class: Option<NodeId>,
        auth_qualifier: Option<NodeId>,
        target: Option<NodeId>,
    ) {
        if let Data::Pointer {
            class_parent,
            auth,
            pointee,
            ..
        } = self.st.data_mut(pointer)
        {
            *class_parent = class;
            *auth = auth_qualifier;
            *pointee = target;
        }
    }

    /// `demanglePointerType`.
    fn pointer_type(&mut self) -> Option<NodeId> {
        let pointer = self.new_pointer();
        if self.st.eat(b'6') {
            let pointee = self.function_type(false);
            self.set_pointer(pointer, None, None, Some(pointee));
            return Some(pointer);
        }
        let st = &mut self.st;
        st.ast.node_mut(pointer).quals |= st.pointer_ext_qualifiers();
        let auth = st.pointer_auth_qualifier();
        let pointee = self.demangle_type(Qmm::Mangle);
        self.set_pointer(pointer, None, auth, pointee);
        Some(pointer)
    }

    /// `demangleMemberPointerType`.
    fn member_pointer_type(&mut self) -> Option<NodeId> {
        let pointer = self.new_pointer();
        let st = &mut self.st;
        st.ast.node_mut(pointer).quals |= st.pointer_ext_qualifiers();
        if st.eat(b'8') {
            let class = self.fully_qualified_type_name();
            let pointee = self.function_type(true);
            self.set_pointer(pointer, class, None, Some(pointee));
        } else {
            let (pointee_quals, _) = st.qualifiers();
            let class = self.fully_qualified_type_name();
            let pointee = self.demangle_type(Qmm::Drop);
            if let Some(pointee) = pointee {
                self.st.ast.node_mut(pointee).quals = pointee_quals;
            }
            self.set_pointer(pointer, class, None, pointee);
        }
        Some(pointer)
    }

    /// `demangleFunctionType`.
    fn function_type(&mut self, has_this_quals: bool) -> NodeId {
        let st = &mut self.st;
        let mut signature = Signature::default();
        let mut quals = 0;
        if has_this_quals {
            quals = st.pointer_ext_qualifiers();
            signature.ref_qualifier = st.function_ref_qualifier();
            quals |= st.qualifiers().0;
        }
        signature.call_conv = st.calling_convention();
        // Structors have no return type.
        if !st.eat(b'@') {
            signature.return_type = self.demangle_type(Qmm::Result);
        }
        (signature.params, signature.variadic) = self.function_parameter_list();
        let st = &mut self.st;
        signature.noexcept = st.throw_specification();
        let id = st.push(Data::Signature(signature));
        st.ast.node_mut(id).quals = quals;
        id
    }

    /// `demangleArrayType`; the input starts with `Y`.
    fn array_type(&mut self) -> Option<NodeId> {
        let st = &mut self.st;
        st.pos += 1;
        let (rank, negative) = st.number();
        if negative || rank == 0 {
            return st.fail();
        }
        let start = st.list_start();
        let mut count = 0;
        while count < rank {
            let (value, negative) = st.number();
            if st.error || negative {
                return st.fail();
            }
            let dimension = st.push(Data::IntegerLiteral { value, negative });
            st.list_push(start, count as usize, Some(dimension));
            count += 1;
        }
        let dimensions = st.list_finish(start, count as usize, false);
        let array = st.push(Data::ArrayType {
            dimensions,
            element: None,
        });
        if st.eat_str(b"$$C") {
            let (quals, member) = st.qualifiers();
            st.ast.node_mut(array).quals = quals;
            if member {
                return st.fail();
            }
        }
        let element = self.demangle_type(Qmm::Drop);
        *self.st.data_mut(array) = Data::ArrayType {
            dimensions,
            element,
        };
        Some(array)
    }

    /// `demangleFunctionParameterList`: the parameters and whether the
    /// function is variadic.
    fn function_parameter_list(&mut self) -> (Option<List>, bool) {
        if self.st.eat(b'X') {
            return (None, false);
        }
        let start = self.st.list_start();
        let mut count = 0;
        while !self.st.error && !self.st.starts(b"@") && !self.st.starts(b"Z") {
            let st = &mut self.st;
            if let Some(c @ b'0'..=b'9') = st.front() {
                let index = usize::from(c - b'0');
                if index >= st.backrefs.param_count {
                    st.error = true;
                    return (None, false);
                }
                st.pos += 1;
                st.list_push(start, count, Some(st.backrefs.params[index]));
                count += 1;
                continue;
            }
            let old = st.rest().len();
            let ty = self.demangle_type(Qmm::Drop);
            let st = &mut self.st;
            let Some(ty) = ty.filter(|_| !st.error) else {
                return (None, false);
            };
            st.list_push(start, count, Some(ty));
            count += 1;
            let consumed = old - st.rest().len();
            if consumed == 0 {
                // LLVM asserts; it cannot happen.
                st.error = true;
                return (None, false);
            }
            // Single-letter types are not worth a back reference.
            if st.backrefs.param_count <= 9 && consumed > 1 {
                st.backrefs.params[st.backrefs.param_count] = ty;
                st.backrefs.param_count += 1;
            }
        }
        let st = &mut self.st;
        if st.error {
            return (None, false);
        }
        let params = st.list_finish(start, count, false);
        // A non-variadic list ends with `@`, a variadic one with `Z`.
        if st.eat(b'@') {
            return (Some(params), false);
        }
        st.eat(b'Z');
        (Some(params), true)
    }

    /// A pointer-to-member template parameter: `$1`, `$H`, `$I` or `$J`.
    fn member_pointer_parameter(&mut self, auto: bool) -> Option<NodeId> {
        let st = &mut self.st;
        if !auto {
            st.pos += 1;
        }
        // 1: single, H: multiple, I: virtual, J: unspecified inheritance.
        let inheritance = st.pop_front();
        let mut symbol = None;
        if st.starts(b"?") {
            symbol = self.parse();
            let st = &mut self.st;
            let name = symbol.and_then(|s| st.ast.node(s).name);
            let unqualified = name.and_then(|name| st.ast.unqualified(name));
            let Some(unqualified) = unqualified.filter(|_| !st.error) else {
                return st.fail();
            };
            st.memorize_identifier(unqualified);
        }
        let st = &mut self.st;
        let count = match inheritance {
            Some(b'J') => 3,
            Some(b'I') => 2,
            Some(b'H') => 1,
            _ => 0,
        };
        let mut offsets = [0; 3];
        for offset in &mut offsets[..count] {
            *offset = st.signed();
        }
        Some(st.push(Data::TemplateParameterReference {
            symbol,
            offsets,
            offset_count: count as u8,
            affinity: PointerAffinity::Pointer,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(mangled: &str, expected: &str) {
        let got = demangle(mangled.as_bytes()).map(|out| String::from_utf8(out).unwrap());
        assert_eq!(got.as_deref(), Some(expected), "{mangled}");
    }

    #[test]
    fn demangles_clang_cl_names() {
        check("?f@ns@@YAHHPEAD@Z", "int __cdecl ns::f(int, char *)");
        check(
            "??R<lambda_0>@?0??entry@@9@QEBA?A?<auto>@@H@Z",
            "public: <auto> __cdecl `extern \"C\" entry'::`1'::<lambda_0>::operator()(int) const",
        );
        check(
            "??_GS@ns@@UEAAPEAXI@Z",
            "public: virtual void * __cdecl ns::S::`scalar deleting dtor'(unsigned int)",
        );
        check("??_R0?AUS@ns@@@8", "struct ns::S `RTTI Type Descriptor'");
        check("?gp@@3P6AHH@ZEA", "int (__cdecl *gp)(int)");
        check("??_7S@ns@@6B@", "const ns::S::`vftable'");
        check(
            "??_R1A@?0A@EA@S@ns@@8",
            "ns::S::`RTTI Base Class Descriptor at (0, -1, 0, 64)'",
        );
    }

    #[test]
    fn demangles_x86_conventions() {
        check("?f@@YGHH@Z", "int __stdcall f(int)");
        check("?f@@YIHH@Z", "int __fastcall f(int)");
        check("?g@C@@QAEXXZ", "public: void __thiscall C::g(void)");
    }

    #[test]
    fn rejects_what_llvm_rejects() {
        for name in ["", "?", "f", "_f", "?f@@", "??@", "?f@@YAHH", "??_C@_0"] {
            assert_eq!(demangle(name.as_bytes()), None, "{name}");
        }
    }

    /// Hostile names fail (print raw) instead of overflowing the stack or
    /// rendering without bound; this runs on a small stack, in debug builds.
    #[test]
    fn hostile_names_fail_quickly() {
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let n = 50_000;
                for name in [
                    format!("?x@@3{}HA", "PEA".repeat(n)),
                    format!("?x@@3{}H{}A", "V?$a@".repeat(n), "@".repeat(n)),
                    format!("?{}a@@3HA", "?$".repeat(n)),
                    format!("?x@@3{}X{}EA", "P6A".repeat(n), "XZ".repeat(n)),
                    format!("?x@@3{}HA", "PEAY00".repeat(n)),
                    format!("?a@{}@3HA", "?1??a@".repeat(n)),
                    format!("?x@@3{}HA", "$$CB".repeat(n)),
                    format!("??__E{}x@@3HA@@YAXXZ", "?".repeat(n)),
                ] {
                    assert_eq!(demangle(name.as_bytes()), None);
                }
                // Each level repeats the one inside it 2^9 times through
                // function parameter back references.
                let mut ty = String::from("PEAH");
                for level in 1..=5 {
                    let mut params = ty.clone();
                    for i in 0..9 {
                        params += &format!("P6AX{i}{i}@Z");
                    }
                    ty = format!("V?$T@P6AX{params}@Z@@");
                    let start = std::time::Instant::now();
                    let out = demangle(format!("?f@@YAX{ty}@Z").as_bytes());
                    assert!(start.elapsed().as_secs() < 5);
                    if level == 1 {
                        assert!(out.unwrap().len() > 10_000);
                    } else if level == 5 {
                        assert_eq!(out, None);
                    }
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
