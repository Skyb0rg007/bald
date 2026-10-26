yaml-rust2 0.13.0, copied from crates.io with MIT and Apache licenses.

The scanner flow nesting counter changes from u8 to u16 so ordinary LLVM VFS
overlays with more than 126 nested directory wrappers can be parsed. The
overlay event consumer enforces an explicit 1024-container resource limit;
its iterator path avoids the recursive Parser::load traversal. No YAML grammar
or implicit scalar behavior changes.
