.text
.globl _foo
_foo:b _value
.data
.globl _keep
_keep:.quad _anchor
.subsections_via_symbols
