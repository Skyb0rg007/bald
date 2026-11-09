#!/bin/sh
# Y28-5 (ff79dcc5d:CORRECTNESS-BACKLOG.md), found by the prototype grid.
# ld.lld mode, -z notext: movabs $dso_pd (R_X86_64_64 in .text) against a
# library's protected object. LLD writes a dynamic R_X86_64_64 (text
# relocation); bald-as-ld.lld still makes a COPY and refuses.
ARCH=x86_64
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: movabs $dso_pd, %%rax\nret\n' > g.s
as g.s -o g.o
printf '.data\n.globl dso_pd\n.protected dso_pd\n.type dso_pd,@object\n.size dso_pd,8\ndso_pd: .quad 1\n' > l.s
as l.s -o l.o; $GNU -shared -soname libpd.so -o libpd.so l.o
each -no-pie -z notext $DYN g.o libpd.so
