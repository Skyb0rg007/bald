/* Bald's default section collection, expressed as an editable GNU script. */
SECTIONS
{
  . = SEGMENT_START("text-segment", @BASE@) + SIZEOF_HEADERS;
  .interp : { *(.interp) }
  /* Notes retain their names and alignment; other notes remain orphans. */
  .note.gnu.property : { *(.note.gnu.property) }
  .note.gnu.build-id : { *(.note.gnu.build-id) }
  .note.ABI-tag : { *(.note.ABI-tag) }
  .note.package : { *(.note.package) }
  .note.android.memtag : { *(.note.android.memtag) }
  .hash : { *(.hash) }
  .gnu.hash : { *(.gnu.hash) }
  .dynsym : { *(.dynsym) }
  .dynstr : { *(.dynstr) }
  .gnu.version : { *(.gnu.version) }
  .gnu.version_d : { *(.gnu.version_d) }
  .gnu.version_r : { *(.gnu.version_r) }
  .rela.dyn : { *(.rela.init .rela.text .rela.text.* .rela.fini .rela.rodata .rela.rodata.* .rela.data.rel.ro* .rela.data .rela.data.* .rela.tdata* .rela.tbss* .rela.ctors .rela.dtors .rela.got .rela.bss* .rela.ifunc .rela.dyn) }
  .rel.dyn : { *(.rel.init .rel.text .rel.text.* .rel.fini .rel.rodata .rel.rodata.* .rel.data.rel.ro* .rel.data .rel.data.* .rel.tdata* .rel.tbss* .rel.ctors .rel.dtors .rel.got .rel.bss* .rel.ifunc .rel.dyn) }
  .rela.plt : { *(.rela.plt .rela.iplt) }
  .rel.plt : { *(.rel.plt .rel.iplt) }
  . = ALIGN(CONSTANT(MAXPAGESIZE));
  .init : { KEEP(*(.init)) }
  .plt : { *(.plt .iplt) }
  .plt.got : { *(.plt.got) }
  .plt.sec : { *(.plt.sec) }
  .text : { *(.text .text.* .gnu.linkonce.t.*) }
  .fini : { KEEP(*(.fini)) }
  PROVIDE(__etext = .); PROVIDE(_etext = .); PROVIDE(etext = .);
  . = ALIGN(CONSTANT(MAXPAGESIZE));
  .rodata : { *(.rodata .rodata.* .gnu.linkonce.r.*) }
  .eh_frame_hdr : { *(.eh_frame_hdr) }
  .eh_frame : { KEEP(*(.eh_frame)) }
  .sframe : { *(.sframe) }
  .gcc_except_table : { *(.gcc_except_table .gcc_except_table.*) }
  . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE));
  .tdata : { *(.tdata .tdata.* .gnu.linkonce.td.*) }
  .tbss : { *(.tbss .tbss.* .gnu.linkonce.tb.*) *(.tcommon) }
  .preinit_array : { PROVIDE_HIDDEN(__preinit_array_start = .); KEEP(*(.preinit_array)) PROVIDE_HIDDEN(__preinit_array_end = .); }
  .init_array : { PROVIDE_HIDDEN(__init_array_start = .); KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*) SORT_BY_INIT_PRIORITY(.ctors.*))) KEEP(*(.init_array)) PROVIDE_HIDDEN(__init_array_end = .); }
  .fini_array : { PROVIDE_HIDDEN(__fini_array_start = .); KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*) SORT_BY_INIT_PRIORITY(.dtors.*))) KEEP(*(.fini_array)) PROVIDE_HIDDEN(__fini_array_end = .); }
  .ctors : { KEEP(*(.ctors)) }
  .dtors : { KEEP(*(.dtors)) }
  .jcr : { KEEP(*(.jcr)) }
  .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }
  .dynamic : { *(.dynamic) }
  .got : { *(.got .igot) }
  . = DATA_SEGMENT_RELRO_END(0, .);
  .got.plt : { *(.got.plt .igot.plt) }
  .data : { *(.data .data.* .gnu.linkonce.d.*) }
  _edata = .; PROVIDE(edata = .);
  __bss_start = .;
  .bss :
  {
    *(.dynbss)
    *(.bss .bss.* .gnu.linkonce.b.*)
    *(COMMON)
  }
  . = ALIGN(8); _end = .; PROVIDE(end = .);
  . = DATA_SEGMENT_END(.);
  .comment 0 : { *(.comment) }
  /DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) }
}
