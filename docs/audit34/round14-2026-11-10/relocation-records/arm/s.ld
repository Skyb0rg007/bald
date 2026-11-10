SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } . = ALIGN(0x10000); .ARM.exidx : { *(.ARM.exidx*) } /DISCARD/ : { *(.exit.text) } }
