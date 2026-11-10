SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } __patchable_function_entries : { *(__patchable_function_entries) } /DISCARD/ : { *(.exit.text) } }
