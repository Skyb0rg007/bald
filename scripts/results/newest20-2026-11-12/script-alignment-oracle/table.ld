SECTIONS { .tbl : { . = ALIGN(64); __tbl_start = .; KEEP(*(.tbl)) __tbl_end = .; } } INSERT AFTER .rodata;
