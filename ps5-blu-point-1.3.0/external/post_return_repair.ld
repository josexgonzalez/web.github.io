ENTRY(post_return_repair)
SECTIONS {
    . = 0;
    .text : { KEEP(*(.text.post_return_repair)) *(.text .text.*) *(.rodata .rodata.*) }
    /DISCARD/ : { *(.eh_frame .eh_frame.*) *(.comment) *(.note*) *(.llvm_addrsig) }
}
