/* Flat binary linker script: merge all sections into .text for shellcode. */
SECTIONS {
    . = 0;
    .text : {
        *(.text*)
        *(.rodata*)
        *(.data*)
    }
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
