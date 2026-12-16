/*
 * flat pic entry. lands at offset zero of the raw blob. aligns the
 * stack like a normal call would expect, works out its own base and
 * hands it to the agent together with the position of the writable
 * span inside the image.
 *
 * the loader only has to give the blob read + execute. the agent turns
 * the data pages writable for the duration of its init and puts them
 * back to the original protection afterwards. the two quad words below
 * hold markers at link time that the extractor replaces with the real
 * offset and length, so no call site ever has to know the layout.
 *
 * the section name sorts before the .text$<Function> sections that
 * -ffunction-sections produces so the stub always ends up first
 */
    .section .text$0000

    .globl  WraithPicEntry
WraithPicEntry:
    pushq   %rsi
    movq    %rsp, %rsi
    andq    $-0x10, %rsp
    subq    $0x20, %rsp

    call    WraithPicBase
WraithPicBase:
    popq    %rcx
    subq    $(WraithPicBase - WraithPicEntry), %rcx

    movq    WraithDataOff(%rip), %rdx
    movq    WraithDataLen(%rip), %r8
    xorl    %r9d, %r9d
    call    WraithMain

    movq    %rsi, %rsp
    popq    %rsi
    ret

    .balign 8
WraithDataOff:
    .quad   0xdeadc0de00000ff1
WraithDataLen:
    .quad   0xdeadc0de00000ff2
