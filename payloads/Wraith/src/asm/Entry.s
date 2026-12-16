/*
 * flat pic entry. lands at offset zero of the raw blob. aligns the
 * stack like a normal call would expect and works out its own base.
 *
 * the agent never writes into its own image, so whatever protection
 * the loader hands over stays untouched for the whole run. a module
 * stomp can host us without anyone flipping pages around.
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

    xorl    %edx, %edx
    call    WraithMain

    movq    %rsi, %rsp
    popq    %rsi
    ret
