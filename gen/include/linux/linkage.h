/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * The three macros the vendored Linux assembly files take from <linux/linkage.h>,
 * written for this repository. The generator and the checker read this file in
 * place of the kernel header.
 *
 * The kernel's definitions depend on its configuration. These are the ones of a
 * kernel without indirect branch tracking, return thunks and straight-line
 * speculation padding: a global label, nothing at the end, and a plain return.
 * The kernel also aligns each function to 16 bytes. A Rust function has its own
 * alignment, so no alignment is asked for here.
 */
#define SYM_FUNC_START(name) .globl name ; name:
#define SYM_FUNC_END(name)
#define RET ret
