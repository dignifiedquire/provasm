/// A value at a 32-byte boundary, the alignment the AVX2 routines ask of their arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(32))]
pub struct Aligned32<T>(pub T);
