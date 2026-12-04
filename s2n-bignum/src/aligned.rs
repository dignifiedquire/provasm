/// A value at a 64-byte boundary, which satisfies every alignment the theorems ask for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct Aligned<T>(pub T);
