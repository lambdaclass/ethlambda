//! A cursor that turns fuzzer bytes into structured choices.
//!
//! Every read succeeds: past the end of the input it answers zero, so a short
//! input still builds a whole (mostly default) case, and the same bytes always
//! build the same case.

pub struct Input<'a> {
    bytes: &'a [u8],
}

impl<'a> Input<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub fn u8(&mut self) -> u8 {
        match self.bytes.split_first() {
            Some((&first, rest)) => {
                self.bytes = rest;
                first
            }
            None => 0,
        }
    }

    pub fn bool(&mut self) -> bool {
        self.u8() & 1 == 1
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    pub fn u64(&mut self) -> u64 {
        let mut raw = [0u8; 8];
        raw.iter_mut().for_each(|byte| *byte = self.u8());
        u64::from_le_bytes(raw)
    }

    /// Uniform enough in `0..bound` for a fuzzer's purposes; `0` when `bound`
    /// is zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        if bound <= 256 {
            u64::from(self.u8()) % bound
        } else if bound <= 65_536 {
            u64::from(self.u16()) % bound
        } else {
            self.u64() % bound
        }
    }

    /// True for roughly `percent` inputs in a hundred.
    pub fn chance(&mut self, percent: u8) -> bool {
        self.u8() % 100 < percent
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        out.iter_mut().for_each(|byte| *byte = self.u8());
        out
    }
}
