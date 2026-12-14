//! Unified 32-bit MMIO register access:
//! - On Xtensa/RISC-V targets: direct volatile pointer read/write.
//! - On host (`x86_64` unit tests): thread-local mock register bank + write log.

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe fn read32(addr: u32) -> u32 {
    core::ptr::read_volatile(addr as *const u32)
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe fn write32(addr: u32, val: u32) {
    core::ptr::write_volatile(addr as *mut u32, val);
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
mod host_mock {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    pub struct MockMmio {
        pub regs: BTreeMap<u32, u32>,
        pub writes: Vec<(u32, u32)>,
    }

    thread_local! {
        pub static MOCK: RefCell<MockMmio> = RefCell::new(MockMmio::default());
    }

    pub fn reset() {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            m.regs.clear();
            m.writes.clear();
        });
    }

    pub fn set_reg(addr: u32, val: u32) {
        MOCK.with(|m| {
            m.borrow_mut().regs.insert(addr, val);
        });
    }

    pub fn get_reg(addr: u32) -> u32 {
        MOCK.with(|m| m.borrow().regs.get(&addr).copied().unwrap_or(0))
    }

    pub fn writes() -> Vec<(u32, u32)> {
        MOCK.with(|m| m.borrow().writes.clone())
    }

    pub fn read32_inner(addr: u32) -> u32 {
        get_reg(addr)
    }

    pub fn write32_inner(addr: u32, val: u32) {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            m.regs.insert(addr, val);
            m.writes.push((addr, val));
        });
    }
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub use host_mock::{get_reg as mock_get_reg, reset as mock_reset, set_reg as mock_set_reg, writes as mock_writes};

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[inline(always)]
pub unsafe fn read32(addr: u32) -> u32 {
    host_mock::read32_inner(addr)
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[inline(always)]
pub unsafe fn write32(addr: u32, val: u32) {
    host_mock::write32_inner(addr, val);
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe fn set_bits32(addr: u32, mask: u32) {
    write32(addr, read32(addr) | mask);
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe fn clear_bits32(addr: u32, mask: u32) {
    write32(addr, read32(addr) & !mask);
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe fn rmw32(addr: u32, clear_mask: u32, set_mask: u32) {
    write32(addr, (read32(addr) & !clear_mask) | set_mask);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_mmio_roundtrip() {
        mock_reset();
        unsafe {
            write32(0x6003_3000, 0x1234_5678);
            set_bits32(0x6003_3000, 0x8000_0000);
            clear_bits32(0x6003_3000, 0x0000_0008);
            assert_eq!(read32(0x6003_3000), 0x9234_5670);
        }
        assert_eq!(mock_writes().len(), 3);
    }
}
