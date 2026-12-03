//! The Windows half of [`super`] (`secure_mem.rs`): the same three jobs,
//! with what Windows offers. Linux uses `mlock`, `MADV_DONTDUMP`,
//! `RLIMIT_CORE` and `PR_SET_DUMPABLE`; none of them exists here, and the
//! closest Windows tools do not work the same way, so each one is explained.
//!
//! SECURITY-CRITICAL (like `secure_mem.rs`: `unsafe` FFI, every call says
//! why it is sound).
//!
//! - Keeping pages out of the page file: `VirtualLock`. It locks pages into
//!   the process's *working set*, which Windows does not page out while the
//!   process runs. The number of pages a process may lock is bounded by its
//!   minimum working-set size, so when a lock fails the minimum is raised
//!   once (`SetProcessWorkingSetSize`) and the lock is tried again.
//!   Limitation: hibernation (`hiberfil.sys`) writes all of memory to disk,
//!   locked or not; nothing a program can do about that.
//! - Crash dumps (Linux: no core dumps): Windows Error Reporting (WER) makes
//!   the dumps. `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)` tells WER to
//!   leave the heap (where the vault lives) out of this process's reports,
//!   and `SetErrorMode` keeps the crash dialog away (no "send report?"
//!   prompt that could upload). Both are per process: nothing is written to
//!   the registry. Limitation: a "LocalDumps" policy that an administrator
//!   set for all programs is not under our control.
//! - Other programs reading our memory (Linux: non-dumpable, no ptrace):
//!   Windows lets any process of the same user open ours with
//!   `PROCESS_VM_READ` (that is how a debugger or `procdump` works). We give
//!   the process a protected DACL that grants the owner only
//!   query/synchronize/terminate and SYSTEM full access, the way KeePass
//!   does ("protect process with DACL"). Limitation: the owner can still
//!   change the DACL back with enough effort (as root can still read a
//!   non-dumpable process on Linux); it stops casual and automated readers.

use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
};

/// The memory page size.
pub fn page_size() -> usize {
    // SAFETY: GetSystemInfo only fills in the struct we pass; an all-zero
    // SYSTEM_INFO is a valid value to start from.
    let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut info) };
    match info.dwPageSize as usize {
        0 => 4096,
        size => size,
    }
}

/// The working-set minimum is raised at most once (more would only grow
/// without bound if something keeps failing).
static GREW_WORKING_SET: AtomicBool = AtomicBool::new(false);

/// How much the working-set minimum grows: room for the vault and the keys,
/// far more than CakePass locks at once (a few pages per secret).
const EXTRA_WORKING_SET: usize = 16 * 1024 * 1024;

/// Lock `size` bytes at `ptr` into the working set. `true` when locked.
///
/// # Safety
/// `ptr` and `size` must describe memory this process allocated and owns.
pub unsafe fn lock(ptr: *const u8, size: usize) -> bool {
    // SAFETY: the caller guarantees ptr/size are our own allocation.
    if unsafe { VirtualLock(ptr.cast(), size) } != 0 {
        return true;
    }
    // The usual reason it fails: the minimum working set is full of locked
    // pages already. Raise it once and try again.
    if GREW_WORKING_SET.swap(true, Ordering::Relaxed) {
        return false;
    }
    let (mut min, mut max) = (0usize, 0usize);
    // SAFETY: the pseudo handle of our own process; the two out-pointers
    // point at our locals.
    let process = unsafe { GetCurrentProcess() };
    if unsafe { GetProcessWorkingSetSize(process, &mut min, &mut max) } == 0 {
        return false;
    }
    let grown = (min + EXTRA_WORKING_SET, max.max(min + EXTRA_WORKING_SET) + EXTRA_WORKING_SET);
    // SAFETY: as above; plain numbers.
    if unsafe { SetProcessWorkingSetSize(process, grown.0, grown.1) } == 0 {
        return false;
    }
    // SAFETY: as the first call.
    unsafe { VirtualLock(ptr.cast(), size) != 0 }
}

/// Undo [`lock`].
///
/// # Safety
/// `ptr` and `size` must be exactly what was locked with [`lock`].
pub unsafe fn unlock(ptr: *const u8, size: usize) {
    // SAFETY: the caller passes the block it locked. A failure only means the
    // pages stay locked until the memory is freed, which is harmless.
    unsafe { VirtualUnlock(ptr.cast(), size) };
}

/// The process DACL: SYSTEM all access; the owner only
/// SYNCHRONIZE (0x00100000), PROCESS_QUERY_LIMITED_INFORMATION (0x1000) and
/// PROCESS_TERMINATE (0x0001), so Task Manager can still end it but no
/// program of the user can open it to read or write its memory. `P` makes
/// the DACL protected (nothing inherited). "OW" (owner rights) also removes
/// the owner's implicit right to read and rewrite the DACL itself.
const PROCESS_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x00101001;;;OW)";

/// Keep crash reports small and other programs out of our memory (see the
/// module docs). Returns (crash dumps limited, memory protected from other
/// programs), for `cakepass info`.
pub fn harden_process() -> (bool, bool) {
    // SAFETY: plain flag calls on our own process.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    let dumps = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) } >= 0;
    (dumps, protect_process())
}

/// Give our own process the protected DACL [`PROCESS_SDDL`].
fn protect_process() -> bool {
    let sddl: Vec<u16> = PROCESS_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated UTF-16 and lives across the call; on
    // success `sd` points at a descriptor Windows allocated with LocalAlloc,
    // freed below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return false;
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` is the valid descriptor from above; the out-pointers
    // point at our locals. `dacl` points into `sd`, so it is used before
    // `sd` is freed.
    let got = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    let applied = got != 0
        && present != 0
        && !dacl.is_null()
        // SAFETY: the pseudo handle of our own process (it has every access
        // right, whatever the DACL says); `dacl` is valid (see above).
        && unsafe {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        } == 0;
    // SAFETY: `sd` came from ConvertStringSecurityDescriptor…, which says to
    // free it with LocalFree.
    unsafe { LocalFree(sd as HLOCAL) };
    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_size_is_a_power_of_two() {
        let p = page_size();
        assert!(p >= 4096 && p.is_power_of_two(), "{p}");
    }

    #[test]
    fn lock_and_unlock_a_page() {
        let size = page_size();
        let layout = std::alloc::Layout::from_size_align(size, size).unwrap();
        // SAFETY: a fresh page-aligned block of `size` bytes, freed below.
        unsafe {
            let p = std::alloc::alloc_zeroed(layout);
            assert!(!p.is_null());
            assert!(lock(p, size), "VirtualLock of one page");
            unlock(p, size);
            std::alloc::dealloc(p, layout);
        }
    }

    #[test]
    fn the_process_dacl_is_well_formed() {
        // Only the descriptor: applying it in the test runner would make the
        // runner itself hard to inspect, so `harden_process` is tested by
        // the binary (`cakepass info`) instead.
        let sddl: Vec<u16> = PROCESS_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: as in `protect_process`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        assert!(ok != 0 && !sd.is_null());
        // SAFETY: allocated by the call above.
        unsafe { LocalFree(sd as HLOCAL) };
    }
}
