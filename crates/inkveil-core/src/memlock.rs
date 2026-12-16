use zeroize::Zeroize;

/// Report of OS-level process hardening protections applied at startup.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessHardeningReport {
    /// Whether core dumps were disabled (prevents crash memory dumps from writing secrets to disk).
    pub core_dump_disabled: bool,
    /// Whether non-root ptrace / dumpable flags were restricted (Linux PR_SET_DUMPABLE=0).
    pub dumpable_restricted: bool,
}

impl ProcessHardeningReport {
    pub fn summary(&self) -> &'static str {
        if self.core_dump_disabled && self.dumpable_restricted {
            "防转储/防调试已启用"
        } else if self.core_dump_disabled {
            "防崩溃转储已启用"
        } else {
            "标准内存模式"
        }
    }
}

/// Apply best-effort OS-level hardening to prevent decrypted RAM from leaking to disk
/// via core dumps, crash reports, or unauthorized process inspection.
pub fn harden_process() -> ProcessHardeningReport {
    let mut report = ProcessHardeningReport::default();

    #[cfg(unix)]
    {
        // Disable core dumps (RLIMIT_CORE = 0) so crashes never write RAM to disk.
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: Passing a valid pointer to rlimit struct for RLIMIT_CORE.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
        report.core_dump_disabled = rc == 0;

        #[cfg(target_os = "linux")]
        {
            // Mark process non-dumpable to block both kernel core dumps and unprivileged ptrace.
            // SAFETY: PR_SET_DUMPABLE with arg 0 is a standard Linux prctl call.
            let prc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            report.dumpable_restricted = prc == 0;
        }
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
        };
        // Suppress Windows crash error dialog / WER dump prompt where possible.
        // SAFETY: SetErrorMode is thread/process-safe FFI taking bitmask flags.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        }
        report.core_dump_disabled = true;
    }

    report
}

/// Temporarily relax Linux `PR_SET_DUMPABLE` while invoking the system XDG Desktop Portal
/// (e.g. native file open/save dialogs), which needs to inspect `/proc/<pid>/root` to verify
/// the calling desktop application. Automatically restores `PR_SET_DUMPABLE = 0` via RAII Drop.
/// `RLIMIT_CORE = 0` and `mlock` page-locking remain active the entire time.
pub fn with_desktop_portal_access<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "linux")]
    {
        struct DumpableRestoreGuard(bool);
        impl Drop for DumpableRestoreGuard {
            fn drop(&mut self) {
                if self.0 {
                    // SAFETY: Standard Linux prctl call restoring non-dumpable state.
                    unsafe {
                        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                    }
                }
            }
        }

        // SAFETY: PR_GET_DUMPABLE queries the current process dumpable flag.
        let was_disabled = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) == 0 };
        if was_disabled {
            // SAFETY: Temporarily allow same-user xdg-desktop-portal to read /proc/<pid>/root.
            unsafe {
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
            }
        }
        let _guard = DumpableRestoreGuard(was_disabled);
        f()
    }

    #[cfg(not(target_os = "linux"))]
    {
        f()
    }
}

/// A fixed-size secret buffer allocated on a stable heap address and locked into physical RAM
/// via OS page-locking (`mlock` on Unix / `VirtualLock` on Windows) to prevent swapping to disk.
///
/// On drop (or explicit `wipe`), the secret bytes are first overwritten via `zeroize` and then
/// unlocked from physical RAM.
pub struct LockedSecret<const N: usize> {
    data: Box<[u8; N]>,
    locked: bool,
}

impl<const N: usize> LockedSecret<N> {
    /// Allocate a zeroed `LockedSecret` and lock its heap memory into physical RAM.
    pub fn new_zeroed() -> Self {
        let data = Box::new([0u8; N]);
        let locked = lock_memory(data.as_ptr(), N);
        Self { data, locked }
    }

    /// Create a `LockedSecret` from existing bytes, immediately zeroizing the caller's source array.
    pub fn from_bytes_zeroizing(src: &mut [u8; N]) -> Self {
        let mut secret = Self::new_zeroed();
        secret.data.copy_from_slice(src);
        src.zeroize();
        secret
    }

    /// Access the secret bytes by reference.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.data
    }

    /// Mutable access to populate the secret in place (e.g. directly from Argon2id output).
    pub fn as_bytes_mut(&mut self) -> &mut [u8; N] {
        &mut self.data
    }

    /// Returns `true` if the OS successfully locked this secret's memory pages in physical RAM.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Immediately overwrite all bytes with zeros.
    pub fn wipe(&mut self) {
        self.data.zeroize();
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        // Always wipe bytes BEFORE unlocking pages so plaintext can never be swapped out.
        self.data.zeroize();
        if self.locked {
            unlock_memory(self.data.as_ptr(), N);
            self.locked = false;
        }
    }
}

impl<const N: usize> std::fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedSecret")
            .field("len", &N)
            .field("locked_in_ram", &self.locked)
            .finish()
    }
}

/// A variable-length UTF-8 text buffer stored on a fixed, non-reallocating heap allocation
/// (`Box<[u8]>`) and locked into physical RAM (`mlock` / `VirtualLock`) to prevent swapping
/// decrypted Markdown text to disk while reading.
///
/// On `wipe()` or `Drop`, bytes are strictly zeroized BEFORE unlocking physical memory pages.
pub struct LockedUtf8 {
    bytes: Box<[u8]>,
    locked: bool,
}

impl LockedUtf8 {
    /// Take ownership of a plaintext `String`, move its bytes into a fixed heap allocation,
    /// lock those pages into physical RAM, and wipe any residual buffer.
    pub fn from_string(s: String) -> Self {
        let mut vec = s.into_bytes();
        // Copy into an exact-sized Box<[u8]> so address never moves/reallocs, then wipe source Vec.
        let bytes = vec.clone().into_boxed_slice();
        vec.zeroize();
        let locked = lock_memory(bytes.as_ptr(), bytes.len());
        Self { bytes, locked }
    }

    pub fn as_str(&self) -> &str {
        // SAFETY: `self.bytes` is constructed strictly from a valid UTF-8 `String` and only
        // overwritten with 0x00 (valid UTF-8 NUL bytes) during wipe/drop.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn wipe(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock_memory(self.bytes.as_ptr(), self.bytes.len());
            self.locked = false;
        }
    }
}

impl Drop for LockedUtf8 {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for LockedUtf8 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedUtf8")
            .field("len", &self.bytes.len())
            .field("locked_in_ram", &self.locked)
            .finish()
    }
}

#[cfg(unix)]
fn lock_memory(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    // SAFETY: `ptr` points to a valid heap allocation of at least `len` bytes.
    unsafe { libc::mlock(ptr.cast::<libc::c_void>(), len) == 0 }
}

#[cfg(unix)]
fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: `ptr` points to the same heap allocation previously locked with `mlock`.
    unsafe {
        let _ = libc::munlock(ptr.cast::<libc::c_void>(), len);
    }
}

#[cfg(windows)]
fn lock_memory(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    use windows_sys::Win32::System::Memory::VirtualLock;
    // SAFETY: `ptr` points to a valid heap allocation of at least `len` bytes.
    unsafe { VirtualLock(ptr.cast::<core::ffi::c_void>(), len) != 0 }
}

#[cfg(windows)]
fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    use windows_sys::Win32::System::Memory::VirtualUnlock;
    // SAFETY: `ptr` points to the same heap allocation previously locked with `VirtualLock`.
    unsafe {
        let _ = VirtualUnlock(ptr.cast::<core::ffi::c_void>(), len);
    }
}

#[cfg(not(any(unix, windows)))]
fn lock_memory(_ptr: *const u8, _len: usize) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn unlock_memory(_ptr: *const u8, _len: usize) {}
