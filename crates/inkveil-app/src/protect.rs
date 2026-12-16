use raw_window_handle::HasWindowHandle;

/// Status of OS-level screen-capture / screenshot exclusion protection.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureProtectionStatus {
    /// Active on Windows via `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` or `WDA_MONITOR`.
    Enabled,
    /// Explicitly disabled by the user in settings.
    Disabled,
    /// Platform does not provide an application-level capture exclusion API (e.g. Linux X11/Wayland).
    UnsupportedPlatform,
    /// API call failed (e.g. older Windows or window handle unavailable).
    Failed,
}

impl CaptureProtectionStatus {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Enabled => "防截屏已启用",
            Self::Disabled => "防截屏已关闭",
            Self::UnsupportedPlatform => "无障碍抓取已禁用",
            Self::Failed => "防截屏受限",
        }
    }
}

/// Enable or disable OS-level screen-capture exclusion on the application window.
///
/// On Windows 10 2004+ / Windows 11, sets `WDA_EXCLUDEFROMCAPTURE` (0x11) so standard
/// screenshots, screen recorders, and remote capture tools see a blank/excluded window
/// instead of decrypted Markdown. Falls back to `WDA_MONITOR` (0x01) on older Windows builds.
pub fn set_capture_protection(
    handle_provider: &impl HasWindowHandle,
    enabled: bool,
) -> CaptureProtectionStatus {
    #[cfg(windows)]
    {
        use raw_window_handle::RawWindowHandle;
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE,
        };

        let Ok(handle) = handle_provider.window_handle() else {
            return CaptureProtectionStatus::Failed;
        };

        let hwnd: HWND = match handle.as_raw() {
            RawWindowHandle::Win32(win32) => win32.hwnd.get() as HWND,
            _ => return CaptureProtectionStatus::Failed,
        };

        if !enabled {
            // SAFETY: Valid Win32 HWND retrieved from active eframe window handle.
            let ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) != 0 };
            return if ok {
                CaptureProtectionStatus::Disabled
            } else {
                CaptureProtectionStatus::Failed
            };
        }

        // Prefer WDA_EXCLUDEFROMCAPTURE (completely invisible to capture); fallback to WDA_MONITOR (black box).
        // SAFETY: Valid Win32 HWND retrieved from active eframe window handle.
        let ok = unsafe {
            SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != 0
                || SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != 0
        };
        if ok {
            CaptureProtectionStatus::Enabled
        } else {
            CaptureProtectionStatus::Failed
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (handle_provider, enabled);
        CaptureProtectionStatus::UnsupportedPlatform
    }
}
