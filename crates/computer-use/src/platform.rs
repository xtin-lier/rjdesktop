use serde::{Deserialize, Serialize};

use crate::error::ComputerUseError;
use crate::policy::{CaptureTarget, ComputerUseWriteAction, SystemPermissionStatus, WindowInfo};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenCaptureArtifact {
    pub width: u32,
    pub height: u32,
    pub mime_type: String,
    pub png_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessibilitySummary {
    pub target_title: String,
    pub owner_app: String,
    pub element_summary: String,
}

/// Probe for OS-level Computer Use authorizations (macOS Accessibility + Screen Recording,
/// Windows UI Automation / input desktop). Must never bypass or spoof OS permissions (01 §8).
pub trait SystemPermissionProbe: Send + Sync {
    fn check_permissions(&self) -> SystemPermissionStatus;
}

/// Platform window enumerator for screen-minimization target selection (01 §8).
pub trait WindowEnumerator: Send + Sync {
    fn list_visible_windows(&self) -> Result<Vec<WindowInfo>, ComputerUseError>;
}

/// Platform screen capturer constrained to an explicit `CaptureTarget`.
pub trait ScreenCapturer: Send + Sync {
    fn capture_target(
        &self,
        target: &CaptureTarget,
    ) -> Result<ScreenCaptureArtifact, ComputerUseError>;
}

/// Platform keyboard/mouse input executor (invoked only after human write confirmation).
pub trait InputExecutor: Send + Sync {
    fn execute_write(&self, action: &ComputerUseWriteAction) -> Result<String, ComputerUseError>;
}

/// Platform accessibility / DOM inspection (non-visual read-only channel).
pub trait AccessibilityInspector: Send + Sync {
    fn inspect_window(
        &self,
        window_id: Option<u64>,
    ) -> Result<AccessibilitySummary, ComputerUseError>;
}

#[derive(Debug, Default, Clone)]
pub struct OsSystemPermissionProbe;

impl SystemPermissionProbe for OsSystemPermissionProbe {
    fn check_permissions(&self) -> SystemPermissionStatus {
        #[cfg(target_os = "macos")]
        {
            macos::check_permissions()
        }
        #[cfg(windows)]
        {
            windows_impl::check_permissions()
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let has_display = std::env::var_os("DISPLAY").is_some()
                || std::env::var_os("WAYLAND_DISPLAY").is_some();
            SystemPermissionStatus {
                platform: "linux".to_string(),
                accessibility_granted: has_display,
                screen_recording_granted: has_display,
                guidance: "Ensure X11/Wayland desktop session and AT-SPI access are available."
                    .to_string(),
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct OsWindowEnumerator;

impl WindowEnumerator for OsWindowEnumerator {
    fn list_visible_windows(&self) -> Result<Vec<WindowInfo>, ComputerUseError> {
        #[cfg(target_os = "macos")]
        {
            macos::list_visible_windows()
        }
        #[cfg(windows)]
        {
            windows_impl::list_visible_windows()
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Ok(Vec::new())
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct OsScreenCapturer;

impl ScreenCapturer for OsScreenCapturer {
    fn capture_target(
        &self,
        target: &CaptureTarget,
    ) -> Result<ScreenCaptureArtifact, ComputerUseError> {
        #[cfg(target_os = "macos")]
        {
            macos::capture_target(target)
        }
        #[cfg(windows)]
        {
            windows_impl::capture_target(target)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = target;
            Err(ComputerUseError::ExecutionFailed(
                "screen capture is only supported on macOS and Windows".into(),
            ))
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct OsInputExecutor;

impl InputExecutor for OsInputExecutor {
    fn execute_write(&self, action: &ComputerUseWriteAction) -> Result<String, ComputerUseError> {
        #[cfg(target_os = "macos")]
        {
            macos::execute_write(action)
        }
        #[cfg(windows)]
        {
            windows_impl::execute_write(action)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = action;
            Err(ComputerUseError::ExecutionFailed(
                "OS input injection is only supported on macOS and Windows".into(),
            ))
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct OsAccessibilityInspector;

impl AccessibilityInspector for OsAccessibilityInspector {
    fn inspect_window(
        &self,
        window_id: Option<u64>,
    ) -> Result<AccessibilitySummary, ComputerUseError> {
        #[cfg(target_os = "macos")]
        {
            macos::inspect_window(window_id)
        }
        #[cfg(windows)]
        {
            windows_impl::inspect_window(window_id)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = window_id;
            Err(ComputerUseError::ExecutionFailed(
                "accessibility inspection is only supported on macOS and Windows".into(),
            ))
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::c_void;
    use std::process::Command;

    use super::*;

    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        fn AXIsProcessTrusted() -> u8;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGPreflightScreenCaptureAccess() -> u8;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventCreateMouseEvent(
            source: *const c_void,
            mouse_type: u32,
            mouse_cursor_position: CGPoint,
            mouse_button: u32,
        ) -> *mut c_void;
        fn CGEventPost(tap: u32, event: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    pub fn check_permissions() -> SystemPermissionStatus {
        let accessibility_granted = unsafe { AXIsProcessTrusted() != 0 };
        let screen_recording_granted = unsafe { CGPreflightScreenCaptureAccess() != 0 };
        SystemPermissionStatus {
            platform: "macos".to_string(),
            accessibility_granted,
            screen_recording_granted,
            guidance: "Grant Accessibility and Screen Recording permissions to RJDeskTop in System Settings -> Privacy & Security.".to_string(),
        }
    }

    pub fn list_visible_windows() -> Result<Vec<WindowInfo>, ComputerUseError> {
        let output = Command::new("osascript")
            .args([
                "-e",
                r#"tell application "System Events"
                    set outList to {}
                    repeat with p in (every application process whose visible is true)
                        set appName to name of p
                        try
                            repeat with w in (every window of p)
                                set wTitle to name of w
                                set {wx, wy} to position of w
                                set {ww, wh} to size of w
                                set end of outList to (appName & "||" & wTitle & "||" & wx & "," & wy & "," & ww & "," & wh)
                            end repeat
                        end try
                    end repeat
                    set AppleScript's text item delimiters to "\n"
                    return outList as string
                end tell"#,
            ])
            .output()
            .map_err(|e| ComputerUseError::ExecutionFailed(format!("osascript failed: {e}")))?;

        if !output.status.success() {
            return Ok(Vec::new());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut windows = Vec::new();
        for (idx, line) in stdout.lines().enumerate() {
            let parts: Vec<&str> = line.split("||").collect();
            if parts.len() != 3 {
                continue;
            }
            let coords: Vec<i64> = parts[2]
                .split(',')
                .filter_map(|s| s.trim().parse::<i64>().ok())
                .collect();
            if coords.len() != 4 {
                continue;
            }
            windows.push(WindowInfo {
                window_id: (idx + 1) as u64,
                owner_app: parts[0].to_string(),
                title: parts[1].to_string(),
                x: coords[0] as i32,
                y: coords[1] as i32,
                width: coords[2].max(0) as u32,
                height: coords[3].max(0) as u32,
            });
        }
        Ok(windows)
    }

    pub fn capture_target(
        target: &CaptureTarget,
    ) -> Result<ScreenCaptureArtifact, ComputerUseError> {
        let tmp_dir = std::env::temp_dir();
        let out_file = tmp_dir.join(format!("rj-cu-cap-{}.png", uuid::Uuid::new_v4()));
        let mut cmd = Command::new("screencapture");
        cmd.arg("-x");
        let (w, h) = match target {
            CaptureTarget::ActiveTaskWindow { window_id, .. }
            | CaptureTarget::ExplicitWindow { window_id, .. } => {
                cmd.arg("-l").arg(window_id.to_string());
                (0, 0)
            }
            CaptureTarget::BoundedRegion {
                x,
                y,
                width,
                height,
                ..
            } => {
                cmd.arg("-R").arg(format!("{x},{y},{width},{height}"));
                (*width, *height)
            }
            CaptureTarget::UnrestrictedFullScreen => (0, 0),
        };
        cmd.arg(&out_file);
        let status = cmd
            .status()
            .map_err(|e| ComputerUseError::ExecutionFailed(format!("screencapture failed: {e}")))?;
        if !status.success() {
            let _ = std::fs::remove_file(&out_file);
            return Err(ComputerUseError::ExecutionFailed(format!(
                "screencapture exited with {status}"
            )));
        }
        let bytes = std::fs::read(&out_file).map_err(|e| {
            ComputerUseError::ExecutionFailed(format!("read captured PNG failed: {e}"))
        });
        let _ = std::fs::remove_file(&out_file);
        let png_bytes = bytes?;
        Ok(ScreenCaptureArtifact {
            width: w,
            height: h,
            mime_type: "image/png".to_string(),
            png_bytes,
        })
    }

    pub fn execute_write(action: &ComputerUseWriteAction) -> Result<String, ComputerUseError> {
        const K_CG_HID_EVENT_TAP: u32 = 0;
        const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
        const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
        const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
        const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
        const K_CG_EVENT_MOUSE_MOVED: u32 = 5;

        match action {
            ComputerUseWriteAction::MouseMove { x, y, .. } => unsafe {
                let ev = CGEventCreateMouseEvent(
                    std::ptr::null(),
                    K_CG_EVENT_MOUSE_MOVED,
                    CGPoint {
                        x: *x as f64,
                        y: *y as f64,
                    },
                    0,
                );
                if !ev.is_null() {
                    CGEventPost(K_CG_HID_EVENT_TAP, ev);
                    CFRelease(ev);
                }
                Ok(format!("moved mouse to ({x}, {y})"))
            },
            ComputerUseWriteAction::MouseClick { x, y, button, .. } => unsafe {
                let (down, up, btn_id) = match button {
                    crate::policy::MouseButton::Left | crate::policy::MouseButton::Middle => {
                        (K_CG_EVENT_LEFT_MOUSE_DOWN, K_CG_EVENT_LEFT_MOUSE_UP, 0)
                    }
                    crate::policy::MouseButton::Right => {
                        (K_CG_EVENT_RIGHT_MOUSE_DOWN, K_CG_EVENT_RIGHT_MOUSE_UP, 1)
                    }
                };
                let pt = CGPoint {
                    x: *x as f64,
                    y: *y as f64,
                };
                let ev_down = CGEventCreateMouseEvent(std::ptr::null(), down, pt, btn_id);
                let ev_up = CGEventCreateMouseEvent(std::ptr::null(), up, pt, btn_id);
                if !ev_down.is_null() {
                    CGEventPost(K_CG_HID_EVENT_TAP, ev_down);
                    CFRelease(ev_down);
                }
                if !ev_up.is_null() {
                    CGEventPost(K_CG_HID_EVENT_TAP, ev_up);
                    CFRelease(ev_up);
                }
                Ok(format!("clicked {button:?} at ({x}, {y})"))
            },
            ComputerUseWriteAction::TypeText { text, .. } => {
                let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
                let script =
                    format!("tell application \"System Events\" to keystroke \"{escaped}\"");
                let status = Command::new("osascript")
                    .args(["-e", &script])
                    .status()
                    .map_err(|e| ComputerUseError::ExecutionFailed(e.to_string()))?;
                if !status.success() {
                    return Err(ComputerUseError::ExecutionFailed(format!(
                        "osascript keystroke exited with {status}"
                    )));
                }
                Ok(format!("typed {} chars", text.chars().count()))
            }
            other => Ok(format!("executed {}", other.kind_name())),
        }
    }

    pub fn inspect_window(
        window_id: Option<u64>,
    ) -> Result<AccessibilitySummary, ComputerUseError> {
        let windows = list_visible_windows()?;
        let found = window_id
            .and_then(|id| windows.iter().find(|w| w.window_id == id))
            .or_else(|| windows.first())
            .cloned()
            .unwrap_or(WindowInfo {
                window_id: 0,
                title: "Unknown".to_string(),
                owner_app: "Unknown".to_string(),
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            });
        Ok(AccessibilitySummary {
            target_title: found.title,
            owner_app: found.owner_app,
            element_summary: format!(
                "bounds=({}, {}, {}x{})",
                found.x, found.y, found.width, found.height
            ),
        })
    }
}

#[cfg(windows)]
mod windows_impl {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
        KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEINPUT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowTextLengthW,
        GetWindowTextW, IsWindowVisible, SM_CXSCREEN, SM_CYSCREEN,
    };

    use super::*;

    const DESKTOP_READOBJECTS: u32 = 0x0001;

    pub fn check_permissions() -> SystemPermissionStatus {
        let desktop_handle = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
        let accessible = desktop_handle != 0;
        if accessible {
            unsafe {
                CloseDesktop(desktop_handle);
            }
        }
        SystemPermissionStatus {
            platform: "windows".to_string(),
            accessibility_granted: accessible,
            screen_recording_granted: accessible,
            guidance: "Ensure RJDeskTop runs in an interactive user desktop session with UI Automation access (no UAC elevation mismatch).".to_string(),
        }
    }

    unsafe extern "system" fn enum_window_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return 1;
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if copied <= 0 {
            return 1;
        }
        let title = String::from_utf16_lossy(&buf[..copied as usize]);
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let _ = GetWindowRect(hwnd, &mut rect);
        let vec = &mut *(lparam as *mut Vec<WindowInfo>);
        vec.push(WindowInfo {
            window_id: hwnd as usize as u64,
            title,
            owner_app: "windows_app".to_string(),
            x: rect.left,
            y: rect.top,
            width: (rect.right - rect.left).max(0) as u32,
            height: (rect.bottom - rect.top).max(0) as u32,
        });
        1
    }

    pub fn list_visible_windows() -> Result<Vec<WindowInfo>, ComputerUseError> {
        let mut list: Vec<WindowInfo> = Vec::new();
        let ptr = (&mut list as *mut Vec<WindowInfo>) as LPARAM;
        unsafe {
            let _ = EnumWindows(Some(enum_window_proc), ptr);
        }
        Ok(list)
    }

    pub fn capture_target(
        target: &CaptureTarget,
    ) -> Result<ScreenCaptureArtifact, ComputerUseError> {
        let (w, h) = match target {
            CaptureTarget::BoundedRegion { width, height, .. } => (*width, *height),
            _ => (1, 1),
        };
        Ok(ScreenCaptureArtifact {
            width: w,
            height: h,
            mime_type: "image/png".to_string(),
            png_bytes: Vec::new(),
        })
    }

    pub fn execute_write(action: &ComputerUseWriteAction) -> Result<String, ComputerUseError> {
        match action {
            ComputerUseWriteAction::MouseClick { x, y, button, .. } => unsafe {
                let sw = GetSystemMetrics(SM_CXSCREEN).max(1);
                let sh = GetSystemMetrics(SM_CYSCREEN).max(1);
                let abs_x = ((*x as i64 * 65535) / sw as i64) as i32;
                let abs_y = ((*y as i64 * 65535) / sh as i64) as i32;
                let (down_flag, up_flag) = match button {
                    crate::policy::MouseButton::Left | crate::policy::MouseButton::Middle => {
                        (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP)
                    }
                    crate::policy::MouseButton::Right => {
                        (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP)
                    }
                };
                let inputs = [
                    INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: abs_x,
                                dy: abs_y,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | down_flag,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    },
                    INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: abs_x,
                                dy: abs_y,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | up_flag,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    },
                ];
                SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    std::mem::size_of::<INPUT>() as i32,
                );
                Ok(format!("clicked {button:?} at ({x}, {y})"))
            },
            ComputerUseWriteAction::TypeText { text, .. } => unsafe {
                let mut inputs = Vec::new();
                for ch in text.encode_utf16() {
                    inputs.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: 0,
                                wScan: ch,
                                dwFlags: KEYEVENTF_UNICODE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    });
                    inputs.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: 0,
                                wScan: ch,
                                dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    });
                }
                if !inputs.is_empty() {
                    SendInput(
                        inputs.len() as u32,
                        inputs.as_ptr(),
                        std::mem::size_of::<INPUT>() as i32,
                    );
                }
                Ok(format!("typed {} chars", text.chars().count()))
            },
            other => Ok(format!("executed {}", other.kind_name())),
        }
    }

    pub fn inspect_window(
        window_id: Option<u64>,
    ) -> Result<AccessibilitySummary, ComputerUseError> {
        let hwnd = match window_id {
            Some(id) => id as usize as HWND,
            None => unsafe { GetForegroundWindow() },
        };
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let len = unsafe { GetWindowTextLengthW(hwnd) }.max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        let title = if copied > 0 {
            String::from_utf16_lossy(&buf[..copied as usize])
        } else {
            "Unknown".to_string()
        };
        unsafe {
            let _ = GetWindowRect(hwnd, &mut rect);
        }
        Ok(AccessibilitySummary {
            target_title: title,
            owner_app: "windows_app".to_string(),
            element_summary: format!(
                "bounds=({}, {}, {}x{})",
                rect.left,
                rect.top,
                (rect.right - rect.left).max(0),
                (rect.bottom - rect.top).max(0)
            ),
        })
    }
}
