//! RegisterHotKey and UnregisterHotKey must run on the thread that owns the message queue.
#![allow(unsafe_code)]

use std::ptr::null_mut;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use keyfold_shortcuts::{ACTIONS, ALT, Action, PRIMARY, SHIFT};
use serde_json::Value;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_MOUSE, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey, SendInput, UnregisterHotKey,
    VK_OEM_1, VK_OEM_2, VK_OEM_4, VK_OEM_5, VK_OEM_6, VK_OEM_7,
    VK_OEM_COMMA, VK_OEM_MINUS, VK_OEM_PERIOD, VK_OEM_PLUS,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetMessageW, GetWindowTextW, GetWindowThreadProcessId, IsIconic,
    MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, SW_RESTORE, SetForegroundWindow,
    ShowWindowAsync, WM_APP, WM_HOTKEY, WM_QUIT,
};
use super::{Change, FAILED, Shared};

fn register(code: u16) -> bool {
    let mut flags = MOD_NOREPEAT;
    if code & PRIMARY != 0 { flags |= MOD_CONTROL; }
    if code & SHIFT != 0 { flags |= MOD_SHIFT; }
    if code & ALT != 0 { flags |= MOD_ALT; }
    let vk = match code as u8 {
        b'\\' => VK_OEM_5,
        b'-' => VK_OEM_MINUS,
        b'=' => VK_OEM_PLUS,
        b'[' => VK_OEM_4,
        b']' => VK_OEM_6,
        b';' => VK_OEM_1,
        b'\'' => VK_OEM_7,
        b',' => VK_OEM_COMMA,
        b'.' => VK_OEM_PERIOD,
        b'/' => VK_OEM_2,
        key => u16::from(key),
    };
    // A null HWND delivers only a registered chord to this thread, never raw typing.
    unsafe { RegisterHotKey(null_mut(), i32::from(code), flags, u32::from(vk)) != 0 }
}

fn unregister(code: u16) {
    unsafe { UnregisterHotKey(null_mut(), i32::from(code)); }
}

#[derive(Default)]
pub(super) struct Window {
    handle: usize,
    pid: u32,
    recording: Option<Instant>,
}

fn window_pid(window: HWND) -> Option<u32> {
    let mut title = [0u16; 256];
    let mut pid = 0;
    // Win32 validates the handle. Both output buffers live through these synchronous calls.
    unsafe {
        GetWindowThreadProcessId(window, &mut pid);
        GetWindowTextW(window, title.as_mut_ptr(), title.len() as i32);
    }
    (pid != 0 && String::from_utf16_lossy(&title).starts_with(crate::platform_win::WINDOW_TITLE)).then_some(pid)
}

pub(super) fn foreground() -> usize {
    unsafe { GetForegroundWindow() as usize }
}

/// Windows lets a process take the foreground only right after it handled input. A request from
/// the browser arrives over a pipe, so send an empty mouse event first. It moves and clicks nothing.
/// If Windows still refuses, the taskbar button flashes and the window waits for the user.
pub(super) fn activate(window: usize) {
    let window = window as HWND;
    // SAFETY: Win32 validates the handle. INPUT is plain data, and zero is a valid mouse event.
    unsafe {
        let input = INPUT { r#type: INPUT_MOUSE, ..std::mem::zeroed() };
        SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
        if IsIconic(window) != 0 { ShowWindowAsync(window, SW_RESTORE); }
        SetForegroundWindow(window);
    }
}

impl Window {
    pub(super) fn focus(&mut self, recording: bool) {
        self.recording = None;
        let window = unsafe { GetForegroundWindow() };
        if let Some(pid) = window_pid(window) {
            self.handle = window as usize;
            self.pid = pid;
            self.recording = recording.then(Instant::now);
        }
    }

    fn capturing(&self) -> bool {
        self.recording.is_some_and(|start| start.elapsed() < Duration::from_secs(30))
            && self.handle == unsafe { GetForegroundWindow() } as usize
    }

    pub(super) fn show(&self, port: u16, suffix: &str) {
        if self.handle != 0 && window_pid(self.handle as HWND) == Some(self.pid) {
            activate(self.handle);
        } else {
            // A reopened app must still present its existing cookie. Never replay the bootstrap.
            crate::platform_win::launch_desktop_window(&format!("http://127.0.0.1:{port}/{suffix}"));
        }
    }
}

fn dispatch(shared: &Shared, code: u16, port: u16) {
    let Ok(mut state) = shared.state.lock() else { return };
    if !state.registered.contains(&code) { return; }
    if state.window.capturing() {
        state.window.recording = None;
        shared.notify(&mut state, "capture", code);
        return;
    }
    let action = ACTIONS.into_iter().zip(state.bindings).find(|(_, key)| *key == code).map(|(a, _)| a);
    match action {
        Some(Action::GlobalLock) => {
            shared.vault.lock_current_session();
            shared.notify(&mut state, "lock", 0);
        }
        Some(Action::OpenSettings) => {
            state.window.show(port, "#settings");
            // A settings notification can supersede an unread lock notification.
            let event = if shared.vault.is_unlocked() { "settings" } else { "settingsLocked" };
            shared.notify(&mut state, event, 0);
        }
        Some(Action::QuickSearch | Action::Show) => {
            let search = action == Some(Action::QuickSearch) && shared.vault.is_unlocked();
            state.window.show(port, if search { "#search" } else { "" });
            if search { shared.notify(&mut state, "quick", 0); }
        }
        _ => {}
    }
}

// A hidden top-level window receives suspend broadcasts as well as lock and
// session-disconnect notifications. Use the existing native message thread so
// locking does not depend on Edge being awake or any UI window being open.
const SYSTEM_LOCK: u32 = WM_APP + 1;

mod session {
    use super::{GetCurrentThreadId, HWND, PostThreadMessageW, SYSTEM_LOCK, null_mut};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    use windows_sys::core::w;

    unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> isize {
        let event = wp as u32;
        if (msg == WM_WTSSESSION_CHANGE && matches!(event, WTS_SESSION_LOCK | WTS_REMOTE_DISCONNECT | WTS_CONSOLE_DISCONNECT))
            || (msg == WM_POWERBROADCAST && matches!(event, PBT_APMSUSPEND | PBT_APMRESUMEAUTOMATIC))
        {
            // Never take the vault mutex from a reentrant window callback.
            unsafe { PostThreadMessageW(GetCurrentThreadId(), SYSTEM_LOCK, 0, 0); }
        }
        unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
    }

    pub(super) struct Listener(HWND);
    impl Listener {
        pub(super) fn new() -> Self {
            // SAFETY: class and procedure live for the process lifetime. All
            // HWND operations happen on the thread that owns the message pump.
            unsafe {
                let class = w!("Keyfold.SessionLock");
                let module = GetModuleHandleW(std::ptr::null());
                let wc = WNDCLASSW { hInstance: module, lpszClassName: class,
                    lpfnWndProc: Some(proc), ..std::mem::zeroed() };
                RegisterClassW(&wc);
                let hwnd = CreateWindowExW(0, class, class, WS_POPUP, 0, 0, 0, 0,
                                           null_mut(), null_mut(), module, std::ptr::null());
                if !hwnd.is_null() { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION); }
                Self(hwnd)
            }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WTSUnRegisterSessionNotification(self.0);
                    DestroyWindow(self.0);
                }
            }
        }
    }
}

type Request = (Change, mpsc::Sender<Result<Value, String>>);

pub(super) struct Worker {
    id: u32,
    changes: mpsc::Sender<Request>,
}

impl Worker {
    pub(super) fn start(shared: Arc<Shared>, port: u16) -> Option<Self> {
        let (changes, requests) = mpsc::channel::<Request>();
        let (ready, started) = mpsc::channel();
        std::thread::Builder::new().name("keyfold-shortcuts".into()).spawn(move || {
            // PeekMessage initializes the thread queue before the first PostThreadMessage.
            let mut message: MSG = unsafe { std::mem::zeroed() };
            unsafe { PeekMessageW(&mut message, null_mut(), 0, 0, PM_NOREMOVE); }
            if let Ok(mut state) = shared.state.lock() {
                let _ = state.apply(None, register, unregister);
            }
            let _listener = session::Listener::new();
            if ready.send(unsafe { GetCurrentThreadId() }).is_err() { return; }
            while unsafe { GetMessageW(&mut message, null_mut(), 0, 0) } > 0 {
                match message.message {
                    SYSTEM_LOCK => {
                        shared.vault.lock_current_session();
                        if let Ok(mut state) = shared.state.lock() {
                            shared.notify(&mut state, "lock", 0);
                        }
                    }
                    WM_HOTKEY => dispatch(&shared, message.wParam as u16, port),
                    WM_APP => {
                        for (change, reply) in requests.try_iter() {
                            let _ = reply.send(shared.update(change, register, unregister));
                        }
                    }
                    _ => { unsafe { windows_sys::Win32::UI::WindowsAndMessaging::DispatchMessageW(&message); } }
                }
            }
            if let Ok(state) = shared.state.lock() {
                state.registered.iter().copied().for_each(unregister);
            }
        }).ok()?;
        Some(Self { id: started.recv().ok()?, changes })
    }

    pub(super) fn update(&self, change: Change) -> Result<Value, String> {
        let (reply, response) = mpsc::channel();
        self.changes.send((change, reply)).map_err(|_| FAILED)?;
        if unsafe { PostThreadMessageW(self.id, WM_APP, 0, 0) } == 0 { return Err(FAILED.into()); }
        response.recv_timeout(Duration::from_secs(3)).map_err(|_| FAILED)?
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        unsafe { PostThreadMessageW(self.id, WM_QUIT, 0, 0); }
    }
}
