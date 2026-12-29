//! Puts the title bar inside the app while leaving the window a normal one.
//!
//! The frame stays, so Windows still does the shadow, rounded corners,
//! snapping, animations and resizing. We only take over the strip at the top,
//! and tell Windows which part of it is the caption and which is the maximise
//! button (that is what makes the snap layouts appear).

use eframe::egui;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use wgpu::rwh::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::ScreenToClient;
use windows::Win32::UI::Controls::WM_MOUSELEAVE;
use windows::Win32::UI::HiDpi::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

struct Zones {
    height: i32,
    maximise: [i32; 4],
    controls: Vec<[i32; 4]>,
}

static ORIGINAL: AtomicIsize = AtomicIsize::new(0);
static CONTEXT: OnceLock<egui::Context> = OnceLock::new();
static ZONES: Mutex<Zones> = Mutex::new(Zones { height: 0, maximise: [0; 4], controls: Vec::new() });
static HOVERED: AtomicBool = AtomicBool::new(false);
static PRESSED: AtomicBool = AtomicBool::new(false);

pub fn install(cc: &eframe::CreationContext<'_>) {
    let Ok(handle) = cc.window_handle() else { return };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else { return };
    let hwnd = HWND(handle.hwnd.get() as *mut _);
    let _ = CONTEXT.set(cc.egui_ctx.clone());
    unsafe {
        ORIGINAL.store(GetWindowLongPtrW(hwnd, GWLP_WNDPROC), Relaxed);
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, window_proc as *const () as isize);
        // Makes Windows ask for the frame's size again.
        let flags = SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE;
        let _ = SetWindowPos(hwnd, None, 0, 0, 0, 0, flags);
    }
}

/// Called every frame with where things ended up.
pub fn set_zones(ctx: &egui::Context, height: f32, maximise: egui::Rect, controls: &[egui::Rect]) {
    let scale = ctx.pixels_per_point();
    let px = |r: &egui::Rect| {
        [r.left(), r.top(), r.right(), r.bottom()].map(|v| (v * scale).round() as i32)
    };
    if let Ok(mut z) = ZONES.lock() {
        z.height = (height * scale).round() as i32;
        z.maximise = px(&maximise);
        z.controls = controls.iter().map(px).collect();
    }
}

/// Windows owns the mouse over the maximise button, so egui cannot tell.
pub fn maximise_state() -> (bool, bool) {
    (HOVERED.load(Relaxed), PRESSED.load(Relaxed))
}

fn set(flag: &AtomicBool, on: bool) {
    if flag.swap(on, Relaxed) != on
        && let Some(ctx) = CONTEXT.get()
    {
        ctx.request_repaint();
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let on_maximise = w.0 == HTMAXBUTTON as usize;
    unsafe {
        let next = || {
            let original: WNDPROC = std::mem::transmute(ORIGINAL.load(Relaxed));
            CallWindowProcW(original, hwnd, msg, w, l)
        };
        match msg {
            WM_NCCALCSIZE if w.0 != 0 => {
                let rect = &raw mut (*(l.0 as *mut NCCALCSIZE_PARAMS)).rgrc[0];
                let top = (*rect).top;
                let result = next();
                // A maximised window hangs over the screen edge by its frame.
                (*rect).top = top + if IsZoomed(hwnd).as_bool() { frame(hwnd) } else { 0 };
                return result;
            }
            WM_NCHITTEST => {
                let result = next();
                if result.0 == HTCLIENT as isize {
                    return LRESULT(hit(hwnd, l) as isize);
                }
                return result;
            }
            WM_NCMOUSEMOVE => {
                set(&HOVERED, on_maximise);
                let mut track = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE | TME_NONCLIENT,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                let _ = TrackMouseEvent(&mut track);
            }
            WM_NCMOUSELEAVE | WM_MOUSEMOVE | WM_MOUSELEAVE => {
                set(&HOVERED, false);
                set(&PRESSED, false);
            }
            // Handled here, or Windows would draw its own old-style button.
            WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK if on_maximise => {
                set(&PRESSED, true);
                return LRESULT(0);
            }
            WM_NCLBUTTONUP if on_maximise => {
                if PRESSED.load(Relaxed) {
                    set(&PRESSED, false);
                    let command = if IsZoomed(hwnd).as_bool() { SW_RESTORE } else { SW_MAXIMIZE };
                    let _ = ShowWindow(hwnd, command);
                }
                return LRESULT(0);
            }
            _ => {}
        }
        next()
    }
}

unsafe fn frame(hwnd: HWND) -> i32 {
    unsafe {
        let dpi = GetDpiForWindow(hwnd);
        GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
    }
}

unsafe fn hit(hwnd: HWND, l: LPARAM) -> u32 {
    let mut p = POINT { x: l.0 as i16 as i32, y: (l.0 >> 16) as i16 as i32 };
    let (zoomed, edge) = unsafe {
        let _ = ScreenToClient(hwnd, &mut p);
        (IsZoomed(hwnd).as_bool(), frame(hwnd))
    };
    let Ok(z) = ZONES.lock() else { return HTCLIENT };
    if p.y >= z.height {
        return HTCLIENT;
    }
    if !zoomed && p.y < edge {
        return HTTOP;
    }
    let inside = |r: &[i32; 4]| p.x >= r[0] && p.x < r[2] && p.y >= r[1] && p.y < r[3];
    if inside(&z.maximise) {
        HTMAXBUTTON
    } else if z.controls.iter().any(inside) {
        HTCLIENT
    } else {
        HTCAPTION
    }
}
