#![windows_subsystem = "windows"]

mod chrome;
mod theme;
mod ui;

use eframe::egui;
use eframe::egui_wgpu::{WgpuSetup, WgpuSetupCreateNew};

fn main() {
    if let Err(message) = run() {
        use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
        use windows::core::HSTRING;
        let text = HSTRING::from(format!("Vanish could not start.\n\n{message}"));
        unsafe { MessageBoxW(None, &text, &HSTRING::from("Vanish"), MB_ICONERROR) };
    }
}

fn run() -> Result<(), String> {
    vanish::update::clean_up();
    #[allow(unused_mut)]
    let mut env = vanish::env::Env::live().map_err(|e| e.to_string())?;
    // For trying removals on made-up folders instead of the real ones.
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os("VANISH_SANDBOX") {
        env = vanish::env::Env::sandbox(root.as_ref(), "window");
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Vanish")
        .with_inner_size([1060.0, 720.0])
        .with_min_inner_size([820.0, 540.0]);
    if let Some(icon) = ui::own_icon(64) {
        viewport = viewport.with_icon(icon);
    }

    let mut setup = WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup.power_preference = wgpu::PowerPreference::LowPower;
    // The default reserves large blocks of memory up front, as a game would want.
    let describe = setup.device_descriptor.clone();
    setup.device_descriptor = std::sync::Arc::new(move |adapter| wgpu::DeviceDescriptor {
        memory_hints: wgpu::MemoryHints::MemoryUsage,
        ..describe(adapter)
    });
    let mut options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    options.wgpu_options.wgpu_setup = WgpuSetup::CreateNew(setup);

    eframe::run_native("Vanish", options, Box::new(|cc| Ok(Box::new(ui::Ui::new(env, cc)))))
        .map_err(|e| e.to_string())
}
