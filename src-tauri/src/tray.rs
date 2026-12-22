//! The icon near the clock. A closed window does not stop the program: it goes on watching the network, syncing and reminding.
use tauri::{
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, Window,
};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_dialog::DialogExt;
use xui_fleet_core::{app::note, profiles};

const ID: &str = "main";

pub fn build(app: &AppHandle) -> tauri::Result<()> {
    let auto = app.autolaunch().is_enabled().unwrap_or(false);
    let open = MenuItem::with_id(app, "open", "Открыть xui-fleet", true, None::<&str>)?;
    let login = CheckMenuItem::with_id(
        app,
        "login",
        "Запускать при входе в систему",
        true,
        auto,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(app, "quit", "Выйти", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&open, &login, &PredefinedMenuItem::separator(app)?, &quit],
    )?;
    let mut tray = TrayIconBuilder::with_id(ID)
        .tooltip("xui-fleet")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"));
    if cfg!(target_os = "macos") {
        // the menu bar wants a black glyph on transparency: macOS colours it for a light or a dark bar itself
        tray = tray.icon_templated(tauri::include_image!("icons/tray.png"));
    } else if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.on_menu_event(move |app, event| match event.id().as_ref() {
        "open" => show(app),
        "login" => {
            let on = app.autolaunch().is_enabled().unwrap_or(false);
            let done = if on {
                app.autolaunch().disable()
            } else {
                app.autolaunch().enable()
            };
            if let Err(e) = done {
                note(&format!("запуск при входе в систему: {e}"));
            }
            let _ = login.set_checked(app.autolaunch().is_enabled().unwrap_or(on));
        }
        "quit" => app.exit(0),
        _ => {}
    })
    .on_tray_icon_event(|tray, event| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = event
        {
            if !cfg!(target_os = "macos") {
                show(tray.app_handle());
            }
        }
    })
    .build(app)?;
    Ok(())
}

pub fn show(app: &AppHandle) {
    let back = dock(app, true);
    // the Dock change is queued on the main thread; queued after it, the window comes forward once the program may lead
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        #[cfg(target_os = "macos")]
        if back {
            // macOS keeps the menu bar of the program before until this one gives way and comes back
            give_way();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(150));
                let h = handle.clone();
                let _ = handle.run_on_main_thread(move || front(&h));
            });
            return;
        }
        let _ = back;
        front(&handle);
    });
}

fn front(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

#[cfg(target_os = "macos")]
fn give_way() {
    use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication};
    let dock = NSRunningApplication::runningApplicationsWithBundleIdentifier(
        &objc2_foundation::NSString::from_str("com.apple.dock"),
    );
    if let Some(dock) = dock.firstObject() {
        dock.activateWithOptions(NSApplicationActivationOptions::empty());
    }
}

/// The window is being closed: true — it was only hidden. Without the icon there would be no way back, so then it really closes.
pub fn closing(window: &Window) -> bool {
    let app = window.app_handle();
    if app.tray_by_id(ID).is_none() || window.hide().is_err() {
        return false;
    }
    dock(app, false);
    let told = profiles::app_dir().join("tray-told");
    if !told.exists() {
        let _ = std::fs::write(told, "");
        app.dialog()
            .message("xui-fleet продолжает работать в фоне: следит за сетью, синхронизирует данные и присылает напоминания.\n\nОткрыть окно или выйти можно через значок рядом с часами.")
            .title("xui-fleet")
            .show(|_| {});
    }
    true
}

/// macOS: the program is in the Dock only while its window is open; in the background it lives at the clock, as programs of the
/// menu bar do. Elsewhere the taskbar follows the window by itself. True — the program was out of the Dock until now.
pub fn dock(app: &AppHandle, visible: bool) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        static OUT: AtomicBool = AtomicBool::new(false);
        if OUT.swap(!visible, Ordering::Relaxed) == !visible {
            return false;
        }
        let policy = if visible {
            tauri::ActivationPolicy::Regular
        } else {
            tauri::ActivationPolicy::Accessory
        };
        if let Err(e) = app.set_activation_policy(policy) {
            note(&format!("значок в Dock: {e}"));
        }
        visible
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, visible);
        false
    }
}
