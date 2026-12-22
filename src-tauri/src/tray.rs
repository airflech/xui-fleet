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
    if let Some(icon) = app.default_window_icon() {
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
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// The window is being closed: true — it was only hidden. Without the icon there would be no way back, so then it really closes.
pub fn closing(window: &Window) -> bool {
    let app = window.app_handle();
    if app.tray_by_id(ID).is_none() || window.hide().is_err() {
        return false;
    }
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
