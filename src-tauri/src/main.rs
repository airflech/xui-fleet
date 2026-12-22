//! The window of xui-fleet: shows the page and passes its requests to the engine. No web server, no open port.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
mod appmenu;
mod desktop;
mod tray;

use serde_json::{json, Value};
use std::sync::Arc;
use tauri::{Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use xui_fleet_core::{
    app::{job::Done, note, App},
    legacy, profiles, ssh,
};

/// Autostart: only the icon in the tray, no window.
const HIDDEN: &str = "--hidden";

/// Every request of the page: a path, and a body when it changes something.
#[tauri::command]
async fn api(app: State<'_, Arc<App>>, path: String, body: Option<Value>) -> Result<Value, String> {
    let app = app.inner().clone();
    let answer = tauri::async_runtime::spawn_blocking(move || app.answer(&path, body)).await;
    Ok(match answer {
        Ok(Ok(value)) => value,
        Ok(Err(e)) => json!({"error": format!("{e:#}")}),
        Err(_) => json!({"error": "внутренний сбой программы"}),
    })
}

fn start(tauri: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let base = profiles::base_config();
    let old = legacy::waiting();
    let desktop = desktop::System(tauri.handle().clone());
    let app = App::new(&base, ssh::real(), Box::new(desktop));
    tauri.manage(app.clone());

    let hidden = std::env::args().any(|a| a == HIDDEN);
    let window = WebviewWindowBuilder::new(tauri, "main", WebviewUrl::default())
        .title("xui-fleet")
        .inner_size(1240.0, 860.0)
        .min_inner_size(420.0, 520.0)
        .center()
        .visible(!hidden)
        .disable_drag_drop_handler()
        // links go to the person's browser (see core.js); whatever slips through stays out of this window
        .on_navigation(|url| {
            matches!(url.scheme(), "tauri" | "about") || url.host_str() == Some("tauri.localhost")
        });
    window.build()?;
    match tray::build(tauri.handle()) {
        Ok(()) if hidden => {
            tray::dock(tauri.handle(), false); // autostart: only the icon at the clock
        }
        Ok(()) => {}
        Err(e) => note(&format!("значок в области уведомлений недоступен: {e}")),
    }

    let begin = {
        let app = app.clone();
        move || app.start_background()
    };
    let Some((settings, data)) = old else {
        legacy::done()?;
        begin();
        return Ok(());
    };
    // the first start after the version that opened in a browser
    let scope = base.display().to_string();
    app.job.start("Перенос данных из прежней версии", &scope, move |log| {
        log(format!("нашёл прежнюю версию: {}", settings.display()));
        legacy::adopt(&settings, &data, log)?;
        legacy::done()?;
        begin();
        Ok(Done::Text("Готово: всё на месте. Прежнюю версию больше не запускайте; её папка не изменена, позже её можно удалить.".into()))
    });
    Ok(())
}

fn main() {
    std::panic::set_hook(Box::new(|info| note(&format!("сбой: {info}")))); // there is no console to see it in
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            tray::show(app)
        }))
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .args([HIDDEN])
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![api])
        .setup(start)
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if tray::closing(window) {
                    api.prevent_close();
                }
            }
        });
    #[cfg(target_os = "macos")]
    let builder = builder.menu(appmenu::build);
    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(e) => {
            note(&format!("приложение не запустилось: {e}"));
            std::process::exit(1);
        }
    };
    app.run(|_app, _event| {
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen { .. } = _event {
            tray::show(_app);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = RunEvent::Exit;
    });
}
