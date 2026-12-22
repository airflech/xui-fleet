//! The menu bar of macOS, in Russian: the window library's own one is in English. Windows and Linux have none.
use tauri::{
    menu::{AboutMetadata, Menu, PredefinedMenuItem, Submenu},
    AppHandle, Runtime,
};

pub fn build<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<Menu<R>> {
    let sep = || PredefinedMenuItem::separator(app);
    let about = AboutMetadata {
        name: Some("xui-fleet".into()),
        version: Some(app.package_info().version.to_string()),
        copyright: Some("© xui-fleet contributors, MIT License".into()),
        ..Default::default()
    };
    let program = Submenu::with_items(
        app,
        "xui-fleet",
        true,
        &[
            &PredefinedMenuItem::about(app, Some("О программе xui-fleet"), Some(about))?,
            &sep()?,
            &PredefinedMenuItem::services(app, Some("Службы"))?,
            &sep()?,
            &PredefinedMenuItem::hide(app, Some("Скрыть xui-fleet"))?,
            &PredefinedMenuItem::hide_others(app, Some("Скрыть остальные"))?,
            &PredefinedMenuItem::show_all(app, Some("Показать все"))?,
            &sep()?,
            &PredefinedMenuItem::quit(app, Some("Завершить xui-fleet"))?,
        ],
    )?;
    // without these ⌘C, ⌘V and the rest do nothing in the page's fields on macOS
    let edit = Submenu::with_items(
        app,
        "Правка",
        true,
        &[
            &PredefinedMenuItem::undo(app, Some("Отменить"))?,
            &PredefinedMenuItem::redo(app, Some("Повторить"))?,
            &sep()?,
            &PredefinedMenuItem::cut(app, Some("Вырезать"))?,
            &PredefinedMenuItem::copy(app, Some("Копировать"))?,
            &PredefinedMenuItem::paste(app, Some("Вставить"))?,
            &PredefinedMenuItem::select_all(app, Some("Выбрать все"))?,
        ],
    )?;
    let view = Submenu::with_items(
        app,
        "Вид",
        true,
        &[&PredefinedMenuItem::fullscreen(app, Some("Во весь экран"))?],
    )?;
    let window = Submenu::with_items(
        app,
        "Окно",
        true,
        &[
            &PredefinedMenuItem::minimize(app, Some("Свернуть"))?,
            &PredefinedMenuItem::maximize(app, Some("Изменить масштаб"))?,
            &sep()?,
            // the window only hides (see tray::closing): the program goes on at the clock
            &PredefinedMenuItem::close_window(app, Some("Закрыть окно"))?,
        ],
    )?;
    Menu::with_items(app, &[&program, &edit, &view, &window])
}
