//! What the engine asks of the system: folders, links, the save dialog, updates.
use anyhow::{anyhow, Context, Result};
use std::path::PathBuf;
use tauri::{async_runtime::block_on, AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::{Error, UpdaterExt};
use xui_fleet_core::{
    app::{updates::Release, Desktop, Install},
    util::Log,
};

pub struct System(pub AppHandle);

impl Desktop for System {
    fn open(&self, target: &str) -> Result<()> {
        let opened = if target.starts_with("http") {
            tauri_plugin_opener::open_url(target, None::<&str>)
        } else {
            tauri_plugin_opener::open_path(target, None::<&str>)
        };
        opened.with_context(|| format!("не удалось открыть {target}"))
    }

    fn save_as(&self, name: &str) -> Result<Option<PathBuf>> {
        let mut dialog = self
            .0
            .dialog()
            .file()
            .set_title("Сохранить копию приложения")
            .set_file_name(name)
            .add_filter("Копия xui-fleet", &["xfleet"]);
        if let Some(window) = self.0.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        dialog
            .blocking_save_file()
            .map(|p| p.into_path().context("сюда сохранить нельзя"))
            .transpose()
    }

    fn download(&self, version: &str, log: &Log) -> Result<Install> {
        let updater = self
            .0
            .updater_builder()
            .endpoints(vec![Release::manifest(version).parse()?])?
            .version_comparator(|_, _| true) // any published version may be chosen, an older one too
            .build()?;
        let update = block_on(updater.check()).map_err(|e| match e {
            Error::TargetNotFound(_) | Error::TargetsNotFound(_) => {
                anyhow!("для этой системы версии {version} нет (или она ещё собирается)")
            }
            e => anyhow!("не удалось получить версию {version} с GitHub: {e}"),
        })?;
        let update = update.with_context(|| format!("версия {version} не найдена"))?;
        let data = block_on(update.download(|_, _| {}, || {}))
            .map_err(|e| anyhow!("файл версии {version} не скачан или подпись не подошла: {e}"))?;
        log(format!(
            "скачано {} МБ, подпись верна",
            data.len() / 1_048_576
        ));
        let app = self.0.clone();
        Ok(Box::new(move || {
            update.install(data)?; // on Windows the installer closes the program and opens the new one itself
            app.restart()
        }))
    }

    fn unattended(&self) -> bool {
        !self
            .0
            .get_webview_window("main")
            .is_some_and(|w| w.is_visible().unwrap_or(true) && w.is_focused().unwrap_or(true))
    }
}
