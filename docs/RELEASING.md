# Релизы

Устроены так же, как в [engram](https://github.com/airflech/engram/blob/main/docs/RELEASING.md).

1. PR с заголовком в формате [Conventional Commits](https://www.conventionalcommits.org/ru/) сливается в `main` через
   squash: заголовок становится коммитом (`feat: …` — новое, `fix: …` — исправление).
2. [release-please](https://github.com/googleapis/release-please) открывает или обновляет PR
   «chore(main): release X.Y.Z» с новой версией и CHANGELOG.
3. Перед его слиянием — живая проверка на своих серверах:
   `cargo run --release -p xui-fleet-core --example live_check`. Сливать только при «ИТОГ: всё работает».
4. После слияния создаётся тег и GitHub Release, а `release.yml` собирает установщики и командную строку для Windows и
   macOS, прикладывает к релизу `latest.json`, SBOM, PDF документации и подтверждение происхождения сборки.

Пока файлы не готовы, релиз помечен как pre-release, и приложение предлагает предыдущий. Когда в `latest.json` есть
Windows, задача Publish снимает пометку. Publish ждёт, пока закончатся обе сборки, но неудача macOS выпуск для Windows не
отменяет.

## macOS

Приложение подписано локально (`signingIdentity: "-"`), без аккаунта Apple: при первом запуске macOS попросит разрешения.
Машину с macOS GitHub может выделить не сразу или не выделить вовсе. Тогда добавьте её к готовому релизу:

```bash
gh workflow run release.yml -f tag=v0.20.0 -f platform=macos
```

В pull request-ах macOS не проверяется — только после слияния в `main` (задача Installer).

## Linux

Пока не проверяется и не выпускается. Добавить к готовому релизу — та же команда с `platform=linux`. Чтобы вернуть
насовсем, добавьте Linux в `ci.yml` (test и bundle) и в `all` в `release.yml` (Plan).

## Настройка репозитория (один раз)

Ключ подписи обновлений создаёт владелец репозитория на своём компьютере:

```bash
npx tauri signer generate -w C:/Users/ИМЯ/.tauri/xui-fleet.key
```

Путь пишите целиком и вне папки проекта: переменные вроде `$HOME` npx в PowerShell не раскрывает.

Содержимое `xui-fleet.key.pub` — в `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`), остальное — в секреты
(Settings → Secrets and variables → Actions):

| Секрет | Зачем | Обязателен |
| --- | --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Подпись обновлений: приложение ставит только подписанные этим ключом | Да |
| `RELEASE_PLEASE_TOKEN` | Fine-grained PAT (contents, pull requests: write), чтобы на PR релиза запускался CI | Желателен |
| `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` | Подпись и нотаризация для macOS | Нет, но без них macOS предупреждает при первом запуске |

В Settings → Actions → General нужно разрешить GitHub Actions создавать pull request-ы.

!!! warning "Приватный ключ нельзя терять"
    Без него установленные копии не смогут обновиться: придётся выпустить версию с новым ключом, и каждый поставит её
    вручную. Храните ключ и пароль вне Git.

## Конкретная версия

До 1.0 `feat` увеличивает только последнее число. Чтобы выпустить определённую версию, добавьте в описание
squash-коммита строку `Release-As: 0.20.0`.

## Если сборка одной системы упала

```bash
gh workflow run release.yml -f tag=v0.20.0 -f platform=windows
```

Файлы приложатся к тому же релизу, `latest.json` дополнится этой системой.

## Формат данных

`DATA_VERSION` в `crates/core/src/sync.rs` — версия формата общих данных, а не приложения. Повышайте её, только когда
прежние версии не смогут прочитать новые данные: компьютеры с ними перестанут синхронизироваться, пока не обновятся.
