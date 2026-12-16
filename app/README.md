# Приложение «Переправа»

Приложение для Windows и Linux на Go и Wails v2, интерфейс на обычном JavaScript без фреймворка. Описание проекта — в [README в корне репозитория](../README.md).

- `app.go` — методы, которые вызывает интерфейс.
- `internal/remote` — выполнение команд на сервере по SSH.
- `internal/store` — хранилище серверов. В Windows используется `%APPDATA%\pereprava` и DPAPI, в Linux — `~/.config/pereprava` и локальный ключ.
- `internal/client` — встроенный клиент Xray.
- `internal/subscription` и `cmd/pp-sub` — поддержка [подписок PP1](../docs/SUBSCRIPTIONS.md) и серверный издатель.
- `internal/bundle` — вшитые серверные скрипты (копия файлов из корня, обновляется `go generate ./internal/bundle`).
- `internal/xraydist` — скачивание Xray и списков сайтов на компьютере для серверов без доступа к GitHub.
- `frontend/` — интерфейс.

В Windows запустите `wails build -clean` из каталога `app`. Результат сборки — `build/bin/pereprava.exe`. Для разработки используйте `wails dev`. [Сборка Linux и запуск тестов](../README.md#приложение).
