<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-thread-dark.svg">
    <img alt="Mist" src="docs/brand/lockup-thread-light.svg" height="64">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Mistgate/mist/actions/workflows/alpha.yml"><img alt="Validate" src="https://github.com/Mistgate/mist/actions/workflows/alpha.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Лицензия: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8">
  <img alt="Кандидат в релиз" src="https://img.shields.io/badge/status-RC2-orange">
</p>

<p align="center"><a href="README.md">English</a> · <b>Русский</b> · <a href="README.zh.md">中文</a></p>

**v1.0.0-rc.2** · [Изменения и результаты проверок](docs/rc2.md) · [Утилиты диагностики](docs/rc-tools.md). Полевые проверки ещё предстоят.

Mist сохраняет открытые TCP-потоки при смене пути к **тому же работающему выходу**. Например, если перестал отвечать прямой вход, загрузка может продолжиться через реле с того же байта. При потере самого выхода приложение получит ошибку. Для UDP допустимы потери.

Mist — слой сессии на Go, а не VPN. Транспорт v1 — собственный канал поверх TLS 1.3 и HTTP/2.

> **Статус: эксперимент.** Проект проходит локальную проверку. Публичный пилот, независимая проверка безопасности и измерения в сетях пользователей ещё впереди. Формат кадров может измениться.

## С чего начать

| Что нужно | Где начать |
|---|---|
| Понять обещания и границы | [Спецификация v1](MIST-V1.md) |
| Проверить замечания ревью | [Статус #4, измерения и открытые вопросы](docs/issue-4.md) |
| Собрать библиотеку и проверить формат | [Go API](mist.go), [канал TLS 1.3 и HTTP/2](pipe/README.md), [векторы](testdata/v1_frames.json) |
| Подключить панель, ноду и Windows-клиент | [Сквозной тест трёх репозиториев](results/issue4-interop.md) |
| Включить подпись устройства и проверить защиту RESUME | [Ф1. B1 и B2, режимы, переходы и совместимость](docs/f1-auth.md) |
| Подключить регистрацию в панели и клиенте Windows, отозвать ключ | [Ф1. Регистрация и отзыв ключей Mist](docs/f1-registration.md) |
| Сверить расширения с независимым клиентом | [Ф1. Эталонные векторы и проверка Python](docs/f1-vectors.md) |
| Ограничить исходящие соединения и сохранить места при обрыве | [Ф2. Политика выхода и лимиты](docs/f2-exit.md) |
| Проверить готовность к пилоту и ограничения | [Итоги Ф0–Ф5 и оставшиеся проверки](docs/f5-local.md) |
| Настроить переключение, возврат на A и допуск пауз | [Ф3. Восстановление пути и результаты проверки](docs/f3-recovery.md) |
| Сравнить паузу 700 мс, молчание A и разрыв сокета | [Ф3. Одна передача TCP и цель 800 мс](docs/f3-quiet.md) |
| Согласовать лимит потоков и проверить скорость с соседями | [Ф1. До 64 потоков и совместимость](docs/f1-settings.md) |
| Сравнить скорость и проверить совместимость с v1 | [Измерения при RTT 100 мс и тесты разных версий](docs/f1-window.md) |
| Испытать прежнюю автономную альфу | [Инструкция для одного TCP-сервиса](alpha/ALPHA.md) |
| Найти старые замеры | [Лабораторный журнал](docs/lab-log.md) |

## Устройство репозитория

| Каталог | Что внутри |
|---|---|
| [`mist.go`](mist.go) | Точка входа Go: `mist.NewClient` |
| [`session/`](session/) | Сессия: потоки, эпохи, повтор неподтверждённых байтов, клиент и сервер |
| [`frame/`](frame/) | Кодек кадров v1 |
| [`pipe/`](pipe/) | Канал поверх TLS 1.3 и HTTP/2, авторизация |
| [`cmd/`](cmd/) | `mist-bench` (пропускная способность) и `mist-soak` (длительная нагрузка) |
| [`testdata/`](testdata/) | Векторы кадров и независимый Python-клиент |
| [`docs/`](docs/), [`results/`](results/) | Ревью, журнал опытов и сырые результаты замеров |
| [`alpha/`](alpha/) | Прежняя автономная альфа на Python и лабораторный стенд |
| [`docs/brand/`](docs/brand/) | Файлы логотипа |

## Сборка и тесты

Нужны Go 1.27 (в CI — 1.27.5) и Python 3.11+ для независимой проверки кадров. Тесты работают на loopback и в памяти. Привилегии администратора, внешний сервер и изменение маршрутов не нужны.

```sh
go vet ./...
go test ./...
go test -v -run 'TestH2ActiveDownload|TestV1PythonPeer' .
go run ./cmd/mist-bench
go run ./cmd/mist-soak -idle 500 -active 4 -hold 3m -mib 32
```

CI ([`alpha.yml`](.github/workflows/alpha.yml)) запускает полный набор:

```sh
go vet ./...
MIST_CUT_MATRIX=0 go test -race -count=1 ./...
go test -timeout 8m -count=1 -run '^TestCutMatrix$' ./session
go test -parallel 2 -fuzz FuzzRead -fuzztime 15s ./frame
```

## Использование библиотеки

Приложение вызывает `mist.NewClient` с адресами HTTPS, учётными данными и клиентом HTTP/2. Контекст живёт до конца сессии.

Укажите `*http.Transport` или оставьте стандартный транспорт Go. На каждое открытие пути Mist копирует настройки в отдельный пул. Для других типов `RoundTripper` функция возвращает `errors.ErrUnsupported`. Такие транспорты можно подключить через `session.Connect` с независимыми `session.Path.Open`.

На выходе ID из подписи должен **побайтно совпадать** с ID в хранилище. В старом `HandlerWithDevices` это проверяет сам поиск. С [`HandlerWithAuth`](docs/f1-auth.md) Mist сверяет ID из записи и различает сбой хранилища и отзыв ключа.

```go
c, err := mist.NewClient(ctx, []string{"https://exit.example.com:8443/mist/v1", "https://relay.example.com:8443/mist/v1"}, credential, httpClient)
if err != nil {
	return err
}
defer c.Close()
conn, err := c.DialContext(ctx, "tcp", "example.com:443")
```

Через `DialContext` открываются TCP и подключённые UDP-потоки. Для отправки запроса до EOF используйте `CloseWrite`, затем читайте ответ и вызовите `Close`. На TCP `Close` ждёт подтверждения хвоста до пяти секунд. Для немедленной отмены есть `Abort`. [Семантика закрытия](docs/f5-close.md). На выходе владелец сервиса задаёт проверку профиля, ограничения адресов и правила учёта. Пример всего цикла есть в [локальном тесте](mist_test.go).

## Автономная альфа на Python

```sh
cd alpha
python -m unittest discover -s tests
python build_alpha.py --output dist
```

Архив появится в `alpha/dist/mist-alpha.zip`. Альфа работала поверх двух туннелей Hysteria 2 как путей A и B, поэтому ей нужен бинарник Hysteria. Mist v1 от Hysteria не зависит: у него свой транспорт поверх TLS 1.3 и HTTP/2. Альфа поддерживает один переход и фиксированную цель TCP. Форматы альфы и Go v1 несовместимы. Не переносите ключи и профили между ними.

## Mistgate

Mist развивается рядом с Mistgate.

| Проект | Что это |
|---|---|
| [Mistgate/mistgate](https://github.com/Mistgate/mistgate) | Панель: ноды, пользователи и профили |
| [Mistgate/mistgate-client](https://github.com/Mistgate/mistgate-client) | Клиент для Windows |
| [mistgate.app](https://mistgate.app) | Сайт и документация |

[Сквозной тест](results/issue4-interop.md) запускает панель, ноду и клиент Windows с этой библиотекой на loopback. Mist не требует Mistgate: библиотека на Go работает сама по себе.

## Лицензия

[GNU Affero General Public License v3.0](LICENSE).
