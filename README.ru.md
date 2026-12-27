<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-dark.svg">
    <img alt="Mist" src="docs/brand/lockup-light.svg" height="72">
  </picture>
</p>

<p align="center">Экспериментальный слой сессии на Go. Сохраняет открытые TCP-потоки, когда меняется сетевой путь к тому же выходу.</p>

<p align="center">
  <a href="https://github.com/Mistgate/mist/actions/workflows/alpha.yml"><img alt="Проверка сборки" src="https://github.com/Mistgate/mist/actions/workflows/alpha.yml/badge.svg"></a>
  <a href="#статус"><img alt="Статус: RC2, эксперимент" src="https://img.shields.io/badge/%D1%81%D1%82%D0%B0%D1%82%D1%83%D1%81-RC2%2C%20%D1%8D%D0%BA%D1%81%D0%BF%D0%B5%D1%80%D0%B8%D0%BC%D0%B5%D0%BD%D1%82-orange"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8">
  <a href="LICENSE"><img alt="Лицензия: AGPL-3.0" src="https://img.shields.io/badge/%D0%BB%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-AGPL--3.0-blue"></a>
</p>

<p align="center"><a href="README.md">English</a> · <b>Русский</b> · <a href="README.zh.md">中文</a></p>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/path-change-ru-dark.svg">
    <img alt="Части 1–3 приходят к клиенту через прямой вход. Он замолкает, и части 4–6 приходят через ретранслятор от того же выхода. Соединение выхода с сайтом остаётся открытым." src="docs/images/path-change-ru-light.svg" width="560">
  </picture>
</p>

**Выход** — это сервер, который держит соединение с сайтом. Клиент попадает к нему через **входы**: напрямую или через ретранслятор. Если прямой вход перестал отвечать во время загрузки, она может продолжиться через ретранслятор с того же байта.

## Чего ожидать

| Что Mist делает | Чего Mist не обещает |
|---|---|
| Сохраняет TCP-поток при смене пути **к тому же работающему выходу**. Неподтверждённые байты отправляются ещё раз, повторы отбрасываются. | Сохранить поток, если выход потерян или перезапущен либо ни один вход не вернулся вовремя (по умолчанию около 12 секунд). Приложение получит ошибку. |
| Ищет другой вход, если текущий закрылся или замолчал. По умолчанию позже возвращается на первый. | Переход без паузы. В локальных тестах с RTT 100 мс одиночная передача возобновлялась примерно через секунду после того, как вход замолчал. |
| Ведёт TCP и подключённый UDP в одной сессии. Предел — 64 потока или до 256, если это разрешили обе стороны. | Доставку каждого пакета UDP. При смене пути часть может потеряться. |
| Использует свой канал поверх TLS 1.3 и HTTP/2. Ретранслятор передаёт зашифрованные байты и не завершает TLS. | Полное сходство с обычным HTTP/2. Локальные сравнения показывают измеримую разницу. В сетях пользователей измерений не было. |

Mist — библиотека, а не VPN. Она не создаёт сетевой адаптер и не меняет маршруты и DNS.

## Статус

**Эксперимент, v1.0.0-rc.2.** Проект проходит локальные проверки. Полевая проверка в сетях пользователей, закрытый пилот и независимый аудит безопасности ещё впереди. Формат кадров может измениться.

[Изменения в RC2](docs/rc2.md) · [Что проверено в RC1 и что осталось](docs/rc1.md#что-проверено-и-что-осталось) · [План полевых проверок](docs/f5-pilot.md)

## Пример на Go

```sh
go get github.com/mistgate/mist@v1.0.0-rc.2
```

```go
// Два входа к одному выходу: прямой и через ретранслятор.
urls := []string{
	"https://exit.example.com:8443/mist/v1",
	"https://relay.example.com:8443/mist/v1",
}

c, err := mist.NewClient(ctx, urls, credential, httpClient)
if err != nil {
	return err
}
defer c.Close()

conn, err := c.DialContext(ctx, "tcp", "example.com:443")
```

Сертификат выхода должен подходить для каждого имени в списке или для `ServerName`, который задан в вашем транспорте. `DialContext` возвращает `net.Conn` для TCP или подключённого UDP. Весь цикл вместе с выходом показан в [локальном тесте](mist_test.go).

<details>
<summary>HTTP-клиент, ключи устройств, закрытие потоков и сторона выхода</summary>

- **Контекст.** Он должен жить до конца сессии.
- **HTTP-клиент.** Укажите `*http.Transport` или оставьте стандартный транспорт Go. На каждое открытие пути Mist копирует его настройки в отдельный пул, а `http.Client.Timeout` не учитывает. Для других типов `RoundTripper` вернётся ошибка, которую можно проверить через `errors.Is(err, errors.ErrUnsupported)`. Чтобы подключить свой транспорт, передайте в `session.Connect` независимые функции `session.Path.Open`.
- **Ключи устройств.** `mist.NewDeviceClient` подписывает вход ключом устройства и требует защищённого возобновления на каждом пути. [Режимы входа и совместимость](docs/f1-auth.md).
- **Закрытие.** Чтобы отправить запрос до EOF, вызовите `CloseWrite`, прочитайте ответ и вызовите `Close`. Для TCP `Close` ждёт подтверждения отправленных байтов до пяти секунд. `Abort` отменяет поток сразу. Успешный `Close` не доказывает, что сервис обработал запрос. [Закрытие потоков](docs/f5-close.md).
- **Сторона выхода.** Проверку профиля, ограничения адресов и правила учёта задаёт владелец сервиса. [`HandlerWithAuth`](docs/f1-auth.md) сверяет ID устройства из подписи с ID из хранилища и отличает сбой хранилища от отозванного ключа. В старом `HandlerWithDevices` функция поиска должна сама проверять **побайтовое совпадение** ID.

</details>

## Сборка и проверки

Нужен Go 1.27, в CI используется 1.27.5. Тесты работают в памяти и на loopback. Права администратора, внешний сервер и изменение маршрутов не нужны.

```sh
go vet ./...
go test ./...
```

<details>
<summary>Отдельные проверки, нагрузка и набор CI</summary>

Для независимой проверки формата нужен Python 3.11 или новее, для проверки подписи ещё и OpenSSL 3. Без них эти тесты пропускаются.

```sh
go test -v -run 'TestH2ActiveDownload|TestV1PythonPeer' .
go run ./cmd/mist-bench
go run ./cmd/mist-soak -idle 500 -active 4 -hold 3m -mib 32
```

[`alpha.yml`](.github/workflows/alpha.yml) запускает следующие проверки Go, а затем тесты альфы на Python:

```sh
go vet ./...
MIST_CUT_MATRIX=0 go test -race -count=1 ./...
go test -timeout 8m -count=1 -run '^TestCutMatrix$' ./session
go test -parallel 2 -fuzz FuzzRead -fuzztime 15s ./frame
```

[`rc.yml`](.github/workflows/rc.yml) проверяет библиотеку на Windows и Linux, совместимость с более ранней сборкой v1 и собирает архивы релиза.

</details>

## Куда идти дальше

Документы на русском, если не указано иное.

- [Спецификация v1](MIST-V1.md): формат, поведение сессии и пределы.
- [Канал HTTPS](pipe/README.md) (на английском): вход и обработчик на выходе.
- [Результаты испытаний](results/README.md): отчёты, условия и исходные данные.
- [Утилиты диагностики](docs/rc-tools.md) (на английском и русском): как запустить их на одном компьютере.

<details>
<summary>Все документы по темам</summary>

| Тема | Документы |
|---|---|
| Выпуски | [RC2](docs/rc2.md), [RC1: совместимость, обновление и откат](docs/rc1.md) |
| Формат | [64 потока и параметры](docs/f1-settings.md), [окно и скорость при RTT 100 мс](docs/f1-window.md), [векторы и проверка на Python](docs/f1-vectors.md), [векторы кадров](testdata/v1_frames.json), [расход на кадр](docs/f5-framing.md) |
| Доступ | [Подпись устройства и защищённый RESUME](docs/f1-auth.md), [регистрация и отзыв ключей](docs/f1-registration.md) |
| Выход | [Политика и лимиты](docs/f2-exit.md), [закрытие потоков](docs/f5-close.md), память [с лимитом 1 ГиБ](docs/f5-memory.md) и [после нагрузки](docs/rc-memory.md) |
| Восстановление пути | [Переключение и возврат](docs/f3-recovery.md), [пауза 700 мс и цель 800 мс](docs/f3-quiet.md), [время перехода в релиз-кандидате](docs/rc-recovery.md), [смена сети и ошибки сертификата](docs/recovery-a2-a3.md), [независимые входы](docs/independent-paths-d4-a7.md), [остановка после 8, 16 и 32 КиБ](docs/f0-freeze.md) |
| Проверки | [Сводка RC1](docs/rc-validation.md), [этапы Ф0–Ф5 и что осталось](docs/f5-local.md), [движок Windows](docs/rc-network.md), [панель, нода и клиент Windows](results/issue4-interop.md), сравнение с обычным HTTP/2 [на одной ОС](docs/f4-local.md) и [на двух](docs/rc-observation.md), [ревью #4](docs/issue-4.md) |
| Архив | [Инструкция к альфе на Python](alpha/ALPHA.md), [лабораторный журнал](docs/lab-log.md) |

</details>

<details>
<summary>Устройство репозитория</summary>

| Путь | Что внутри |
|---|---|
| [`mist.go`](mist.go) | Точка входа Go: `mist.NewClient` и `mist.NewDeviceClient` |
| [`session/`](session/) | Сессия: потоки, эпохи, повтор неподтверждённых байтов, клиент и сервер |
| [`frame/`](frame/) | Кодек кадров v1 |
| [`pipe/`](pipe/) | Канал поверх TLS 1.3 и HTTP/2, авторизация |
| [`cmd/`](cmd/) | `mist-bench` (передачи с обрывом пути и без него), `mist-soak` (длительная нагрузка), `mist-memory` (память выхода, Windows x64) |
| [`testdata/`](testdata/) | Векторы кадров и независимые клиенты на Python |
| [`tools/`](tools/) | Сборка релиза и сводка полевых результатов |
| [`docs/`](docs/), [`results/`](results/) | Отчёты, журнал опытов, исходные данные замеров, логотип и картинки |
| [`alpha/`](alpha/) | Прежняя автономная альфа на Python и лабораторный стенд |

</details>

<details>
<summary>Прежняя автономная альфа на Python</summary>

```sh
cd alpha
python -m unittest discover -s tests
python build_alpha.py --output dist
```

Архив появится в `alpha/dist/mist-alpha.zip`. Альфа поддерживает один переход и фиксированную цель TCP. Она работает поверх двух туннелей Hysteria 2, поэтому ей нужен бинарник Hysteria. У Mist v1 свой транспорт, от Hysteria он не зависит.

Форматы альфы и Go v1 несовместимы. Не переносите между ними ключи и профили. Подробности в [инструкции](alpha/ALPHA.md).

</details>

## Mistgate

Mist развивается рядом с [Mistgate](https://github.com/Mistgate/mistgate), панелью для нод, пользователей и профилей, и её [клиентом для Windows](https://github.com/Mistgate/mistgate-client). Сайт — [mistgate.app](https://mistgate.app). Библиотека работает и без них. [Тест на loopback](results/issue4-interop.md) запускает с ней панель, ноду и клиент Windows.

## Лицензия

[GNU Affero General Public License v3.0](LICENSE).
