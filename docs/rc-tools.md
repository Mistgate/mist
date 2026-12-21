# Mist RC1 diagnostic tools

These binaries exercise a local Go session engine. They open loopback listeners and use test data. They do not install a VPN client, create a network adapter, change DNS or connect to a public relay. The binaries target the system named in `BUILD.json`. Source code and full test reports are in the matching source archive, under `docs/rc1.md` and `results/`.

## Quick check

From the extracted archive on Windows, run the following in PowerShell.

```powershell
.\bin\mist-bench.exe -h2 -device -rtt 100 -rounds 1 -kib 1024
.\bin\mist-soak.exe -idle 8 -active 2 -mib 1 -hold 1s
.\bin\mist-memory.exe -devices 8 -active 2 -streams 2 -rounds 1
```

On Linux or macOS, use the matching architecture.

```sh
./bin/mist-bench -h2 -device -rtt 100 -rounds 1 -kib 1024
./bin/mist-soak -idle 8 -active 2 -mib 1 -hold 1s
```

The tools print JSON. Check the process exit status as well as the reported transfers. Timings depend on the machine. A loopback run cannot establish performance on a mobile network.

- `mist-bench` compares uninterrupted transfers with a primary path failure at the configured simulated RTT. Use `-upload` to reverse the transfer and `-idle 63` to exercise a full negotiated session.
- `mist-soak` holds idle sessions while other sessions transfer data with and without a cut.
- `mist-memory` measures a separate exit worker under a Windows Job Object. It is included only for Windows x64. Start with the small example above.

Use `-h` for the supported options. No installation or administrator privileges are required for these diagnostics.

## Утилиты для проверки Mist

Распакуйте архив для своей ОС и архитектуры. Запустите команды из соответствующего блока выше. Все передачи идут внутри машины на тестовых данных. Утилиты выводят JSON. Сравнивайте прогоны на одном компьютере при одинаковой нагрузке.

Первый тест сравнивает передачу с обрывом входа A и без обрыва. Второй показывает, как ведут себя соседи при нескольких сессиях. Третий запускает отдельный процесс выхода и измеряет его память на Windows x64. В архиве исходников находятся инструкция для проверки релиза `docs/rc1.md` и полный план полевых замеров `docs/f5-pilot.md`.

Сверьте SHA-256 своего ZIP с файлом `SHA256SUMS`, полученным из доверенного источника. Например, в PowerShell используйте `Get-FileHash -Algorithm SHA256` с путём к архиву. Контрольная сумма позволяет проверить целостность файла. Для подтверждения происхождения нужен доверенный канал получения самой суммы.
