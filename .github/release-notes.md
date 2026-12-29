## RdpConrol {{TAG}}

Автоматическая self-contained сборка из тега `{{TAG}}`.

### Файлы

- `RdpConrol-{{TAG}}-win-x64.exe` — single-file exe для Windows x64; .NET 10 runtime уже включён.
- `RdpConrol-{{TAG}}-win-x64.zip` — тот же exe вместе с `appsettings.json`, скриптами установки/удаления службы, README и LICENSE.
- `RdpConrol-{{TAG}}-SHA256SUMS.txt` — контрольные суммы SHA-256.

### Установка

1. Скачайте и распакуйте zip в постоянный каталог, например `C:\Program Files\RdpConrol`.
2. Проверьте `appsettings.json`: белый список, `ActionType`, при необходимости имя адаптера.
3. В PowerShell от имени администратора выполните:

```powershell
cd "C:\Program Files\RdpConrol"
.\install-service.ps1
```

Если PowerShell блокирует запуск скриптов, используйте временный обход политики только для этого запуска:

```powershell
powershell -ExecutionPolicy Bypass -File ".\install-service.ps1"
```

4. Запустите панель управления от имени администратора: `.\RdpConrol.exe`.

Отдельный exe можно запускать как панель управления напрямую. Для установки службы удобнее использовать zip: в нём уже есть скрипты установки и удаления.
