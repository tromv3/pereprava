# Переправа Mobile — экспериментальный модуль

Поддерживает импорт одной VLESS + Reality (TCP) ссылки, проверку структуры
и защищённое хранение с AES-GCM в Android Keystore. Резервное копирование
отключено.

Добавлены экспериментальный Android VpnService и адаптер libXray Invoke v3.
Без совместимого AAR VPN недоступен. Приложение не претендует на работающий
VPN до проверки на Android.

## Сборка

Требуются JDK 17, Android SDK 35, Build Tools 35.0.0 и Gradle 8.9.
Из каталога android: gradle --no-daemon testDebugUnitTest assembleDebug.
CI содержит отдельную сборку предварительного APK без AAR.

Для экспериментальной сборки поместите совместимый libXray AAR в app/libs/.
AAR должен экспортировать LibXray.invoke(String) и registerDialerController
с методом protectFd. Поддерживаются стандартные имена пакета libXray/libxray.
Не включайте непроверенные бинарники в релиз. Подключение пока допускает
только явный IPv4 endpoint, чтобы не выполнять bootstrap DNS вне VPN.

Android управляет TUN через VpnService; ядро получает fd в конфигурации,
а сокеты ядра защищаются от петли через protect. Доступность/защита от
утечек не подтверждены; Always-on отключён до испытаний.
SDK, Gradle и AAR в локальном окружении отсутствуют, поэтому сервис ещё
не компилировался и не запускался. Java-парсер и генератор JSON проверяются
отдельно.

Документация:
- https://github.com/XTLS/libXray/blob/main/README.md
- https://xtls.github.io/en/config/inbounds/tun.html
- https://developer.android.com/develop/connectivity/vpn
### Локальная сборка APK в Windows без Gradle

Для проверки импорта и экрана профиля можно собрать отдельный debug APK
из исходников с помощью PowerShell и уже установленных Android SDK и JDK.
Пример для установленного на машине SDK:

```powershell
.\android\tools\build-preview.ps1 `
  -Sdk "$env:LOCALAPPDATA\Android\Sdk" `
  -Jdk 'E:\soft\AndroidStudio\jbr' `
  -Platform 'android-37.0' -BuildTools '36.0.0'
```

Результат: `android/build/offline-preview/pereprava-profile-preview.apk`.
Скрипт компилирует Java, создаёт DEX, собирает манифест и проверяет подпись.
Он намеренно не включает AAR: подключение VPN в таком APK недоступно.
Для штатной Gradle-сборки с ядром всё ещё требуется SDK 35 и совместимый AAR.
Debug-ключ хранится в игнорируемой папке сборки и не предназначен для релиза.

### Экспериментальная сборка с настоящим libXray

В обычном Windows PowerShell из корня репозитория:

```powershell
.\android\tools\build-core.ps1
```

Скрипт загружает официальный Android ZIP libXray v26.11.9, проверяет
размер и SHA-256 из метаданных релиза, извлекает AAR и собирает APK с SDK 35.
По умолчанию используется JDK из E:\soft\AndroidStudio\jbr; при необходимости
задайте -Jdk и -Sdk явно. Требуется доступ к GitHub и api.github.com.

Результат: `android/build/offline-preview/pereprava-core-preview.apk`.
Сохраняется прежний debug-ключ, поэтому APK может обновить profile-preview.
Поддержка AAR в автономном сборщике рассчитана на Java-привязки и JNI
библиотеки libXray, не на произвольные Android-библиотеки с ресурсами.
Наличие APK и зелёная кнопка не означают, что VPN проверен на утечки.

После сборки на уже запущенном эмуляторе:

```powershell
$adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe"
& $adb -s emulator-5554 install -r .\android\build\offline-preview\pereprava-core-preview.apk
& $adb -s emulator-5554 shell am start -n org.pereprava.mobile/.MainActivity
```

Проверить доступность ядра, затем испытать подключение с разрешённым тестовым
сервером. Не использовать рабочий профиль для экспериментов с DNS и маршрутизацией
до проверки поведения при отказе и отключении.

### Исключения VPN

В приложении откройте «Исключения приложений и сайтов». Введите домены
(например, example.org) и/или выберите приложения. Сохраните и
переподключите VPN. Поддомены также сопоставляются. Доменное правило
зависит от распознавания домена в трафике, а не от полного URL.
Исключение приложения означает обычную сеть и обычный DNS для этого
приложения; это сознательный обход туннеля. Не исключайте приложения,
для которых требуется VPN. Удалите пакет из списка перед повторным
подключением, если такое приложение было удалено с устройства.
