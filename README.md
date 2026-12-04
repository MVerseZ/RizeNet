# rizeNet

[![CI](https://github.com/MVerseZ/RizeNet/actions/workflows/ci.yml/badge.svg)](https://github.com/MVerseZ/RizeNet/actions/workflows/ci.yml)
[![Android](https://github.com/MVerseZ/RizeNet/actions/workflows/android.yml/badge.svg)](https://github.com/MVerseZ/RizeNet/actions/workflows/android.yml)
[![iOS](https://github.com/MVerseZ/RizeNet/actions/workflows/ios.yml/badge.svg)](https://github.com/MVerseZ/RizeNet/actions/workflows/ios.yml)

Ядро P2P-мессенджера на Rust: самоорганизующаяся mesh-сеть, постквантовая
криптография, сквозное (E2E) шифрование сообщений, офлайн-очередь с
зашифрованным локальным хранилищем, JSON-RPC API и UniFFI-привязки
(Kotlin/Swift) для мобильных приложений.

## Возможности

- **Mesh**: самоорганизация из одного seed-узла, адресная маршрутизация
  (флуд только для неизвестных адресатов), дедуп соединений,
  hole punching через seed-rendezvous, адаптивный keepalive для батареи.
- **Криптография**: подписанное рукопожатие (ML-DSA, анти-MITM),
  шифрование сессий (ML-KEM + AES-256-GCM, forward secrecy),
  E2E-сообщения с подписью автора, защита от downgrade (`-secure`).
- **Хранилище**: зашифрованная история сообщений и очередь исходящих —
  переживают перезапуск, ключ выводится из идентичности узла,
  недоставленное доотправляется автоматически.
- **Контакты**: зашифрованная адресная книга (имя, верификация),
  safety numbers для сверки ключей с собеседником.
- **Мобильность**: персистентная идентичность, мгновенное переподключение
  при смене сети (`networkChanged()`), UniFFI-биндинги.

## Быстрый старт

```bash
cargo build
# узел 1
./target/debug/rizeNet -p 9091 -http 8081 -key node1.key -storage st1 -peers 127.0.0.1:9092
# узел 2
./target/debug/rizeNet -p 9092 -http 8082 -key node2.key -storage st2 -peers 127.0.0.1:9091
```

Узлы найдут друг друга, пройдут рукопожатие и выйдут в online.

## Флаги

| Флаг | По умолчанию | Описание |
|------|--------------|----------|
| `-p <порт>` | `9091` | порт P2P listener'а |
| `-http <порт>` | `8081` | порт HTTP JSON-RPC API |
| `-bind <ip>` | `127.0.0.1` | адрес привязки listener'ов (`0.0.0.0` в контейнере) |
| `-peers <ip:port,...>` | встроенные seed | начальные пиры через запятую; `-peers ""` — без них |
| `-key <путь>` | `node.key` | файл идентичности (ML-DSA + ML-KEM); создаётся при отсутствии, `node_id` постоянен между запусками |
| `-storage <папка>` | `storage` | зашифрованное хранилище сообщений (ключ из идентичности); `-storage ""` — выключить |
| `-secure` | выкл | принимать только шифрованные сессии (защита от downgrade-атаки) |
| `-debug` | выкл | вывод каждого пакета в консоль (`[->] addr ping #7`) |

Форматы: `-p 9091` и `-p=9091` равнозначны.

## RPC

JSON-RPC 2.0 на `POST http://127.0.0.1:<http-порт>/`:

| Метод | Назначение |
|-------|-----------|
| `sendMessage` | отправить сообщение пиру (E2E, офлайн-очередь) |
| `getPeers` | список активных соединений |
| `getHistory` | история чата из хранилища |
| `getOutbox` | очередь недоставленных исходящих |
| `addContact` / `removeContact` / `getContacts` / `markVerified` | адресная книга |
| `getSafetyNumber` | safety number пира для верификации |
| `punchPeer` | инициировать hole punching к пиру |

Подробно с примерами: [RPC.md](RPC.md).

```bash
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"getPeers"}'
```

## Docker

`docker-compose.yml` поднимает mesh из 5 узлов (P2P 9091–9095, RPC 8081–8085):

```bash
docker compose up --build -d
```

## Транспорт: почему TCP, а не QUIC

QUIC решает главную мобильную боль — переживание смены IP (Wi-Fi↔LTE),
но ценой обязательного TLS поверх нашего PQC-стека (двойное шифрование),
UDP, который операторы местами режут, и переписывания сетевого слоя на
async. Вместо миграции смена сети закрыта явно: мобильное приложение
вызывает `node.networkChanged()` из callback'а связности — узел мгновенно
рвёт мёртвые сессии и переподключается (доли секунды вместо таймаутов).
Персистентная идентичность + дедуп соединений делают переподключение
прозрачным для mesh. Если появится нужда в QUIC (0-RTT, стримы) —
миграция локализована в `network` за фасадом `Node`.

## Разработка

```bash
cargo test --workspace    # тесты (100+)
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

UniFFI-биндинги (Kotlin/Swift) генерируются в `bindings/`:

```bash
cargo run -p network --bin uniffi-bindgen -- generate \
    --library target/debug/network.dll --language kotlin --out-dir bindings/kotlin
```

### Сборка под Android

Нужен Android NDK (r27+, есть в Android Studio: SDK Manager → SDK Tools →
«NDK (Side by side)»), путь к нему — в переменной `ANDROID_NDK_HOME`:

```bash
export ANDROID_NDK_HOME="/path/to/android-ndk"   # Windows: setx ANDROID_NDK_HOME "D:\...\android-ndk"
rustup target add aarch64-linux-android armv7-linux-androideabi \
    x86_64-linux-android i686-linux-android
cargo install cargo-ndk
```

Сборка под все четыре ABI:

```bash
cargo ndk -t arm64-v8a   build -p network --release
cargo ndk -t armeabi-v7a build -p network --release
cargo ndk -t x86_64      build -p network --release
cargo ndk -t x86         build -p network --release
```

Готовые библиотеки — `target/<triple>/release/libnetwork.so`:

| ABI | target triple |
|-----|---------------|
| `arm64-v8a` | `aarch64-linux-android` |
| `armeabi-v7a` | `armv7-linux-androideabi` |
| `x86_64` | `x86_64-linux-android` |
| `x86` | `i686-linux-android` |

Голый `cargo build --target aarch64-linux-android` не подойдёт: крейты
с C-кодом (`pqcrypto-internals`) не найдут компилятор — `cargo ndk`
сам выставляет build-скриптам пути к clang из NDK.

### AAR и smoke-приложение

Проект `android/` (Gradle, AGP 8.13) упаковывает `.so` и биндинги в AAR;
`smoke-app` — заглушка, вызывающая `Node().start()`:

```bash
bash android/prepare-android-libs.sh          # .so из target/ + network.kt в модуль
cd android && gradle :network:assembleRelease # → network/build/outputs/aar/network-release.aar
gradle :smoke-app:assembleDebug               # → smoke-app/build/outputs/apk/debug/smoke-app-debug.apk
```

Нюансы: Gradle запускать под JDK 17–21 (в Android Studio есть встроенный —
`C:\Program Files\Android\Android Studio\jbr`), системный JDK 25 несовместим
с AGP; `ANDROID_HOME` должен указывать на SDK. Приложение в `android/` —
подключается к Gradle-проекту как `implementation(project(":network"))`
или готовый `network-release.aar`.

### iOS (xcframework + SPM)

Собирается только на macOS с Xcode (локально или на раннере `macos-15`):

```bash
bash ios/build-xcframework.sh
# собирает libnetwork.a под aarch64-apple-ios (устройство) и
# aarch64-apple-ios-sim + x86_64-apple-ios (симулятор, склейка lipo),
# упаковывает в ios/RizeNetNetwork.xcframework и копирует network.swift
# в ios/Sources/RizeNetNetwork/
```

Результат — SPM-пакет `ios/` (`binaryTarget` xcframework + Swift-обёртка),
подключается в Xcode через *Add Package Dependencies* → путь к `ios/`.
Smoke-проверка (`ios/Smoke` — пакет, вызывающий `Node(config:).start()`):

```bash
cd ios/Smoke
xcodebuild -scheme Smoke -destination 'generic/platform=iOS Simulator' build
xcodebuild -scheme Smoke -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

Сборка под устройство работает без аккаунта разработчика; подпись нужна
только для установки на реальный iPhone.

## Структура

- `core/` (`rize-core`) — состояние цепи, таблица пиров;
- `security/` (`rize-security`) — идентичность (ML-DSA + долгоживущий
  ML-KEM), подписи, шифр сессий, E2E-примитивы;
- `storage/` (`rize-storage`) — зашифрованный журнал сообщений,
  история по пирам, очередь исходящих;
- `contacts/` (`rize-contacts`) — зашифрованная адресная книга,
  safety numbers;
- `network/` — протокол и mesh: `session` (сессии, рукопожатие,
  keepalive, listener), `gossip` (обход пиров, смена сети), `routing`
  (маршруты, анонсы), `registry` (реестр сессий), `messages` (E2E,
  дедуп), `nat` (hole punching), `keystore` (кэш ключей), `http`
  (JSON-RPC), `node` (фасад `Node`, UniFFI);
- `src/main.rs` — CLI.
