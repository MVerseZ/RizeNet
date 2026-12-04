# rizeNet

P2P mesh-сеть на Rust: самоорганизующаяся топология, постквантовое шифрование
трафика (ML-KEM + AES-256-GCM), подписанное рукопожатие (ML-DSA), адресные
текстовые сообщения через mesh, JSON-RPC API и UniFFI-привязки (Kotlin/Swift).

## Быстрый старт

```bash
cargo build
# узел 1
./target/debug/rizeNet -p 9091 -http 8081 -key node1.key -peers 127.0.0.1:9092
# узел 2
./target/debug/rizeNet -p 9092 -http 8082 -key node2.key -peers 127.0.0.1:9091
```

Узлы найдут друг друга, пройдут рукопожатие и выйдут в online.

## Флаги

| Флаг | По умолчанию | Описание |
|------|--------------|----------|
| `-p <порт>` | `9091` | порт P2P listener'а |
| `-http <порт>` | `8081` | порт HTTP JSON-RPC API |
| `-bind <ip>` | `127.0.0.1` | адрес привязки listener'ов (`0.0.0.0` в контейнере) |
| `-peers <ip:port,...>` | встроенные seed | начальные пиры через запятую; `-peers ""` — без них |
| `-key <путь>` | `node.key` | файл идентичности (ML-DSA); создаётся при отсутствии, `node_id` постоянен между запусками |
| `-storage <папка>` | `storage` | зашифрованное хранилище сообщений (ключ из идентичности); `-storage ""` — выключить |
| `-secure` | выкл | принимать только шифрованные сессии (защита от downgrade-атаки) |
| `-debug` | выкл | вывод каждого пакета в консоль (`[->] addr ping #7`) |

Форматы: `-p 9091` и `-p=9091` равнозначны.

## RPC

JSON-RPC 2.0 на `POST http://127.0.0.1:<http-порт>/` — методы `sendMessage`,
`getPeers` и эхо-заглушка. Подробно с примерами: [RPC.md](RPC.md).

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
cargo test --workspace    # тесты
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

UniFFI-биндинги (Kotlin/Swift) генерируются в `bindings/`:

```bash
cargo run -p network --bin uniffi-bindgen -- generate \
    --library target/debug/network.dll --language kotlin --out-dir bindings/kotlin
```

## Структура

- `core/` (`rize-core`) — состояние цепи, таблица пиров;
- `security/` (`rize-security`) — идентичность ML-DSA, KEM, шифр сессий;
- `network/` — протокол, сессии, mesh, RPC, фасад `Node`, UniFFI;
- `src/main.rs` — CLI.
