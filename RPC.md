# JSON-RPC API rizeNet

Каждый узел поднимает HTTP JSON-RPC 2.0 API (по умолчанию порт **8081**, флаг `-http`).

- **Endpoint:** `POST http://<host>:<port>/`
- **Content-Type:** `application/json`
- HTTP-код всегда `200 OK` — исход запроса определяется телом ответа.

## Формат

Запрос:

```json
{"jsonrpc": "2.0", "id": 1, "method": "<имя>", "params": { ... }}
```

- `id` — число или строка, возвращается в ответе как есть;
- `params` — объект (можно опустить).

Успешный ответ:

```json
{"jsonrpc": "2.0", "id": 1, "result": { ... }}
```

Ответ с ошибкой:

```json
{"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "..."}}
```

## Методы

### `sendMessage`

Отправляет текстовое сообщение пиру с указанным `node_id`. Сообщение
маршрутизируется через mesh (ретрансляция промежуточными узлами,
дедупликация по id). Получатель видит его как событие `MessageReceived`.

**Params:**

| Поле | Тип | Описание |
|------|-----|----------|
| `to` | u64 | node_id получателя |
| `text` | string | текст сообщения (UTF-8) |

**Result:**

| Поле | Тип | Описание |
|------|-----|----------|
| `delivered` | number | число сессий, которым сообщение ушло с этого узла (0 — нет online-пиров) |

```bash
curl -s -X POST http://127.0.0.1:8081/ -d '{
  "jsonrpc": "2.0", "id": 1,
  "method": "sendMessage",
  "params": {"to": 3515295252366414876, "text": "привет"}
}'
# → {"id":1,"jsonrpc":"2.0","result":{"delivered":1}}
```

Ошибка `-32602`, если `to` или `text` отсутствуют/неверного типа.

### `getPeers`

Список активных соединений узла (включая те, где рукопожатие ещё идёт).

**Params:** нет.

**Result:**

| Поле | Тип | Описание |
|------|-----|----------|
| `count` | number | число активных соединений |
| `peers` | array | список соединений (см. ниже) |

Элемент `peers`:

| Поле | Тип | Описание |
|------|-----|----------|
| `peer_id` | u64 \| null | node_id пира; `null` — рукопожатие ещё не началось |
| `addr` | string | адрес пира на другом конце соединения |
| `outgoing` | bool | `true` — соединение исходящее (мы позвонили) |
| `status` | number | стадия автомата сессии: 1 prehandshake, 2 handshake, 3 sync, 4 online |

```bash
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"getPeers"}'
# → {"id":1,"jsonrpc":"2.0","result":{"count":1,"peers":[
#      {"addr":"127.0.0.1:55154","outgoing":false,"peer_id":6358139842746820485,"status":4}]}}
```

### `getHistory`

История чата с пиром из локального зашифрованного хранилища
(требуется запущенный узел с `-storage`).

**Params:**

| Поле | Тип | Описание |
|------|-----|----------|
| `peer` | u64 | node_id собеседника |
| `limit` | number | максимум сообщений (по умолчанию 50) |

**Result:** `{"count": N, "messages": [...]}` — по возрастанию времени;
элемент: `seq` (курсор), `ts`, `id` (hex), `peer`, `from`,
`outgoing` (bool), `status` (`pending`/`delivered`/`received`), `text`.

```bash
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"getHistory","params":{"peer":3515295252366414876,"limit":20}}'
```

### `getOutbox`

Очередь исходящих сообщений, ожидающих доставки (пир офлайн).
Доотправляются автоматически при появлении пути к адресату.

**Params:** нет. **Result:** `{"count": N, "pending": [...]}`.

### `addContact` / `removeContact` / `getContacts` / `markVerified`

Адресная книга узла (требуется `-storage`). Контакт = node_id + имя +
статус верификации (safety number сверен лично).

```bash
# добавить/обновить (статус верификации при обновлении имени сохраняется)
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"addContact","params":{"peer":3515295252366414876,"name":"Алиса"}}'
# список (по имени)
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"getContacts"}'
# отметить верифицированным
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"markVerified","params":{"peer":3515295252366414876}}'
# удалить
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"removeContact","params":{"peer":3515295252366414876}}'
```

Элемент контакта: `peer`, `name`, `verified`, `ts`.

### `getSafetyNumber`

Safety number пира — 6 групп по 5 цифр из его DSA-ключа. Одинаковый у
обеих сторон, если ключи не подменены: сверьте голосом/лично и вызовите
`markVerified`. Ошибка `-32001`, если ключ ещё неизвестен (не было
полного handshake с этим узлом).

```bash
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"getSafetyNumber","params":{"peer":3515295252366414876}}'
# → {"result":{"safety_number":"12345 67890 12345 67890 12345 67890"}}
```

### Прочие методы

Любой другой `method` возвращает эхо-заглушку — удобно для проверки связи:

```bash
curl -s -X POST http://127.0.0.1:8081/ -d '{"jsonrpc":"2.0","id":1,"method":"ping"}'
# → {"id":1,"jsonrpc":"2.0","result":{"method":"ping","params":null,"status":"ok"}}
```

## Коды ошибок

| Код | Значение | Когда |
|-----|----------|-------|
| `-32700` | Parse error | тело запроса — не валидный JSON |
| `-32600` | Invalid Request | нет `method` или `jsonrpc` ≠ `"2.0"` |
| `-32602` | Invalid params | неверные параметры метода (`sendMessage`) |

## Как узнать node_id узла

`node_id` генерируется при старте и печатается в лог узла в hex:

```
[*] node 30c953f671d0e29c started
```

В десятичном виде его же видно у пиров: в событии `PeerOnline { peer_id: ... }`
и в ответе `getPeers` на соседних узлах.
