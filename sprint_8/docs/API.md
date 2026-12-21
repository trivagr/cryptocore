# Документация API CryptoCore

Версия: **0.1.0**. Требуется Python **3.10+**.

Библиотека CryptoCore реализует учебный набор криптографических примитивов и режимов:

- AES-128 ECB/CBC/CFB/OFB/CTR (режимы, padding и проверки — самостоятельно; примитив AES-ECB — `pycryptodome`);
- AEAD: AES-GCM (NIST SP 800-38D) и Encrypt-then-MAC;
- SHA-256 (FIPS 180-4) и SHA3-256 (FIPS 202);
- HMAC-SHA256 (RFC 2104);
- PBKDF2-HMAC-SHA256 (RFC 2898) и иерархию ключей `derive_key`;
- CSPRNG на `os.urandom`, файловый ввод-вывод с атомарной записью и CLI.

## Соглашения и импорт

- **bytes-like** — `bytes`, `bytearray` или `memoryview`.
- **hex-строка** — строка из символов `0-9`, `a-f`, `A-F`; для нечётной длины или не-hex символов парсеры CLI выбрасывают `CliError`.
- Размеры ключей/IV/nonce/тегов указаны в **байтах**.
- Если функция ожидает bytes-like и получает объект неподходящего типа, обычно выбрасывается `TypeError` (если в описании не указано иное).
- Все примеры в документе используют импорты `from src...` (запуск из каталога `sprint_8`). Если вы запускаете код из корня репозитория, используйте `from sprint_8.src...`; после `pip install -e sprint_8` доступен пакет `src` и консольная команда `cryptocore`.

## Содержание

- [Общие исключения](#общие-исключения)
- [cryptocore.aes](#cryptocoreaes)
  - [`src.models.common`](#srcmodelscommon)
  - [`src.models.ecb`](#srcmodelsecb)
- [cryptocore.modes](#cryptocoremodes)
  - [`src.models.cbc`](#srcmodelscbc)
  - [`src.models.cfb`](#srcmodelscfb)
  - [`src.models.ofb`](#srcmodelsofb)
  - [`src.models.ctr`](#srcmodelsctr)
  - [`src.models.gcm`](#srcmodelsgcm)
  - [`src.iv`](#srciv)
- [cryptocore.aead](#cryptocoreaead)
  - [`src.aead`](#srcaead)
  - [`src.aead.encrypt_then_mac`](#srcaeadencrypt_then_mac)
  - [`src.aead.container`](#srcaeadcontainer)
- [cryptocore.hash](#cryptocorehash)
  - [`src.hash`](#srchash)
  - [`src.hash.sha256`](#srchashsha256)
  - [`src.hash.sha3_256`](#srchashsha3_256)
- [cryptocore.mac](#cryptocoremac)
  - [`src.mac`](#srcmac)
  - [`src.mac.hmac`](#srcmachmac)
- [cryptocore.kdf](#cryptocorekdf)
  - [`src.kdf`](#srckdf)
  - [`src.kdf.pbkdf2`](#srckdfpbkdf2)
  - [`src.kdf.hkdf`](#srckdfhkdf)
  - [`src.kdf.key_io`](#srckdfkey_io)
- [cryptocore.csprng](#cryptocorecsprng)
- [Вспомогательные модули](#вспомогательные-модули)
  - [`src.file_io`](#srcfile_io)
  - [`src.cli_parser`](#srccli_parser)
  - [`main` (CLI)](#main-cli)
- [Граф зависимостей модулей](#граф-зависимостей-модулей)
- [Версия и совместимость](#версия-и-совместимость)

## Общие исключения

| Исключение | Модуль | Базовый класс | Когда возникает |
|---|---|---|---|
| `CryptoError` | `src.models.common` | `Exception` | общие криптографические ошибки: неверная длина ключа/IV/шифртекста, некорректный padding, ошибки KDF/параметров |
| `AuthenticationError` | `src.aead` | `CryptoError` | неудачная проверка аутентификации GCM или Encrypt-then-MAC (подмена данных, неверный AAD/тег, слишком короткие данные) |
| `IVError` | `src.iv` | `CryptoError` | неверная длина IV или слишком короткий файл для выделения IV |
| `CSPRNGError` | `src.csprng` | `CryptoError` | сбой системного источника случайных чисел `os.urandom` |
| `FileIOError` | `src.file_io` | `Exception` | ошибки файловой системы: файл/каталог не найден, нет прав, ошибка чтения/записи |
| `CliError` | `src.cli_parser` | `Exception` | неверные, недостающие или конфликтующие аргументы CLI |

## cryptocore.aes

Базовый примитив AES-128 и общие проверки/помощники для блочных режимов.

### `src.models.common`

Модуль общих констант, исключения и помощников режимов AES-128.

**Константы:**

| Константа | Значение | Описание |
|---|---:|---|
| `BLOCK_SIZE` | `16` | размер блока AES в байтах |
| `AES128_KEY_SIZE` | `16` | размер ключа AES-128 в байтах |

#### `class CryptoError(Exception)`

Базовое исключение криптографических ошибок библиотеки.

- **Параметры:** сообщение об ошибке (`str`).
- **Возвращает:** экземпляр исключения.
- **Пример:**
```python
from src.models.common import CryptoError

try:
    raise CryptoError("invalid key length")
except CryptoError as exc:
    print(exc)
```

#### `check_key(key: bytes) -> None`

Проверяет длину ключа AES-128.

- **Параметры:**
  - `key` (bytes-like): ключ; допустимая длина — ровно **16 байт**.
- **Возвращает:** `None`.
- **Исключения:** `CryptoError` — если `len(key) != 16`.
- **Пример:**
```python
from src.models.common import check_key

check_key(b"\x00" * 16)
```
- **Безопасность:** проверка длины не гарантирует стойкость ключа; используйте случайный ключ из `generate_random_bytes(16)`.

#### `check_iv(iv: bytes) -> None`

Проверяет длину IV для классических режимов.

- **Параметры:**
  - `iv` (bytes-like): IV; допустимая длина — ровно **16 байт**.
- **Возвращает:** `None`.
- **Исключения:** `CryptoError` — если `len(iv) != 16`.
- **Пример:**
```python
from src.models.common import check_iv

check_iv(b"\x00" * 16)
```

#### `pkcs7_pad(data: bytes) -> bytes`

Дополняет данные по PKCS#7 до размера блока 16 байт. Если длина уже кратна 16, добавляется полный блок из 16 байт значения `0x10`.

- **Параметры:**
  - `data` (bytes-like): исходные данные произвольной длины (включая пустые).
- **Возвращает:** `bytes` — данные с дополнением; длина кратна 16.
- **Исключения:** `TypeError` при невозможности преобразовать `data` в bytes.
- **Пример:**
```python
from src.models.common import pkcs7_pad

assert pkcs7_pad(b"") == b"\x10" * 16
assert pkcs7_pad(b"a" * 16) == b"a" * 16 + b"\x10" * 16
```
- **Безопасность:** PKCS#7 не является аутентификацией; ошибки padding в CBC/ECB могут приводить к padding-oracle атакам в протоколах — используйте AEAD (GCM).

#### `pkcs7_unpad(data: bytes) -> bytes`

Проверяет и снимает дополнение PKCS#7.

- **Параметры:**
  - `data` (bytes-like): данные, длина которых должна быть ненулевой и кратной 16 байтам.
- **Возвращает:** `bytes` — исходные данные без padding.
- **Исключения:**
  - `CryptoError` — пустые данные, длина не кратна 16, длина padding вне `1..16`, несовпадение байтов padding.
- **Пример:**
```python
from src.models.common import pkcs7_pad, pkcs7_unpad

assert pkcs7_unpad(pkcs7_pad(b"hello")) == b"hello"
```
- **Безопасность:** не сообщайте различающиеся ошибки padding внешнему пользователю без необходимости (риск padding oracle).

#### `xor_bytes(left: bytes, right: bytes) -> bytes`

Побайтово складывает две последовательности одинаковой длины по XOR.

- **Параметры:**
  - `left` (bytes): первая последовательность.
  - `right` (bytes): вторая последовательность той же длины.
- **Возвращает:** `bytes` длины `len(left)`.
- **Исключения:** `ValueError` — если длины не совпадают.
- **Пример:**
```python
from src.models.common import xor_bytes

assert xor_bytes(b"\x00\xff", b"\xff\x0f") == b"\xff\xf0"
```

### `src.models.ecb`

Режим ECB с обязательным дополнением PKCS#7.

#### `ecb_encrypt(data: bytes, key: bytes) -> bytes`

Шифрует данные в режиме ECB с PKCS#7.

- **Параметры:**
  - `data` (bytes-like): открытый текст произвольной длины.
  - `key` (bytes-like): ключ AES-128, ровно 16 байт.
- **Возвращает:** `bytes` — шифртекст с добавленным padding-блоком; длина кратна 16 и строго больше `len(data)`.
- **Исключения:** `CryptoError` — неверная длина ключа; `ValueError`/`TypeError` — некорректные типы данных.
- **Пример:**
```python
from src.models.ecb import ecb_encrypt

key = bytes.fromhex("00112233445566778899aabbccddeeff")
ciphertext = ecb_encrypt(b"hello", key)
assert len(ciphertext) % 16 == 0
```
- **Безопасность:** ECB — учебный режим; одинаковые блоки дают одинаковый шифртекст, утечка структуры данных. Не используйте для реальной защиты; применяйте GCM.

#### `ecb_decrypt(data: bytes, key: bytes) -> bytes`

Расшифровывает ECB-данные и снимает PKCS#7.

- **Параметры:**
  - `data` (bytes-like): шифртекст; длина должна быть ненулевой и кратной 16 байтам.
  - `key` (bytes-like): ключ AES-128, 16 байт.
- **Возвращает:** `bytes` — исходный открытый текст.
- **Исключения:** `CryptoError` — неверная длина ключа, длина шифртекста 0 или не кратна 16, некорректный padding.
- **Пример:**
```python
from src.models.ecb import ecb_decrypt, ecb_encrypt

key = bytes.fromhex("00112233445566778899aabbccddeeff")
assert ecb_decrypt(ecb_encrypt(b"hello", key), key) == b"hello"
```
- **Безопасность:** отсутствует аутентификация; повреждённый шифртекст может дать «валидный» padding с малой вероятностью. Только учебные цели.

## cryptocore.modes

Классические режимы (CBC/CFB/OFB/CTR), GCM и работа с IV.

### `src.models.cbc`

Режим CBC с дополнением PKCS#7.

#### `cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Шифрует данные в CBC с PKCS#7 и 16-байтным IV.

- **Параметры:**
  - `data` (bytes-like): открытый текст.
  - `key` (bytes-like): ключ AES-128, 16 байт.
  - `iv` (bytes-like): IV, ровно 16 байт.
- **Возвращает:** `bytes` — шифртекст; длина кратна 16 и больше `len(data)` (padding).
- **Исключения:** `CryptoError` — неверная длина ключа или IV.
- **Пример:**
```python
from src.models.cbc import cbc_decrypt, cbc_encrypt
from src.iv import generate_iv

key = bytes.fromhex("00112233445566778899aabbccddeeff")
iv = generate_iv()
ciphertext = cbc_encrypt(b"secret", key, iv)
assert cbc_decrypt(ciphertext, key, iv) == b"secret"
```
- **Безопасность:** нет аутентификации; IV должен быть случайным и уникальным для каждого сообщения (в CLI IV генерируется и пишется в начало файла). Для аутентификации используйте GCM.

#### `cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Расшифровывает CBC-данные и снимает PKCS#7.

- **Параметры:**
  - `data` (bytes-like): шифртекст, ненулевая длина, кратная 16.
  - `key` (bytes-like): ключ AES-128, 16 байт.
  - `iv` (bytes-like): IV, 16 байт.
- **Возвращает:** `bytes` — открытый текст.
- **Исключения:** `CryptoError` — неверная длина ключа/IV/шифртекста или некорректный padding.
- **Пример:** см. `cbc_encrypt`.
- **Безопасность:** не аутентифицирован; ошибки padding не стоит раскрывать внешнему наблюдателю.

### `src.models.cfb`

Режим CFB-128 (потоковый, без дополнения).

#### `cfb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Шифрует данные в CFB-128 с 16-байтным IV.

- **Параметры:**
  - `data` (bytes-like): открытый текст произвольной длины (включая пустой).
  - `key` (bytes-like): ключ AES-128, 16 байт.
  - `iv` (bytes-like): IV, 16 байт.
- **Возвращает:** `bytes` — шифртекст длины `len(data)` (без padding).
- **Исключения:** `CryptoError` — неверная длина ключа или IV.
- **Пример:**
```python
from src.models.cfb import cfb_decrypt, cfb_encrypt

key = bytes(range(16))
iv = bytes(range(16))
ciphertext = cfb_encrypt(b"stream data", key, iv)
assert len(ciphertext) == len(b"stream data")
assert cfb_decrypt(ciphertext, key, iv) == b"stream data"
```
- **Безопасность:** нет аутентификации; IV должен быть уникальным для каждого сообщения. Не используйте без отдельного MAC/AEAD.

#### `cfb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Расшифровывает данные в CFB-128.

- **Параметры:** `data` (bytes-like, шифртекст), `key` (bytes-like, 16 байт), `iv` (bytes-like, 16 байт).
- **Возвращает:** `bytes` — открытый текст длины `len(data)`.
- **Исключения:** `CryptoError` — неверная длина ключа или IV.
- **Пример:** см. `cfb_encrypt`.
- **Безопасность:** нет аутентификации; повреждение шифртекста повлияет на соответствующие блоки без обнаружения.

### `src.models.ofb`

Режим OFB (потоковый, без дополнения).

#### `ofb_crypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Шифрует или расшифровывает данные в OFB (операции симметричны).

- **Параметры:** `data` (bytes-like), `key` (bytes-like, 16 байт), `iv` (bytes-like, 16 байт).
- **Возвращает:** `bytes` — результат длины `len(data)`.
- **Исключения:** `CryptoError` — неверная длина ключа или IV.
- **Пример:**
```python
from src.models.ofb import ofb_crypt

key = bytes(range(16))
iv = bytes(range(16))
assert ofb_crypt(ofb_crypt(b"data", key, iv), key, iv) == b"data"
```
- **Безопасность:** без аутентификации; IV уникален для каждого сообщения.

#### `ofb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Шифрует данные в режиме OFB. Полностью эквивалентна `ofb_crypt`; параметры, возврат и исключения — как у `ofb_crypt`.

#### `ofb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Расшифровывает данные в режиме OFB. Полностью эквивалентна `ofb_crypt`; параметры, возврат и исключения — как у `ofb_crypt`.

### `src.models.ctr`

Режим CTR (потоковый шифр на основе AES-ECB).

#### `ctr_crypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Шифрует/расшифровывает данные в CTR; IV используется как начальное значение 128-битного счётчика (big-endian), увеличиваемого по модулю `2^128`.

- **Параметры:** `data` (bytes-like), `key` (bytes-like, 16 байт), `iv` (bytes-like, 16 байт).
- **Возвращает:** `bytes` — результат длины `len(data)`.
- **Исключения:** `CryptoError` — неверная длина ключа или IV.
- **Пример:**
```python
from src.models.ctr import ctr_crypt

key = bytes(range(16))
iv = bytes(range(16))
assert ctr_crypt(ctr_crypt(b"data", key, iv), key, iv) == b"data"
```
- **Безопасность:** критично никогда не повторять пару (key, IV) — XOR двух шифртекстов раскрывает XOR открытых текстов. Без аутентификации; для AEAD используйте GCM.

#### `ctr_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Шифрует данные в режиме CTR. Эквивалентна `ctr_crypt`.

#### `ctr_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes`

Расшифровывает данные в режиме CTR. Эквивалентна `ctr_crypt`.

### `src.models.gcm`

Реализация AES-GCM (NIST SP 800-38D): GHASH в GF(2^128), GCTR, тег 16 байт.

#### `class GCM(key: bytes, nonce: bytes | None = None)`

Класс аутентифицированного шифрования AES-GCM.

**Атрибуты класса:**

| Атрибут | Значение | Описание |
|---|---:|---|
| `nonce_size` | `12` | рекомендуемый размер nonce в байтах |
| `tag_size` | `16` | размер тега аутентификации в байтах (128 бит) |

**Параметры конструктора:**

- `key` (bytes-like): ключ AES-128, ровно **16 байт**.
- `nonce` (bytes-like | `None`): nonce. Если `None`, генерируется случайный 12-байтный nonce через CSPRNG; при каждом вызове `encrypt()` для такого объекта генерируется новый nonce. Если задан явно — используется для `encrypt`/`decrypt`; длина может быть 12 байт (рекомендуется) или другой ненулевой длины (J0 вычисляется через GHASH).

**Исключения конструктора:**

- `TypeError` — `key` или `nonce` не bytes-like.
- `CryptoError` — неверная длина ключа, пустой nonce.

**Атрибуты экземпляра:** `key` (`bytes`, 16 байт), `nonce` (`bytes`, использованный/текущий nonce).

**Пример:**
```python
from src.models.gcm import GCM

key = bytes.fromhex("00112233445566778899aabbccddeeff")
cipher = GCM(key, nonce=b"\x01" * 12)
container = cipher.encrypt(b"secret", aad=b"header")
assert cipher.decrypt(container, b"header") == b"secret"
```

#### `GCM.encrypt(plaintext: bytes, aad: bytes | Iterable[bytes] = b"") -> bytes`

Шифрует открытый текст и вычисляет тег аутентификации.

- **Параметры:**
  - `plaintext` (bytes-like): открытый текст произвольной длины (включая пустой).
  - `aad` (bytes-like | `Iterable[bytes]`): associated data; может быть пустым; допускается итератор чанков bytes-like (обрабатывается потоково, итератор расходуется один раз).
- **Возвращает:** `bytes` формата `nonce || ciphertext || tag`: `len(nonce)` байт nonce, `len(plaintext)` байт шифртекста, 16 байт тега.
- **Исключения:** `TypeError` — `plaintext` не bytes-like или `aad` не bytes-like/итерируемые bytes-like чанки.
- **Пример:**
```python
from src.models.gcm import GCM

key = bytes(range(16))
cipher = GCM(key)
container = cipher.encrypt(b"message", aad=[b"part1", b"part2"])
assert len(container) == 12 + len(b"message") + 16
```
- **Безопасность:** при отсутствии явного nonce каждый вызов генерирует свежий случайный 12-байтный nonce. Никогда не используйте один nonce с одним ключом дважды: это катастрофически нарушает конфиденциальность и целостность GCM. AAD аутентифицируется, но не шифруется.

#### `GCM.decrypt(data: bytes, aad: bytes | Iterable[bytes] = b"") -> bytes`

Проверяет тег и расшифровывает GCM-контейнер.

- **Параметры:**
  - `data` (bytes-like): контейнер `nonce || ciphertext || tag` (если объект создан без явного nonce) либо `nonce || ciphertext || tag` с nonce, совпадающим с явным nonce (если объект создан с `nonce=...`; при несовпадении — `AuthenticationError`).
  - `aad` (bytes-like | `Iterable[bytes]`): те же associated data, что при шифровании.
- **Возвращает:** `bytes` — исходный открытый текст.
- **Исключения:**
  - `TypeError` — неверные типы `data`/`aad`.
  - `AuthenticationError` — данных меньше 12+16 байт, nonce не совпадает с явным, длина тела меньше размера тега или тег не совпал (подмена AAD/шифртекста/тега).
- **Пример:**
```python
from src.aead import AuthenticationError
from src.models.gcm import GCM

key = bytes(range(16))
cipher = GCM(key)
container = cipher.encrypt(b"secret", aad=b"header")
assert GCM(key).decrypt(container, b"header") == b"secret"
try:
    GCM(key).decrypt(container, b"wrong")
except AuthenticationError as exc:
    print("отказ:", exc)
```
- **Безопасность:** тег проверяется через `hmac.compare_digest` **до** расшифрования; при ошибке открытый текст не возвращается. Не игнорируйте `AuthenticationError` и не используйте частичные данные.

### `src.iv`

Работа с 16-байтным вектором инициализации для классических режимов.

**Константы:**

| Константа | Значение | Описание |
|---|---:|---|
| `IV_SIZE` | `16` | размер IV в байтах |

#### `class IVError(CryptoError)`

Исключение ошибок, связанных с IV. Наследует `CryptoError`.

#### `generate_iv() -> bytes`

Генерирует случайный 16-байтный IV через CSPRNG (`os.urandom`).

- **Параметры:** нет.
- **Возвращает:** `bytes` длины 16.
- **Исключения:** `CSPRNGError` — сбой источника случайных чисел.
- **Пример:**
```python
from src.iv import generate_iv

iv = generate_iv()
assert len(iv) == 16
```
- **Безопасность:** IV должен быть непредсказуемым и уникальным; генерируйте новый IV на каждое шифрование.

#### `prepend_iv(iv: bytes, ciphertext: bytes) -> bytes`

Добавляет IV в начало данных.

- **Параметры:**
  - `iv` (bytes-like): IV, ровно 16 байт.
  - `ciphertext` (bytes-like): данные, к которым добавляется IV.
- **Возвращает:** `bytes` — `iv || ciphertext`.
- **Исключения:** `IVError` — неверная длина IV; `TypeError` — неверные типы аргументов.
- **Пример:**
```python
from src.iv import prepend_iv

assert prepend_iv(b"\x00" * 16, b"data")[:16] == b"\x00" * 16
```

#### `split_iv(data: bytes) -> tuple[bytes, bytes]`

Разделяет данные на IV (первые 16 байт) и остаток.

- **Параметры:**
  - `data` (bytes-like): контейнер `IV || ciphertext`.
- **Возвращает:** `(iv, ciphertext)` — `tuple[bytes, bytes]`, где `len(iv) == 16`.
- **Исключения:** `IVError` — если `len(data) < 16`; `TypeError` — если `data` не bytes-like.
- **Пример:**
```python
from src.iv import split_iv

iv, ciphertext = split_iv(b"\x00" * 16 + b"ciphertext")
```

## cryptocore.aead

Общие интерфейсы аутентифицированного шифрования.

### `src.aead`

Пакет экспортирует:

- `AuthenticationError` — исключение при неудачной проверке аутентификации (наследник `CryptoError`);
- `EncryptThenMAC` — схема Encrypt-then-MAC;
- константы и функции контейнера GCM: `GCM_NONCE_SIZE`, `GCM_TAG_SIZE`, `GCM_MIN_CONTAINER_SIZE`, `pack_gcm_container`, `unpack_gcm_container`, `read_gcm_file`, `write_gcm_file`.

#### `class AuthenticationError(CryptoError)`

Исключение при неудачной проверке аутентификации GCM или Encrypt-then-MAC.

- **Параметры:** сообщение (`str`).
- **Возвращает:** экземпляр исключения.
- **Пример:**
```python
from src.aead import AuthenticationError

raise AuthenticationError("Authentication failed")
```

### `src.aead.encrypt_then_mac`

Схема Encrypt-then-MAC: шифрование режимом блочного шифра и HMAC-SHA256 с раздельными ключами.

#### `class EncryptThenMAC(master_key: bytes, cipher_mode: str = "ctr", nonce: bytes | None = None)`

**Атрибуты класса:**

| Атрибут | Значение | Описание |
|---|---:|---|
| `tag_size` | `32` | размер тега HMAC-SHA256 в байтах |
| `nonce_size` | `16` | размер nonce в байтах |

**Параметры конструктора:**

- `master_key` (bytes-like): мастер-ключ произвольной ненулевой длины (является секретом); из него выводятся `K_e = SHA256(master_key || "enc")[:16]` и `K_m = SHA256(master_key || "mac")`.
- `cipher_mode` (`str`, по умолчанию `"ctr"`): режим шифра: `"ctr"`, `"cbc"`, `"cfb"`, `"ofb"` (регистр не важен).
- `nonce` (bytes-like | `None`): nonce ровно **16 байт**; если `None`, генерируется случайно через CSPRNG.

**Атрибуты экземпляра:** `cipher_mode` (нормализованный режим), `nonce` (16 байт), `_enc_key` (16 байт), `_mac_key` (32 байта).

**Исключения конструктора:**

- `TypeError` — `master_key` или `nonce` не bytes-like.
- `CryptoError` — пустой `master_key` или неверная длина `nonce`.
- `ValueError` — неподдерживаемый `cipher_mode`.

**Пример:**
```python
from src.aead import EncryptThenMAC

etm = EncryptThenMAC(b"master-secret-key", "ctr", nonce=b"\x02" * 16)
blob = etm.encrypt(b"message", aad=b"aad")
assert etm.decrypt(blob, b"aad") == b"message"
```

#### `EncryptThenMAC.encrypt(plaintext: bytes, aad: bytes = b"") -> bytes`

Шифрует открытый текст и добавляет тег HMAC-SHA256.

- **Параметры:**
  - `plaintext` (bytes-like): открытый текст.
  - `aad` (bytes-like): associated data (по умолчанию пустые).
- **Возвращает:** `bytes` — `ciphertext || tag`, где тег — 32 байта `HMAC-SHA256(K_m, ciphertext || aad)`.
- **Исключения:** `TypeError` — `plaintext` или `aad` не bytes-like; `CryptoError` — ошибки базового режима (например, длины).
- **Пример:** см. конструктор.
- **Безопасность:** ключи шифрования и MAC раздельны; nonce не входит в тег по формуле `T = MAC(K_m, C || AAD)`, поэтому nonce нужно передавать/защищать отдельно от MAC (внешний контроль nonce).

#### `EncryptThenMAC.decrypt(data: bytes, aad: bytes = b"") -> bytes`

Проверяет тег и расшифровывает данные.

- **Параметры:**
  - `data` (bytes-like): `ciphertext || tag`.
  - `aad` (bytes-like): те же associated data, что при шифровании.
- **Возвращает:** `bytes` — открытый текст.
- **Исключения:**
  - `TypeError` — неверные типы.
  - `AuthenticationError` — данных меньше 32 байт или тег не совпал (подмена шифртекста/AAD/тега/ключа).
- **Пример:**
```python
from src.aead import AuthenticationError, EncryptThenMAC

etm = EncryptThenMAC(b"master-secret-key", "ctr", nonce=b"\x02" * 16)
blob = etm.encrypt(b"secret", aad=b"aad")
assert etm.decrypt(blob, b"aad") == b"secret"
try:
    etm.decrypt(blob, b"wrong")
except AuthenticationError:
    print("отказ аутентификации")
```
- **Безопасность:** тег проверяется (`hmac.compare_digest`) **до** расшифрования; при ошибке открытый текст не возвращается.

### `src.aead.container`

Упаковка, разбор и файловый ввод-вывод GCM-контейнера `nonce || ciphertext || tag`.

**Константы:**

| Константа | Значение | Описание |
|---|---:|---|
| `GCM_NONCE_SIZE` | `12` | размер nonce в GCM-контейнере |
| `GCM_TAG_SIZE` | `16` | размер тега в GCM-контейнере |
| `GCM_MIN_CONTAINER_SIZE` | `28` | минимальный размер контейнера (nonce + tag, пустой шифртекст) |

#### `pack_gcm_container(nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes`

Собирает GCM-контейнер.

- **Параметры:**
  - `nonce` (bytes-like): nonce, ровно 12 байт.
  - `ciphertext` (bytes-like): шифртекст произвольной длины (может быть пустым).
  - `tag` (bytes-like): тег, ровно 16 байт.
- **Возвращает:** `bytes` — `nonce || ciphertext || tag`.
- **Исключения:** `TypeError` — не bytes-like; `ValueError` — неверная длина nonce или tag.
- **Пример:**
```python
from src.aead.container import pack_gcm_container, unpack_gcm_container

blob = pack_gcm_container(b"n" * 12, b"ct", b"t" * 16)
assert unpack_gcm_container(blob) == (b"n" * 12, b"ct", b"t" * 16)
```

#### `unpack_gcm_container(data: bytes) -> tuple[bytes, bytes, bytes]`

Разбирает GCM-контейнер на части.

- **Параметры:**
  - `data` (bytes-like): контейнер `nonce (12) || ciphertext || tag (16)`.
- **Возвращает:** `(nonce, ciphertext, tag)` — `tuple[bytes, bytes, bytes]`.
- **Исключения:**
  - `TypeError` — `data` не bytes-like.
  - `AuthenticationError` — длина меньше 28 байт (`data is too short`).
- **Пример:** см. `pack_gcm_container`.
- **Безопасность:** проверка длины предотвращает разбор усечённых контейнеров; подлинность проверяется только `GCM.decrypt`.

#### `read_gcm_file(path: str | Path) -> tuple[bytes, bytes, bytes]`

Читает и разбирает GCM-контейнер из файла.

- **Параметры:**
  - `path` (`str | Path`): путь к файлу.
- **Возвращает:** `(nonce, ciphertext, tag)`.
- **Исключения:** `FileIOError` — ошибки чтения/отсутствия файла/каталога; `AuthenticationError` — контейнер короче 28 байт.
- **Пример:**
```python
from pathlib import Path
from src.aead.container import read_gcm_file, write_gcm_file

path = Path("container.bin")
write_gcm_file(path, b"n" * 12, b"ct", b"t" * 16)
assert read_gcm_file(path) == (b"n" * 12, b"ct", b"t" * 16)
```
- **Безопасность:** не доверяйте длине/содержимому до проверки тега в `GCM.decrypt`.

#### `write_gcm_file(path: str | Path, nonce: bytes, ciphertext: bytes, tag: bytes) -> None`

Атомарно записывает GCM-контейнер в файл (`nonce || ciphertext || tag`) через временный файл и `os.replace`.

- **Параметры:** `path` (`str | Path`), `nonce` (12 байт bytes-like), `ciphertext` (bytes-like), `tag` (16 байт bytes-like).
- **Возвращает:** `None`.
- **Исключения:** `TypeError`/`ValueError` — неверные типы/длины nonce/tag; `FileIOError` — ошибки ФС/прав/записи.
- **Пример:** см. `read_gcm_file`.
- **Безопасность:** при ошибке временный файл удаляется, целевой файл не создаётся частично/не повреждается.

## cryptocore.hash

Хеш-функции SHA-256 и SHA3-256, реализованные с нуля.

### `src.hash`

Фабрика хеш-функций и форматирование строки дайджеста.

**Константы:**

| Константа | Значение | Описание |
|---|---|---|
| `SUPPORTED_ALGORITHMS` | `("sha256", "sha3-256")` | поддерживаемые имена алгоритмов |

#### `create_hash(algorithm: str) -> SHA256 | SHA3_256`

Создаёт объект хеш-функции по имени алгоритма.

- **Параметры:**
  - `algorithm` (`str`): `"sha256"` или `"sha3-256"` (точное имя из `SUPPORTED_ALGORITHMS`; нормализация выполняется в CLI-парсере).
- **Возвращает:** новый экземпляр `SHA256` или `SHA3_256`.
- **Исключения:** `KeyError` — неизвестный алгоритм.
- **Пример:**
```python
from src.hash import create_hash

hasher = create_hash("sha256")
hasher.update(b"abc")
print(hasher.hexdigest())
```

#### `format_digest_line(digest_hex: str, input_name: str) -> str`

Формирует строку дайджеста в формате `<HEX>  <INPUT>` (два пробела, hex в нижнем регистре).

- **Параметры:** `digest_hex` (`str`) — hex-дайджест; `input_name` (`str`) — имя/путь входного файла.
- **Возвращает:** `str`.
- **Исключения:** `AttributeError`/`TypeError` при неверных типах.
- **Пример:**
```python
from src.hash import format_digest_line

assert format_digest_line("ABCD", "file.txt") == "abcd  file.txt"
```

### `src.hash.sha256`

Реализация SHA-256 (FIPS 180-4) с нуля.

#### `class SHA256()`

Класс потокового вычисления SHA-256.

**Атрибуты класса:**

| Атрибут | Значение | Описание |
|---|---:|---|
| `name` | `"sha256"` | имя алгоритма |
| `digest_size` | `32` | размер дайджеста в байтах |
| `block_size` | `64` | размер блока в байтах |

**Конструктор:** `SHA256()` — инициализирует состояние начальными константами; параметров нет.

**Пример:**
```python
from src.hash.sha256 import SHA256

hasher = SHA256()
hasher.update(b"abc")
assert len(hasher.digest()) == 32
assert hasher.hexdigest() == SHA256.hash(b"abc")
```

#### `SHA256.padding(message: bytes) -> bytes`

Статический метод: дополняет сообщение по схеме padding SHA-256 (`0x80`, нули до 56 байт по модулю 64, 8-байтная длина в битах big-endian).

- **Параметры:** `message` (bytes-like) — данные.
- **Возвращает:** `bytes` — дополненное сообщение, длина кратна 64.
- **Исключения:** `TypeError` при неверном типе.
- **Пример:**
```python
from src.hash.sha256 import SHA256

assert len(SHA256.padding(b"abc")) % 64 == 0
```

#### `SHA256.process_block(block: bytes) -> None`

Обрабатывает один блок сжатия SHA-256, обновляя внутреннее состояние.

- **Параметры:** `block` (bytes-like) — ровно 64 байта.
- **Возвращает:** `None`.
- **Исключения:** `ValueError` — длина не 64 байта.
- **Пример:**
```python
from src.hash.sha256 import SHA256

hasher = SHA256()
hasher.process_block(b"\x00" * 64)
```
- **Безопасность:** низкоуровневый метод; обычно используйте `update()`.

#### `SHA256.update(message: bytes) -> None`

Добавляет данные в потоковое состояние хеширования.

- **Параметры:** `message` (bytes-like) — данные произвольной длины.
- **Возвращает:** `None`.
- **Исключения:** `TypeError` — сообщение не bytes-like.
- **Пример:**
```python
from src.hash.sha256 import SHA256

hasher = SHA256()
hasher.update(b"ab")
hasher.update(b"c")
```

#### `SHA256.digest() -> bytes`

Возвращает 32-байтный дайджест, не изменяя состояние (можно продолжать `update`).

- **Параметры:** нет.
- **Возвращает:** `bytes` длины 32.
- **Исключения:** нет.
- **Пример:**
```python
from src.hash.sha256 import SHA256

hasher = SHA256()
hasher.update(b"abc")
first = hasher.digest()
second = hasher.digest()
assert first == second
```

#### `SHA256.hexdigest() -> str`

Возвращает hex-представление дайджеста (64 hex-символа в нижнем регистре).

- **Параметры:** нет.
- **Возвращает:** `str`.
- **Исключения:** нет.
- **Пример:**
```python
from src.hash.sha256 import SHA256

hasher = SHA256()
hasher.update(b"abc")
assert len(hasher.hexdigest()) == 64
```

#### `SHA256.hash(data: bytes) -> str` (classmethod)

Вычисляет SHA-256 от `data` и возвращает hex-строку.

- **Параметры:** `data` (bytes-like).
- **Возвращает:** `str` — 64 hex-символа.
- **Исключения:** `TypeError` при неверном типе.
- **Пример:**
```python
from src.hash.sha256 import SHA256

assert SHA256.hash(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
```
- **Безопасность:** SHA-256 не является MAC (length extension); для аутентификации используйте HMAC.

### `src.hash.sha3_256`

Реализация SHA3-256 (FIPS 202, Keccak) с нуля.

#### `class SHA3_256()`

Класс потокового вычисления SHA3-256.

**Атрибуты класса:**

| Атрибут | Значение | Описание |
|---|---:|---|
| `name` | `"sha3-256"` | имя алгоритма |
| `digest_size` | `32` | размер дайджеста в байтах |
| `block_size` | `136` | rate губки Keccak в байтах |

**Конструктор:** `SHA3_256()` — инициализирует нулевое состояние губки; параметров нет.

**Пример:**
```python
from src.hash.sha3_256 import SHA3_256

hasher = SHA3_256()
hasher.update(b"abc")
assert len(hasher.digest()) == 32
assert len(hasher.hexdigest()) == 64
```

#### `SHA3_256.update(message: bytes) -> None`

Добавляет данные в губку с учётом границ rate (136 байт).

- **Параметры:** `message` (bytes-like).
- **Возвращает:** `None`.
- **Исключения:** `TypeError` — сообщение не bytes-like.
- **Пример:**
```python
from src.hash.sha3_256 import SHA3_256

hasher = SHA3_256()
hasher.update(b"data")
```

#### `SHA3_256.digest() -> bytes`

Возвращает 32-байтный дайджест SHA3-256, не изменяя состояние.

- **Параметры:** нет.
- **Возвращает:** `bytes` длины 32.
- **Исключения:** нет.
- **Пример:**
```python
from src.hash.sha3_256 import SHA3_256

hasher = SHA3_256()
hasher.update(b"abc")
assert len(hasher.digest()) == 32
```

#### `SHA3_256.hexdigest() -> str`

Возвращает hex-представление дайджеста (64 hex-символа нижнего регистра).

- **Параметры:** нет.
- **Возвращает:** `str`.
- **Исключения:** нет.
- **Пример:**
```python
from src.hash.sha3_256 import SHA3_256

hasher = SHA3_256()
hasher.update(b"abc")
assert len(hasher.hexdigest()) == 64
```

#### `SHA3_256.hash(data: bytes) -> str` (classmethod)

Вычисляет SHA3-256 от `data` и возвращает hex-строку.

- **Параметры:** `data` (bytes-like).
- **Возвращает:** `str` — 64 hex-символа.
- **Исключения:** `TypeError` при неверном типе.
- **Пример:**
```python
from src.hash.sha3_256 import SHA3_256

print(SHA3_256.hash(b"abc"))
```
- **Безопасность:** SHA3-256 (губка Keccak) не подвержен length extension; не является MAC без HMAC-конструкции.

## cryptocore.mac

### `src.mac`

Пакет экспортирует `HMAC` и функцию форматирования строки HMAC.

#### `format_hmac_line(hmac_hex: str, input_name: str) -> str`

Формирует строку HMAC в формате `<HEX> <INPUT>` (один пробел, hex в нижнем регистре).

- **Параметры:** `hmac_hex` (`str`), `input_name` (`str`).
- **Возвращает:** `str`.
- **Исключения:** `AttributeError`/`TypeError` при неверных типах.
- **Пример:**
```python
from src.mac import format_hmac_line

assert format_hmac_line("AABBCC", "msg.bin") == "aabbcc msg.bin"
```

### `src.mac.hmac`

Реализация HMAC-SHA256 (RFC 2104) на основе SHA-256 проекта.

#### `class HMAC(key: bytes, hash_function: str = "sha256")`

Класс HMAC-SHA256 с потоковым `update` и неразрушающим `digest`.

**Атрибуты класса:**

| Атрибут | Значение | Описание |
|---|---:|---|
| `block_size` | `64` | размер блока SHA-256 в байтах |
| `digest_size` | `32` | размер HMAC в байтах |

**Параметры конструктора:**

- `key` (bytes-like): ключ произвольной длины; ключи длиннее 64 байт сначала хешируются SHA-256, короткие дополняются нулями до 64 байт.
- `hash_function` (`str`, по умолчанию `"sha256"`): поддерживается только `"sha256"` (регистр не важен).

**Исключения конструктора:**

- `ValueError` — неподдерживаемая хеш-функция.
- `TypeError` — ключ не bytes-like.

**Атрибуты экземпляра:** `hash_function` (`str`), `key` (`bytes` — ключ после приведения к 64 байтам), `_ipad`, `_opad`, `_inner`.

**Пример:**
```python
from src.mac import HMAC

mac = HMAC(bytes.fromhex("00112233445566778899aabbccddeeff"))
mac.update(b"message")
assert len(mac.digest()) == 32
```

#### `HMAC.update(message: bytes) -> None`

Добавляет сообщение во внутреннее состояние HMAC (потоково).

- **Параметры:** `message` (bytes-like).
- **Возвращает:** `None`.
- **Исключения:** `TypeError` — сообщение не bytes-like.
- **Пример:**
```python
from src.mac import HMAC

mac = HMAC(b"key")
mac.update(b"part1")
mac.update(b"part2")
```

#### `HMAC.digest() -> bytes`

Возвращает 32-байтный HMAC, не изменяя состояние.

- **Параметры:** нет.
- **Возвращает:** `bytes` длины 32.
- **Исключения:** нет.
- **Пример:**
```python
from src.mac import HMAC

mac = HMAC(b"key")
mac.update(b"data")
assert len(mac.digest()) == 32
```

#### `HMAC.hexdigest() -> str`

Возвращает hex-представление HMAC (64 hex-символа).

- **Параметры:** нет.
- **Возвращает:** `str`.
- **Исключения:** нет.
- **Пример:**
```python
from src.mac import HMAC

mac = HMAC(b"key")
mac.update(b"data")
assert len(mac.hexdigest()) == 64
```

#### `HMAC.compute(message: bytes) -> str`

Вычисляет HMAC-SHA256 от `message` (одноразово, без изменения потокового состояния) и возвращает hex-строку.

- **Параметры:** `message` (bytes-like).
- **Возвращает:** `str` — 64 hex-символа.
- **Исключения:** `TypeError` — сообщение не bytes-like.
- **Пример:**
```python
from src.mac import HMAC

# RFC 4231, тест 1
mac = HMAC(bytes.fromhex("0b" * 20))
assert mac.compute(b"Hi There") == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
```
- **Безопасность:** при проверке HMAC сравнивайте значения через `hmac.compare_digest` (constant-time), а не `==`. Ключ должен быть случайным и секретным; HMAC обеспечивает целостность/подлинность, но не шифрует данные.

## cryptocore.kdf

Получение ключей из паролей (PBKDF2) и иерархия ключей.

### `src.kdf`

Пакет экспортирует:

- `pbkdf2_hmac_sha256`, `derive_key`;
- `read_password`, `wipe_bytes`, `write_key_file`, `generate_salt`, `resolve_salt`, `DEFAULT_SALT_BYTES`.

### `src.kdf.pbkdf2`

Реализация PBKDF2-HMAC-SHA256 (RFC 2898) на основе HMAC/SHA256 проекта.

#### `pbkdf2_hmac_sha256(password: bytes | str, salt: bytes | str, iterations: int, dklen: int) -> bytes`

Выводит ключ длины `dklen` из пароля и salt по PBKDF2-HMAC-SHA256.

**Параметры:**

- `password` (`bytes` | `str`): пароль; `str` кодируется в UTF-8; bytes-like принимается как есть; длина произвольная (включая пустой).
- `salt` (`bytes` | `str`): salt; bytes-like — как есть; `str` чётной длины из hex-символов декодируется из hex, иначе кодируется в UTF-8; длина произвольная.
- `iterations` (`int`): число итераций PBKDF2, целое **≥ 1** (рекомендуется не менее 100000, для реальных данных 600000+).
- `dklen` (`int`): желаемая длина ключа в байтах, целое **≥ 1**.

**Возвращает:** `bytes` — производный ключ ровно длины `dklen`.

**Исключения:**

- `ValueError` — `iterations < 1`, `dklen < 1` или слишком большая длина (число блоков > `2^32 - 1`).
- `TypeError` — неверные типы (не int/bool для iterations/dklen, не str/bytes-like для password/salt).

**Пример:**
```python
from src.kdf.pbkdf2 import pbkdf2_hmac_sha256

key = pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64)
assert key.hex() == (
    "55ac046e56e3089fec1691c22544b605"
    "f94185216dde0465e68b9d57c20dacbc"
    "49ca9cccf179b645991664b39d77ef31"
    "7c71b845b1e30bd509112041d3a19783"
)
```
- **Безопасность:** используйте случайный уникальный salt (16 байт), достаточное число итераций; PBKDF2 не является обратимым шифрованием; реализация оптимизирована (предвычисление ipad/opad, 2 SHA-256 компрессии на итерацию) и поддерживает до 1 000 000+ итераций (на PyPy значительно быстрее).

### `src.kdf.hkdf`

Детерминированная иерархия ключей через HMAC-SHA256.

#### `derive_key(master_key: bytes, context: str, length: int = 32) -> bytes`

Получает ключ длины `length` из `master_key` и уникального `context`.

**Формула:** для `counter = 1, 2, ...` вычисляется `HMAC-SHA256(master_key, context_utf8 || INT_32_BE(counter))`, блоки конкатенируются и обрезаются до `length` байт.

**Параметры:**

- `master_key` (bytes-like): мастер-ключ (может быть пустым, но для реального использования — случайный).
- `context` (`str` | bytes-like): уникальный идентификатор назначения ключа (`"encryption"`, `"authentication"`, `"signing"`, `"submaster"` и т.п.); `str` кодируется UTF-8.
- `length` (`int`, по умолчанию `32`): длина производного ключа в байтах, целое **≥ 0**; `0` возвращает `b""`; слишком большая длина (> `32 * (2^32 - 1)`) отклоняется.

**Возвращает:** `bytes` длины `length`.

**Исключения:**

- `TypeError` — `master_key` не bytes-like, `context` не str/bytes-like, `length` не int/bool.
- `ValueError` — `length < 0` или слишком большая длина.

**Пример:**
```python
from src.kdf.hkdf import derive_key

master = b"0" * 32
enc_key = derive_key(master, "encryption", 32)
mac_key = derive_key(master, "authentication", 32)
assert len(enc_key) == 32
assert enc_key != mac_key
assert derive_key(master, "encryption", 32) == enc_key
```
- **Безопасность:** контекст должен быть уникальным для каждого назначения; разные контексты дают независимые ключи. Это упрощённая HMAC-иерархия по требованиям проекта, а не полный HKDF RFC 5869.

### `src.kdf.key_io`

Безопасный ввод пароля, генерация salt, затирание памяти и запись сырого ключа.

**Константы:**

| Константа | Значение | Описание |
|---|---:|---|
| `DEFAULT_SALT_BYTES` | `16` | размер salt по умолчанию в байтах |

#### `read_password(password: str | None = None, password_file: str | Path | None = None, password_env: str | None = None) -> bytearray`

Читает пароль ровно из одного источника в изменяемый буфер `bytearray` (для последующего затирания).

- **Параметры:**
  - `password` (`str | None`): пароль строкой (кодируется UTF-8).
  - `password_file` (`str | Path | None`): путь к файлу с паролем; читается через `read_file`, снимается один завершающий `\r\n` или `\n`.
  - `password_env` (`str | None`): имя переменной окружения; значение кодируется в UTF-8.
- **Возвращает:** `bytearray` с байтами пароля.
- **Исключения:**
  - `ValueError` — не передан ни один источник или передано несколько; переменная окружения не установлена.
  - `FileIOError` — ошибки чтения файла пароля.
- **Пример:**
```python
from src.kdf.key_io import read_password, wipe_bytes

buffer = read_password(password="secret")
try:
    print(bytes(buffer))
finally:
    wipe_bytes(buffer)
```
- **Безопасность:** предпочтительнее `password_file`/`password_env`, чем аргумент командной строки (виден в истории/списке процессов). После использования обязательно затирайте буфер через `wipe_bytes`.

#### `generate_salt(size: int = DEFAULT_SALT_BYTES) -> bytes`

Генерирует случайный salt через CSPRNG (`os.urandom`).

- **Параметры:** `size` (`int`, по умолчанию `16`) — размер salt в байтах, целое **≥ 1**.
- **Возвращает:** `bytes` длины `size`.
- **Исключения:** `TypeError` — `size` не int/bool; `ValueError` — `size < 1`; `CSPRNGError` — сбой CSPRNG.
- **Пример:**
```python
from src.kdf.key_io import generate_salt

salt = generate_salt()
assert len(salt) == 16
```
- **Безопасность:** salt не является секретом, но должен быть случайным и уникальным для каждого пароля/назначения; 1000 генераций дают 1000 уникальных значений.

#### `resolve_salt(salt: bytes | None) -> bytes`

Возвращает явный salt или генерирует случайный 16-байтный.

- **Параметры:** `salt` (bytes-like | `None`).
- **Возвращает:** `bytes` — `bytes(salt)` или `generate_salt(16)`.
- **Исключения:** `TypeError` — salt не bytes-like и не `None`.
- **Пример:**
```python
from src.kdf.key_io import resolve_salt

assert resolve_salt(b"fixed") == b"fixed"
assert len(resolve_salt(None)) == 16
```

#### `wipe_bytes(buffer: bytearray) -> None`

Затирает содержимое `bytearray` нулями на месте (in-place, без создания нового буфера).

- **Параметры:** `buffer` (`bytearray`).
- **Возвращает:** `None`.
- **Исключения:** `TypeError` при попытке изменить неизменяемый объект.
- **Пример:**
```python
from src.kdf.key_io import wipe_bytes

buffer = bytearray(b"secret")
wipe_bytes(buffer)
assert bytes(buffer) == b"\x00" * 6
```
- **Безопасность:** используется для минимизации времени жизни пароля в памяти; в Python невозможно гарантированно затереть неизменяемые `str`/`bytes` или копии внутри интерпретатора, поэтому это best-effort мера.

#### `write_key_file(path: str | Path, key: bytes) -> None`

Атомарно записывает сырые байты ключа в файл (без hex-представления и без salt).

- **Параметры:**
  - `path` (`str | Path`): путь к файлу ключа.
  - `key` (bytes): сырые байты ключа.
- **Возвращает:** `None`.
- **Исключения:** `FileIOError` — ошибки ФС/прав/записи; `TypeError`/`ValueError` — некорректные данные.
- **Пример:**
```python
from pathlib import Path
from src.kdf.key_io import write_key_file

write_key_file(Path("key.bin"), b"\x01" * 32)
```
- **Безопасность:** файл ключа является секретом — ограничьте права доступа; salt в файл не записывается и должен сохраняться отдельно (например, из stdout `derive`).

## cryptocore.csprng

Криптографически стойкая генерация случайных байтов через `os.urandom`.

#### `class CSPRNGError(CryptoError)`

Исключение при сбое получения случайных байт из системного CSPRNG. Наследует `CryptoError`.

#### `generate_random_bytes(num_bytes: int) -> bytes`

Возвращает `num_bytes` случайных байт из `os.urandom`.

- **Параметры:** `num_bytes` (`int`): количество байт, целое **≥ 0**.
- **Возвращает:** `bytes` длины `num_bytes`.
- **Исключения:** `ValueError` — не int или отрицательное число; `CSPRNGError` — ошибка ОС при обращении к `os.urandom`.
- **Пример:**
```python
from src.csprng import generate_random_bytes

key = generate_random_bytes(16)
iv = generate_random_bytes(16)
assert len(key) == 16 and len(iv) == 16
```
- **Безопасность:** используется только `os.urandom`; модуль `random` и детерминированные ГПСЧ запрещены для ключей, IV, nonce и salt.

## Вспомогательные модули

### `src.file_io`

Бинарное чтение и запись файлов, включая атомарную запись.

#### `class FileIOError(Exception)`

Исключение ошибок файловой системы.

#### `read_file(path: str | Path) -> bytes`

Читает файл целиком в `bytes`.

- **Параметры:** `path` (`str | Path`).
- **Возвращает:** `bytes` — содержимое файла (включая пустой файл).
- **Исключения:** `FileIOError` — путь является каталогом, файл не найден, нет прав, `IsADirectoryError`, прочие `OSError`.
- **Пример:**
```python
from pathlib import Path
from src.file_io import read_file, write_file

path = Path("data.bin")
write_file(path, b"data")
assert read_file(path) == b"data"
```

#### `write_file(path: str | Path, data: bytes) -> None`

Записывает `data` в файл (перезаписывая существующий).

- **Параметры:** `path` (`str | Path`); `data` (bytes-like).
- **Возвращает:** `None`.
- **Исключения:** `FileIOError` — путь является каталогом, отсутствует родительский каталог, нет прав, ошибка записи `OSError`.
- **Пример:** см. `read_file`.
- **Безопасность:** запись неатомарная; для выходных ключей/расшифрованных данных в критичных сценариях используйте `write_file_atomic` (или функции, которые её применяют).

#### `write_file_atomic(path: str | Path, data: bytes) -> None`

Атомарно записывает `data`: создаёт временный файл в том же каталоге (`tempfile.mkstemp`), пишет, вызывает `flush` и `os.fsync`, затем заменяет целевой файл через `os.replace`. При любой ошибке временный файл удаляется, целевой не создаётся/не повреждается.

- **Параметры:** `path` (`str | Path`); `data` (bytes-like).
- **Возвращает:** `None`.
- **Исключения:** `FileIOError` — каталог вместо файла, отсутствует каталог, нет прав, ошибка `mkstemp`/`replace`/записи.
- **Пример:**
```python
from src.file_io import read_file, write_file_atomic

write_file_atomic("output.bin", b"atomic data")
assert read_file("output.bin") == b"atomic data"
```
- **Безопасность:** гарантирует отсутствие частично записанного выходного файла при отказе/ошибке; используется для GCM-контейнеров, расшифрованных данных и ключей.

#### `iter_file_chunks(path: str | Path, chunk_size: int = 8192) -> Iterator[bytes]`

Генератор: читает файл кусками по `chunk_size` байт (потоково, без загрузки всего файла в память).

- **Параметры:**
  - `path` (`str | Path`): путь к файлу.
  - `chunk_size` (`int`, по умолчанию `8192`): размер куска в байтах.
- **Возвращает:** итератор `bytes` (последний кусок может быть короче).
- **Исключения:** `FileIOError` — каталог, файл не найден, нет прав, `IsADirectoryError`, прочие `OSError` (возникают при итерации).
- **Пример:**
```python
from pathlib import Path
from src.file_io import iter_file_chunks, write_file

write_file(Path("data.bin"), b"abcdefghij")
assert b"".join(iter_file_chunks("data.bin", chunk_size=4)) == b"abcdefghij"
```
- **Безопасность:** позволяет обрабатывать большие файлы с постоянным потреблением памяти.

### `src.cli_parser`

Разбор и валидация аргументов CLI.

**Публичные константы:**

| Константа | Значение | Описание |
|---|---|---|
| `SUPPORTED_ALGORITHMS` | `("aes",)` | поддерживаемые алгоритмы шифрования |
| `SUPPORTED_MODES` | `("ecb", "cbc", "cfb", "ofb", "ctr", "gcm")` | поддерживаемые режимы |
| `SUPPORTED_KDF_ALGORITHMS` | `("pbkdf2",)` | поддерживаемые KDF-алгоритмы |
| `DEFAULT_KDF_ITERATIONS` | `100000` | число итераций PBKDF2 по умолчанию |
| `DEFAULT_KDF_LENGTH` | `32` | длина ключа KDF по умолчанию (байт) |
| `DEFAULT_SALT_BYTES` | `16` | размер salt по умолчанию (байт) |
| `AES128_KEY_BYTES` / `AES128_KEY_HEX_CHARS` | `16` / `32` | размер ключа AES-128 в байтах/hex-символах |
| `IV_BYTES` / `IV_HEX_CHARS` | `16` / `32` | размер IV классических режимов |
| `GCM_NONCE_BYTES` / `GCM_NONCE_HEX_CHARS` | `12` / `24` | размер GCM nonce |

#### `class CliError(Exception)`

Исключение неверных, недостающих или конфликтующих аргументов CLI.

#### `class Config`

Frozen dataclass конфигурации шифрования/расшифрования.

| Поле | Тип | Описание |
|---|---|---|
| `algorithm` | `str` | `"aes"` |
| `mode` | `str` | `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm` |
| `operation` | `str` | `"encrypt"` или `"decrypt"` |
| `key` | `bytes \| None` | ключ 16 байт или `None` (для шифрования — сгенерировать) |
| `iv` | `bytes \| None` | IV 16 байт (классические режимы) или nonce 12 байт (GCM) при расшифровании |
| `input_path` | `Path` | входной файл |
| `output_path` | `Path` | выходной файл |
| `aad` | `bytes` | associated data для GCM (по умолчанию `b""`) |
| `warnings` | `tuple[str, ...]` | предупреждения (слабый ключ, игнорируемый IV/nonce) |

- `Config.is_encrypt -> bool` — свойство, `True` для шифрования.

#### `class DgstConfig`

Frozen dataclass конфигурации `dgst`.

| Поле | Тип | Описание |
|---|---|---|
| `algorithm` | `str` | `"sha256"` или `"sha3-256"` |
| `input_name` | `str` | путь или `"-"` для stdin |
| `output_path` | `Path \| None` | файл результата |
| `hmac` | `bool` | режим HMAC |
| `key` | `bytes \| None` | ключ HMAC |
| `verify_path` | `Path \| None` | файл ожидаемого HMAC для проверки |

- `DgstConfig.is_stdin -> bool` — свойство, `True` при `input_name == "-"`.

#### `class DeriveConfig`

Frozen dataclass конфигурации `derive`.

| Поле | Тип | Описание |
|---|---|---|
| `algorithm` | `str` | `"pbkdf2"` |
| `password` | `str \| None` | пароль из `--password` |
| `salt` | `bytes \| None` | salt из `--salt` (hex) или `None` |
| `iterations` | `int` | число итераций (по умолчанию 100000) |
| `length` | `int` | длина ключа в байтах (по умолчанию 32) |
| `output_path` | `Path \| None` | файл для сырого ключа |
| `password_file` | `Path \| None` | файл пароля |
| `password_env` | `str \| None` | имя переменной окружения с паролем |

#### `build_parser() -> argparse.ArgumentParser`

Создаёт парсер основной команды шифрования/расшифрования (`--algorithm`, `--mode`, `--encrypt`/`--decrypt`, `--key`, `--iv`, `--nonce`, `--aad`, `--input`, `--output`). Ошибки argparse преобразуются в `CliError`.

#### `parse_args(argv: list[str] | None = None) -> Config`

Разбирает и валидирует аргументы шифрования/расшифрования (hex-ключ 32 символа, IV 32/24 hex, nonce 24 hex только для GCM, AAD hex только для GCM, ограничения режимов, предупреждения о слабом ключе/игнорируемом IV).

- **Параметры:** `argv` — список аргументов (по умолчанию `sys.argv[1:]`).
- **Возвращает:** `Config`.
- **Исключения:** `CliError` — ошибки аргументов/валидации.
- **Пример:**
```python
from src.cli_parser import parse_args

config = parse_args([
    "--algorithm", "aes", "--mode", "ctr", "--encrypt",
    "--key", "3f9a7c21e4b86d05a1f2c3d4e5b60718",
    "--input", "plain.txt",
])
assert config.is_encrypt and config.output_path.name == "plain.txt.enc"
```

#### `build_dgst_parser() -> argparse.ArgumentParser`

Создаёт парсер подкоманды `dgst` (`--algorithm`, `--input`, `--output`, `--hmac`, `--key`, `--verify`).

#### `parse_dgst_args(argv: list[str] | None = None) -> DgstConfig`

Разбирает и валидирует аргументы `dgst` (алгоритмы `sha256`/`sha3-256` с нормализацией `_`/`-` и регистра; `--hmac` только с sha256 и ключом; `--key` только с `--hmac`; `--verify` только с `--hmac` и без `--output`; `--output` не совпадает с `--input`).

- **Возвращает:** `DgstConfig`.
- **Исключения:** `CliError`.
- **Пример:**
```python
from src.cli_parser import parse_dgst_args

config = parse_dgst_args(["--algorithm", "SHA3_256", "--input", "-"])
assert config.algorithm == "sha3-256" and config.is_stdin
```

#### `build_derive_parser() -> argparse.ArgumentParser`

Создаёт парсер подкоманды `derive` (`--password`/`--password-file`/`--password-env` — взаимоисключающая группа; `--salt`, `--iterations`, `--length`, `--algorithm`, `--output`).

#### `parse_derive_args(argv: list[str] | None = None) -> DeriveConfig`

Разбирает и валидирует аргументы `derive` (ровно один источник пароля, hex salt, iterations ≥ 1, length ≥ 1 и ограничение длины, алгоритм только `pbkdf2`).

- **Возвращает:** `DeriveConfig`.
- **Исключения:** `CliError`.
- **Пример:**
```python
from src.cli_parser import parse_derive_args

config = parse_derive_args([
    "--password", "pw", "--salt", "00112233",
    "--iterations", "10", "--length", "16",
])
assert config.salt == bytes.fromhex("00112233")
```
- **Безопасность:** пароль в `DeriveConfig` хранится как переданная строка/источник; при выполнении `run_derive` он преобразуется в `bytearray` и затирается после KDF.

### `main` (CLI)

Точка входа CLI (`main.py`). Также доступна консольная команда `cryptocore` после `pip install -e .`.

#### `run(config: Config) -> None`

Выполняет шифрование/расшифрование согласно `Config`: читает вход, при необходимости генерирует ключ (печатает `[INFO] Generated random key: ...`), для GCM использует контейнер `nonce || ciphertext || tag` и атомарную запись, для классических режимов — `write_file`.

- **Исключения:** `FileIOError`, `CryptoError`, `AuthenticationError` (наследник `CryptoError`).

#### `run_dgst(config: DgstConfig) -> int`

Выполняет `dgst`: хеш или HMAC (с потоковым чтением файла/stdin), печатает строку `HASH  FILE` / `HMAC FILE` либо пишет в `--output`; при `--verify` возвращает `0` (`[OK] HMAC verification successful`) или `1` (`[ERROR] HMAC verification failed`).

- **Исключения:** `FileIOError` — ошибки файлов/stdin/пустой файл проверки.
- **Возвращает:** код завершения `int`.

#### `run_derive(config: DeriveConfig) -> int`

Выполняет `derive`: получает salt (`resolve_salt`), читает пароль в `bytearray`, вычисляет PBKDF2, затирает пароль в `finally`, при `--output` атомарно пишет сырой ключ, печатает `KEY_HEX  SALT_HEX`.

- **Исключения:** `FileIOError`, `CryptoError`/`CSPRNGError`, `ValueError` (отсутствующая переменная окружения и т.п.).
- **Возвращает:** `0`.

#### `main(argv: list[str] | None = None) -> int`

Точка входа CLI: маршрутизирует подкоманды `derive`, `dgst` и основную команду, печатает ошибки в `stderr` (`cryptocore: error: ...`) и возвращает код: `0` — успех, `2` — ошибка аргументов, `1` — ошибка выполнения.

- **Параметры:** `argv` (`list[str] | None`) — аргументы (по умолчанию `sys.argv[1:]`).
- **Возвращает:** `int` — код завершения.
- **Исключения:** не выбрасывает ожидаемые ошибки наружу (обрабатывает `CliError`, `FileIOError`, `CryptoError`, `ValueError`).
- **Пример:**
```python
from main import main

assert main(["dgst", "--algorithm", "sha256", "--input", "file.txt"]) == 0
```

## Граф зависимостей модулей

```mermaid
graph TD
    main["main.py"] --> cli_parser
    main --> csprng
    main --> file_io
    main --> hash
    main --> iv
    main --> kdf
    main --> mac
    main --> aead
    main --> models

    cli_parser --> hash
    hash --> sha256
    hash --> sha3_256
    mac --> hmac
    hmac --> sha256
    kdf --> pbkdf2
    kdf --> hkdf
    kdf --> key_io
    pbkdf2 --> hmac
    pbkdf2 --> sha256
    hkdf --> hmac
    key_io --> file_io
    key_io --> csprng

    aead --> encrypt_then_mac
    aead --> container
    encrypt_then_mac --> csprng
    encrypt_then_mac --> sha256
    encrypt_then_mac --> hmac
    encrypt_then_mac --> models_cbc
    encrypt_then_mac --> models_cfb
    encrypt_then_mac --> models_ofb
    encrypt_then_mac --> models_ctr
    container --> file_io
    container --> aead

    models --> models_common
    models --> models_ecb
    models --> models_cbc
    models --> models_cfb
    models --> models_ofb
    models --> models_ctr
    models --> gcm
    models_ecb --> models_common
    models_cbc --> models_common
    models_cfb --> models_common
    models_ofb --> models_common
    models_ctr --> models_common
    gcm --> models_common
    gcm --> aead
    gcm --> csprng
    iv --> csprng
    iv --> models_common
```

Текстовая сводка зависимостей:

- `main.py` использует `cli_parser`, `csprng`, `file_io`, `hash`, `iv`, `mac`, `kdf`, `aead`, `models`;
- `cli_parser` зависит только от `hash` (список поддерживаемых алгоритмов);
- `hash` → `sha256`, `sha3_256`; `mac` → `hmac` → `sha256`;
- `kdf` → `pbkdf2` (использует `hmac`/`sha256`), `hkdf` (`hmac`), `key_io` (`file_io`, `csprng`);
- `aead` → `encrypt_then_mac` (использует `sha256`, `hmac`, `csprng`, режимы `models.*`), `container` (`file_io`);
- `models` → `common`; `gcm` → `common`, `aead.AuthenticationError`, `csprng`;
- `iv` → `csprng`, `models.common`;
- `csprng` → `models.common` (исключение `CryptoError`).

Внешняя зависимость: `pycryptodome` (`Crypto.Cipher.AES`) используется только в `src.models.*` (базовый примитив AES-ECB); остальные модули опираются на стандартную библиотеку. OpenSSL и `nistrng` используются только в тестах/скриптах.

## Версия и совместимость

| Параметр | Значение |
|---|---|
| Версия проекта | `0.1.0` (`pyproject.toml`) |
| Python | `>=3.10` (используются `from __future__ import annotations`, PEP 604-типы) |
| Обязательная зависимость | `pycryptodome==4.7.0` (примитив AES-ECB; режимы, padding, GHASH/GCM, SHA-256/SHA3-256, HMAC, PBKDF2 и иерархия ключей реализованы в проекте) |
| Build-backend | `setuptools==80.9.0` (`pyproject.toml`) |
| Точка входа CLI | `cryptocore = main:main` (`pyproject.toml`) |
| Пакеты | `src`, `src.models`, `src.hash`, `src.mac`, `src.aead`, `src.kdf` |
| Инструменты тестирования | `coverage==7.18.0` (dev, `requirements-dev.txt`), OpenSSL 3.5.5 (опционально, тесты совместимости), `nistrng==1.2.3`, `numpy==2.5.5`, `scipy==1.18.1` (опционально, `requirements-nist.txt`, Python 3.12+) |

**Замечания по совместимости:**

- Классические режимы ECB/CBC/CFB/OFB/CTR совместимы с `openssl enc -aes-128-*` (проверено в обе стороны в `tests/integration/test_openssl_compat.py`).
- GCM в OpenSSL 3.5 через `openssl enc` недоступен (AEAD не поддерживается подкомандой `enc`); совместимость GCM проверена с `pycryptodome AES.MODE_GCM` (`tests/integration/test_gcm_compat.py`).
- PBKDF2-HMAC-SHA256 совместим с `openssl kdf ... PBKDF2` при явном `-kdfopt digest:SHA256` (без него OpenSSL 3.5 использует SHA-1); `hexpass`/`hexsalt` поддерживаются.
- Векторы RFC 6070 в `m7.md` — для PBKDF2-HMAC-SHA1; реализация и тесты используют PBKDF2-HMAC-SHA256 (см. `TESTING.md`).
- Формат файлов: классические режимы с IV — `IV (16 байт) || ciphertext`; ECB — только `ciphertext`; GCM — `nonce (12 байт) || ciphertext || tag (16 байт)`.
- Публичный API версии `0.1.0` может меняться в учебных целях; при обновлении проверяйте `CHANGELOG.md` и раздел тестов.
