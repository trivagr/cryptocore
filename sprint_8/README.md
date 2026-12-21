# CryptoCore

Консольная утилита для шифрования и расшифрования файлов алгоритмом **AES-128** в режимах **ECB, CBC, CFB, OFB, CTR** и аутентифицированном режиме **GCM (AEAD)** с associated data, для вычисления хешей (**SHA-256**, **SHA3-256**) и **HMAC-SHA256** командой `dgst`, а также для получения ключей из паролей (**PBKDF2-HMAC-SHA256**, подкоманда `derive`) и построения иерархий ключей.

## Возможности

- **AES-128** — блочный шифр с ключом 16 байт;
- режимы **ECB, CBC, CFB-128, OFB, CTR**;
- **GCM (AEAD)**: аутентифицированное шифрование с ключом 16 байт, случайным **nonce 12 байт**, **тегом 16 байт** и **associated data** (`--aad`);
- **Encrypt-then-MAC** в `src/aead/`: CTR/CBC/CFB/OFB + HMAC-SHA256 с раздельными ключами шифрования и MAC;
- **PKCS#7** для ECB и CBC; CFB/OFB/CTR/GCM — без дополнения;
- **IV 16 байт** для классических режимов и **nonce 12 байт** для GCM: при шифровании генерируются случайно и записываются в начало файла;
- **CSPRNG** (`os.urandom`): используется для генерации всех IV, nonce и ключей;
- **генерация ключа**: если `--key` не указан при шифровании, ключ создаётся автоматически и печатается в `stdout`;
- предупреждение при использовании слабого ключа;
- **подмена данных и неверный AAD** в GCM приводят к отказу аутентификации: код возврата `1`, открытый текст не выдаётся, выходной файл не создаётся;
- **хеширование**: подкоманда `dgst` — алгоритмы `sha256` и `sha3-256`, потоковая обработка файлов, вывод в формате `sha256sum`;
- **HMAC-SHA256** (`dgst --hmac --key`): генерация и проверка (`--verify`) MAC по RFC 2104;
- **KDF (`derive`)**: **PBKDF2-HMAC-SHA256** (RFC 2898) с случайным 16-байтным salt, настраиваемыми итерациями (по умолчанию 100000) и длиной ключа (по умолчанию 32 байта); чтение пароля из аргумента, файла или переменной окружения; запись сырого ключа в `--output`;
- **иерархия ключей**: `derive_key(master_key, context, length)` — детерминированное получение разных ключей для разных назначений через HMAC-SHA256;
- работа с **текстовыми и бинарными** файлами (ввод-вывод всегда бинарный);
- понятные сообщения об ошибках в `stderr` и ненулевые коды возврата.

> ⚠️ **ECB — учебный режим.** Одинаковые блоки открытого текста дают одинаковый шифртекст, поэтому ECB не подходит для защиты реальных данных. В учебном проекте он нужен для демонстрации работы блочного шифра.

> ⚠️ **GCM: ошибка аутентификации — катастрофический отказ.** Неверный AAD, изменённый шифртекст или тег означают, что данные не прошли проверку подлинности. Расшифрование завершается с ошибкой, открытый текст не возвращается и не записывается в файл. Не игнорируйте эту ошибку и не пытайтесь использовать частичный результат.

## Требования

- **Python 3.10** или новее;
- **pycryptodome==4.7.0** — примитив AES (режимы и PKCS#7 реализованы в самом проекте); зафиксирован в `requirements.txt`/`pyproject.toml`;
- **OpenSSL** — только для проверки совместимости (режимы шифрования, `openssl kdf`); не нужен для работы утилиты;
- **nistrng==1.2.3** (`numpy==2.5.5`, `scipy==1.18.1`, Python 3.12+) — только для запуска статистических тестов NIST SP 800-22 (`requirements-nist.txt`); не нужен для работы утилиты;
- **coverage==7.18.0** — dev-инструмент для замера покрытия тестов (`requirements-dev.txt`).

## Установка и сборка

Компиляция не требуется: проект на Python. Установка в editable-режиме создаёт консольную команду `cryptocore`. Все внешние зависимости зафиксированы на конкретных версиях: runtime — `requirements.txt`/`pyproject.toml`, dev/тесты — `requirements-dev.txt`, опциональные NIST STS — `requirements-nist.txt`.

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## Использование

### Генерация ключа (если `--key` не указан)

При **шифровании** аргумент `--key` необязателен. Если он не передан, утилита генерирует криптографически стойкий случайный ключ AES-128 (16 байт) через CSPRNG, печатает его в `stdout` и продолжает шифрование:

```powershell
cryptocore --algorithm aes --mode ctr --encrypt --input plaintext.txt --output ciphertext.bin
# [INFO] Generated random key: 1a2b3c4d5e6f7890fedcba9876543210
```

- ключ выводится **ровно один раз**, сразу после генерации;
- в выходной файл с шифртекстом ключ **не записывается** — сохраните его самостоятельно;
- расшифровать файл можно только этим ключом:

```powershell
cryptocore --algorithm aes --mode ctr --decrypt --key 1a2b3c4d5e6f7890fedcba9876543210 --input ciphertext.bin --output decrypted.txt
```

Для **расшифрования** аргумент `--key` обязателен: без него утилита выводит ошибку и завершается с кодом `2`.

Если `--key` передан явно, он используется как раньше (в том числе в тестах совместимости с OpenSSL).

#### Предупреждение о слабом ключе

Если переданный пользователем ключ выглядит слабым (все байты одинаковые, например `00..00`; последовательность вроде `000102..0f` или `0f0e..00`; повторяющийся паттерн), утилита выводит предупреждение в `stderr`, но продолжает работу:

```
cryptocore: warning: provided key looks weak: sequential ascending bytes
```

> В примерах ниже используется ключ `000102030405060708090a0b0c0d0e0f` — он последовательный, поэтому CLI выведет на него предупреждение. Это ожидаемо; для реального использования берите случайный ключ (или не указывайте `--key` при шифровании).

### ECB (без IV)

Шифрование:

```powershell
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

Расшифрование:

```powershell
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

### CBC / CFB / OFB / CTR (с IV)

При **шифровании** IV генерируется автоматически через CSPRNG (`src/csprng.py`, `os.urandom(16)`) и пишется в начало файла. Передавать `--iv` при шифровании не нужно: если он указан, утилита выведет предупреждение и проигнорирует его.

```powershell
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

При **расшифровании** возможны два варианта:

1. **IV берётся из файла** (по умолчанию) — первые 16 байт входного файла:

```powershell
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

2. **IV передан явно через `--iv`** — в этом случае входной файл содержит только шифртекст (например, файл, созданный OpenSSL):

```powershell
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --iv aabbccddeeff00112233445566778899 --input ciphertext.bin --output decrypted.txt
```

> Для режима `ecb` флаг `--iv` не используется: если он указан, выводится предупреждение и IV игнорируется.

### GCM (AEAD, с AAD и nonce)

Режим `gcm` объединяет шифрование и аутентификацию: помимо конфиденциальности он обеспечивает целостность и подлинность шифртекста, а также **associated data (AAD)** — дополнительных данных, которые аутентифицируются, но не шифруются.

При **шифровании** случайный 12-байтный nonce генерируется через CSPRNG и записывается в начало выходного файла:

```powershell
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --aad aabbccddeeff --input plaintext.txt --output ciphertext.bin
```

Выходной файл имеет формат:

```
<12-byte nonce><ciphertext><16-byte tag>
```

- `--aad HEX` — необязательный hexadecimal-параметр (четное число hex-символов); если не указан, AAD считается пустым; `--aad ""` также задаёт пустой AAD;
- AAD передаётся в алгоритм как бинарная строка (байты, полученные из hex);
- `--aad` разрешён только для `gcm`; для других режимов — ошибка аргументов (код `2`);
- `--iv`/`--nonce` при шифровании GCM игнорируются с предупреждением: nonce всегда генерируется случайно.

При **расшифровании** возможны два варианта:

1. **Nonce берётся из входного файла** (по умолчанию) — первые 12 байт файла `nonce || ciphertext || tag`:

```powershell
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad aabbccddeeff --input ciphertext.bin --output decrypted.txt
```

2. **Nonce передан явно** через `--iv` или `--nonce` — 24 hex-символа (12 байт). Входной файл при этом может содержать `ciphertext || tag` (без префикса nonce) либо полный контейнер `nonce || ciphertext || tag` с совпадающим nonce:

```powershell
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad aabbccddeeff --nonce cafebabefacedbaddecaf888 --input ciphertext.bin --output decrypted.txt
```

Правила аргументов GCM:

- `--nonce HEX` — алиас `--iv` для GCM: строго 24 hex-символа (12 байт); `--nonce` разрешён только с `--mode gcm`;
- `--iv` и `--nonce` нельзя передавать одновременно;
- для GCM `--iv` тоже должен быть 24 hex-символа (12 байт), а не 32 (16 байт), как в классических режимах;
- `--aad` должен содержать чётное число hex-символов.

**Отказ при неверном AAD или подмене данных:**

```powershell
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad 001122334455 --input ciphertext.bin --output should_fail.txt
# cryptocore: error: Authentication failed: AAD mismatch or ciphertext tampered
# код возврата: 1
```

При ошибке аутентификации:

- утилита завершается с ненулевым кодом (`1`);
- в `stderr` выводится понятное сообщение `Authentication failed: ...`;
- расшифрованные данные **не выводятся** и выходной файл **не создаётся** (существующий выходной файл не перезаписывается; временные файлы удаляются);
- проверить отсутствие файла в PowerShell: `Test-Path should_fail.txt` → `False`.

Если `--key` не указан при GCM-шифровании, ключ, как и в других режимах, генерируется случайно и печатается в `stdout`:

```powershell
cryptocore --algorithm aes --mode gcm --encrypt --aad aabbccddeeff --input plaintext.txt --output ciphertext.bin
# [INFO] Generated random key: <32 hex-символа>
```

### Аргументы

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--algorithm ALGORITHM` | да | алгоритм; поддерживается `aes` |
| `--mode MODE` | да | режим: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm` |
| `--encrypt` / `--decrypt` | да, **ровно один** | направление операции |
| `--key HEX` | да для расшифрования; нет для шифрования | ключ AES-128: 32 hex-символа (16 байт); если не указан при шифровании — генерируется случайный |
| `--iv HEX` | нет | IV для классических режимов: 32 hex-символа (16 байт); для `gcm` — nonce: 24 hex-символа (12 байт); используется при расшифровании |
| `--nonce HEX` | нет | алиас `--iv` только для `gcm`: nonce 24 hex-символа (12 байт); при шифровании игнорируется с предупреждением |
| `--aad HEX` | нет | associated data только для `gcm`: hex-строка (по умолчанию пустая) |
| `--input FILE` | да | путь к входному файлу |
| `--output FILE` | нет | путь к выходному файлу |

Если `--output` не указан, имя формируется автоматически:

- шифрование: `<input>.enc`
- расшифрование: `<input>.dec`

### Формат файла

| Режим | Padding | IV / nonce | Выходной файл |
|---|---|---|---|
| `ecb` | PKCS#7 | нет | `<ciphertext>` |
| `cbc` | PKCS#7 | IV 16 байт | `<16-byte IV><ciphertext>` |
| `cfb` | нет | IV 16 байт | `<16-byte IV><ciphertext>` |
| `ofb` | нет | IV 16 байт | `<16-byte IV><ciphertext>` |
| `ctr` | нет | IV 16 байт | `<16-byte IV><ciphertext>` |
| `gcm` | нет | nonce 12 байт | `<12-byte nonce><ciphertext><16-byte tag>` |

### Коды возврата

| Код | Значение |
|---|---|
| `0` | успех |
| `2` | ошибка аргументов командной строки (включая неверные `--aad`, `--nonce` и их сочетания с режимами) |
| `1` | ошибка выполнения (файл, ключ, IV, padding, ошибка аутентификации GCM и т.п.) |

## Аутентифицированное шифрование (AEAD)

**AEAD** (Authenticated Encryption with Associated Data) — схема шифрования, которая одновременно обеспечивает:

- **конфиденциальность** — без ключа нельзя узнать содержимое открытого текста;
- **целостность** — невозможно незаметно изменить шифртекст, тег или associated data;
- **подлинность** — только владелец ключа может создать корректный шифртекст с валидным тегом.

**Associated data (AAD)** — дополнительные данные (например, заголовок файла, идентификатор сессии, метаданные), которые не шифруются, но участвуют в вычислении тега аутентификации. Получатель обязан передать тот же AAD при расшифровании; при любом отличии тег не сойдётся и расшифрование будет отклонено. AAD передаётся в функции шифрования/расшифрования как бинарная строка (`bytes`).

> ⚠️ **Катастрофический характер отказа.** Если при расшифровании GCM/ETM неверен AAD, изменён шифртекст или тег, проверка аутентификации не проходит. В этом случае нельзя возвращать или записывать частично расшифрованные данные: утилита выводит `Authentication failed: ...`, завершается с кодом `1` и не создаёт выходной файл. Не игнорируйте ошибку аутентификации и не используйте данные, не прошедшие проверку.

### Реализация GCM (`src/models/gcm.py`)

Режим GCM реализован с нуля в соответствии со спецификацией **NIST SP 800-38D**:

- **AES-128** используется как примитив для блока `H = AES_K(0^128)` и для гаммы **GCTR** (режим CTR со счётчиком `inc32`);
- **GHASH** — умножение и сложение в поле Галуа **GF(2^128)** по неприводимому многочлену `x^128 + x^7 + x^2 + x + 1`; для ускорения умножения на `H` предвычислены таблицы (16 × 256);
- **nonce**: рекомендуется 12 байт (96 бит), при этом поддерживаются и другие длины через вычисление `J0` по GHASH; в CLI при шифровании всегда генерируется случайный 12-байтный nonce;
- **AAD** произвольной длины и открытый текст произвольной длины; AAD можно передавать как `bytes` или как итерируемый набор чанков — GHASH обрабатывает их потоково, не склеивая в памяти;
- **тег аутентификации** — 16 байт (128 бит), добавляется в конец шифртекста;
- формат вывода: `nonce (12 байт) || ciphertext || tag (16 байт)`;
- при расшифровании тег проверяется **до** расшифрования (`hmac.compare_digest`); при несовпадении выбрасывается `AuthenticationError`, открытый текст не вычисляется и не возвращается.

**Безопасность nonce:** никогда не используйте один и тот же nonce с одним и тем же ключом для двух разных шифрований — повторное использование nonce в GCM катастрофически нарушает конфиденциальность и целостность. Утилита генерирует свежий случайный 12-байтный nonce через CSPRNG для каждого шифрования и записывает его в начало выходного файла.

### Реализация Encrypt-then-MAC (`src/aead/encrypt_then_mac.py`)

Общая схема **Encrypt-then-MAC** реализована классом `EncryptThenMAC(master_key, cipher_mode="ctr", nonce=None)`:

- из master key выводятся раздельные ключи:
  - `K_e = SHA256(master_key || "enc")[:16]` — ключ шифрования;
  - `K_m = SHA256(master_key || "mac")` — ключ MAC;
- поддерживаемые режимы шифра: `ctr`, `cbc`, `cfb`, `ofb`;
- шифрование: `C = E(K_e, P)`;
- тег: `T = HMAC-SHA256(K_m, C || AAD)` (32 байта);
- выход: `C || T`;
- при расшифровании сначала проверяется тег (за постоянное время), и только затем расшифровывается `C`; при несовпадении выбрасывается `AuthenticationError`, открытый текст не возвращается.

Модуль `src/aead/container.py` отвечает за файловый формат GCM-контейнера: упаковку/разбор `nonce || ciphertext || tag`, проверку длин nonce (12 байт) и тега (16 байт), а также атомарную запись выходного файла (временный файл + `os.replace`, удаление временного файла при ошибке).

Сводка свойств:

| Схема | Шифрование | Тег | Проверка до расшифрования | AAD |
|---|---|---|---|---|
| GCM | AES-128 + GCTR + GHASH (GF(2^128)) | 16 байт | да | да, произвольной длины |
| Encrypt-then-MAC | CTR/CBC/CFB/OFB + HMAC-SHA256 | 32 байта | да | да, произвольная длина |

## Хеширование (`dgst`)

Подкоманда `dgst` вычисляет хеш файла (или потока `stdin`) и **не принимает** аргументы шифрования: `--mode`, `--encrypt/--decrypt`, `--iv`. Флаг `--key` допустим только вместе с `--hmac`.

```powershell
cryptocore dgst --algorithm sha256 --input document.pdf
# 5d5b09f6dcb2d53a5fffc60c4ac0d55fb052072fa2fe5d95f011b5d5d5b0b0b5  document.pdf
```

### Аргументы `dgst`

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--algorithm ALGORITHM` | да | алгоритм хеширования: `sha256` или `sha3-256` |
| `--input FILE` | да | путь к входному файлу; `-` — читать из `stdin` |
| `--output FILE` | нет | записать строку с хешем в файл вместо `stdout` |
| `--hmac` | нет | режим HMAC-SHA256 (только с `--algorithm sha256`) |
| `--key HEX` | да при `--hmac` | ключ HMAC в hex произвольной длины; без `--hmac` запрещён |
| `--verify FILE` | нет | проверить HMAC по файлу (только с `--hmac`) |

Формат вывода в `stdout` и в файле `--output`:

```
<HEX>  <INPUT>
```

- хеш в нижнем регистре;
- между хешем и путём ровно **два пробела** (как у `sha256sum`).

### Примеры

```powershell
# SHA-256 файла
cryptocore dgst --algorithm sha256 --input document.pdf

# SHA3-256 с записью результата в файл
cryptocore dgst --algorithm sha3-256 --input backup.tar --output backup.sha3

# Хеш из stdin (в bash)
printf "abc" | cryptocore dgst --algorithm sha256 --input -
# ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -
```

### Алгоритмы и их свойства безопасности

| Алгоритм | Размер хеша | Конструкция | Стойкость к коллизиям | Стойкость к прообразу |
|---|---|---|---|---|
| `sha256` | 256 бит (64 hex-символа) | Merkle–Damgård (FIPS 180-4) | ~128 бит | ~256 бит |
| `sha3-256` | 256 бит (64 hex-символа) | губка Keccak (FIPS 202) | ~128 бит | ~256 бит |

- **SHA-256** подвержен атаке length extension: не используйте `SHA-256(secret || message)` как MAC — для аутентификации сообщений нужен HMAC.
- **SHA3-256** основан на губке Keccak и не подвержен length extension.
- Оба алгоритма предназначены для проверки целостности данных и цифровых подписей. Для хранения паролей их следует применять только в составе KDF с солью (Argon2, bcrypt, PBKDF2 и т.п.).

## HMAC (`dgst --hmac`)

При указании `--hmac` команда `dgst` вычисляет **HMAC-SHA256** (RFC 2104) на основе собственной реализации SHA-256 из `src/hash/sha256.py`.

```powershell
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt
# <HMAC_VALUE> message.txt
```

- `--key HEX` — ключ в hex произвольной длины; обязателен при `--hmac`;
- `--hmac` поддерживается только с `--algorithm sha256`;
- `--key` без `--hmac` запрещён;
- формат вывода: `HMAC_VALUE INPUT_FILE_PATH` — **один пробел**;
- с `--output FILE` HMAC записывается в файл в том же формате;
- поддерживается `--input -` (stdin).

### Проверка HMAC (`--verify`)

```powershell
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --output expected_hmac.txt
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --verify expected_hmac.txt
# [OK] HMAC verification successful
```

- файл для `--verify` содержит ожидаемый HMAC в формате `HMAC_VALUE FILENAME`; имя файла и лишние пробелы игнорируются, используется первый токен;
- при совпадении — `[OK] HMAC verification successful`, код `0`;
- при несовпадении (изменённый файл или неверный ключ) — `[ERROR] HMAC verification failed` в `stderr`, код `1`;
- `--verify` нельзя сочетать с `--output`;
- проверка сравнения выполняется за постоянное время (`hmac.compare_digest`).

Пример с вектором RFC 4231 №1:

```powershell
# test_file.txt содержит "Hi There" без перевода строки
cryptocore dgst --algorithm sha256 --hmac --key 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b --input test_file.txt
# b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7 test_file.txt
```

### Конструкция и свойства безопасности HMAC

HMAC по RFC 2104:

```
HMAC(K, m) = SHA256((K' XOR opad) || SHA256((K' XOR ipad) || m))
```

где `ipad = 0x36`, повторённый 64 раза, `opad = 0x5c`, повторённый 64 раза, а `K'` — ключ, приведённый к размеру блока SHA-256 (64 байта):

- ключ длиннее 64 байт сначала хешируется через SHA-256;
- ключ короче 64 байт дополняется нулевыми байтами справа;
- поддерживается ключ произвольной длины.

Свойства:

- стойкость HMAC-SHA256 опирается на стойкость SHA-256 (коллизии ~128 бит, прообраз ~256 бит) и свойства сжимающей функции;
- в отличие от `SHA256(secret || message)`, конструкция HMAC **не подвержена атаке length extension**;
- без знания ключа нельзя подобрать корректный HMAC для изменённого сообщения;
- сравнение при `--verify` выполняется за постоянное время (`hmac.compare_digest`);
- ключ должен быть случайным и храниться в секрете; HMAC обеспечивает целостность и подлинность, но не шифрует данные;
- для хранения паролей HMAC не предназначен — используйте KDF с солью (Argon2, bcrypt, PBKDF2).

AES-CMAC (бонусный `--cmac`) в данной реализации отсутствует.

## Получение ключей (`derive`)

Подкоманда `derive` получает ключ из пароля с помощью **PBKDF2-HMAC-SHA256** (RFC 2898). Реализация написана с нуля в `src/kdf/pbkdf2.py` и использует собственную реализацию HMAC-SHA256 из `src/mac/hmac.py` (спринт 5).

```powershell
cryptocore derive --password "MySecurePassword123!" --salt a1b2c3d4e5f601234567890123456789 --iterations 100000 --length 32
# <KEY_HEX>  a1b2c3d4e5f601234567890123456789
```

Вывод в `stdout`:

```
<KEY_HEX>  <SALT_HEX>
```

- оба значения — шестнадцатеричные строки в нижнем регистре;
- между ними **два пробела**;
- если `--salt` не указан, генерируется случайный **16-байтный salt** через CSPRNG (`os.urandom`), и в `stdout` печатается именно он;
- при `--output FILE` в файл записываются **сырые бинарные байты ключа** (ровно `--length` байт), без hex-представления и **без salt**; строка `KEY_HEX  SALT_HEX` всё равно печатается в `stdout`, поэтому salt нужно сохранить отдельно;
- `--output` пишется атомарно (временный файл + `os.replace`), при ошибке записи код возврата `1`, `stdout` пуст.

### Аргументы `derive`

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--password PASSWORD` | один из трёх источников пароля | пароль строкой (специальные символы экранирует shell) |
| `--password-file FILE` | один из трёх | прочитать пароль из файла (один завершающий `\n` или `\r\n` снимается) |
| `--password-env VAR` | один из трёх | прочитать пароль из переменной окружения `VAR` |
| `--salt HEX` | нет | salt как hex-строка (чётное число hex-символов); по умолчанию случайный 16 байт |
| `--iterations COUNT` | нет | число итераций PBKDF2 (целое ≥ 1), по умолчанию `100000` |
| `--length LENGTH` | нет | длина производного ключа в байтах (целое ≥ 1), по умолчанию `32` |
| `--algorithm ALGORITHM` | нет | алгоритм KDF; поддерживается `pbkdf2` (по умолчанию и пока единственный) |
| `--output FILE` | нет | записать сырые байты ключа в файл `FILE` (salt в файл не пишется) |

- `--password`, `--password-file` и `--password-env` взаимоисключающие: должен быть указан ровно один источник;
- `--salt` должен быть корректной hex-строкой: например, ASCII-строка `fixedappsalt` в hex — `666978656461707073616c74`; нечётная длина или не-hex символы → ошибка аргументов (код `2`);
- неверные `--iterations`/`--length`/`--algorithm` → код `2`;
- ошибка чтения файла пароля, отсутствующая переменная окружения или ошибка записи `--output` → код `1`.

### Примеры

PBKDF2 с явно заданным salt и длиной:

```powershell
cryptocore derive --password "MySecurePassword123!" --salt a1b2c3d4e5f601234567890123456789 --iterations 100000 --length 32
```

Случайный salt (16 байт):

```powershell
cryptocore derive --password "AnotherPassword" --iterations 500000 --length 16
# <KEY_HEX>  <32 hex-символа случайного salt>
```

Сохранение сырого ключа в файл:

```powershell
cryptocore derive --password "app_key" --salt 666978656461707073616c74 --iterations 100000 --length 32 --output app.key
```

Пароль из файла или переменной окружения (безопаснее, чем аргумент командной строки):

```powershell
Set-Content -NoNewline -Path password.txt -Value "MySecurePassword"
cryptocore derive --password-file password.txt --iterations 100000 --length 32

$env:CRYPTOCORE_PASSWORD = "MySecurePassword"
cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 100000 --length 32
```

### Что такое KDF: растяжение ключа, salt, итерации

**KDF** (key derivation function) получает криптографический ключ из пароля или другого секрета. Пароли обычно имеют низкую энтропию, поэтому один быстрый хеш (`SHA-256(password)`) не подходит: атакующий может очень быстро перебирать словарь. PBKDF2 выполняет **растяжение ключа** (key stretching): намеренно медленное многократное применение PRF (здесь HMAC-SHA256), чтобы каждая попытка подбора пароля стоила значительно дороже.

Формула PBKDF2 из RFC 2898:

```
DK = T1 || T2 || ... || Tn,   n = ceil(dkLen / 32)

Ti = F(P, S, c, i) = U1 XOR U2 XOR ... XOR Uc

U1 = HMAC-SHA256(P, S || INT_32_BE(i))
Uj = HMAC-SHA256(P, Uj-1),   j = 2..c
```

где `P` — пароль, `S` — salt, `c` — число итераций (`--iterations`), `i` — номер блока (с 1), `dkLen` — требуемая длина ключа в байтах (`--length`).

Реализация:

- поддерживает пароль и salt произвольной длины (включая пустые и бинарные);
- выдаёт строго `--length` байт (обрезает последний блок);
- использует `HMAC`/`SHA256` из проекта, без `hashlib`/`hmac`;
- оптимизирована: ipad/opad-состояния HMAC предвычисляются один раз на пароль, а каждая итерация для 32-байтного `U` требует двух SHA-256 компрессий; поддерживает число итераций как минимум до `1 000 000` (на CPython 1M занимает несколько минут, на PyPy — секунды; см. [`TESTING.md`](TESTING.md)).

Проверка совместимости с OpenSSL:

```powershell
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:test -kdfopt salt:1234567890abcdef -kdfopt iter:1000 PBKDF2
```

Результат совпадает с `cryptocore derive`/`pbkdf2_hmac_sha256` для тех же пароля, salt (в байтах), итераций и длины. Важно: без `-kdfopt digest:SHA256` OpenSSL 3.5 по умолчанию использует для PBKDF2 SHA-1, поэтому для PBKDF2-HMAC-SHA256 алгоритм нужно указывать явно.

**Salt** — случайное значение, которое смешивается с паролем до растяжения:

- один и тот же пароль с разными salt даёт совершенно разные ключи;
- salt защищает от предвычисленных таблиц (rainbow tables) и от массового подбора одинаковых паролей;
- salt **не является секретом**, но его нужно сохранить вместе с результатом (в БД, файле метаданных, рядом с шифртекстом), иначе ключ не воспроизвести;
- используйте уникальный случайный 16-байтный salt для каждой пары «пароль/назначение»; в `derive` он генерируется автоматически через CSPRNG, если `--salt` не указан;
- при `--salt` значение передаётся как hex-строка и декодируется в байты; пустой salt допустим технически, но для реального использования не рекомендуется.

**Число итераций** (`--iterations`) — параметр стоимости:

- больше итераций — больше времени/ресурсов у атакующего на каждую попытку перебора;
- значение по умолчанию в утилите — `100000`; для реального применения рекомендуется не менее `600000` итераций для PBKDF2-HMAC-SHA256 (ориентир OWASP) либо калибровка под ~0.5–1 секунду на целевом оборудовании;
- значения вроде `1`, `2`, `4096` допустимы только для тестов/учебных векторов, не для защиты реальных паролей;
- параметры `salt` и `iterations` не секретны, их можно хранить вместе с зашифрованными данными; при повторном выводе ключа должны совпадать пароль, salt, iterations, length и алгоритм.

### Иерархия ключей (`derive_key`)

Для получения нескольких независимых ключей из одного master key реализована функция в `src/kdf/hkdf.py`:

```python
derive_key(master_key: bytes, context: str, length: int = 32) -> bytes
```

Она детерминированно вычисляет:

```
T_i = HMAC-SHA256(master_key, context_utf8 || INT_32_BE(counter))
counter = 1, 2, ...  (4 байта, big-endian)
результат = T_1 || T_2 || ...  (обрезается до length)
```

- `context` — уникальный идентификатор назначения ключа, например `"encryption"`, `"authentication"`, `"signing"`, `"submaster"`;
- одинаковые `master_key`, `context` и `length` всегда дают одинаковый ключ;
- разные `context` дают совершенно разные ключи из одного master key (разделение контекстов);
- поддерживается любая длина `length` (включая 0, 16, 32, 64, 100 байт и больше — генерируется нужное число блоков);
- это упрощённая HMAC-иерархия ключей по требованиям проекта, а не полный HKDF RFC 5869.

Пример построения иерархии:

```powershell
cryptocore derive --password "MySecurePassword123!" --salt a1b2c3d4e5f601234567890123456789 --iterations 100000 --length 32 --output master.key
```

```python
from pathlib import Path
from src.kdf.hkdf import derive_key

master = Path("master.key").read_bytes()
encryption_key = derive_key(master, "encryption", 32)
authentication_key = derive_key(master, "authentication", 32)
signing_key = derive_key(master, "signing", 32)

submaster = derive_key(master, "submaster", 32)
session_key = derive_key(submaster, "session-encryption", 32)
print(encryption_key.hex())
print(authentication_key.hex())
print(signing_key.hex())
print(session_key.hex())
```

Все контексты дают разные ключи; один и тот же master key с контекстом `"encryption"` всегда воспроизводит один и тот же `encryption_key`.

### Замечания по безопасности

- **Пароль в командной строке** (`--password`) может попасть в историю shell и список процессов; для реальных секретов используйте `--password-file` (с ограниченными правами доступа к файлу) или `--password-env`;
- пароль читается в изменяемый `bytearray`, а после вызова PBKDF2 затирается нулями (в том числе при возникновении ошибки); из файла снимается один завершающий перевод строки; пароль не выводится в сообщениях об ошибках;
- **salt**: используйте случайный 16-байтный salt (по умолчанию) и никогда не переиспользуйте один salt для разных паролей/назначений; salt должен быть уникальным (1000 генераций → 1000 уникальных значений, проверяется в тестах);
- **итерации**: не понижайте их для реальных данных; минимум по умолчанию — `100000`, рекомендуется `600000+` или калибровка по времени; высокие значения (до `1 000 000` и более) поддерживаются;
- **файл ключа** (`--output`) содержит сырой ключ и является секретом: ограничьте права доступа к файлу; salt в него не записывается — сохраните salt из `stdout` отдельно;
- **иерархия ключей**: для каждого назначения используйте свой уникальный `context`; не используйте один и тот же производный ключ для шифрования и аутентификации; master key должен быть случайным и храниться в секрете;
- для хранения пользовательских паролей в базе данных используйте специализированные KDF с солью (Argon2id, scrypt, PBKDF2 с достаточным числом итераций), а не обратимое шифрование.

## Безопасность CSPRNG

Генерация ключей и IV вынесена в модуль `src/csprng.py`:

- используется `os.urandom()` — криптографически стойкий генератор случайных чисел, предоставляемый операционной системой (`getrandom` / `/dev/urandom` / `BCryptGenRandom` в зависимости от платформы);
- модуль `random` и другие нестойкие ГПСЧ **не используются**;
- `generate_random_bytes(num_bytes)` проверяет аргумент и при сбое источника выбрасывает `CSPRNGError` с понятным сообщением;
- через `generate_random_bytes` генерируются ключ (16 байт), все IV классических режимов (16 байт), GCM nonce (12 байт) и salt KDF (16 байт).

Вывод `os.urandom` не является детерминированной последовательностью с известным seed: его нельзя предсказать по предыдущим значениям, поэтому сгенерированные ключи и IV подходят для криптографического использования.

## Проверка полного цикла (TEST-1)

Шифруем файл, затем расшифровываем и сравниваем с исходным. Работает для всех режимов — достаточно заменить `cbc` на `cfb`, `ofb` или `ctr`:

```powershell
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input original.txt --output encrypted.bin
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.txt
```

Windows:

```powershell
fc.exe /b original.txt decrypted.txt
```

Linux / macOS:

```bash
diff original.txt decrypted.txt
```

Команды сравнения не должны показывать различий.

## Совместимость с OpenSSL (TEST-2, TEST-3, TEST-4)

OpenSSL использует те же имена режимов:

| Режим | Шифр OpenSSL |
|---|---|
| `ecb` | `-aes-128-ecb` |
| `cbc` | `-aes-128-cbc` |
| `cfb` | `-aes-128-cfb` |
| `ofb` | `-aes-128-ofb` |
| `ctr` | `-aes-128-ctr` |

> GCM через `openssl enc` не проверяется: в OpenSSL 3.5 подкоманда `enc` не поддерживает AEAD-режимы и завершается ошибкой `enc: AEAD ciphers not supported` (опции `-aad` у `enc` также нет). Совместимость GCM проверяется с независимой реализацией `pycryptodome` (`AES.MODE_GCM`) в `tests/test_gcm_compat.py`; соответствующий OpenSSL-тест (TEST-8, Should) автоматически пропускается, если `openssl enc` не поддерживает AEAD.

Если `openssl` не в `PATH` (например, на Windows он может быть внутри Git), задайте путь явно:

```powershell
$openssl = "C:\Program Files\Git\usr\bin\openssl.exe"
# или просто "openssl", если он доступен в PATH
```

### Направление 1: наш инструмент → OpenSSL (TEST-2)

Сначала шифруем файл нашим инструментом, затем извлекаем IV из первых 16 байт и расшифровываем остаток через OpenSSL.

```powershell
$key = "000102030405060708090A0B0C0D0E0F"

foreach ($mode in "cbc", "cfb", "ofb", "ctr") {
    cryptocore --algorithm aes --mode $mode --encrypt --key $key --input plain.txt --output "cipher_$mode.bin"

    # первые 16 байт -> IV, остальное -> чистый шифртекст
    $iv = python -c "from pathlib import Path; d=Path('cipher_$mode.bin').read_bytes(); Path('ciphertext_$mode.bin').write_bytes(d[16:]); print(d[:16].hex())"

    & $openssl enc "-aes-128-$mode" -d -K $key -iv $iv -in "ciphertext_$mode.bin" -out "decrypted_ossl_$mode.txt"

    fc.exe /b plain.txt "decrypted_ossl_$mode.txt"
}
```

Для `ecb` IV нет, поэтому команды проще:

```powershell
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090A0B0C0D0E0F --input plain.txt --output cipher_ecb.bin
& $openssl enc -aes-128-ecb -d -K 000102030405060708090A0B0C0D0E0F -in cipher_ecb.bin -out decrypted_ossl_ecb.txt
fc.exe /b plain.txt decrypted_ossl_ecb.txt
```

### Направление 2: OpenSSL → наш инструмент (TEST-3)

Шифруем через OpenSSL с известным IV, затем расшифровываем нашим инструментом, передавая тот же IV:

```powershell
$key = "000102030405060708090A0B0C0D0E0F"
$iv = "AABBCCDDEEFF00112233445566778899"

foreach ($mode in "cbc", "cfb", "ofb", "ctr") {
    & $openssl enc "-aes-128-$mode" -K $key -iv $iv -in plain.txt -out "openssl_cipher_$mode.bin"

    cryptocore --algorithm aes --mode $mode --decrypt --key $key --iv $iv --input "openssl_cipher_$mode.bin" --output "decrypted_$mode.txt"

    fc.exe /b plain.txt "decrypted_$mode.txt"
}
```

Для `ecb`:

```powershell
& $openssl enc -aes-128-ecb -K 000102030405060708090A0B0C0D0E0F -in plain.txt -out openssl_cipher_ecb.bin
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090A0B0C0D0E0F --input openssl_cipher_ecb.bin --output decrypted_ecb.txt
fc.exe /b plain.txt decrypted_ecb.txt
```

> В Linux/macOS замените `& $openssl` на `openssl`, а `fc.exe /b` на `diff`.

## Тесты

```powershell
python sprint_8/tests/run_tests.py -v
```

Также тесты организованы в `tests/unit`, `tests/integration` и `tests/vectors`; каждую группу можно запускать отдельно через `python -m unittest discover -s sprint_8/tests/<group> -t . -v`. Набор включает **332 теста** (2 могут пропускаться: `sha3sum`, если утилита не установлена, и OpenSSL GCM, если `openssl enc` не поддерживает AEAD). Они покрывают:

- дополнение PKCS#7 и режим ECB (включая эталонный вектор FIPS-197);
- режимы CBC, CFB-128, OFB, CTR: round-trip, отсутствие padding у потоковых режимов, неполный последний блок;
- генерацию IV и формат `<IV><ciphertext>`;
- CSPRNG: длины, случайность, уникальность 1000 ключей, вес Хэмминга, обработку ошибок;
- генерацию ключа без `--key`, вывод его в `stdout` и расшифрование этим ключом;
- предупреждение о слабом ключе;
- разбор и валидацию аргументов CLI;
- бинарное чтение/запись и файловые ошибки; атомарную запись без частичного выходного файла;
- полный цикл `encrypt -> decrypt` через CLI для всех режимов;
- совместимость с OpenSSL в обе стороны (пропускается, если OpenSSL не найден);
- **GCM (TEST-1…TEST-8):** векторы NIST SP 800-38D (случаи 1–5, включая 64-битный nonce и AAD), round-trip для разных длин nonce/текста/AAD, пустой AAD, 1000 уникальных nonce и свежий nonce на каждое шифрование, неверный AAD, побитовая подмена всех бит шифртекста/тега/nonce, проверка тега до расшифрования, большой AAD потоково чанками (2 МиБ под `tracemalloc` — пик < 1 МиБ; 16 МиБ совпадает с `pycryptodome`), совместимость с `pycryptodome AES.MODE_GCM` (OpenSSL-тест пропускается, если `openssl enc` не поддерживает AEAD);
- **GCM CLI и файловый ввод-вывод:** `--mode gcm`, `--aad`, `--iv`/`--nonce`, контейнер `nonce || ciphertext || tag`, отказ без выходного файла и без временных файлов при ошибке аутентификации;
- **Encrypt-then-MAC (TEST-9):** round-trip CTR/CBC/CFB/OFB, разделение ключей `K_e`/`K_m`, формула `T = HMAC(K_m, C || AAD)`, подмена AAD/шифртекста/тега, неверный ключ, проверка тега до расшифрования;
- хеширование: векторы NIST для SHA-256 и SHA3-256, пустой вход, 1 млн `a`, padding и границы блоков, потоковую обработку, лавинный эффект;
- `dgst`: формат `HASH  PATH`, `--output`, stdin `-`, ошибки файлов, запрет аргументов шифрования, неизвестный алгоритм;
- совместимость хешей с `sha256sum`, `sha3sum` (если есть), OpenSSL и `hashlib`;
- HMAC: векторы RFC 4231 (1–4, 6–7), ключи 0…131 байт, пустое сообщение, конструкция ipad/opad, потоковый `update`;
- CLI HMAC: `--hmac`, `--key`, `--verify` (успех, гибкий формат файла, подмена файла, неверный ключ), `--output`, stdin, ошибки аргументов;
- **PBKDF2-HMAC-SHA256 (TEST-1…TEST-3):** известные ответы (входы RFC 6070 для SHA-256, вектор RFC 7914, `pass\0word`, длинный пароль/salt), сверка с `hashlib`, детерминизм, длины 1–100 байт и multi-block до 256, пароли/salt произвольной длины (включая пустые, бинарные и UTF-8), ошибки аргументов;
- **OpenSSL KDF (TEST-4):** совпадение с `openssl kdf ... PBKDF2` (с `digest:SHA256`, `hexpass`/`hexsalt`, разными длинами/итерациями) и CLI `derive` против OpenSSL;
- **иерархия ключей (TEST-5, TEST-6):** детерминизм `derive_key`, совпадение с ручной формулой HMAC, разделение контекстов, разные master key, длины 0…256;
- **случайный salt (TEST-7):** 16 байт, 1000 уникальных генераций и 1000 запусков `derive` с `salt=None`, распределение байт;
- **CLI `derive` и IO:** аргументы и коды ошибок, формат `KEY_HEX  SALT_HEX`, случайный salt, `--output` (ровно сырые байты ключа без salt), пароль из аргумента/файла/переменной окружения, затирание пароля в памяти (в том числе при ошибке);
- **NIST SP 800-38A (AES-128):** известные ответы для ECB, CBC, CFB-128, OFB, CTR (`tests/vectors/test_aes_nist_vectors.py`), включая частичный последний блок;
- **модульные тесты всех публичных API:** `test_api_helpers.py` (hash/mac/format, `file_io` и все ветки ошибок, `iter_file_chunks`, общие помощники, GCM-валидация, `parse_dgst_args`, `parse_derive_args`), `test_main.py` (выполнение `main`/`run`/`run_dgst`/`run_derive` в одном процессе), `test_negative_cases.py` (неверные ключи/IV/nonce, сбои аутентификации GCM/ETM, ошибки ФС);
- **сквозной CLI (`test_cli_e2e.py`):** все режимы шифрования, хеши, HMAC, `derive`, негативные сценарии;
- **покрытие кода:** 100% строк и ветвей `src/` (1206 statements, 368 branches) через `coverage.py`.

### Покрытие кода (TEST-1)

```powershell
pip install -r requirements-dev.txt
python -m coverage run --branch --source=sprint_8/src sprint_8/tests/run_tests.py -q
python -m coverage report -m
```

Результат: **100%** по строкам и ветвям для всех модулей `src/` (см. [`TESTING.md`](TESTING.md)).

### Большой AAD для GCM

```powershell
python -m sprint_8.scripts.large_aad_test --size-mb 512 --chunk-kb 1024
python -m sprint_8.scripts.large_aad_test --size-mb 64 --chunk-kb 64 --verify-decrypt
```

`large_aad_test` генерирует AAD чанками (не храня его целиком в памяти), шифрует GCM и сверяет шифртекст и тег с потоковой реализацией `pycryptodome`; с `--verify-decrypt` дополнительно проверяет расшифрование. Результаты — в [`TESTING.md`](TESTING.md).

### AES: производительность (TEST-5)

```powershell
python -m sprint_8.scripts.benchmark_aes --size-kb 32
```

`benchmark_aes` замеряет пропускную способность AES-128 (шифрование/расшифрование) для ECB, CBC, CFB, OFB, CTR и GCM на случайном ключе/IV и проверяет round-trip. Пример результата (CPython 3.14, 32 КиБ): ECB ≈ 4.5/3.6 МиБ/с, CBC/CFB/OFB/CTR ≈ 2.3–2.7 МиБ/с, GCM ≈ 1.5/1.6 МиБ/с.

### KDF: производительность (TEST-8)

```powershell
python -m sprint_8.scripts.benchmark_kdf --iterations 10000 100000 1000000
```

`benchmark_kdf` замеряет время PBKDF2-HMAC-SHA256 для указанных чисел итераций, выводит скорость (итераций/с) и сверяет результат с `hashlib`. На CPython 1M итераций занимает несколько минут, на PyPy 3.11 — порядка секунд; результаты замеров для 10k/100k/1M — в [`TESTING.md`](TESTING.md).

### Хеширование: большой файл и производительность

```powershell
python -m sprint_8.scripts.large_file_test --size-bytes 1100000000
python -m sprint_8.scripts.large_file_hmac_test --size-bytes 1100000000
python -m sprint_8.scripts.benchmark_hash
```

`large_file_test` создаёт файл > 1 ГБ и сверяет SHA-256/SHA3-256 с `hashlib`; `large_file_hmac_test` делает то же для HMAC-SHA256; `benchmark_hash` замеряет скорость относительно `hashlib`. Результаты — в [`TESTING.md`](TESTING.md).

### NIST SP 800-22 (TEST-3)

Для статистической проверки CSPRNG используется Python-реализация NIST STS — пакет **`nistrng`** (все 15 тестов SP 800-22 Rev. 1a).

Установка и запуск:

```powershell
pip install -r requirements-nist.txt
python -m sprint_8.scripts.run_nist_sts --size-mb 1 --data-file nist_test_data.bin
```

Скрипт генерирует 1 МиБ (8 388 608 бит) через `src.csprng.generate_random_bytes` и прогоняет все 15 тестов. Результат последнего запуска: **15/15 PASS** (p-value >= 0.01). Полная таблица p-value, описание процедуры и исправлений Python-реализации — в [`TESTING.md`](TESTING.md).

## Качество и безопасность

- **Документация:** [`docs/API.md`](docs/API.md) — полный справочник API (DOC-1…DOC-5); [`docs/USERGUIDE.md`](docs/USERGUIDE.md) — руководство пользователя (UG-1…UG-7); [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) — руководство разработчика; [`docs/examples/`](docs/examples/) — примеры.
- **Тесты:** 332 теста (`python sprint_8/tests/run_tests.py`), покрытие `src/` — 100% строк и ветвей; подробности в [`TESTING.md`](TESTING.md).
- **Аудит безопасности (QA-1, QA-2):** `python sprint_8/scripts/security_audit.py` — проверка отсутствия захардкоженных секретов/`random`/`eval`/`exec`/`pickle`/`subprocess`, наличия CSPRNG `os.urandom`, constant-time `compare_digest`, атомарной записи и затирания паролей; результаты и известные ограничения — в [`SECURITY.md`](SECURITY.md).
- **Зависимости (QA-3):** зафиксированы точные версии: `pycryptodome==4.7.0`, build `setuptools==80.9.0`, dev `coverage==7.18.0`, опционально `nistrng==1.2.3` + `numpy==2.5.5` + `scipy==1.18.1`.
- **История и участие:** [`CHANGELOG.md`](CHANGELOG.md) — изменения по спринтам; [`CONTRIBUTING.md`](CONTRIBUTING.md) — правила для участников; [`SECURITY.md`](SECURITY.md) — политика раскрытия уязвимостей.
- **Учебный проект:** не проходил промышленный аудит и не предназначен для защиты критичных продакшен-данных без дополнительной проверки (см. `SECURITY.md`).

## Структура проекта

```
cryptocore/
├── main.py               # точка входа: CLI -> файлы -> шифр / dgst / derive
├── pyproject.toml        # пакет, версии зависимостей и консольная команда cryptocore
├── TESTING.md
├── CHANGELOG.md          # история изменений по спринтам
├── CONTRIBUTING.md       # правила для участников
├── SECURITY.md           # политика безопасности и результаты аудита
├── requirements.txt      # runtime-зависимости (pycryptodome==4.7.0)
├── requirements-dev.txt  # dev/тестовые зависимости (coverage==7.18.0)
├── requirements-nist.txt # опциональные зависимости NIST STS
├── docs/
│   ├── API.md            # справочник API
│   ├── USERGUIDE.md      # руководство пользователя
│   ├── DEVELOPMENT.md    # руководство разработчика
│   └── examples/         # примеры использования библиотеки
│       ├── __init__.py
│       ├── aes_modes_example.py
│       ├── gcm_aad_example.py
│       ├── hash_hmac_example.py
│       └── kdf_example.py
├── scripts/
│   ├── run_nist_sts.py   # NIST SP 800-22 на Python (nistrng)
│   ├── large_file_test.py
│   ├── large_file_hmac_test.py
│   ├── large_aad_test.py  # потоковый большой AAD для GCM
│   ├── benchmark_kdf.py   # замеры PBKDF2 (10k/100k/1M итераций)
│   ├── benchmark_aes.py   # пропускная способность AES-режимов
│   ├── security_audit.py  # статический аудит безопасности (QA-1, QA-2)
│   └── benchmark_hash.py
├── src/
│   ├── __init__.py
│   ├── cli_parser.py     # разбор и валидация аргументов
│   ├── csprng.py         # CSPRNG: generate_random_bytes
│   ├── file_io.py        # бинарное чтение/запись файлов, атомарная запись
│   ├── hash/
│   │   ├── __init__.py
│   │   ├── sha256.py     # SHA-256 (FIPS 180-4)
│   │   └── sha3_256.py   # SHA3-256 (FIPS 202)
│   ├── mac/
│   │   ├── __init__.py
│   │   └── hmac.py       # HMAC-SHA256 (RFC 2104)
│   ├── aead/
│   │   ├── __init__.py           # AuthenticationError, экспорт AEAD
│   │   ├── encrypt_then_mac.py   # Encrypt-then-MAC (CTR/CBC/CFB/OFB + HMAC)
│   │   └── container.py          # формат GCM: nonce || ciphertext || tag
│   ├── kdf/
│   │   ├── __init__.py           # экспорт PBKDF2, derive_key, IO ключей
│   │   ├── pbkdf2.py             # PBKDF2-HMAC-SHA256 (RFC 2898) с нуля
│   │   ├── hkdf.py               # derive_key: иерархия ключей через HMAC
│   │   └── key_io.py             # пароль из файла/env, затирание, сырой ключ
│   ├── iv.py             # генерация и разбор IV
│   └── models/
│       ├── __init__.py
│       ├── common.py     # общие помощники режимов
│       ├── ecb.py        # PKCS#7 + ECB
│       ├── cbc.py        # CBC + PKCS#7
│       ├── cfb.py        # CFB-128
│       ├── ofb.py        # OFB
│       ├── ctr.py        # CTR
│       └── gcm.py        # GCM: GHASH в GF(2^128), GCTR, тег 16 байт
├── tests/
│   ├── __init__.py
│   ├── run_tests.py      # единый запускатель тестов
│   ├── unit/
│   │   ├── test_api_helpers.py
│   │   ├── test_cli_parser.py
│   │   ├── test_csprng.py
│   │   ├── test_derive_key.py
│   │   ├── test_ecb.py
│   │   ├── test_etm.py
│   │   ├── test_file_io.py
│   │   ├── test_gcm_file_io.py
│   │   ├── test_gcm_large_aad.py
│   │   ├── test_gcm_security.py
│   │   ├── test_hash_avalanche.py
│   │   ├── test_iv.py
│   │   ├── test_kdf_salt.py
│   │   ├── test_main.py
│   │   ├── test_modes.py
│   │   └── test_negative_cases.py
│   ├── integration/
│   │   ├── test_cli_e2e.py
│   │   ├── test_derive_cli.py
│   │   ├── test_derive_io.py
│   │   ├── test_dgst_cli.py
│   │   ├── test_gcm_cli.py
│   │   ├── test_gcm_compat.py
│   │   ├── test_hmac_cli.py
│   │   ├── test_integration.py
│   │   ├── test_kdf_compat.py
│   │   └── test_openssl_compat.py
│   └── vectors/
│       ├── test_aes_nist_vectors.py
│       ├── test_gcm_vectors.py
│       ├── test_hmac_vectors.py
│       ├── test_pbkdf2_vectors.py
│       ├── test_sha256.py
│       └── test_sha3_256.py
└── README.md
```

## Статус

Спринт 1: AES-128/ECB, CLI, файловый ввод-вывод, тесты и упаковка.

Спринт 2: режимы **CBC, CFB, OFB, CTR**, работа с **IV** (генерация и формат `<IV><ciphertext>`), тесты и совместимость с **OpenSSL**.

Спринт 3: **CSPRNG** (`os.urandom`) для ключей и IV, генерация ключа при шифровании без `--key`, предупреждение о слабом ключе, тесты CSPRNG и статистические тесты **NIST SP 800-22** (15/15 PASS).

Спринт 4: подкоманда **`dgst`**, хеш-функции **SHA-256** и **SHA3-256** (с нуля, потоковые), чтение файлов/stdin частями, `--output`, тесты хеширования, проверка файла > 1 ГБ и производительности, NIST SP 800-22 — 15/15 PASS.

Спринт 5: **HMAC-SHA256** с нуля (RFC 2104) в `src/mac/hmac.py`, `dgst --hmac --key`, проверка HMAC через `--verify`, вывод `HMAC_VALUE INPUT`, запись в `--output`, поддержка stdin; тесты HMAC (131 тест, включая RFC 4231 и проверку подмены), файл 1,1 ГБ под PyPy — match=True; (AES-CMAC — бонус, не реализован).

Спринт 6: **AEAD** — режим **GCM** с нуля (`src/models/gcm.py`: GHASH в GF(2^128), GCTR, nonce 12 байт, тег 16 байт, AAD произвольной длины, в том числе потоково чанками) и **Encrypt-then-MAC** (`src/aead/`: CTR/CBC/CFB/OFB + HMAC-SHA256 с раздельными ключами); CLI `--mode gcm`, `--aad HEX`, `--iv`/`--nonce`, формат файла `nonce || ciphertext || tag`, атомарная запись без выходного файла при ошибке аутентификации; 215 тестов OK (2 пропуска: `sha3sum` и OpenSSL GCM), проверка GCM против NIST SP 800-38D и `pycryptodome`, большой AAD 512 МиБ потоково — match=True.

Спринт 7: **KDF** — **PBKDF2-HMAC-SHA256** с нуля (RFC 2898, `src/kdf/pbkdf2.py`, на основе HMAC-SHA256 из спринта 5) и иерархия ключей `derive_key(master_key, context, length)` (`src/kdf/hkdf.py`); подкоманда `derive` (`--password`/`--password-file`/`--password-env`, `--salt`, `--iterations`, `--length`, `--algorithm`, `--output`), вывод `KEY_HEX  SALT_HEX`, случайный 16-байтный salt, сырой ключ в `--output`, затирание пароля в памяти; 281 тест OK (2 пропуска: `sha3sum` и OpenSSL GCM), совместимость с `hashlib` и `openssl kdf` (SHA-256), PyPy 1M итераций ≈ 7.2 с.

Спринт 8 (пункт 1): структура документации `docs/` (`API.md`, `USERGUIDE.md`, `DEVELOPMENT.md`, `examples/`), тесты организованы в `tests/unit`, `tests/integration`, `tests/vectors` с единым запускателем `tests/run_tests.py`, во все исходные файлы добавлены согласованные docstring-и; 281 тест OK (2 пропуска: `sha3sum` и OpenSSL GCM).

Спринт 8 (пункт 2): полный набор тестов — 332 теста OK (2 пропуска), покрытие `src/` 100% по строкам и ветвям (1206 statements, 368 branches); добавлены NIST SP 800-38A векторы AES-128 (ECB/CBC/CFB/OFB/CTR), модульные тесты всех публичных API и `main`, негативные тесты, сквозной CLI e2e, бенчмарк `scripts/benchmark_aes.py`; запуск одной командой `python sprint_8/tests/run_tests.py`.

Спринт 8 (пункт 3): полная документация API в `docs/API.md` — все публичные модули, классы, функции и методы с сигнатурами, параметрами, возвращаемыми значениями, исключениями, примерами и замечаниями по безопасности; граф зависимостей модулей; сведения о версии и совместимости.

Спринт 8 (пункт 4): полное руководство пользователя в `docs/USERGUIDE.md` — установка для Windows/Linux/macOS, справочник CLI, коды возврата, примеры для всех режимов шифрования/GCM AAD/хешей/HMAC/PBKDF2/иерархии ключей, устранение неполадок, лучшие практики безопасности, шпаргалка и сравнение с OpenSSL/GPG.

Спринт 8 (пункт 5): QA — проведён аудит безопасности (QA-1/QA-2, `scripts/security_audit.py`, чек-лист в `SECURITY.md`), зависимости зафиксированы (`pycryptodome==4.7.0`, `setuptools==80.9.0`, `coverage==7.18.0`, опционально `nistrng==1.2.3`/`numpy==2.5.5`/`scipy==1.18.1`), добавлены `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`; 332 теста OK (2 пропуска), покрытие `src/` 100%.
