# Руководство пользователя CryptoCore

CryptoCore — консольная утилита для:

- шифрования и расшифрования файлов алгоритмом **AES-128** в режимах **ECB, CBC, CFB-128, OFB, CTR** и аутентифицированном режиме **GCM (AEAD)** с associated data;
- вычисления хешей **SHA-256** и **SHA3-256**;
- генерации и проверки **HMAC-SHA256**;
- получения ключей из паролей (**PBKDF2-HMAC-SHA256**) и построения иерархий ключей.

Утилита предназначена для учебных целей и демонстрации криптографических примитивов; для защиты реальных критичных данных используйте проверенные библиотеки и следуйте рекомендациям раздела [Лучшие практики безопасности](#лучшие-практики-безопасности).

## Содержание

- [Установка](#установка)
- [Быстрый старт](#быстрый-старт)
- [Справочник CLI](#справочник-cli)
- [Шифрование и расшифрование файлов](#шифрование-и-расшифрование-файлов)
- [GCM и associated data](#gcm-и-associated-data)
- [Хеширование и проверка хешей](#хеширование-и-проверка-хешей)
- [HMAC: генерация и проверка](#hmac-генерация-и-проверка)
- [Получение ключей из паролей](#получение-ключей-из-паролей)
- [Иерархия ключей](#иерархия-ключей)
- [Устранение неполадок](#устранение-неполадок)
- [Лучшие практики безопасности](#лучшие-практики-безопасности)
- [Шпаргалка](#шпаргалка)
- [Сравнение с OpenSSL и GPG](#сравнение-с-openssl-и-gpg)

## Установка

### Требования

- **Python 3.10** или новее;
- **pip**;
- ОС: Windows, Linux, macOS;
- обязательная зависимость: `pycryptodome==4.7.0` (примитив AES-ECB; режимы, padding, GCM/GHASH, хеши, HMAC, PBKDF2 реализованы в проекте);
- необязательно: **OpenSSL** — для проверки совместимости и ручных сравнений; **nistrng==1.2.3** (с `numpy==2.5.5`, `scipy==1.18.1`, Python 3.12+) — только для статистических тестов NIST SP 800-22 (`requirements-nist.txt`); **coverage==7.18.0** — для замера покрытия тестов (`requirements-dev.txt`).

### Windows (PowerShell)

Из каталога `sprint_8`:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

### Linux / macOS

Из каталога `sprint_8`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

### Установка без editable-режима

```bash
pip install .
```

### Проверка установки

```bash
cryptocore --help
cryptocore dgst --help
cryptocore derive --help
```

Должны отобразиться справка по основной команде шифрования/расшифрования и подкомандам `dgst` и `derive`. Если команда `cryptocore` не найдена, активируйте виртуальное окружение или запускайте утилиту как модуль/скрипт из каталога `sprint_8`:

```bash
python main.py --help
```

### Запуск без установки (из корня репозитория)

```bash
python sprint_8/main.py --help
python sprint_8/tests/run_tests.py -q
```

## Быстрый старт

Создайте тестовый файл и зашифруйте его с помощью GCM с associated data (ключ сгенерируется автоматически и будет напечатан):

```bash
printf "Hello CryptoCore" > plain.txt
cryptocore --algorithm aes --mode gcm --encrypt --input plain.txt --output plain.enc --aad aabbccdd
# [INFO] Generated random key: <32 hex-символа>
```

Расшифруйте файл с тем же ключом и AAD:

```bash
cryptocore --algorithm aes --mode gcm --decrypt --key <32hex> --input plain.enc --output plain.dec --aad aabbccdd
```

> В PowerShell для создания файла используйте:
> ```powershell
> Set-Content -NoNewline -Path plain.txt -Value "Hello CryptoCore"
> ```

## Справочник CLI

### Основная команда (шифрование/расшифрование)

```
cryptocore --algorithm aes --mode <MODE> (--encrypt | --decrypt) [--key HEX] [--iv HEX] [--nonce HEX] [--aad HEX] --input FILE [--output FILE]
```

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--algorithm ALGORITHM` | да | алгоритм; поддерживается `aes` (регистр не важен) |
| `--mode MODE` | да | режим: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm` |
| `--encrypt` / `--decrypt` | да, ровно один | направление операции |
| `--key HEX` | для расшифрования — да; для шифрования — нет | ключ AES-128: **32 hex-символа (16 байт)**; если не указан при шифровании, генерируется случайный ключ и печатается в `stdout` |
| `--iv HEX` | нет | для классических режимов — IV **32 hex-символа (16 байт)**; для `gcm` — nonce **24 hex-символа (12 байт)**; используется при расшифровании; при шифровании игнорируется с предупреждением |
| `--nonce HEX` | нет | алиас `--iv` только для `gcm`: nonce **24 hex-символа (12 байт)**; нельзя комбинировать с `--iv` |
| `--aad HEX` | нет | associated data только для `gcm`: hex-строка с чётным числом символов; по умолчанию пустая |
| `--input FILE` | да | путь к входному файлу |
| `--output FILE` | нет | путь к выходному файлу; по умолчанию `<input>.enc` для шифрования или `<input>.dec` для расшифрования |

- `--input` и `--output` не должны указывать на один и тот же файл (`--output must differ from --input`).
- `--nonce` разрешён только с `--mode gcm`; `--aad` разрешён только с `--mode gcm`.
- Для `gcm` при шифровании `--iv`/`--nonce` игнорируются с предупреждением: nonce всегда генерируется случайно.
- Если переданный ключ выглядит слабым (все одинаковые байты, последовательность `00 01 02...`/`ff fe...`, повторяющийся паттерн), выводится предупреждение `cryptocore: warning: provided key looks weak: ...`, но операция выполняется.
- Ошибки аргументов → код возврата `2`; ошибки выполнения (файлы, криптография, аутентификация) → код возврата `1`; успех → `0`.

### Подкоманда `dgst`

```
cryptocore dgst --algorithm <sha256|sha3-256> --input <FILE|-> [--output FILE] [--hmac --key HEX [--verify FILE]]
```

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--algorithm ALGORITHM` | да | `sha256` или `sha3-256`; регистр и `_`/`-` нормализуются (`SHA3_256` → `sha3-256`) |
| `--input FILE` | да | путь к файлу или `-` для чтения из `stdin` |
| `--output FILE` | нет | записать строку результата в файл вместо `stdout` |
| `--hmac` | нет | режим HMAC-SHA256; разрешён только с `--algorithm sha256` |
| `--key HEX` | да с `--hmac` | ключ HMAC в hex (чётное число символов, длина произвольная); без `--hmac` запрещён |
| `--verify FILE` | нет | проверить HMAC по файлу (только с `--hmac`, нельзя с `--output`) |

Форматы вывода:

- хеш: `<HEX>  <INPUT>` — **два пробела** между hex и путём (как у `sha256sum`);
- HMAC: `<HMAC_HEX> <INPUT>` — **один пробел**.

### Подкоманда `derive`

```
cryptocore derive (--password PASSWORD | --password-file FILE | --password-env VAR) [--salt HEX] [--iterations COUNT] [--length LENGTH] [--algorithm pbkdf2] [--output FILE]
```

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--password PASSWORD` | один из трёх источников | пароль строкой (shell экранирует специальные символы) |
| `--password-file FILE` | один из трёх | прочитать пароль из файла; один завершающий `\n` или `\r\n` снимается |
| `--password-env VAR` | один из трёх | прочитать пароль из переменной окружения `VAR` |
| `--salt HEX` | нет | salt как hex-строка (чётное число символов); если не указан — случайный 16-байтный salt через CSPRNG |
| `--iterations COUNT` | нет | число итераций PBKDF2 (целое ≥ 1), по умолчанию `100000` |
| `--length LENGTH` | нет | длина производного ключа в байтах (целое ≥ 1), по умолчанию `32` |
| `--algorithm ALGORITHM` | нет | алгоритм KDF; поддерживается `pbkdf2` (по умолчанию и пока единственный) |
| `--output FILE` | нет | записать **сырые байты ключа** (ровно `LENGTH` байт) в файл; salt в файл не записывается |

Вывод в `stdout` всегда: `<KEY_HEX>  <SALT_HEX>` (два пробела, нижний регистр hex). При `--output` строка всё равно печатается — сохраните salt отдельно.

### Коды возврата

| Код | Значение |
|---|---|
| `0` | успех |
| `2` | ошибка аргументов командной строки (неверные/недостающие/конфликтующие аргументы, неверный hex и т.п.) |
| `1` | ошибка выполнения: файл/права, криптографическая ошибка, ошибка аутентификации, пустой файл проверки HMAC, отсутствующая переменная окружения |

## Шифрование и расшифрование файлов

### Форматы выходных файлов

| Режим | Padding | IV / nonce | Формат файла | Примечание |
|---|---|---|---|---|
| `ecb` | PKCS#7 | нет | `ciphertext` | учебный режим, небезопасен |
| `cbc` | PKCS#7 | IV 16 байт | `IV || ciphertext` | IV генерируется случайно при шифровании |
| `cfb` | нет | IV 16 байт | `IV || ciphertext` | потоковый, CFB-128 |
| `ofb` | нет | IV 16 байт | `IV || ciphertext` | потоковый |
| `ctr` | нет | IV 16 байт | `IV || ciphertext` | потоковый |
| `gcm` | нет | nonce 12 байт | `nonce || ciphertext || tag` | тег 16 байт, AEAD |

Для всех примеров ниже используется ключ `00112233445566778899aabbccddeeff` и файл `plain.txt`. Ключ в примерах — демонстрационный; для реальных данных генерируйте случайный ключ (не указывая `--key` при шифровании) или берите из безопасного хранилища.

### ECB (без IV)

```bash
cryptocore --algorithm aes --mode ecb --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cipher_ecb.bin
cryptocore --algorithm aes --mode ecb --decrypt --key 00112233445566778899aabbccddeeff --input cipher_ecb.bin --output plain_ecb.txt
```

> ⚠️ ECB — учебный режим: одинаковые блоки открытого текста дают одинаковые блоки шифртекста. Не используйте для реальных данных.

### CBC (с IV и PKCS#7)

При шифровании случайный 16-байтный IV генерируется через CSPRNG и записывается в начало файла:

```bash
cryptocore --algorithm aes --mode cbc --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cipher_cbc.bin
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --input cipher_cbc.bin --output plain_cbc.txt
```

При расшифровании по умолчанию IV берётся из первых 16 байт файла. Если входной файл содержит только шифртекст (например, создан OpenSSL), передайте IV явно:

```bash
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --iv aabbccddeeff00112233445566778899 --input ciphertext.bin --output plain_cbc.txt
```

### CFB-128 (потоковый, без padding)

```bash
cryptocore --algorithm aes --mode cfb --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cipher_cfb.bin
cryptocore --algorithm aes --mode cfb --decrypt --key 00112233445566778899aabbccddeeff --input cipher_cfb.bin --output plain_cfb.txt
```

### OFB (потоковый, без padding)

```bash
cryptocore --algorithm aes --mode ofb --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cipher_ofb.bin
cryptocore --algorithm aes --mode ofb --decrypt --key 00112233445566778899aabbccddeeff --input cipher_ofb.bin --output plain_ofb.txt
```

### CTR (потоковый, без padding)

```bash
cryptocore --algorithm aes --mode ctr --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cipher_ctr.bin
cryptocore --algorithm aes --mode ctr --decrypt --key 00112233445566778899aabbccddeeff --input cipher_ctr.bin --output plain_ctr.txt
```

Для CTR, CFB и OFB действуют те же правила IV: при шифровании IV генерируется и пишется в начало файла; для расшифрования можно передать `--iv` (32 hex-символа), и тогда входной файл должен содержать только шифртекст. Если при шифровании указать `--iv`, утилита выведет предупреждение и сгенерирует случайный IV.

### Генерация ключа без `--key`

При шифровании ключ можно не указывать — утилита сгенерирует случайный 16-байтный ключ через CSPRNG и напечатает его в `stdout`:

```bash
cryptocore --algorithm aes --mode cbc --encrypt --input plain.txt --output cipher.bin
# [INFO] Generated random key: 1a2b3c4d5e6f7890fedcba9876543210
```

Сохраните ключ: в файл он **не записывается**. Расшифровать можно только этим ключом:

```bash
cryptocore --algorithm aes --mode cbc --decrypt --key 1a2b3c4d5e6f7890fedcba9876543210 --input cipher.bin --output plain.dec
```

### Имена выходных файлов по умолчанию

Если `--output` не указан:

- шифрование → `<input>.enc`;
- расшифрование → `<input>.dec`.

### Проверка полного цикла

Windows:

```powershell
fc.exe /b plain.txt plain_dec.txt
```

Linux / macOS:

```bash
diff plain.txt plain_dec.txt
```

Команды не должны показывать различий.

## GCM и associated data

GCM — рекомендуемый режим (AEAD): обеспечивает конфиденциальность, целостность и подлинность шифртекста и associated data (AAD).

### Параметры GCM

- при шифровании генерируется случайный **12-байтный nonce** (CSPRNG) и записывается в начало файла;
- формат файла: `nonce (12 байт) || ciphertext || tag (16 байт)`;
- `--aad HEX` — дополнительные аутентифицируемые, но не шифруемые данные (hex-строка с чётным числом символов; по умолчанию пустая; допускается `--aad ""`);
- `--aad` разрешён только для `gcm`; для других режимов — ошибка аргументов (код `2`);
- при расшифровании nonce по умолчанию берётся из первых 12 байт файла;
- явный nonce задаётся через `--nonce HEX` или `--iv HEX` — строго **24 hex-символа (12 байт)**; `--iv` и `--nonce` нельзя передавать одновременно;
- при явном nonce входной файл может содержать `ciphertext || tag` (без префикса nonce) либо полный контейнер `nonce || ciphertext || tag` с совпадающим nonce.

### Шифрование и расшифрование с AAD

Например, AAD — строка `"db_v3"`; в hex это `64625f7633`:

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --aad 64625f7633 --input db.sql --output db.enc
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad 64625f7633 --input db.enc --output db.sql
```

Без AAD (пустой AAD по умолчанию):

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input file.bin --output file.enc
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input file.enc --output file.dec
```

Эквивалентно `--aad ""` или `--aad 0011223344556677` для непустого AAD.

### Расшифрование с явным nonce

Если nonce известен отдельно (например, передан по другому каналу), а файл содержит `ciphertext || tag`:

```bash
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --nonce cafebabefacedbaddecaf888 --aad 64625f7633 --input body.bin --output plain.txt
```

Допускается также `--iv cafebabefacedbaddecaf888` (алиас) и передача полного контейнера `nonce || ciphertext || tag` при условии, что первые 12 байт совпадают с явным nonce.

### Отказ при неверном AAD или подмене данных

Если AAD не совпадает или файл/тег был изменён:

```bash
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad 001122334455 --input db.enc --output should_fail.txt
# cryptocore: error: Authentication failed: AAD mismatch or ciphertext tampered
```

- код возврата `1`;
- сообщение выводится в `stderr`;
- `stdout` пуст, расшифрованные данные **не выводятся**;
- выходной файл **не создаётся**; существующий выходной файл не перезаписывается;
- временные файлы не остаются.

Проверка в PowerShell: `Test-Path should_fail.txt` → `False`; в bash: `test -e should_fail.txt` → код `1`.

### Важно про nonce

Никогда не используйте один и тот же nonce с одним ключом для двух разных шифрований GCM — это катастрофически нарушает конфиденциальность и целостность. Утилита при каждом шифровании генерирует свежий случайный 12-байтный nonce. Не задавайте `--iv`/`--nonce` при шифровании для повторного использования nonce (они игнорируются с предупреждением, но лучше вообще не передавать их при шифровании).

## Хеширование и проверка хешей

### Вычисление SHA-256 и SHA3-256

```bash
cryptocore dgst --algorithm sha256 --input document.pdf
# <64 hex-символа>  document.pdf
cryptocore dgst --algorithm sha3-256 --input document.pdf
# <64 hex-символа>  document.pdf
```

Сохранение результата в файл:

```bash
cryptocore dgst --algorithm sha256 --input document.pdf --output document.sha256
```

Чтение из `stdin`:

```bash
printf "abc" | cryptocore dgst --algorithm sha256 --input -
# ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -
```

Формат строки: `<HEX>  <INPUT>` (два пробела, hex в нижнем регистре). Утилита поддерживает `sha256` и `sha3-256`; неизвестный алгоритм → код `2`.

### Проверка хеша

Отдельного флага `--verify` для обычных хешей нет: хеш — это значение для сравнения. Проверить целостность файла можно повторным вычислением и сравнением с сохранённым хешем.

Linux / macOS:

```bash
cryptocore dgst --algorithm sha256 --input document.pdf --output document.sha256
# сравните заново вычисленный хеш с сохранённым:
cryptocore dgst --algorithm sha256 --input document.pdf
# или через системную утилиту (формат совместим с sha256sum):
sha256sum -c document.sha256
```

PowerShell:

```powershell
$ours = (cryptocore dgst --algorithm sha256 --input document.pdf) -split '\s+' | Select-Object -First 1
$expected = (Get-Content document.sha256) -split '\s+' | Select-Object -First 1
if ($ours -eq $expected) { "OK" } else { "MISMATCH" }
# или через Get-FileHash:
(Get-FileHash document.pdf -Algorithm SHA256).Hash.ToLower()
```

> ⚠️ Обычный хеш проверяет только целостность (случайные повреждения), но **не подлинность**: злоумышленник может изменить файл и пересчитать хеш. Для защиты от подмены используйте HMAC с секретным ключом или AEAD (GCM).

## HMAC: генерация и проверка

HMAC-SHA256 использует секретный ключ и обеспечивает целостность и подлинность сообщения.

### Генерация HMAC

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt
# <64 hex-символа> message.txt
```

- формат вывода: `<HMAC_HEX> <INPUT>` — **один пробел**;
- `--hmac` поддерживается только с `--algorithm sha256`;
- `--key HEX` обязателен с `--hmac`; ключ — hex-строка чётной длины (произвольная длина: 16, 32, 64, 100 байт и т.п.);
- без `--hmac` аргумент `--key` запрещён;
- запись в файл и stdin:

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --output message.mac
printf "message" | cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input -
```

### Проверка HMAC

```bash
# 1. Сохранить ожидаемый HMAC
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --output expected_hmac.txt

# 2. Проверить
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --verify expected_hmac.txt
# [OK] HMAC verification successful
```

- при совпадении: `[OK] HMAC verification successful`, код `0`;
- при несовпадении (изменённый файл или неверный ключ): `[ERROR] HMAC verification failed` в `stderr`, код `1`;
- файл для `--verify` содержит ожидаемый HMAC; используется первый токен (hex), имя файла, лишние пробелы и регистр не важны;
- `--verify` нельзя сочетать с `--output`; `--verify` допускается только с `--hmac`;
- пустой файл проверки → ошибка `expected HMAC file is empty`, код `1`;
- сравнение выполняется за постоянное время (`hmac.compare_digest`).

Пример с вектором RFC 4231 №1 (файл содержит `Hi There` без перевода строки):

```bash
cryptocore dgst --algorithm sha256 --hmac --key 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b --input test_file.txt
# b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7 test_file.txt
```

## Получение ключей из паролей

Подкоманда `derive` получает ключ из пароля с помощью **PBKDF2-HMAC-SHA256** (RFC 2898).

### Базовый пример с явным salt

```bash
cryptocore derive --password "MySecurePassword123!" --salt a1b2c3d4e5f601234567890123456789 --iterations 100000 --length 32
# <KEY_HEX>  a1b2c3d4e5f601234567890123456789
```

Формат вывода: `<KEY_HEX>  <SALT_HEX>` (два пробела, hex в нижнем регистре).

### Случайный salt

Если `--salt` не указан, генерируется случайный 16-байтный salt через CSPRNG; он печатается в `stdout`:

```bash
cryptocore derive --password "AnotherPassword" --iterations 500000 --length 16
# <KEY_HEX>  <32 hex-символа случайного salt>
```

Сохраните salt: без него ключ нельзя будет воспроизвести.

### Запись ключа в файл

```bash
cryptocore derive --password "app_key" --salt 666978656461707073616c74 --iterations 100000 --length 32 --output app.key
```

- в `app.key` записываются **сырые бинарные байты ключа** (ровно `--length` байт), не hex;
- salt в файл **не записывается** — сохраните его из `stdout`;
- `stdout` всё равно печатает `KEY_HEX  SALT_HEX` даже при `--output`;
- запись атомарная (временный файл + `os.replace`), при ошибке код `1` и `stdout` пуст.

### Пароль из файла или переменной окружения

Аргумент `--password` виден в истории shell и списке процессов. Безопаснее использовать файл или переменную окружения:

```powershell
# PowerShell: файл (перевод строки в конце снимается)
Set-Content -NoNewline -Path password.txt -Value "MySecurePassword"
cryptocore derive --password-file password.txt --iterations 100000 --length 32

# PowerShell: переменная окружения
$env:CRYPTOCORE_PASSWORD = "MySecurePassword"
cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 100000 --length 32
Remove-Item Env:CRYPTOCORE_PASSWORD
```

```bash
# bash: файл и переменная окружения
printf 'MySecurePassword' > password.txt
chmod 600 password.txt
cryptocore derive --password-file password.txt --iterations 100000 --length 32

export CRYPTOCORE_PASSWORD='MySecurePassword'
cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 100000 --length 32
unset CRYPTOCORE_PASSWORD
```

- `--password`, `--password-file`, `--password-env` взаимоисключающие: должен быть указан ровно один источник;
- из файла снимается один завершающий `\n` или `\r\n`;
- ошибка чтения файла/отсутствующая переменная окружения → код `1`;
- пароль читается в изменяемый `bytearray` и затирается нулями после PBKDF2 (в том числе при ошибке).

### Параметры PBKDF2

- `--salt HEX` — соль как hex-строка (чётное число hex-символов); например, ASCII-строка `fixedappsalt` в hex — `666978656461707073616c74`. Нечётная длина или не-hex → код `2`;
- `--iterations COUNT` — число итераций, по умолчанию `100000`, целое ≥ 1; для реальных данных рекомендуется `600000+` или калибровка ~0.5–1 с;
- `--length LENGTH` — длина ключа в байтах, по умолчанию `32`, целое ≥ 1; поддерживаются любые длины (1 байт, 16, 32, 64, 100 и т.д.);
- `--algorithm pbkdf2` — по умолчанию и пока единственный алгоритм; другое значение → код `2`;
- `--output FILE` — сырой ключ без salt.

### Совместимость с OpenSSL

```bash
# OpenSSL 3.x; обязательно укажите digest:SHA256 (по умолчанию OpenSSL 3.5 использует SHA-1)
openssl kdf -keylen 32 -kdfopt digest:SHA256 \
  -kdfopt pass:test -kdfopt salt:1234567890abcdef -kdfopt iter:1000 PBKDF2
```

Для побайтового совпадения с `cryptocore derive --password test --salt 31323334353637383930616263646566 ...` (salt — ASCII `1234567890abcdef` в hex) используйте `openssl` с `-kdfopt salt:1234567890abcdef`, либо `hexpass`/`hexsalt` для произвольных бинарных значений. Без `digest:SHA256` OpenSSL 3.5 считает PBKDF2 с SHA-1, результат не совпадёт с PBKDF2-HMAC-SHA256.

### Производительность

Чистая Python-реализация PBKDF2 на CPython медленнее C-реализации OpenSSL: 10 000 итераций занимают единицы секунд, 100 000 — десятки секунд, 1 000 000 — несколько минут. Под PyPy 3.11 1 000 000 итераций выполняются порядка нескольких секунд. Для больших чисел итераций используйте PyPy или уменьшайте число итераций только для тестов/учебных примеров. Подробные замеры — в `TESTING.md`.

## Иерархия ключей

Для получения нескольких независимых ключей из одного master key используйте функцию `derive_key(master_key, context, length=32)` из `src.kdf.hkdf`:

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

- формула: `HMAC-SHA256(master_key, context_utf8 || INT_32_BE(counter))` для `counter = 1, 2, ...`, конкатенация блоков и обрезка до `length`;
- одинаковые `master_key`, `context`, `length` всегда дают одинаковый ключ;
- разные `context` дают совершенно разные ключи;
- `context` — строка (UTF-8) или bytes-like; примеры: `"encryption"`, `"authentication"`, `"signing"`, `"submaster"`, `"session-encryption"`;
- `length` — целое ≥ 0 (по умолчанию 32); `length=0` возвращает `b""`;
- это упрощённая HMAC-иерархия по требованиям проекта, а не полный HKDF RFC 5869.

Пример получения master key из пароля и построения иерархии:

```bash
cryptocore derive --password-env CRYPTOCORE_PASSWORD --salt a1b2c3d4e5f601234567890123456789 --iterations 100000 --length 32 --output master.key
# сохраните напечатанный salt для повторного получения master key
```

## Устранение неполадок

| Сообщение / ошибка | Причина | Решение |
|---|---|---|
| `unsupported mode '...'` | неверный `--mode` | используйте `ecb`, `cbc`, `cfb`, `ofb`, `ctr` или `gcm` |
| `unsupported algorithm '...'` | неверный `--algorithm` / `dgst --algorithm` | для шифрования — `aes`; для `dgst` — `sha256` или `sha3-256`; для `derive` — `pbkdf2` |
| `--key must be exactly 32 hex characters (16 bytes), got ...` | ключ не 32 hex-символа | AES-128 ключ — 16 байт = 32 hex-символа |
| `--key must be a hexadecimal string (0-9, a-f)` | ключ содержит не-hex символы | используйте только `0-9`, `a-f`, `A-F` |
| `--key is required for decryption` | при расшифровании не указан `--key` | передайте ключ шифрования `--key <32hex>` |
| `--key must contain an even number of hex characters` / `--key must be a hexadecimal string` (dgst) | неверный ключ HMAC | ключ HMAC — hex-строка чётной длины |
| `--iv must be exactly 32 hex characters (16 bytes), got ...` | IV классического режима не 16 байт | IV — 32 hex-символа (16 байт); при шифровании IV генерируется автоматически |
| `--iv for gcm must be exactly 24 hex characters (12 bytes), got ...` / `--nonce for gcm must be ...` | неверный размер GCM nonce | nonce GCM — 24 hex-символа (12 байт) |
| `--iv and --nonce cannot be used together` | переданы оба алиаса | передайте только один из `--iv` или `--nonce` |
| `--nonce is only allowed with --mode gcm` | `--nonce` для другого режима | используйте `--iv` для классических режимов |
| `--aad is only allowed with --mode gcm` | `--aad` для другого режима | AAD поддерживается только в GCM |
| `--aad must contain an even number of hex characters` / `--aad must be a hexadecimal string (0-9, a-f)` | AAD не hex или нечётной длины | передайте AAD как hex-строку с чётным числом символов (пустая строка допустима) |
| `Authentication failed: AAD mismatch or ciphertext tampered` | неверный AAD или подмена шифртекста/тега/ключа | проверьте AAD, ключ и целостность файла; файл мог быть изменён — не используйте его |
| `Authentication failed: data is too short` | файл короче `nonce + tag` (или тела GCM) | проверьте, что файл не обрезан и передан полностью |
| `Authentication failed: ciphertext or AAD tampered` (ETM API) | ошибка аутентификации Encrypt-then-MAC | проверьте ключ/AAD/целостность данных |
| `ciphertext length must be a non-zero multiple of 16 bytes` | шифртекст ECB/CBC повреждён или неполный | проверьте файл и режим; не обрезайте файл |
| `invalid PKCS#7 padding ...` | неверный ключ/режим/IV или повреждённый шифртекст | проверьте ключ, режим, IV и целостность файла |
| `input file not found: ...` | нет входного файла | проверьте путь и текущий каталог |
| `input path is a directory: ...` | вместо файла передан каталог | укажите путь к файлу |
| `permission denied while reading: ...` / `permission denied while writing: ...` | нет прав доступа | проверьте права/владельца файла или запустите из каталога с правами записи |
| `output directory does not exist: ...` | каталог для `--output` отсутствует | создайте каталог или укажите существующий путь |
| `output path is a directory: ...` | `--output` указывает на каталог | укажите имя файла |
| `--output must differ from --input` | вход и выход совпадают | укажите разные пути |
| `cryptocore: warning: provided key looks weak: ...` | ключ выглядит слабым (одинаковые байты, последовательность, повтор) | для реальных данных используйте случайный ключ; предупреждение не является ошибкой |
| `cryptocore: warning: --iv is ignored during encryption; a random IV will be generated` / `--nonce ...` | передан IV/nonce при шифровании | это не ошибка; random IV/nonce генерируется автоматически, флаг можно не передавать |
| `--salt must contain an even number of hex characters` / `--salt must be a hexadecimal string (0-9, a-f)` | неверный salt | salt — hex-строка чётной длины (например, `00112233`); ASCII-строку нужно сначала перевести в hex |
| `--iterations must be at least 1` / `--length must be at least 1` | неверные параметры `derive` | укажите целые положительные значения |
| `--length is too large` | слишком большая длина ключа | уменьшите `--length` |
| `environment variable is not set: ...` | не задана переменная окружения для `--password-env` | установите переменную или используйте `--password-file`/`--password` |
| `--password-file must not be empty` / `--password-env must not be empty` | пустое имя источника | укажите имя файла/переменной |
| `one of the arguments --password --password-file --password-env is required` | не указан источник пароля | передайте ровно один из `--password`, `--password-file`, `--password-env` |
| `expected HMAC file is empty: ...` | пустой файл для `--verify` | сохраните HMAC в файл заново |
| `[ERROR] HMAC verification failed` | файл изменён или неверный ключ | пересчитайте HMAC с правильным ключом; проверьте целостность |
| `cannot read stdin: ...` | ошибка чтения `stdin` | проверьте пайп/ввод |
| `[INFO] Generated random key: ...` | ожидаемое сообщение при шифровании без `--key` | сохраните ключ для расшифрования |

Если ошибка не описана в таблице, запустите команду с `--help` (или `dgst --help`, `derive --help`) и проверьте коды возврата: `echo $LASTEXITCODE` в PowerShell, `echo $?` в bash.

## Лучшие практики безопасности

### Управление ключами

- **Генерируйте ключи случайно.** Не указывайте `--key` при шифровании — утилита сгенерирует 16-байтный ключ через CSPRNG и напечатает его в `stdout`. Сохраните ключ в защищённом хранилище (менеджер паролей/секретов, HSM/KMS для продакшена).
- **Не храните ключи в репозитории, коде, логах, истории shell или аргументах командной строки.** Аргумент `--key` виден в списке процессов; по возможности передавайте ключ через защищённый файл/переменную/хранилище и ограничивайте права.
- **Разделяйте ключи по назначению.** Не используйте один ключ для шифрования, аутентификации и разных приложений. Для иерархии из master key применяйте `derive_key` с уникальными `context` (`encryption`, `authentication`, `signing`, `submaster`).
- **Управляйте жизненным циклом:** регулярно меняйте ключи, отзывайте скомпрометированные, храните резервные копии ключей отдельно от данных, ограничивайте доступ по принципу минимальных привилегий.
- **Не используйте слабые ключи:** предупреждение `provided key looks weak` — сигнал заменить ключ; не применяйте ключи из примеров документации (`001122...`) для реальных данных.
- **Файлы ключей** (`derive --output`, сохранённый сгенерированный ключ) — секрет: права `600` на Unix, ограниченный ACL на Windows; salt не является секретом, но должен храниться вместе с ключом/данными.
- **Nonce/IV:** для GCM никогда не повторяйте nonce с одним ключом (утилита сама генерирует случайный 12-байтный nonce при каждом шифровании); для CBC/CFB/OFB/CTR используйте свежий случайный IV для каждого сообщения и не передавайте `--iv` при шифровании без необходимости.

### Выбор режима

| Режим | Конфиденциальность | Аутентификация/целостность | Рекомендация |
|---|---|---|---|
| `ecb` | да (с утечкой структуры) | нет | только учебные цели; **не использовать** |
| `cbc` | да | нет | устаревший; только при совместимости с внешней системой и с отдельным MAC; ошибки padding могут быть опасны |
| `cfb`/`ofb`/`ctr` | да | нет | потоковые режимы без аутентификации; при необходимости — Encrypt-then-MAC/HMAC |
| `gcm` | да | да (тег 16 байт + AAD) | **рекомендуемый выбор** для новых данных |

- Для новых приложений используйте **только GCM (AEAD)**.
- Никогда не игнорируйте `Authentication failed`: при неверном AAD или подмене данных расшифрование должно быть полностью остановлено, частичные данные нельзя использовать.
- Помните, что GCM/ETM проверяют тег до расшифрования; не отключайте и не обходите эту проверку.
- Шифрование без аутентификации (CBC/CFB/OFB/CTR) не защищает от активного злоумышленника, который может изменять файл.

### Безопасность паролей и KDF

- Используйте `--password-file` (с правами `600`/ограниченным ACL) или `--password-env` вместо `--password`, чтобы пароль не попадал в историю команд и список процессов; после использования очищайте переменную окружения/временный файл.
- **Salt:** всегда случайный 16-байтный (генерируется по умолчанию), уникальный для каждого пароля/назначения; не используйте фиксированный или пустой salt в продакшене. Salt не секретен, но его нужно сохранять (в `stdout` `derive` он печатается вторым полем); в файл ключа `--output` salt не записывается.
- **Итерации:** не используйте `1`, `2`, `4096` для реальных паролей (только для тестов/векторов). По умолчанию `100000`; для PBKDF2-HMAC-SHA256 рекомендуется не менее `600000` итераций (ориентир OWASP) либо калибровка под ~0.5–1 секунду на целевом оборудовании. Число итераций не секрет — храните его вместе с salt.
- **Длина ключа:** 16 байт для AES-128 или 32 байта для производного мастер-ключа/иерархии; утилита выдаёт ровно запрошенную длину.
- **Пароль в памяти:** утилита читает пароль в `bytearray` и затирает его нулями после PBKDF2 (включая путь с ошибкой), но в Python невозможно гарантированно очистить все копии строк/аргументов; не передавайте пароль через `--password` без необходимости.
- **Хранение паролей пользователей:** для базы данных используйте специализированные KDF с солью (Argon2id, scrypt, PBKDF2 с достаточным числом итераций) и не используйте обратимое шифрование паролей. Для проверки пароля храните salt + параметры KDF + производный ключ (а не сам пароль).
- **Совместимость с OpenSSL:** при проверке PBKDF2 через `openssl kdf` указывайте `-kdfopt digest:SHA256` (по умолчанию OpenSSL 3.5 использует SHA-1).

### Прочее

- Проверяйте целостность/подлинность данных: для файлов, полученных по ненадёжному каналу, используйте GCM или HMAC; обычный хеш (`dgst`) обнаруживает только случайные повреждения, но не подмену.
- HMAC при проверке сравнивается за постоянное время (`hmac.compare_digest`); не заменяйте сравнение на `==` в собственном коде.
- GCM/ETM отклоняют слишком короткие данные и несовпадение тега; при ошибке аутентификации выходной файл не создаётся и существующий не перезаписывается.
- Не используйте самодельную криптографию в продакшене; данный проект — учебный. Для реальных задач применяйте аудированные библиотеки/протоколы (libsodium, OpenSSL EVP, age, GPG и т.п.).

## Шпаргалка

### Шифрование/расшифрование

```bash
# GCM с AAD (рекомендуется); ключ сгенерируется и напечатается, если не указать --key
cryptocore --algorithm aes --mode gcm --encrypt --key <32hex> --aad <hex> --input in --output out.enc
cryptocore --algorithm aes --mode gcm --decrypt --key <32hex> --aad <hex> --input out.enc --output out.dec

# GCM без AAD
cryptocore --algorithm aes --mode gcm --encrypt --key <32hex> --input in --output out.enc
cryptocore --algorithm aes --mode gcm --decrypt --key <32hex> --input out.enc --output out.dec

# GCM с явным nonce (24 hex = 12 байт), вход ct||tag или полный контейнер
cryptocore --algorithm aes --mode gcm --decrypt --key <32hex> --nonce <24hex> --aad <hex> --input body.bin --output out.dec

# Классические режимы (IV 16 байт генерируется и пишется в начало файла)
cryptocore --algorithm aes --mode <ecb|cbc|cfb|ofb|ctr> --encrypt --key <32hex> --input in --output out.enc
cryptocore --algorithm aes --mode <ecb|cbc|cfb|ofb|ctr> --decrypt --key <32hex> --input out.enc --output out.dec

# Явный IV для классического режима (входной файл без IV)
cryptocore --algorithm aes --mode cbc --decrypt --key <32hex> --iv <32hex> --input ciphertext.bin --output out.dec

# Шифрование без --key: ключ генерируется и печатается в stdout
cryptocore --algorithm aes --mode gcm --encrypt --input in --output out.enc
```

### Хеши и HMAC

```bash
# Хеши
cryptocore dgst --algorithm <sha256|sha3-256> --input file
cryptocore dgst --algorithm sha256 --input file --output file.sha256
printf "abc" | cryptocore dgst --algorithm sha256 --input -

# HMAC
cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file
cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file --output file.mac
cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file --verify file.mac
```

### KDF и иерархия ключей

```bash
# PBKDF2 с явным salt / случайным salt (16 байт) / записью сырого ключа
cryptocore derive --password <pw> --salt <hex> --iterations 100000 --length 32
cryptocore derive --password <pw> --iterations 600000 --length 32
cryptocore derive --password-env <VAR> --iterations 600000 --length 32 --output key.bin
cryptocore derive --password-file password.txt --iterations 600000 --length 32
```

```python
from src.kdf.hkdf import derive_key

master = open("master.key", "rb").read()
enc_key = derive_key(master, "encryption", 32)
mac_key = derive_key(master, "authentication", 32)
```

### Форматы и коды

- Вывод `derive`: `<KEY_HEX>  <SALT_HEX>` (два пробела).
- Вывод `dgst` (хеш): `<HEX>  <FILE>` (два пробела); HMAC: `<HMAC> <FILE>` (один пробел).
- GCM-файл: `nonce (12) || ciphertext || tag (16)`; классические с IV: `IV (16) || ciphertext`; ECB: `ciphertext`.
- Коды: `0` — успех, `1` — ошибка выполнения/аутентификации, `2` — ошибка аргументов.

## Сравнение с OpenSSL и GPG

| Задача | CryptoCore | OpenSSL | GPG |
|---|---|---|---|
| AES-128 ECB/CBC/CFB/OFB/CTR | `--mode ...` | `openssl enc -aes-128-ecb/-cbc/-cfb/-ofb/-ctr` | нет (только через обёртки) |
| AES-128 GCM с AAD | `--mode gcm --aad <hex>` | `openssl enc` в OpenSSL 3.5 не поддерживает AEAD | нет |
| Формат шифртекста классических режимов | `IV || ciphertext` (IV генерируется сам) | IV задаётся `-iv`; в файл не пишется | свой формат пакета |
| Хеши SHA-256 / SHA3-256 | `dgst --algorithm sha256\|sha3-256` | `openssl dgst -sha256` / `-sha3-256` | `gpg --print-md SHA256` |
| HMAC-SHA256 | `dgst --hmac --key <hex>` | `openssl dgst -sha256 -hmac <key>` или `-mac HMAC -macopt` | нет |
| PBKDF2-HMAC-SHA256 | `derive` (PBKDF2-HMAC-SHA256) | `openssl kdf -keylen N -kdfopt digest:SHA256 -kdfopt pass:... -kdfopt salt:... -kdfopt iter:... PBKDF2` | нет (GPG использует свои KDF для ключей) |
| Иерархия ключей | `derive_key(master, context, length)` в Python API | нет прямого аналога (нужен HKDF/свой код) | нет |
| Асимметричное шифрование/подписи | не поддерживается | поддерживается (RSA/EC и т.п.) | поддерживается (OpenPGP) |
| Salt в выводе/key-файле | `stdout`: `KEY_HEX  SALT_HEX`; `--output`: только сырой ключ | `openssl kdf` печатает только ключ в hex (salt задаётся вручную) | — |

Ключевые отличия:

- **CryptoCore** — учебный инструмент с простым CLI, фиксированными форматами AES-128 (только 16-байтный ключ), встроенными GCM/AAD, HMAC-SHA256, PBKDF2-HMAC-SHA256 и иерархией ключей; не поддерживает асимметричную криптографию и не предназначен для продакшена без дополнительного аудита.
- **OpenSSL** — низкоуровневый набор криптографических примитивов и утилита `enc`/`dgst`/`kdf`; для GCM нужно использовать EVP API (в C/Python), так как `openssl enc` не поддерживает AEAD; PBKDF2 по умолчанию в OpenSSL 3.5 использует SHA-1, поэтому для PBKDF2-HMAC-SHA256 нужен `digest:SHA256`. Классические режимы CryptoCore совместимы с `openssl enc` (PKCS#7 padding и формат IV проверены в тестах), но формат GCM-контейнера CryptoCore (`nonce || ciphertext || tag`) не совпадает с форматом вывода `openssl enc` (AEAD им не поддерживается).
- **GPG** — система на основе OpenPGP для асимметричного шифрования, подписей и управления ключами; для симметричного шифрования использует свои KDF и формат пакетов, несовместимый с CryptoCore. Для задач «зашифровать файл паролем» GPG удобнее в реальной жизни, но CryptoCore показывает внутреннее устройство AES-GCM/PBKDF2/HMAC и подходит для обучения и проверки примитивов.
