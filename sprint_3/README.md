# CryptoCore

Консольная утилита для шифрования и расшифрования файлов алгоритмом **AES-128** в режимах **ECB, CBC, CFB, OFB и CTR** с криптографически стойкой генерацией ключей и IV.

## Возможности

- **AES-128** — блочный шифр с ключом 16 байт;
- режимы **ECB, CBC, CFB-128, OFB, CTR**;
- **PKCS#7** для ECB и CBC; CFB/OFB/CTR — потоковые, без дополнения;
- **IV 16 байт**: при шифровании генерируется случайно и записывается в начало файла;
- **CSPRNG** (`os.urandom`): используется для генерации всех IV и ключей;
- **генерация ключа**: если `--key` не указан при шифровании, ключ создаётся автоматически и печатается в `stdout`;
- предупреждение при использовании слабого ключа;
- работа с **текстовыми и бинарными** файлами (ввод-вывод всегда бинарный);
- понятные сообщения об ошибках в `stderr` и ненулевые коды возврата.

> ⚠️ **ECB — учебный режим.** Одинаковые блоки открытого текста дают одинаковый шифртекст, поэтому ECB не подходит для защиты реальных данных. В учебном проекте он нужен для демонстрации работы блочного шифра.

## Требования

- **Python 3.10** или новее;
- **pycryptodome** — примитив AES (режимы и PKCS#7 реализованы в самом проекте);
- **OpenSSL** — только для проверки совместимости (не нужен для работы утилиты);
- **nistrng** — только для запуска статистических тестов NIST SP 800-22 (не нужен для работы утилиты).

## Установка и сборка

Компиляция не требуется: проект на Python. Установка в editable-режиме создаёт консольную команду `cryptocore`.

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

### Аргументы

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--algorithm ALGORITHM` | да | алгоритм; поддерживается `aes` |
| `--mode MODE` | да | режим: `ecb`, `cbc`, `cfb`, `ofb`, `ctr` |
| `--encrypt` / `--decrypt` | да, **ровно один** | направление операции |
| `--key HEX` | да для расшифрования; нет для шифрования | ключ AES-128: 32 hex-символа (16 байт); если не указан при шифровании — генерируется случайный |
| `--iv HEX` | нет | IV: 32 hex-символа (16 байт); используется при расшифровании |
| `--input FILE` | да | путь к входному файлу |
| `--output FILE` | нет | путь к выходному файлу |

Если `--output` не указан, имя формируется автоматически:

- шифрование: `<input>.enc`
- расшифрование: `<input>.dec`

### Формат файла

| Режим | Padding | IV | Выходной файл |
|---|---|---|---|
| `ecb` | PKCS#7 | нет | `<ciphertext>` |
| `cbc` | PKCS#7 | да | `<16-byte IV><ciphertext>` |
| `cfb` | нет | да | `<16-byte IV><ciphertext>` |
| `ofb` | нет | да | `<16-byte IV><ciphertext>` |
| `ctr` | нет | да | `<16-byte IV><ciphertext>` |

### Коды возврата

| Код | Значение |
|---|---|
| `0` | успех |
| `2` | ошибка аргументов командной строки |
| `1` | ошибка выполнения (файл, ключ, IV, padding и т.п.) |

## Безопасность CSPRNG

Генерация ключей и IV вынесена в модуль `src/csprng.py`:

- используется `os.urandom()` — криптографически стойкий генератор случайных чисел, предоставляемый операционной системой (`getrandom` / `/dev/urandom` / `BCryptGenRandom` в зависимости от платформы);
- модуль `random` и другие нестойкие ГПСЧ **не используются**;
- `generate_random_bytes(num_bytes)` проверяет аргумент и при сбое источника выбрасывает `CSPRNGError` с понятным сообщением;
- через `generate_random_bytes` генерируются и ключ (16 байт), и все IV (16 байт).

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
python -m unittest discover -s sprint_3/tests -t . -v
```

Набор включает **79 тестов**. Они покрывают:

- дополнение PKCS#7 и режим ECB (включая эталонный вектор FIPS-197);
- режимы CBC, CFB-128, OFB, CTR: round-trip, отсутствие padding у потоковых режимов, неполный последний блок;
- генерацию IV и формат `<IV><ciphertext>`;
- CSPRNG: длины, случайность, уникальность 1000 ключей, вес Хэмминга, обработку ошибок;
- генерацию ключа без `--key`, вывод его в `stdout` и расшифрование этим ключом;
- предупреждение о слабом ключе;
- разбор и валидацию аргументов CLI;
- бинарное чтение/запись и файловые ошибки;
- полный цикл `encrypt -> decrypt` через CLI для всех режимов;
- совместимость с OpenSSL в обе стороны (пропускается, если OpenSSL не найден).

### NIST SP 800-22 (TEST-3)

Для статистической проверки CSPRNG используется Python-реализация NIST STS — пакет **`nistrng`** (все 15 тестов SP 800-22 Rev. 1a).

Установка и запуск:

```powershell
pip install nistrng
python -m sprint_3.scripts.run_nist_sts --size-mb 1 --data-file nist_test_data.bin
```

Скрипт генерирует 1 МиБ (8 388 608 бит) через `src.csprng.generate_random_bytes` и прогоняет все 15 тестов. Результат последнего запуска: **15/15 PASS** (p-value >= 0.01). Полная таблица p-value, описание процедуры и исправлений Python-реализации — в [`TESTING.md`](TESTING.md).

## Структура проекта

```
cryptocore/
├── main.py               # точка входа: CLI -> файлы -> шифр
├── pyproject.toml        # пакет и консольная команда cryptocore
├── scripts/
│   └── run_nist_sts.py   # NIST SP 800-22 на Python (nistrng)
├── src/
│   ├── __init__.py
│   ├── cli_parser.py     # разбор и валидация аргументов
│   ├── csprng.py         # CSPRNG: generate_random_bytes
│   ├── file_io.py        # бинарное чтение/запись файлов
│   ├── iv.py             # генерация и разбор IV
│   └── models/
│       ├── __init__.py
│       ├── common.py     # общие помощники режимов
│       ├── ecb.py        # PKCS#7 + ECB
│       ├── cbc.py        # CBC + PKCS#7
│       ├── cfb.py        # CFB-128
│       ├── ofb.py        # OFB
│       └── ctr.py        # CTR
├── tests/
│   ├── test_csprng.py
│   ├── test_ecb.py
│   ├── test_modes.py
│   ├── test_iv.py
│   ├── test_cli_parser.py
│   ├── test_file_io.py
│   ├── test_integration.py
│   └── test_openssl_compat.py
├── TESTING.md            # процедура и результаты NIST STS
├── requirements.txt
└── README.md
```

## Статус

Спринт 1: AES-128/ECB, CLI, файловый ввод-вывод, тесты и упаковка.

Спринт 2: режимы **CBC, CFB, OFB, CTR**, работа с **IV** (генерация и формат `<IV><ciphertext>`), тесты и совместимость с **OpenSSL**.

Спринт 3: **CSPRNG** (`os.urandom`) для ключей и IV, генерация ключа при шифровании без `--key`, предупреждение о слабом ключе, тесты CSPRNG и статистические тесты **NIST SP 800-22** (15/15 PASS).
