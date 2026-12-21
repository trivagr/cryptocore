# Руководство пользователя CryptoCore

CryptoCore — консольная утилита для шифрования/расшифрования файлов AES-128 (режимы ECB, CBC, CFB, OFB, CTR, GCM/AEAD), вычисления SHA-256/SHA3-256, HMAC-SHA256 и получения ключей из паролей (PBKDF2-HMAC-SHA256).

## Содержание

- [Установка](#установка)
- [Быстрый старт](#быстрый-старт)
- [Шифрование и расшифрование файлов](#шифрование-и-расшифрование-файлов)
- [GCM и associated data](#gcm-и-associated-data)
- [Хеширование](#хеширование)
- [HMAC: генерация и проверка](#hmac-генерация-и-проверка)
- [Получение ключей из паролей](#получение-ключей-из-паролей)
- [Работа с ключами и иерархия](#работа-с-ключами-и-иерархия)
- [Устранение неполадок](#устранение-неполадок)
- [Лучшие практики безопасности](#лучшие-практики-безопасности)
- [Шпаргалка](#шпаргалка)
- [Сравнение с OpenSSL и GPG](#сравнение-с-openssl-и-gpg)

## Установка

### Windows (PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Проверка установки:

```bash
cryptocore --help
cryptocore derive --help
```

## Быстрый старт

```bash
cryptocore --algorithm aes --mode gcm --encrypt --input plain.txt --output plain.enc --aad aabbccdd
cryptocore --algorithm aes --mode gcm --decrypt --input plain.enc --output plain.dec --aad aabbccdd
```

Если `--key` не указан при шифровании, ключ генерируется автоматически и печатается в `stdout` — сохраните его.

## Шифрование и расшифрование файлов

### ECB

```bash
cryptocore --algorithm aes --mode ecb --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cipher.bin
cryptocore --algorithm aes --mode ecb --decrypt --key 00112233445566778899aabbccddeeff --input cipher.bin --output plain.dec
```

### CBC / CFB / OFB / CTR

IV 16 байт генерируется случайно и записывается в начало файла:

```bash
cryptocore --algorithm aes --mode cbc --encrypt --key 00112233445566778899aabbccddeeff --input plain.txt --output cipher.bin
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --input cipher.bin --output plain.dec
```

Для расшифрования с явным IV (например, файла из OpenSSL):

```bash
cryptocore --algorithm aes --mode ctr --decrypt --key 00112233445566778899aabbccddeeff --iv aabbccddeeff00112233445566778899 --input ciphertext.bin --output plain.dec
```

### GCM

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --aad aabbccddeeff --input plain.txt --output cipher.bin
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad aabbccddeeff --input cipher.bin --output plain.dec
```

## GCM и associated data

- `--aad HEX` — дополнительные аутентифицируемые, но не шифруемые данные (hex-строка, по умолчанию пустая);
- при шифровании генерируется случайный 12-байтный nonce и пишется в начало файла: `nonce || ciphertext || tag`;
- при расшифровании nonce берётся из первых 12 байт файла либо задаётся через `--iv`/`--nonce` (24 hex-символа);
- неверный AAD или подмена шифртекста/тега → `Authentication failed`, код `1`, выходной файл не создаётся.

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input db.sql --output db.enc --aad 64625f7633
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input db.enc --output db.sql --aad 64625f7633
```

## Хеширование

```bash
cryptocore dgst --algorithm sha256 --input document.pdf
cryptocore dgst --algorithm sha3-256 --input document.pdf --output document.sha3
```

Формат вывода: `<HEX>  <FILE>` (два пробела). Поддерживается `--input -` для чтения из stdin.

## HMAC: генерация и проверка

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --output expected.txt
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --verify expected.txt
```

Успешная проверка: `[OK] HMAC verification successful`, код `0`; при несовпадении — `[ERROR] HMAC verification failed`, код `1`.

## Получение ключей из паролей

```bash
cryptocore derive --password "MySecurePassword123!" --salt a1b2c3d4e5f601234567890123456789 --iterations 100000 --length 32
# <KEY_HEX>  a1b2c3d4e5f601234567890123456789
```

Случайный salt и запись сырого ключа в файл:

```bash
cryptocore derive --password "app_key" --iterations 100000 --length 32 --output app.key
```

Безопаснее читать пароль из файла или переменной окружения:

```bash
cryptocore derive --password-file password.txt --iterations 100000 --length 32
cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 100000 --length 32
```

- salt по умолчанию — случайный 16 байт; задаётся как hex-строка;
- `--output` содержит сырые байты ключа без salt; salt берётся из `stdout` и сохраняется отдельно;
- `--iterations` по умолчанию `100000`; для реальных данных рекомендуется `600000+`.

## Работа с ключами и иерархия

```python
from pathlib import Path
from src.kdf.hkdf import derive_key

master = Path("master.key").read_bytes()
enc_key = derive_key(master, "encryption", 32)
auth_key = derive_key(master, "authentication", 32)
```

Каждый контекст (`encryption`, `authentication`, `signing`, `submaster`) даёт отдельный независимый ключ.

## Устранение неполадок

| Ошибка | Причина | Решение |
|---|---|---|
| `unsupported mode` / `unsupported algorithm` | неверный `--mode`/`--algorithm` | используйте `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm` |
| `--key must be exactly 32 hex characters` | неверная длина ключа | ключ AES-128 — 32 hex-символа (16 байт) |
| `--key is required for decryption` | не указан ключ при расшифровании | передайте `--key` |
| `--iv for gcm must be exactly 24 hex characters` | неверный размер GCM nonce | nonce — 24 hex-символа (12 байт) |
| `--aad must be a hexadecimal string` | не-hex AAD | передайте AAD как чётное число hex-символов |
| `Authentication failed: AAD mismatch or ciphertext tampered` | неверный AAD или подмена данных | проверьте AAD и целостность файла; данные могли быть изменены |
| `Authentication failed: data is too short` | файл короче `nonce + tag` | проверьте, что файл не обрезан |
| `input file not found` | нет входного файла | проверьте путь |
| `output directory does not exist` | нет каталога для `--output` | создайте каталог или укажите другой путь |
| `--salt must be a hexadecimal string` | salt не hex | используйте hex-строку (например, `00112233...`) |
| `[ERROR] HMAC verification failed` | файл изменён или неверный ключ | пересчитайте HMAC с правильным ключом |

## Лучшие практики безопасности

- **Выбор режима:** для новых данных используйте только **GCM** (AEAD); ECB — учебный режим, не используйте его для реальных данных; CBC/CFB/OFB/CTR не обеспечивают аутентификацию.
- **Ключи:** генерируйте случайные 16-байтные ключи через утилиту (`--key` не указан) или CSPRNG; не используйте слабые/повторяющиеся ключи; не храните ключи в репозитории и не передавайте в историю команд.
- **GCM:** никогда не переиспользуйте nonce с одним ключом; утилита генерирует случайный nonce при каждом шифровании; всегда проверяйте ошибки аутентификации.
- **Пароли:** используйте `--password-file` или `--password-env` вместо `--password`; salt — случайный 16 байт и уникальный для каждого пароля; `--iterations` не менее `600000` для PBKDF2-HMAC-SHA256 (или калибровка ~0.5–1 с); храните salt вместе с данными.
- **Иерархия ключей:** используйте разные `context` для разных назначений; не применяйте один ключ для шифрования и аутентификации; master key храните в секрете.
- **Файлы ключей:** `--output` пишет сырой ключ; ограничьте права доступа; salt в файл не пишется — сохраните его отдельно.

## Шпаргалка

```bash
# Шифрование/расшифрование
cryptocore --algorithm aes --mode gcm --encrypt --key <32hex> --aad <hex> --input in --output out.enc
cryptocore --algorithm aes --mode gcm --decrypt --key <32hex> --aad <hex> --input out.enc --output out.dec
cryptocore --algorithm aes --mode <ecb|cbc|cfb|ofb|ctr> --encrypt --key <32hex> --input in --output out.enc
cryptocore --algorithm aes --mode <ecb|cbc|cfb|ofb|ctr> --decrypt --key <32hex> --input out.enc --output out.dec

# Хеши и HMAC
cryptocore dgst --algorithm <sha256|sha3-256> --input file
cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file
cryptocore dgst --algorithm sha256 --hmac --key <hex> --input file --verify mac.txt

# KDF
cryptocore derive --password <pw> --salt <hex> --iterations 100000 --length 32
cryptocore derive --password-env <VAR> --iterations 600000 --length 32 --output key.bin
```

## Сравнение с OpenSSL и GPG

| Задача | CryptoCore | OpenSSL | GPG |
|---|---|---|---|
| AES-ECB/CBC/CFB/OFB/CTR | `--mode ...` | `openssl enc -aes-128-...` | — |
| AES-GCM с AAD | `--mode gcm --aad` | `openssl enc` в OpenSSL 3.5 не поддерживает AEAD | — |
| Хеши SHA-256/SHA3-256 | `dgst --algorithm` | `openssl dgst -sha256/-sha3-256` | `gpg --print-md` |
| HMAC-SHA256 | `dgst --hmac --key` | `openssl dgst -sha256 -hmac` | — |
| PBKDF2 | `derive` | `openssl kdf ... PBKDF2` (указать `digest:SHA256`) | — |
| Асимметричное шифрование/подписи | не поддерживается | — | поддерживается |

GPG ориентирован на асимметричное шифрование и подписи, CryptoCore — учебный инструмент для симметричного шифрования, AEAD, хешей, HMAC и KDF.
