# Документация API CryptoCore

Версия: **0.1.0**. Требуется Python 3.10+.

Этот документ описывает публичный API библиотеки CryptoCore. Исходный код организован в пакете `src/`; логические модули API соответствуют каталогам `src/models`, `src/hash`, `src/mac`, `src/kdf`, `src/aead`, `src/csprng` и `src/file_io`.

## Содержание

- [cryptocore.aes](#cryptocoreaes)
- [cryptocore.modes](#cryptocoremodes)
- [cryptocore.aead](#cryptocoreaead)
- [cryptocore.hash](#cryptocorehash)
- [cryptocore.mac](#cryptocoremac)
- [cryptocore.kdf](#cryptocorekdf)
- [cryptocore.csprng](#cryptocorecsprng)
- [Вспомогательные модули](#вспомогательные-модули)
- [Граф зависимостей модулей](#граф-зависимостей-модулей)
- [Версия и совместимость](#версия-и-совместимость)

## cryptocore.aes

Базовый примитив AES-128 поверх `pycryptodome` (`Crypto.Cipher.AES`, режим ECB для одного блока).

| Символ | Модуль | Назначение |
|---|---|---|
| `AES128_KEY_SIZE` | `src.models.common` | размер ключа AES-128 — 16 байт |
| `BLOCK_SIZE` | `src.models.common` | размер блока AES — 16 байт |
| `check_key(key)` | `src.models.common` | проверка длины и типа ключа |
| `ecb_encrypt(plaintext, key)` | `src.models.ecb` | шифрование ECB с PKCS#7 |
| `ecb_decrypt(ciphertext, key)` | `src.models.ecb` | расшифрование ECB с проверкой PKCS#7 |

## cryptocore.modes

Режимы блочного шифрования и аутентифицированного шифрования.

| Символ | Модуль | Назначение |
|---|---|---|
| `cbc_encrypt(plaintext, key, iv)`, `cbc_decrypt(ciphertext, key, iv)` | `src.models.cbc` | CBC с PKCS#7 |
| `cfb_encrypt(plaintext, key, iv)`, `cfb_decrypt(ciphertext, key, iv)` | `src.models.cfb` | CFB-128 |
| `ofb_encrypt(plaintext, key, iv)`, `ofb_decrypt(ciphertext, key, iv)` | `src.models.ofb` | OFB |
| `ctr_encrypt(plaintext, key, iv)`, `ctr_decrypt(ciphertext, key, iv)` | `src.models.ctr` | CTR (CTR-гамма) |
| `GCM(key, nonce=None)` | `src.models.gcm` | AES-GCM (NIST SP 800-38D): `encrypt(plaintext, aad=b"")`, `decrypt(data, aad=b"")` |
| `generate_iv()`, `prepend_iv(iv, data)`, `split_iv(data)` | `src.iv` | генерация и разбор 16-байтного IV |

## cryptocore.aead

Общие интерфейсы аутентифицированного шифрования.

| Символ | Модуль | Назначение |
|---|---|---|
| `AuthenticationError` | `src.aead` | ошибка проверки тега/аутентификации |
| `EncryptThenMAC(master_key, cipher_mode="ctr", nonce=None)` | `src.aead.encrypt_then_mac` | схема Encrypt-then-MAC: `encrypt(plaintext, aad=b"")`, `decrypt(data, aad=b"")` |
| `pack_gcm_container(nonce, ciphertext, tag)` | `src.aead.container` | упаковка `nonce || ciphertext || tag` |
| `unpack_gcm_container(data)` | `src.aead.container` | разбор GCM-контейнера |
| `read_gcm_file(path)`, `write_gcm_file(path, nonce, ciphertext, tag)` | `src.aead.container` | чтение и атомарная запись GCM-контейнера |

## cryptocore.hash

| Символ | Модуль | Назначение |
|---|---|---|
| `SHA256()` | `src.hash.sha256` | SHA-256 (FIPS 180-4): `update`, `digest`, `hexdigest` |
| `SHA3_256()` | `src.hash.sha3_256` | SHA3-256 (FIPS 202): `update`, `digest`, `hexdigest` |
| `create_hash(algorithm)` | `src.hash` | фабрика хеш-функции (`sha256`, `sha3-256`) |
| `format_digest_line(digest_hex, input_name)` | `src.hash` | форматирование строки `<HASH>  <FILE>` |

## cryptocore.mac

| Символ | Модуль | Назначение |
|---|---|---|
| `HMAC(key, hash_function="sha256")` | `src.mac.hmac` | HMAC-SHA256 (RFC 2104): `update`, `digest`, `hexdigest`, `compute` |
| `format_hmac_line(hmac_hex, input_name)` | `src.mac` | форматирование строки `<HMAC> <FILE>` |

## cryptocore.kdf

| Символ | Модуль | Назначение |
|---|---|---|
| `pbkdf2_hmac_sha256(password, salt, iterations, dklen)` | `src.kdf.pbkdf2` | PBKDF2-HMAC-SHA256 (RFC 2898) |
| `derive_key(master_key, context, length=32)` | `src.kdf.hkdf` | детерминированная иерархия ключей через HMAC-SHA256 |
| `read_password(...)`, `wipe_bytes(buffer)`, `write_key_file(path, key)` | `src.kdf.key_io` | безопасный ввод пароля, затирание памяти, запись сырого ключа |
| `generate_salt(size=16)`, `resolve_salt(salt)` | `src.kdf.key_io` | генерация случайного salt и подстановка явного salt |

## cryptocore.csprng

| Символ | Модуль | Назначение |
|---|---|---|
| `generate_random_bytes(num_bytes)` | `src.csprng` | криптографически стойкие случайные байты (`os.urandom`) |
| `CSPRNGError` | `src.csprng` | ошибка источника случайных чисел |

## Вспомогательные модули

| Символ | Модуль | Назначение |
|---|---|---|
| `read_file(path)`, `write_file(path, data)`, `write_file_atomic(path, data)`, `iter_file_chunks(path, chunk_size=8192)` | `src.file_io` | бинарный файловый ввод-вывод и атомарная запись |
| `FileIOError` | `src.file_io` | ошибка файловой системы |
| `parse_args(argv)`, `parse_dgst_args(argv)`, `parse_derive_args(argv)` | `src.cli_parser` | разбор и валидация аргументов CLI |
| `CryptoError` | `src.models.common` | базовое исключение криптографических ошибок |

## Граф зависимостей модулей

```
cli_parser
    └── hash
main
    ├── cli_parser
    ├── csprng
    ├── file_io
    ├── hash
    ├── iv
    ├── mac/hmac
    ├── kdf (pbkdf2, hkdf, key_io)
    ├── aead (encrypt_then_mac, container)
    └── models (ecb, cbc, cfb, ofb, ctr, gcm)
            ├── common
            └── gcm -> aead.AuthenticationError, csprng

pbkdf2 -> mac.hmac -> hash.sha256
hkdf -> mac.hmac
encrypt_then_mac -> hash.sha256, mac.hmac, csprng, models.*
container -> file_io
key_io -> file_io, csprng
iv -> csprng, models.common
```

Направленные стрелки показывают импорт зависимостей: модуль слева использует модуль справа.

## Версия и совместимость

- Версия проекта: **0.1.0** (`pyproject.toml`).
- Python: **3.10+**.
- Зависимость: `pycryptodome>=3.20` (используется примитив AES-ECB; режимы, padding, GCM/GHASH, хеши, HMAC и KDF реализованы в проекте самостоятельно).
- OpenSSL и `nistrng` не требуются для работы библиотеки и используются только в тестах совместимости/статистики.
- Подробные сигнатуры, параметры, исключения и примеры для каждой функции приведены в разделах ниже (будут дополнены при финализации документации API).
