# Changelog

Все значимые изменения проекта **CryptoCore**. Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/); проект следует учебному версионированию (текущая версия — `0.1.0`).

## [Спринт 8] — 2026-12-21 — финализация, документация и QA

### Added

- **Документация:**
  - `docs/API.md` — полное описание публичного API (все модули, классы, функции, методы, сигнатуры, параметры, возвраты, исключения, примеры, замечания по безопасности), граф зависимостей модулей, сведения о версии и совместимости;
  - `docs/USERGUIDE.md` — полное руководство пользователя: установка Windows/Linux/macOS, справочник CLI, примеры всех режимов шифрования/AEAD/хешей/HMAC/KDF, устранение неполадок, лучшие практики безопасности, шпаргалка, сравнение с OpenSSL/GPG;
  - `docs/DEVELOPMENT.md` — руководство разработчика (архитектура, тесты, соглашения, зависимости);
  - `docs/examples/` — запускаемые примеры: `aes_modes_example.py`, `gcm_aad_example.py`, `hash_hmac_example.py`, `kdf_example.py`.
- **Организация тестов:** каталоги `tests/unit` (16 файлов), `tests/integration` (10 файлов), `tests/vectors` (6 файлов) и единый запускатель `tests/run_tests.py` (запуск одной командой).
- **Новые тесты (спринт 8):**
  - `tests/vectors/test_aes_nist_vectors.py` — NIST SP 800-38A AES-128 (ECB, CBC, CFB-128, OFB, CTR);
  - `tests/unit/test_api_helpers.py` — вспомогательные API, все ветки ошибок `file_io`, валидация GCM/PBKDF2/CLI-парсеров;
  - `tests/unit/test_main.py` — выполнение `main`/`run`/`run_dgst`/`run_derive` в одном процессе;
  - `tests/unit/test_negative_cases.py` — негативные сценарии (ключи, IV/nonce, KDF, GCM/ETM, файловая система);
  - `tests/integration/test_cli_e2e.py` — сквозные CLI-сценарии.
- **Бенчмарки:** `scripts/benchmark_aes.py` (пропускная способность AES-128 для ECB/CBC/CFB/OFB/CTR/GCM); ранее добавленные `benchmark_hash.py`, `benchmark_kdf.py`, `large_file_test.py`, `large_file_hmac_test.py`, `large_aad_test.py`.
- **QA-инфраструктура:**
  - `scripts/security_audit.py` — автоматический статический аудит исходников (CSPRNG, constant-time, отсутствие `random`/`eval`/`exec`/`pickle`/`subprocess`, отсутствие захардкоженных hex-секретов, docstring-и);
  - `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`;
  - `requirements-dev.txt` (`coverage==7.18.0`), `requirements-nist.txt` (`nistrng==1.2.3`, `numpy==2.5.5`, `scipy==1.18.1`).

### Changed

- Все исходные файлы `main.py`, `src/**/*.py`, `scripts/*.py` получили согласованные module/class/function docstring-и; тестовые модули — module docstring-и (STR-4).
- Импорты тестов переведены на `sprint_8`; пути `ROOT` обновлены под структуру `tests/<group>/`.
- `README.md` и `TESTING.md` обновлены под структуру `docs/` и `tests/{unit,integration,vectors}`, команду `run_tests.py`, 332 теста и покрытие 100%.
- `requirements.txt` и `pyproject.toml`: runtime-зависимость зафиксирована `pycryptodome==4.7.0`, build-backend `setuptools==80.9.0`.

### Security

- Проведён аудит QA-1/QA-2: захардкоженных ключей/паролей нет; `random` не используется (только `os.urandom` через `src.csprng`); сравнение тегов GCM/ETM и HMAC при `--verify` выполняется через `hmac.compare_digest`; теги проверяются до расшифрования; выходные файлы пишутся атомарно (`write_file_atomic`); пароль хранится в `bytearray` и затирается после PBKDF2; переполнения/утечки C-памяти отсутствуют (Python); входные данные валидируются.
- Зависимости зафиксированы на конкретных версиях и задокументированы (QA-3).
- Добавлена политика раскрытия уязвимостей `SECURITY.md`.

### Notes

- 332 теста, `OK (skipped=2)` (`sha3sum` не установлен; `openssl enc` в OpenSSL 3.5 не поддерживает AEAD/GCM).
- Покрытие `src/`: 100% строк и ветвей (`1206 statements, 368 branches`).
- Векторы RFC 6070 в исходном задании относятся к PBKDF2-HMAC-SHA1; реализация и тесты используют PBKDF2-HMAC-SHA256 (см. `TESTING.md`).

## [Спринт 7] — 2026-12-21 — KDF: PBKDF2 и иерархия ключей

### Added

- `src/kdf/pbkdf2.py` — PBKDF2-HMAC-SHA256 (RFC 2898) с нуля на основе HMAC-SHA256/SHA-256 проекта; поддержка произвольных паролей/salt, точной длины ключа, до 1 000 000+ итераций.
- `src/kdf/hkdf.py` — `derive_key(master_key, context, length=32)` для детерминированной иерархии ключей через HMAC-SHA256.
- `src/kdf/key_io.py` — чтение пароля из аргумента/файла/переменной окружения в `bytearray`, генерация случайного salt 16 байт, затирание пароля (`wipe_bytes`), атомарная запись сырого ключа.
- CLI-подкоманда `derive` (`--password`, `--password-file`, `--password-env`, `--salt`, `--iterations`, `--length`, `--algorithm`, `--output`); вывод `KEY_HEX  SALT_HEX`; `--output` — сырые байты ключа без salt.
- Тесты KDF: `tests/vectors/test_pbkdf2_vectors.py`, `tests/unit/test_derive_key.py`, `tests/unit/test_kdf_salt.py`, `tests/integration/test_kdf_compat.py`, `tests/integration/test_derive_cli.py`, `tests/integration/test_derive_io.py`; `scripts/benchmark_kdf.py`.
- Документация KDF в `README.md`, раздел в `TESTING.md`.

### Security

- Пароль читается в изменяемый `bytearray` и затирается после PBKDF2 (в том числе при исключении).
- Рекомендации по salt/iterations/PBKDF2-HMAC-SHA256 и паролям; примечание про OpenSSL `digest:SHA256` (по умолчанию SHA-1).

## [Спринт 6] — 2026-12-20 — AEAD: GCM и Encrypt-then-MAC

### Added

- `src/models/gcm.py` — AES-GCM (NIST SP 800-38D): GHASH в GF(2^128) с предвычисленными таблицами, GCTR, nonce 12 байт (и произвольный через GHASH), AAD произвольной длины (включая потоковые чанки), тег 16 байт.
- `src/aead/` — `AuthenticationError`, `EncryptThenMAC` (CTR/CBC/CFB/OFB + HMAC-SHA256 с раздельными ключами, формула `C = E(K_e, P)`, `T = HMAC(K_m, C || AAD)`, тег 32 байта), `container.py` (формат `nonce || ciphertext || tag`, атомарная запись).
- CLI: `--mode gcm`, `--aad HEX`, `--iv`/`--nonce` (24 hex для GCM), генерация случайного nonce, подавление вывода и отсутствие выходного файла при ошибке аутентификации.
- Тесты GCM/ETM: векторы NIST SP 800-38D, `pycryptodome`, подмена AAD/ct/тега/nonce, проверка тега до расшифрования, уникальность 1000 nonce, большой AAD потоково (`scripts/large_aad_test.py`), CLI/IO/ETM-тесты.
- Документация GCM/AAD/AEAD в `README.md`, раздел в `TESTING.md`.

### Security

- Тег проверяется через `hmac.compare_digest` до расшифрования; при отказе открытый текст не возвращается, выходной файл не создаётся/не перезаписывается, временные файлы удаляются.
- Предупреждения о катастрофическом отказе AEAD и недопустимости повторного использования nonce.

## [Спринт 5] — 2026-12-20 — HMAC-SHA256

### Added

- `src/mac/hmac.py` — HMAC-SHA256 (RFC 2104) с нуля на основе SHA-256 проекта (ipad/opad, произвольная длина ключа, потоковый `update`, неразрушающий `digest`).
- `dgst --hmac --key HEX`, `--verify FILE` (гибкий разбор файла, сравнение `hmac.compare_digest`, `[OK]`/`[ERROR]`, коды 0/1), `--output`, stdin, формат `HMAC_VALUE INPUT`.
- Тесты HMAC: RFC 4231 (1–4, 6–7), ключи 0…131 байт, пустое сообщение, конструкция ipad/opad, CLI; `scripts/large_file_hmac_test.py` (файл > 1 ГБ под PyPy).
- Документация HMAC в `README.md`, раздел в `TESTING.md`.

### Notes

- AES-CMAC (бонус Could) не реализован.

## [Спринт 4] — 2026-12-19 — хеширование и `dgst`

### Added

- `src/hash/sha256.py` (FIPS 180-4) и `src/hash/sha3_256.py` (FIPS 202, Keccak) с нуля, потоковые `update`/`digest`/`hexdigest`.
- Подкоманда `dgst`: `--algorithm sha256|sha3-256`, `--input FILE|-`, `--output FILE`, вывод `HASH  INPUT`.
- Тесты векторов NIST, пустого входа, 1 млн `a`, границ rate/padding, лавинного эффекта, CLI, совместимости с `sha256sum`, `sha3sum`, OpenSSL, `hashlib`.
- Скрипты `scripts/large_file_test.py` (файл 1,1 ГБ), `scripts/benchmark_hash.py`, `scripts/run_nist_sts.py` (NIST SP 800-22).
- Документация `dgst`/хешей в `README.md`, `TESTING.md`.

## [Спринт 3] — 2026-12-16 — CSPRNG

### Added

- `src/csprng.py` — `generate_random_bytes` на `os.urandom`, исключение `CSPRNGError`; модуль `random` не используется.
- Генерация случайного ключа при шифровании без `--key` с выводом `[INFO] Generated random key: ...`; предупреждение о слабом ключе.
- Тесты CSPRNG: длины, уникальность 1000 ключей, вес Хэмминга, ошибки; `scripts/run_nist_sts.py` — NIST SP 800-22 (15/15 PASS).

## [Спринт 2] — 2026-12-14 — режимы CBC, CFB, OFB, CTR и IV

### Added

- `src/models/cbc.py` (PKCS#7), `cfb.py` (CFB-128), `ofb.py`, `ctr.py`; `src/iv.py` (генерация/разбор 16-байтного IV).
- CLI: `--mode cbc|cfb|ofb|ctr`, `--iv`; формат `IV || ciphertext`; предупреждение и игнорирование `--iv` при шифровании.
- Тесты round-trip, padding, неполного блока, совместимости с OpenSSL в обе стороны.

## [Спринт 1] — 2026-12-13 — базовый AES-128/ECB, CLI и упаковка

### Added

- `src/models/ecb.py`, `src/models/common.py` (PKCS#7, `check_key`, `check_iv`, `xor_bytes`, `CryptoError`), `src/file_io.py`, `src/cli_parser.py`, `main.py`.
- CLI шифрования/расшифрования AES-128 ECB, `--algorithm`, `--mode`, `--encrypt`/`--decrypt`, `--key`, `--input`, `--output`; упаковка `pyproject.toml` (команда `cryptocore`), `requirements.txt`.
- Базовые тесты ECB/PKCS#7 (включая FIPS-197), файлового ввода-вывода, CLI.
