# Тестирование CryptoCore

## Обычные тесты

```powershell
python sprint_8/tests/run_tests.py -v
```

Тесты организованы в каталоги `sprint_8/tests/unit`, `sprint_8/tests/integration` и `sprint_8/tests/vectors`; запускатель `run_tests.py` собирает их все одной командой.

На момент спринта 8: **332 теста, все проходят** (2 пропущены: `sha3sum` не установлен; `openssl enc` в OpenSSL 3.5 не поддерживает AEAD/GCM). Покрытие `src/`: **100%** строк и ветвей (`coverage.py`).

| Файл | Что проверяет |
|---|---|
| `tests/test_csprng.py` | длины, случайность, IV через CSPRNG, **уникальность 1000 ключей** (TEST-2), **вес Хэмминга ~50%** (TEST-4), обработка ошибок (`ValueError`, `CSPRNGError`) |
| `tests/test_integration.py` | полный цикл для всех режимов, генерация ключа без `--key` и расшифрование им (TEST-1), weak-key warning, ошибки, короткий IV-файл |
| `tests/test_openssl_compat.py` | совместимость с OpenSSL в обе стороны (TEST-5, из спринта 2) |
| `tests/test_modes.py` | CBC/CFB/OFB/CTR: round-trip, padding, неполный блок |
| `tests/test_ecb.py`, `test_iv.py`, `test_cli_parser.py`, `test_file_io.py` | ECB/PKCS#7, IV, CLI, файловый ввод-вывод |
| `tests/test_sha256.py` | векторы NIST, пустой вход, 1 млн `a`, padding, потоковые `update`/`digest`, ошибки типов |
| `tests/test_sha3_256.py` | векторы NIST, пустой вход, 1 млн `a`, границы rate (134–137, 271–273), потоковые `update`/`digest` |
| `tests/test_dgst_cli.py` | формат `HASH  PATH`, `--output`, stdin `-`, ошибки файлов, запрет аргументов шифрования, неизвестный алгоритм, совместимость с `sha256sum`, `sha3sum`, OpenSSL |
| `tests/test_hash_avalanche.py` | лавинный эффект: изменение входа меняет 100–156 бит из 256 для обоих алгоритмов |
| `tests/test_hmac_vectors.py` | HMAC: векторы RFC 4231 (1–4, 6–7), ключи 0…131 байт против `hmac`, пустое сообщение, конструкция ipad/opad, потоковый `update`, ошибки |
| `tests/test_hmac_cli.py` | CLI HMAC: формат `HMAC_VALUE INPUT`, `--output`, `--verify` (успех, гибкий формат, подмена файла, неверный ключ), ключи 16/64/100 байт, пустой файл, stdin, ошибки аргументов |
| `tests/test_gcm_vectors.py`, `test_gcm_security.py`, `test_gcm_large_aad.py`, `test_gcm_compat.py` | GCM (спринт 6, TEST-1…TEST-8): NIST SP 800-38D, round-trip, подмена AAD/ct/тега/nonce, проверка тега до расшифрования, уникальность 1000 nonce, потоковый большой AAD, `pycryptodome`, OpenSSL-тест (пропускается при отсутствии AEAD в `openssl enc`) |
| `tests/test_gcm_cli.py`, `test_gcm_file_io.py`, `test_etm.py` | GCM CLI/IO (`--mode gcm`, `--aad`, `--iv`/`--nonce`, контейнер `nonce||ct||tag`, атомарная запись, отказ без файла) и Encrypt-then-MAC (TEST-9) |
| `tests/test_pbkdf2_vectors.py` | PBKDF2-HMAC-SHA256: известные ответы (включая RFC 7914), детерминизм, длины 1–100 и multi-block, произвольные пароли/salt, пустые значения, ошибки (TEST-1, TEST-2, TEST-3) |
| `tests/test_derive_key.py` | Иерархия ключей `derive_key`: детерминизм, формула HMAC, разделение контекстов, разные master key, длины 0…256, ошибки (TEST-5, TEST-6) |
| `tests/test_kdf_salt.py` | Случайный salt: 16 байт, 1000 уникальных генераций и 1000 запусков `run_derive`, размеры и ошибки (TEST-7) |
| `tests/test_kdf_compat.py` | Совместимость PBKDF2 с `openssl kdf ... PBKDF2` (SHA-256, `hexpass`/`hexsalt`, разные длины/итерации) и CLI `derive` против OpenSSL (TEST-4) |
| `tests/test_derive_cli.py`, `test_derive_io.py` | CLI `derive`: аргументы, формат `KEY_HEX  SALT_HEX`, `--output` (сырые байты), пароль из аргумента/файла/env, затирание пароля, ошибки (коды 1/2) |
| `tests/vectors/test_aes_nist_vectors.py` | NIST SP 800-38A AES-128: ECB, CBC, CFB-128, OFB, CTR (4 блока, частичный последний блок), сверка размещения padding-блока CBC |
| `tests/unit/test_api_helpers.py` | вспомогательные API: `create_hash`, `format_digest_line`, `format_hmac_line`, `SHA256.process_block`, `file_io` (все ветки ошибок, `iter_file_chunks`, атомарная запись), `check_key`/`check_iv`/PKCS#7/`xor_bytes`, граничные ветки PBKDF2, валидация GCM, `parse_dgst_args`/`parse_derive_args` |
| `tests/unit/test_main.py` | выполнение `main`/`run`/`run_dgst`/`run_derive` в одном процессе: все режимы, явные IV/nonce, генерация ключа, предупреждения, коды ошибок, dgst stdin/file/HMAC verify, derive, ошибки CSPRNG |
| `tests/unit/test_negative_cases.py` | негативные сценарии: неверные длины ключей/IV/nonce, неверные типы, ошибки KDF, подмена GCM/ETM, неверный AAD, ошибки прав доступа и файловой системы |
| `tests/integration/test_cli_e2e.py` | сквозной CLI: все 6 режимов, SHA-256/SHA3-256, HMAC генерация/проверка, `derive`, неверный AAD/подмена, коды ошибок |

> Файлы в таблице выше находятся в `tests/unit`, `tests/integration` или `tests/vectors` согласно организации тестов спринта 8.

## NIST SP 800-22 (TEST-3)

### Инструмент и данные

- **Реализация:** Python-пакет [`nistrng`](https://pypi.org/project/nistrng/) 1.2.3 — набор из 15 тестов NIST SP 800-22 Rev. 1a (`SP800_22R1A_BATTERY`).
- **Установка:** `pip install -r requirements-nist.txt` (пакет тестовый: `nistrng==1.2.3`, `numpy==2.5.5`, `scipy==1.18.1` для Python 3.12+; в runtime `requirements.txt` не входит).
- **Данные:** 1 МиБ = `1 048 576` байт = `8 388 608` бит, сгенерированы `src.csprng.generate_random_bytes` (через `os.urandom`) порциями по 64 КБ.
- **Файл данных:** `nist_test_data.bin` (в `.gitignore` через `*.bin`).

### Запуск

```powershell
python -m sprint_8.scripts.run_nist_sts --size-mb 1 --data-file nist_test_data.bin
```

Скрипт генерирует случайный файл, переводит его в биты и прогоняет все 15 тестов, выводя для каждого статус, p-value и время.

### Особенности Python-реализации

В `nistrng` 1.2.3 есть ошибки и медленные места, поэтому в `scripts/run_nist_sts.py` для части тестов используются эквивалентные исправленные/векторизованные реализации (сверены с оригиналом и с NIST SP 800-22):

- **Serial**, **Approximate Entropy** — векторизованы; на 100 КБ данных p-value совпал с оригиналом (`score diff = 0.0`), время сократилось с ~19 с / ~13 с до ~0.05 с;
- **Linear Complexity** — быстрый Berlekamp–Massey на битовых операциях (сверен с полным перебором на коротких последовательностях) и корректные границы корзин для T;
- **Overlapping Template Matching** — исправлен расчёт последней вероятности (в `nistrng` она получалась отрицательной);
- **Random Excursion** — исправлены сборка циклов и подсчёт посещений;
- **Random Excursion Variant** — p-value считается через `erfc` (в `nistrng` с порогом `0.01` сравнивалось нормированное отклонение);
- каждому тесту передаётся **копия** массива битов (некоторые тесты `nistrng` мутируют вход);
- биты приводятся к `int64`, иначе `cumulative_sums` в `nistrng` переполняет `int8`.

Флаг `--no-fast` запускает оригинальные реализации `nistrng` (медленно и с перечисленными багами).

### Результаты (16.12.2026, 1 МиБ, 8 388 608 бит)

| Тест | p-value | Результат |
|---|---|---|
| monobit | 0.315361 | PASS |
| frequency_within_block | 0.863564 | PASS |
| runs | 0.141428 | PASS |
| longest_run_ones_in_a_block | 0.061041 | PASS |
| binary_matrix_rank | 0.266717 | PASS |
| dft | 0.313368 | PASS |
| non_overlapping_template_matching | 1.000000 | PASS |
| overlapping_template_matching | 0.955890 | PASS |
| maurers_universal | 0.999461 | PASS |
| linear_complexity | 0.474033 | PASS |
| serial | 0.277334 | PASS |
| approximate_entropy | 0.312442 | PASS |
| cumulative sums | 0.488729 | PASS |
| random_excursion | 0.535739 | PASS |
| random_excursion_variant | 0.371857 | PASS |

**Итог: 15/15 тестов пройдено** (критерий `p-value >= 0.01` выполнен для всех тестов).

## Хеширование и `dgst` (спринт 4)

### Известные ответы и пустой вход (TEST-1, TEST-2)

- **SHA-256:** пустая строка (`e3b0c442…b855`), `"abc"` (`ba7816bf…15ad`), 56-байтная строка (`248d6a61…06c1`), 112-байтная строка (`cf5b16a7…e9d1`), 1 000 000 символов `a` (`cdc76e5c…12cd0`).
- **SHA3-256:** пустая строка (`a7ffc6f8…434a`), `"abc"` (`3a985da7…1532`), 56-байтная строка (`41c0dba2…3376`), 112-байтная строка (`916f6061…1d18`), 1 000 000 символов `a` (`5c8875ae…91c1`).

### Совместимость (TEST-3)

- SHA-256: совпадает с системной `sha256sum` (найдена в `C:\Program Files\Git\usr\bin\sha256sum.exe`) и с `hashlib.sha256`.
- SHA3-256: совпадает с `openssl dgst -sha3-256` и с `hashlib.sha3_256`.
- `sha3sum` в системе не установлен — соответствующий тест помечается `skipped`, а совместимость SHA3-256 проверена через OpenSSL и `hashlib`.
- `hashlib`-сверка выполняется для обоих алгоритмов на случайных данных и файлах больше одного блока (20 000 байт).

### Лавинный эффект (TEST-5)

Для `"Hello, world!"` и трёх изменённых вариантов (изменён один символ / один бит / старший бит последнего байта) число отличающихся бит хеша:

- SHA-256: 109, 122, 152 из 256;
- SHA3-256: 119, 128, 136 из 256.

Тест проверяет диапазон `100 < diff < 156` для обоих алгоритмов.

### Большой файл > 1 ГБ (TEST-4)

Скрипт:

```powershell
python -m sprint_8.scripts.large_file_test --size-bytes 1100000000
```

- **SHA-256**, файл 1 100 000 000 байт (> 1 ГиБ), запуск под PyPy 3.11:
  - наш хеш: `347001ad83ff93def2eae232b00035e1b92ab4ec0cb7e0ab8369de61b9f9a2f0`;
  - `hashlib`: `347001ad83ff93def2eae232b00035e1b92ab4ec0cb7e0ab8369de61b9f9a2f0`;
  - **match=True**, время 50.25 с (21.89 МБ/с), генерация файла 0.94 с.
- **SHA3-256**, тот же файл 1 100 000 000 байт, запуск под PyPy 3.11:
  - наш хеш: `ac5ba70cc8d1d655aa69dcac4c374bf368be8f2b65c459831fefce4bee9e970b`;
  - `hashlib`: `ac5ba70cc8d1d655aa69dcac4c374bf368be8f2b65c459831fefce4bee9e970b`;
  - **match=True**, время 2266.24 с (0.485 МБ/с), генерация файла 1.82 с; общее время 2272.28 с.

> Причина использования PyPy: на CPython 3.14 чистая Python-реализация даёт ~0.2–0.5 МБ/с, и файл 1,1 ГБ хешировался бы десятки минут. Под PyPy JIT SHA-256 ускоряется до ~22 МБ/с, SHA3-256 — до ~0.49 МБ/с.

### Производительность (TEST-6, CPython 3.14, чтение файла кусками по 8192 байта)

```powershell
python -m sprint_8.scripts.benchmark_hash
```

| Алгоритм | Размер | Наша, с | `hashlib`, с | Наша, МБ/с | Замедление |
|---|---:|---:|---:|---:|---:|
| sha256 | 1 КБ | 0.004 | 0.0004 | 0.243 | 10.5× |
| sha256 | 64 КБ | 0.194 | 0.0003 | 0.338 | 574.6× |
| sha256 | 1 МБ | 3.866 | 0.0018 | 0.271 | 2173.8× |
| sha256 | 8 МБ | 34.408 | 0.0140 | 0.244 | 2454.0× |
| sha3-256 | 1 КБ | 0.008 | 0.0003 | 0.121 | 28.7× |
| sha3-256 | 64 КБ | 0.288 | 0.0010 | 0.228 | 284.6× |
| sha3-256 | 1 МБ | 5.591 | 0.0047 | 0.188 | 1199.1× |
| sha3-256 | 8 МБ | 54.147 | 0.0379 | 0.155 | 1429.8× |

`hashlib` использует C-реализацию OpenSSL, поэтому ожидаемо быстрее чистой Python-реализации; значения зависят от загрузки CPU.

## HMAC и `dgst --hmac` (спринт 5)

### Известные ответы (TEST-1) и ключи (TEST-5)

- RFC 4231 (HMAC-SHA256), случаи 1–4, 6–7 — пройдены (как через `HMAC.compute`, так и через потоковый `update`).
- Ключи длин 0, 1, 16, 63, 64, 65, 100, 131 байт — совпадение с `hmac.new(..., hashlib.sha256)`.
- Пустое сообщение (TEST-6) — совпадает со `stdlib hmac`.
- Конструкция `ipad=0x36` / `opad=0x5c`, потоковый `update`, неразрушающий `digest`, ошибки типов — проверены.

### Проверка, подмена, ключи (TEST-2, TEST-3, TEST-4)

- `--verify` успешно проверяет HMAC, сгенерированный самим инструментом (`[OK] HMAC verification successful`, код 0), в том числе при лишних пробелах/верхнем регистре/другом имени файла в файле проверки.
- Изменение одного байта входного файла → `[ERROR] HMAC verification failed`, код 1.
- Проверка с другим ключом → `[ERROR] HMAC verification failed`, код 1.
- Ключи 16/64/100 байт через CLI: генерация и проверка проходят.
- Пустой файл: HMAC генерируется и проверяется корректно.

### Большой файл (TEST-7)

Скрипт:

```powershell
python -m sprint_8.scripts.large_file_hmac_test --size-bytes 1100000000
```

Результат для файла 1 100 000 000 байт (> 1 ГиБ) под PyPy 3.11 (ключ 32 байта, чтение кусками):

- наш HMAC-SHA256: `68a57f336303b396709288b8c31a7f689b4af127e670b61c7d6afcca8ff588cc`;
- `hmac`/`hashlib`: `68a57f336303b396709288b8c31a7f689b4af127e670b61c7d6afcca8ff588cc`;
- **match=True**, время 37.99 с (28.954 МБ/с), генерация файла 2.52 с.

Память остаётся постоянной: вход читается кусками по 64 КБ, `HMAC.update()` обновляет состояние SHA-256 инкрементально.

### AES-CMAC (TEST-8, бонус Could)

Не реализован — тесты CMAC не добавлены.

> Итог по тестам спринта 5: **131 тест, OK (skipped=1)** — пропущен только `sha3sum` из спринта 4.

## GCM и AEAD (спринт 6)

### Известные ответы (TEST-1, TEST-6)

- Векторы NIST SP 800-38D (случаи 1–5): пустой текст, один блок, 64 байта, 60 байт + AAD 20 байт, 64-битный nonce + AAD — шифртекст и тег совпали, расшифрование возвращает исходный текст.
- Сверка с `pycryptodome AES.MODE_GCM`: nonce 12/8/16/60 байт, открытый текст 0/1/15/16/17/100 байт, AAD 0/1/16/23 байт — полное побайтовое совпадение `nonce + ciphertext + tag`.
- Пустой AAD (по умолчанию и явный `b""`) даёт одинаковый результат; пустой открытый текст с AAD и без него обрабатывается корректно.

### Полный цикл и подмена данных (TEST-2, TEST-3, TEST-4, TEST-9)

- Round-trip GCM: nonce 12/8/16/60 байт, текст 0…255 байт, AAD 0…33 байта — без ошибок.
- Неверный AAD (пустой, изменённый последний/первый байт, другая длина) → `AuthenticationError`; через CLI — код 1, `Authentication failed`, выходной файл не создаётся.
- Побитовая подмена: все 256 бит шифртекста и тега для 16-байтного текста, все 128 бит тега для пустого текста, все 96 бит nonce — каждый вариант отвергнут.
- Усечение, добавление байта, удаление байта, неверный ключ — `AuthenticationError`.
- Тег проверяется до расшифрования: при подмене тега шаг `_gctr`/`_decrypt_fn` не вызывается.
- Encrypt-then-MAC: round-trip CTR/CBC/CFB/OFB; ключи `K_e = SHA256(master || "enc")[:16]`, `K_m = SHA256(master || "mac")`; тег `T = HMAC(K_m, C || AAD)`; подмена AAD/шифртекста/тега (все 256 бит тега), неверный ключ, короткие и лишние данные → `AuthenticationError`.

### Уникальность nonce (TEST-5)

- 1000 экземпляров `GCM(key).nonce` — 1000 уникальных 12-байтных значений.
- 1000 вызовов `encrypt()` одного экземпляра `GCM(key)` — 1000 уникальных nonce и шифртекстов.
- `EncryptThenMAC`: 1000 случайных 16-байтных nonce уникальны.

### Большой AAD (TEST-7)

AAD можно передавать как `bytes` или как итерируемый набор чанков (`Iterable[bytes]`); GHASH обрабатывает чанки потоково, включая блоки, пересекающие границы чанков.

Скрипт:

```powershell
python -m sprint_8.scripts.large_aad_test --size-mb 512 --chunk-kb 1024
python -m sprint_8.scripts.large_aad_test --size-mb 64 --chunk-kb 64 --verify-decrypt
```

Результаты (CPython 3.14):

- 64 МиБ AAD чанками по 64 КиБ, с проверкой расшифрования: `match=True`, roundtrip=True; шифрование 10.02 с, расшифрование 8.97 с.
- 512 МиБ AAD чанками по 1 МиБ (512 чанков): наш тег/шифртекст `3ed4465d60cbf345c4ab28bba21d6b95644ad8f3604bd2acd8ee8799f96af7717db92b2dc82c1cb6` совпал с `pycryptodome`, **match=True**, 73.53 с (6.96 МиБ/с).
- В тесте `test_gcm_large_aad.py`: при обработке 2 МиБ AAD чанками `tracemalloc` фиксирует пик < 1 МиБ (AAD не накапливается в памяти); 16 МиБ AAD совпадают с `pycryptodome`.

### OpenSSL-совместимость (TEST-8, Should)

`openssl enc -aes-128-gcm` в OpenSSL 3.5.5 завершается ошибкой `enc: AEAD ciphers not supported` (AEAD-режимы не поддерживаются подкомандой `enc`, опция `-aad` отсутствует). Тест `test_openssl_gcm_encryption_compatibility` автоматически пропускается с этой причиной; совместимость проверена через независимую реализацию `pycryptodome AES.MODE_GCM`.

## KDF (спринт 7)

### Известные ответы PBKDF2-HMAC-SHA256 (TEST-1)

- Входы RFC 6070, но с PRF HMAC-SHA256:
  - `password`/`salt`, 1 итерация, 20 байт → `120fb6cffcf8b32c43e7225256c4f837a86548c9`;
  - `password`/`salt`, 2 итерации, 20 байт → `ae4d0c95af6b46d32d0adff928f06dd02a303f8e`;
  - `password`/`salt`, 4096 итераций, 20 байт → `c5e478d59288c841aa530db6845c4c8d962893a0`;
  - `password`/`salt`, 4096 итераций, 32 байта → `c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a`;
  - `passwordPASSWORDpassword` / `saltSALTsaltSALTsaltSALTsaltSALTsalt`, 4096 итераций, 25 байт → `348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c`;
  - `pass\x00word` / `sa\x00lt`, 4096 итераций, 16 байт → `89b69d0516f829893c696226650a8687`;
  - `passwd`/`salt`, 1 итерация, 64 байта (вектор RFC 7914 для PBKDF2-HMAC-SHA256) → `55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783`.
- Все значения совпадают с `hashlib.pbkdf2_hmac('sha256', ...)`.
- Важно: примеры «RFC 6070» в `m7.md` (`password`/`salt`, 1 итерация, 20 байт → `0c60c80f...`) — это векторы PBKDF2-**HMAC-SHA1**; для PBKDF2-HMAC-SHA256 правильный ответ `120fb6cf...` (он и проверяется).

### Детерминизм и длины (TEST-2, TEST-3)

- Повторные вызовы с одинаковыми параметрами дают одинаковый ключ; изменение password, salt или iterations меняет результат.
- Длины ключа 1–100 байт (каждая длина) совпадают с `hashlib`; дополнительные multi-block длины 31, 32, 33, 63, 64, 65, 96, 97, 128, 255, 256.
- Пароли и salt произвольной длины (0, 1, 15, 16, 63, 64, 65, 100, 256), бинарные (включая `\x00`), UTF-8, `str`/hex-строка salt/`bytearray`/`memoryview`, пустые пароль и salt.

### Совместимость с OpenSSL (TEST-4)

- `openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:test -kdfopt salt:1234567890abcdef -kdfopt iter:1000 PBKDF2` → `9c:b0:9c:...:44:10`, совпадает с `pbkdf2_hmac_sha256(b"test", b"1234567890abcdef", 1000, 32)`.
- Важно: без `-kdfopt digest:SHA256` OpenSSL 3.5.5 для PBKDF2 использует по умолчанию SHA-1 (`41:7f:1c:...:34:e7`), поэтому для проверки PBKDF2-HMAC-SHA256 нужно явно указывать `digest:SHA256`.
- Проверены `hexpass`/`hexsalt` (включая бинарные байты `00 ff ...`), длины 1/16/20/64/100, итерации 1…100, а также CLI `derive` против OpenSSL (с ascii-salt и с hexsalt).

### Иерархия ключей (TEST-5, TEST-6)

- `derive_key(master, context, length)` детерминирован, совпадает с ручной формулой `HMAC(master, context_utf8 || counter_be32)` (счётчик с 1), поддерживает длины 0…256 (включая несколько блоков).
- Контексты `encryption`, `authentication`, `signing`, `mac`, `kdf`, варианты регистра/пробелов/юникода/пустой дают попарно разные ключи из одного master key.
- Разные master key дают разные ключи; иерархия `master → submaster → sub-encryption/sub-authentication` даёт уникальные ключи и совпадает с повторным вызовом `derive_key`.

### Случайный salt (TEST-7)

- `generate_salt()` / `resolve_salt(None)` — 16 байт через CSPRNG (`os.urandom`); 1000 генераций — 1000 уникальных 16-байтных значений; в 1000 солях встречается более 200 различных значений байт.
- 1000 запусков `run_derive` с `salt=None` (с подменённым PBKDF2 для скорости) — 1000 уникальных 32-hex salt.
- `resolve_salt` с явным salt возвращает его байты; `generate_salt(size)` поддерживает размеры 1…64 байт, отклоняет 0/отрицательные/нецелые значения.

### Производительность (TEST-8, Should)

Скрипт:

```powershell
python -m sprint_8.scripts.benchmark_kdf --iterations 10000 100000 1000000
```

Замеры на текущей машине (возможна фоновая нагрузка CPU):

| Реализация | 10 000 итераций | 100 000 итераций | 1 000 000 итераций | match с `hashlib` |
|---|---:|---:|---:|---|
| CPython 3.14 | 7.345 с (≈1 362 итер/с) | 59.213 с (≈1 689 итер/с) | не замерялось (≈10 мин при данной нагрузке) | True |
| PyPy 3.11 | 0.193 с | 0.827 с | 7.211 с (≈138 686 итер/с) | True |

- PyPy JIT ускоряет чистую Python-реализацию PBKDF2 в десятки раз; для 1M итераций рекомендуется PyPy (как и для больших хешей в спринтах 4–5).
- Реализация оптимизирована: ipad/opad-состояния HMAC и SHA-256 предвычисляются один раз на пароль, каждая итерация для 32-байтного `U` требует двух SHA-256 компрессий (внутренний и внешний хеш) вместо трёх и создания новых объектов HMAC.
- `hashlib.pbkdf2_hmac` использует C-реализацию OpenSSL и ожидаемо быстрее чистой Python-реализации; значения времени зависят от загрузки CPU.

> Итог по тестам спринта 7: **281 тест, OK (skipped=2)** — пропущены `sha3sum` (нет утилиты) и OpenSSL GCM (`openssl enc` не поддерживает AEAD).

## Спринт 8: полный набор тестов (TEST-1…TEST-8)

### Покрытие модульными тестами (TEST-1)

```powershell
pip install -r requirements-dev.txt
python -m coverage run --branch --source=sprint_8/src sprint_8/tests/run_tests.py -q
python -m coverage report -m
```

Результат последнего запуска: **100%** по строкам и ветвям для всех 23 модулей `src/` (1206 statements, 0 miss, 368 branches, 0 partial). Публичные функции/классы покрыты модульными тестами в `tests/unit` (добавлены `test_api_helpers.py`, `test_main.py`, `test_negative_cases.py`), KAT — в `tests/vectors`, CLI/совместимость — в `tests/integration`.

### Известные ответы (TEST-2)

- **AES (NIST SP 800-38A):** `tests/vectors/test_aes_nist_vectors.py` — AES-128 ECB, CBC, CFB-128, OFB, CTR на ключе `2b7e151628aed2a6abf7158809cf4f3c`, 4 блока открытого текста; проверены шифрование и расшифрование, CBC с обязательным PKCS#7 (сравнение первых 64 байт с NIST и проверка padding-блока), потоковые режимы на неполном последнем блоке. Дополнительно — FIPS-197 в `tests/unit/test_ecb.py`.
- **GCM (NIST SP 800-38D):** `tests/vectors/test_gcm_vectors.py` — случаи 1–5 (включая 64-битный nonce и AAD).
- **SHA-256 / SHA3-256:** `tests/vectors/test_sha256.py`, `test_sha3_256.py` — векторы FIPS 180-4 / FIPS 202, пустой вход, 1 млн `a`.
- **HMAC:** `tests/vectors/test_hmac_vectors.py` — RFC 4231 (случаи 1–4, 6–7).
- **PBKDF2:** `tests/vectors/test_pbkdf2_vectors.py` — известные ответы PBKDF2-HMAC-SHA256 (входы RFC 6070 для SHA-256, вектор RFC 7914, `pass\0word`); примечание про SHA-1-векторы RFC 6070 сохранено в разделе KDF.

### Интеграционные и негативные тесты (TEST-3, TEST-4)

- `tests/integration/test_cli_e2e.py` — сквозной CLI: все 6 режимов шифрования (ECB/CBC/CFB/OFB/CTR/GCM), хеши SHA-256/SHA3-256, генерация и проверка HMAC, `derive`, неверный AAD/подмена, коды ошибок.
- `tests/unit/test_negative_cases.py`, `tests/unit/test_api_helpers.py`, `tests/unit/test_file_io.py`, `tests/unit/test_gcm_security.py`, `tests/unit/test_etm.py` — неверные длины ключей/IV/nonce, ошибки типов, сбои аутентификации GCM/ETM, неверные HMAC-ключи, отсутствующие файлы, ошибки прав доступа (через mock `PermissionError`), ошибки `os.replace`/`mkstemp`/`open`.
- Негативные сценарии покрывают все основные классы ошибок из TEST-4; все проходят.

### Тесты производительности (TEST-5, Should)

- **AES:** `python -m sprint_8.scripts.benchmark_aes --size-kb 32` — пропускная способность шифрования/расшифрования (CPython 3.14, 32 КиБ, случайный ключ/IV):

| Режим | Шифрование, с | Расшифрование, с | Шифрование, МиБ/с | Расшифрование, МиБ/с | Round-trip |
|---|---:|---:|---:|---:|---|
| `ecb` | 0.0070 | 0.0086 | 4.490 | 3.628 | True |
| `cbc` | 0.0136 | 0.0133 | 2.303 | 2.355 | True |
| `cfb` | 0.0137 | 0.0119 | 2.286 | 2.632 | True |
| `ofb` | 0.0121 | 0.0137 | 2.575 | 2.281 | True |
| `ctr` | 0.0135 | 0.0115 | 2.308 | 2.719 | True |
| `gcm` | 0.0205 | 0.0199 | 1.528 | 1.571 | True |

- **Хеши:** `python -m sprint_8.scripts.benchmark_hash` — результаты в разделе «Хеширование и `dgst` (спринт 4)» выше.
- **KDF:** `python -m sprint_8.scripts.benchmark_kdf --iterations 10000 100000 1000000` — результаты в разделе «KDF (спринт 7)» выше (PyPy 1M ≈ 7.2 с, match=True).

### Совместимость с внешними инструментами (TEST-6)

- **OpenSSL для всех классических режимов:** `tests/integration/test_openssl_compat.py` — ECB, CBC, CFB, OFB, CTR в обе стороны (наш инструмент → OpenSSL и OpenSSL → наш инструмент), длины 16 и 37 байт; OpenSSL найден (Git for Windows, OpenSSL 3.5.5).
- **GCM:** `openssl enc` в OpenSSL 3.5.5 не поддерживает AEAD (`AEAD ciphers not supported`), поэтому совместимость GCM проверена с независимой реализацией `pycryptodome AES.MODE_GCM` (`tests/integration/test_gcm_compat.py`); OpenSSL-тест GCM (Should) пропускается с указанной причиной.
- **Системные утилиты:** `tests/integration/test_dgst_cli.py` — `sha256sum`, `sha3sum` (пропускается, утилита не установлена), OpenSSL `dgst` для SHA-256/SHA3-256; `tests/integration/test_kdf_compat.py` — `openssl kdf ... PBKDF2` (SHA-256 с `digest:SHA256`, `hexpass`/`hexsalt`, разные длины/итерации) и CLI `derive`.

### Безопасность памяти (TEST-7, Should)

- Большие файлы > 1 ГБ: скрипты `scripts/large_file_test.py` (SHA-256/SHA3-256, 1 100 000 000 байт), `scripts/large_file_hmac_test.py` (HMAC, 1 100 000 000 байт), `scripts/large_aad_test.py` (GCM AAD 512 МиБ потоково, match=True) — результаты в разделах спринтов 4, 5 и 6 выше.
- Потоковая обработка: `test_gcm_large_aad.py` (2 МиБ AAD под `tracemalloc` — пик < 1 МиБ; 16 МиБ AAD match с `pycryptodome`), `test_api_helpers.py` (`iter_file_chunks` читает файл кусками).
- Очистка чувствительных данных: `tests/integration/test_derive_io.py` и `tests/unit/test_main.py` проверяют затирание `bytearray` с паролем нулями после PBKDF2 (включая путь с исключением) и отсутствие пароля в stdout/stderr.

### Автоматизация тестирования (TEST-8)

Весь набор запускается одной командой из корня репозитория:

```powershell
python sprint_8/tests/run_tests.py
python sprint_8/tests/run_tests.py -q
```

`run_tests.py` собирает тесты из `tests/unit`, `tests/integration`, `tests/vectors`, выводит результат unittest и возвращает код `0` при успехе / `1` при ошибке. Отдельные группы можно запускать через `python -m unittest discover -s sprint_8/tests/<group> -t .`.

> Итог по тестам спринта 8: **332 теста, OK (skipped=2)** — пропущены `sha3sum` (нет утилиты) и OpenSSL GCM (`openssl enc` не поддерживает AEAD); покрытие `src/` — **100%** строк и ветвей.
