# Руководство разработчика CryptoCore

## Обзор архитектуры

CryptoCore — Python-библиотека и CLI для учебного курса прикладной криптографии. Реализованы:

- AES-128 ECB/CBC/CFB/OFB/CTR (режимы и PKCS#7 — самостоятельно, примитив AES-ECB — `pycryptodome`);
- AEAD: GCM (NIST SP 800-38D) и Encrypt-then-MAC;
- SHA-256, SHA3-256, HMAC-SHA256;
- PBKDF2-HMAC-SHA256 и иерархия ключей `derive_key`;
- CSPRNG на `os.urandom`;
- файловый ввод-вывод с атомарной записью;
- CLI-подкоманды: шифрование/расшифрование, `dgst`, `derive`.

## Структура проекта

```
sprint_8/
├── main.py                 # CLI: шифрование, dgst, derive
├── pyproject.toml          # пакет и точка входа cryptocore
├── README.md
├── TESTING.md
├── docs/
│   ├── API.md              # справочник API
│   ├── USERGUIDE.md        # руководство пользователя
│   ├── DEVELOPMENT.md      # этот документ
│   └── examples/           # примеры использования библиотеки
├── scripts/                # бенчмарки и проверки больших данных/NIST STS
├── src/
│   ├── cli_parser.py       # разбор аргументов CLI
│   ├── csprng.py           # генерация случайных байтов
│   ├── file_io.py          # чтение/запись/атомарная запись
│   ├── iv.py               # генерация и разбор IV
│   ├── hash/               # SHA-256, SHA3-256
│   ├── mac/                # HMAC-SHA256
│   ├── kdf/                # PBKDF2, derive_key, key_io
│   ├── aead/               # EncryptThenMAC, GCM-контейнер
│   └── models/             # ECB/CBC/CFB/OFB/CTR/GCM, общие помощники
└── tests/
    ├── unit/               # модульные тесты отдельных функций
    ├── integration/        # CLI и совместимость с внешними инструментами
    ├── vectors/            # тестовые векторы с известным ответом
    └── run_tests.py        # единый запускатель тестов
```

## Требования и установка для разработки

- Python 3.10+;
- `pycryptodome>=3.20` (зафиксировано в `requirements.txt`/`pyproject.toml`);
- OpenSSL — для тестов совместимости;
- `nistrng` — для статистических тестов NIST SP 800-22.

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
```

## Запуск тестов

Весь набор тестов запускается одной командой из корня репозитория:

```powershell
python sprint_8/tests/run_tests.py
```

или из каталога `sprint_8`:

```powershell
cd sprint_8
python tests/run_tests.py
```

Запускатель `tests/run_tests.py` обнаруживает и выполняет тесты из `tests/unit`, `tests/integration` и `tests/vectors`, возвращает код `0` при успехе и `1` при ошибке. Также можно запускать группы отдельно:

```powershell
python -m unittest discover -s sprint_8/tests/unit -t . -v
python -m unittest discover -s sprint_8/tests/integration -t . -v
python -m unittest discover -s sprint_8/tests/vectors -t . -v
```

### Организация тестов

| Каталог | Содержимое |
|---|---|
| `tests/unit/` | модульные тесты: режимы, GCM, ETM, KDF, CLIParser, CSPRNG, файловый ввод-вывод, иерархия ключей, salt |
| `tests/integration/` | сквозные CLI-тесты, совместимость с OpenSSL, `sha256sum`/`sha3sum`, pycryptodome, KDF CLI/IO |
| `tests/vectors/` | тесты с известными ответами: NIST FIPS 180-4/202, RFC 4231, PBKDF2-SHA256, NIST SP 800-38D |

## Соглашения о коде

- Комментарии и docstring-и — на русском языке; каждый модуль имеет module docstring, каждая публичная функция/класс — docstring с назначением, параметрами и возвращаемым значением.
- Никаких захардкоженных секретов и ключей в исходном коде; тестовые ключи и пароли допустимы только в тестах и примерах.
- Все случайные значения (ключи, IV, nonce, salt) генерируются через `src.csprng.generate_random_bytes` (`os.urandom`).
- Операции сравнения тегов/MAC выполняются за постоянное время (`hmac.compare_digest`).
- Аутентификация (GCM-тег, ETM-тег) проверяется до расшифрования и до записи выходного файла.
- Пароли храним в `bytearray` и затираем после использования; в сообщениях об ошибках пароли не выводятся.
- В тестах используются полные импорты `from sprint_8.src...`; пути к `main.py` вычисляются относительно `tests/<group>/test_*.py` (`parents[2]`).
- Форматирование: 4 пробела, строки умеренной длины, `from __future__ import annotations`.

## Добавление нового режима/алгоритма

1. Реализовать модуль в соответствующем пакете `src/` (например, `src/models/new_mode.py`) с docstring-ами.
2. Добавить экспорт в `__init__.py` пакета и учесть модуль в `pyproject.toml` (если создан новый пакет).
3. Подключить в `src/cli_parser.py` и `main.py` (если требуется CLI).
4. Добавить модульные тесты в `tests/unit`, KAT-векторы в `tests/vectors`, CLI/совместимость в `tests/integration`.
5. Обновить `README.md`, `TESTING.md`, `docs/API.md`, `docs/USERGUIDE.md`.

## Отладка и проверка качества

- Проверка синтаксиса/типов: `python -m compileall sprint_8/src sprint_8/tests`.
- Проверка docstring-ов: `python -m pydoc sprint_8.src.models.gcm`.
- Бенчмарки: `python -m sprint_8.scripts.benchmark_hash`, `benchmark_kdf`, `large_aad_test`.
- Внешние зависимости зафиксированы в `requirements.txt`; перед релизом проверять `pip freeze`.

## Процесс разработки

1. Изменения выполнять в отдельной ветке/спринте.
2. Запускать весь набор тестов одной командой `python sprint_8/tests/run_tests.py`.
3. Обновлять документацию и `CHANGELOG.md` при значимых изменениях.
4. Не коммитить секреты, `.venv`, временные файлы и артефакты сборки.
