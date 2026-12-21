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
├── pyproject.toml          # пакет, версии зависимостей и точка входа cryptocore
├── README.md
├── TESTING.md
├── CHANGELOG.md            # история изменений по спринтам
├── CONTRIBUTING.md         # правила для участников
├── SECURITY.md             # политика безопасности и результаты аудита
├── requirements.txt        # runtime-зависимости (зафиксированные версии)
├── requirements-dev.txt    # dev/тестовые зависимости (coverage)
├── requirements-nist.txt   # опциональные зависимости NIST STS (nistrng/numpy/scipy)
├── docs/
│   ├── API.md              # справочник API
│   ├── USERGUIDE.md        # руководство пользователя
│   ├── DEVELOPMENT.md      # этот документ
│   └── examples/           # примеры использования библиотеки
├── scripts/                # бенчмарки, security_audit.py, проверки больших данных/NIST STS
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
- OpenSSL — опционально для тестов совместимости (не требуется для работы библиотеки).

### Внешние зависимости и версии (QA-3)

| Компонент | Версия | Назначение | Файл фиксации |
|---|---|---|---|
| `pycryptodome` | `4.7.0` | runtime-примитив AES-ECB | `requirements.txt`, `pyproject.toml` |
| `setuptools` | `80.9.0` | build-backend упаковки | `pyproject.toml` (`build-system.requires`) |
| `coverage` | `7.18.0` | dev-инструмент замера покрытия | `requirements-dev.txt` |
| `nistrng` | `1.2.3` | опционально: NIST SP 800-22 | `requirements-nist.txt` |
| `numpy` | `2.5.5` | транзитивная зависимость `nistrng` (Python 3.12+) | `requirements-nist.txt` |
| `scipy` | `1.18.1` | транзитивная зависимость `nistrng` (Python 3.12+) | `requirements-nist.txt` |

Все версии зафиксированы через `==`; при обновлении зависимостей проверяйте безопасность (например, `pip-audit`), запускайте полный набор тестов и `scripts/security_audit.py`, обновляйте `SECURITY.md` и `CHANGELOG.md`.

Установка для разработки:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pip install -e .
```

Для запуска статистических тестов NIST SP 800-22 (Python 3.12+):

```powershell
pip install -r requirements-nist.txt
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
| `tests/unit/` | модульные тесты: режимы, GCM, ETM, KDF, CLI-парсеры, CSPRNG, файловый ввод-вывод, иерархия ключей, salt, `main`, API-помощники, негативные сценарии |
| `tests/integration/` | сквозные CLI-тесты, совместимость с OpenSSL, `sha256sum`/`sha3sum`, pycryptodome, KDF CLI/IO |
| `tests/vectors/` | тесты с известными ответами: NIST SP 800-38A (AES), NIST FIPS 180-4/202, RFC 4231, PBKDF2-SHA256, NIST SP 800-38D (GCM) |

Результаты: **332 теста OK (2 допустимых пропуска)**, покрытие `src/` — **100%** строк и ветвей. Замер покрытия:

```powershell
python -m coverage run --branch --source=sprint_8/src sprint_8/tests/run_tests.py -q
python -m coverage report -m
```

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

- Проверка синтаксиса: `python -m compileall sprint_8/src sprint_8/tests`.
- Проверка docstring-ов: `python -m pydoc sprint_8.src.models.gcm` и `python sprint_8/scripts/security_audit.py`.
- Автоматический аудит безопасности (QA-1, QA-2): `python sprint_8/scripts/security_audit.py` — проверяет отсутствие `random`/`eval`/`exec`/`pickle`/`subprocess` и длинных hex-секретов в `main.py`/`src/`, наличие `os.urandom`, `compare_digest`, `os.replace`, `wipe_bytes` и docstring-ов.
- Бенчмарки: `python -m sprint_8.scripts.benchmark_aes`, `benchmark_hash`, `benchmark_kdf`, `large_aad_test`, `large_file_test`, `large_file_hmac_test`.
- Внешние зависимости зафиксированы в `requirements.txt`, `requirements-dev.txt`, `requirements-nist.txt`, `pyproject.toml`; перед релизом проверять `pip freeze`/`pip-audit`.
- Политика безопасности и известные ограничения — в [`SECURITY.md`](../SECURITY.md); правила для участников — в [`CONTRIBUTING.md`](../CONTRIBUTING.md); история изменений — в [`CHANGELOG.md`](../CHANGELOG.md).

## Процесс разработки

1. Изменения выполнять в отдельной ветке/спринте.
2. Запускать весь набор тестов одной командой `python sprint_8/tests/run_tests.py` и аудит `python sprint_8/scripts/security_audit.py`.
3. Обновлять документацию (`README.md`, `TESTING.md`, `docs/*`, `CHANGELOG.md`) при значимых изменениях.
4. Не коммитить секреты, `.venv`, временные файлы, `.coverage` и артефакты сборки.
