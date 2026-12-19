# CryptoCore

Консольная утилита для шифрования и расшифрования файлов алгоритмом **AES-128 в режиме ECB** с дополнением **PKCS#7**.

## Возможности

- **AES-128** — блочный шифр с ключом 16 байт;
- **режим ECB** — разбиение данных на блоки по 16 байт;
- **PKCS#7** — дополнение при шифровании и проверка при расшифровании;
- работа с **текстовыми и бинарными** файлами (ввод-вывод всегда бинарный);
- понятные сообщения об ошибках в `stderr` и ненулевые коды возврата.

> ⚠️ **ECB — учебный режим.** Одинаковые блоки открытого текста дают одинаковый шифртекст, поэтому ECB не подходит для защиты реальных данных. В учебном проекте он нужен для демонстрации работы блочного шифра.

## Требования

- **Python 3.10** или новее;
- **pycryptodome** — примитив AES (режим ECB и PKCS#7 реализованы в самом проекте).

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

Шифрование:

```powershell
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

Расшифрование:

```powershell
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input ciphertext.bin --output decrypted.txt
```

> Если пакет не установлен, те же команды работают как `python main.py ...`.

### Аргументы

| Аргумент | Обязателен | Описание |
|---|---|---|
| `--algorithm ALGORITHM` | да | алгоритм; поддерживается `aes` |
| `--mode MODE` | да | режим; поддерживается `ecb` |
| `--encrypt` / `--decrypt` | да, **ровно один** | направление операции |
| `--key HEX` | да | ключ AES-128: 32 hex-символа (16 байт) |
| `--input FILE` | да | путь к входному файлу |
| `--output FILE` | нет | путь к выходному файлу |

Если `--output` не указан, имя формируется автоматически:

- шифрование: `<input>.enc`
- расшифрование: `<input>.dec`

### Коды возврата

| Код | Значение |
|---|---|
| `0` | успех |
| `2` | ошибка аргументов командной строки |
| `1` | ошибка выполнения (файл, ключ, padding и т.п.) |

## Проверка полного цикла (TEST-1)

Шифруем файл, затем расшифровываем и сравниваем с исходным:

```powershell
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input original.txt --output encrypted.bin
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.txt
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

## Тесты

```powershell
python -m unittest discover -s sprint_1/tests -t . -v
```

Тесты покрывают:

- дополнение PKCS#7 и режим ECB (включая эталонный вектор FIPS-197);
- разбор и валидацию аргументов CLI;
- бинарное чтение/запись и файловые ошибки;
- полный цикл `encrypt -> decrypt` через CLI.

## Структура проекта

```
cryptocore/
├── main.py               # точка входа: CLI -> файлы -> шифр
├── pyproject.toml        # пакет и консольная команда cryptocore
├── src/
│   ├── __init__.py
│   ├── cli_parser.py     # разбор и валидация аргументов
│   ├── file_io.py        # бинарное чтение/запись файлов
│   └── models/
│       ├── __init__.py
│       └── ecb.py        # PKCS#7 + режим ECB
├── tests/
│   ├── test_ecb.py
│   ├── test_cli_parser.py
│   ├── test_file_io.py
│   └── test_integration.py
├── requirements.txt
└── README.md
```

## Статус

Спринт 1: базовая реализация AES-128/ECB готова. Пакет устанавливается, утилита запускается командой `cryptocore`.
