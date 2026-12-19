# Тестирование CryptoCore

## Обычные тесты

```powershell
python -m unittest discover -s sprint_3/tests -t . -v
```

На момент спринта 3: **79 тестов, все проходят**.

| Файл | Что проверяет |
|---|---|
| `tests/test_csprng.py` | длины, случайность, IV через CSPRNG, **уникальность 1000 ключей** (TEST-2), **вес Хэмминга ~50%** (TEST-4), обработка ошибок (`ValueError`, `CSPRNGError`) |
| `tests/test_integration.py` | полный цикл для всех режимов, генерация ключа без `--key` и расшифрование им (TEST-1), weak-key warning, ошибки, короткий IV-файл |
| `tests/test_openssl_compat.py` | совместимость с OpenSSL в обе стороны (TEST-5, из спринта 2) |
| `tests/test_modes.py` | CBC/CFB/OFB/CTR: round-trip, padding, неполный блок |
| `tests/test_ecb.py`, `test_iv.py`, `test_cli_parser.py`, `test_file_io.py` | ECB/PKCS#7, IV, CLI, файловый ввод-вывод |

## NIST SP 800-22 (TEST-3)

### Инструмент и данные

- **Реализация:** Python-пакет [`nistrng`](https://pypi.org/project/nistrng/) 1.2.3 — набор из 15 тестов NIST SP 800-22 Rev. 1a (`SP800_22R1A_BATTERY`).
- **Установка:** `pip install nistrng` (пакет тестовый, в `requirements.txt` не входит).
- **Данные:** 1 МиБ = `1 048 576` байт = `8 388 608` бит, сгенерированы `src.csprng.generate_random_bytes` (через `os.urandom`) порциями по 64 КБ.
- **Файл данных:** `nist_test_data.bin` (в `.gitignore` через `*.bin`).

### Запуск

```powershell
python -m sprint_3.scripts.run_nist_sts --size-mb 1 --data-file nist_test_data.bin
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
