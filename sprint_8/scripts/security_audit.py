"""Автоматический статический аудит безопасности исходников CryptoCore (QA-1, QA-2)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

SPRINT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_FILES = [SPRINT_ROOT / "main.py", *sorted((SPRINT_ROOT / "src").rglob("*.py"))]
FORBIDDEN_PATTERNS = {
    "random_module": re.compile(r"\b(?:import|from)\s+random\b|\brandom\."),
    "long_hex_literal": re.compile(r"['\"][0-9a-fA-F]{32,}['\"]"),
    "eval_exec": re.compile(r"\b(?:eval|exec|compile)\s*\("),
    "subprocess": re.compile(r"\bsubprocess\b"),
    "pickle": re.compile(r"\b(?:import|from)\s+pickle\b|\bpickle\."),
}
REQUIRED_PATTERNS = {
    "csprng_urandom": ("src/csprng.py", re.compile(r"os\.urandom\(")),
    "gcm_compare_digest": ("src/models/gcm.py", re.compile(r"compare_digest\(")),
    "etm_compare_digest": ("src/aead/encrypt_then_mac.py", re.compile(r"compare_digest\(")),
    "hmac_verify_compare_digest": ("main.py", re.compile(r"compare_digest\(")),
    "atomic_write": ("src/file_io.py", re.compile(r"os\.replace\(")),
    "password_wipe": ("src/kdf/key_io.py", re.compile(r"def wipe_bytes\(")),
}


def scan_sources() -> list[str]:
    """Проверить исходники на запрещённые конструкции и вернуть список проблем."""
    problems: list[str] = []
    for path in SOURCE_FILES:
        rel = path.relative_to(SPRINT_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        for name, pattern in FORBIDDEN_PATTERNS.items():
            for lineno, line in enumerate(text.splitlines(), 1):
                if pattern.search(line):
                    problems.append(f"{rel}:{lineno}: forbidden {name}: {line.strip()}")
    for name, (rel, pattern) in REQUIRED_PATTERNS.items():
        path = SPRINT_ROOT / rel
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        if not pattern.search(text):
            problems.append(f"{rel}: required pattern {name} not found")
    return problems


def check_docstrings() -> list[str]:
    """Проверить наличие module docstring-ов и docstring-ов классов/функций."""
    missing: list[str] = []
    for path in SOURCE_FILES:
        rel = path.relative_to(SPRINT_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if ast.get_docstring(tree) is None:
            missing.append(f"{rel}: module docstring missing")
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if ast.get_docstring(node) is None:
                    missing.append(f"{rel}:{node.lineno}: {node.name} docstring missing")
    return missing


def main() -> int:
    """Выполнить аудит, напечатать отчёт и вернуть 0 при успехе."""
    problems = scan_sources()
    missing_docstrings = check_docstrings()
    print(f"checked source files: {len(SOURCE_FILES)}")
    print(f"forbidden pattern / required guard problems: {len(problems)}")
    for problem in problems:
        print(f"  [FAIL] {problem}")
    print(f"missing docstrings: {len(missing_docstrings)}")
    for problem in missing_docstrings:
        print(f"  [FAIL] {problem}")
    checks = [
        ("no hardcoded long hex secrets in src/main", not any("long_hex_literal" in p for p in problems)),
        ("no random module usage in src/main", not any("random_module" in p for p in problems)),
        ("no eval/exec/pickle/subprocess in src/main", not any(("eval_exec" in p or "pickle" in p or "subprocess" in p) for p in problems)),
        ("CSPRNG uses os.urandom", not any("csprng_urandom" in p for p in problems)),
        ("constant-time compare_digest in GCM/ETM/main", not any("compare_digest" in p for p in problems)),
        ("atomic write via os.replace", not any("atomic_write" in p for p in problems)),
        ("password wipe function present", not any("password_wipe" in p for p in problems)),
        ("all source docstrings present", not missing_docstrings),
    ]
    for label, ok in checks:
        print(f"  [{'OK' if ok else 'FAIL'}] {label}")
    return 0 if not problems and not missing_docstrings else 1


if __name__ == "__main__":
    raise SystemExit(main())
