"""Единый запускатель тестов CryptoCore (unit, integration, vectors)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SPRINT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SPRINT_ROOT.parent
TEST_GROUPS = ("unit", "integration", "vectors")


def build_suite() -> unittest.TestSuite:
    """Собрать набор тестов из каталогов unit, integration и vectors."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for group in TEST_GROUPS:
        start_dir = SPRINT_ROOT / "tests" / group
        if not start_dir.is_dir():
            continue
        suite.addTests(
            loader.discover(
                start_dir=str(start_dir),
                pattern="test_*.py",
                top_level_dir=str(REPO_ROOT),
            )
        )
    return suite


def run_all_tests(verbosity: int = 2) -> bool:
    """Запустить все тесты и вернуть True при успешном завершении."""
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    if str(SPRINT_ROOT) not in sys.path:
        sys.path.insert(0, str(SPRINT_ROOT))
    suite = build_suite()
    runner = unittest.TextTestRunner(verbosity=verbosity)
    result = runner.run(suite)
    return result.wasSuccessful()


def main() -> int:
    """Точка входа запускателя тестов."""
    verbosity = 1 if "-q" in sys.argv[1:] else 2
    return 0 if run_all_tests(verbosity) else 1


if __name__ == "__main__":
    raise SystemExit(main())
