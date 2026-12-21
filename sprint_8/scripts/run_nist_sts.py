#!/usr/bin/env python3
"""Запуск статистических тестов NIST SP 800-22 на данных CSPRNG."""


from __future__ import annotations

import argparse
import math
import time
from pathlib import Path

import numpy as np
import scipy.special
from nistrng import (
    SP800_22R1A_BATTERY,
    Result,
    pack_sequence,
    run_by_name_battery,
)
from nistrng.sp800_22r1a.test_approximate_entropy import ApproximateEntropyTest
from nistrng.sp800_22r1a.test_linear_complexity import LinearComplexityTest
from nistrng.sp800_22r1a.test_overlapping_template_matching import (
    OverlappingTemplateMatchingTest,
)
from nistrng.sp800_22r1a.test_random_excursion import RandomExcursionTest
from nistrng.sp800_22r1a.test_random_excursion_variant import RandomExcursionVariantTest
from nistrng.sp800_22r1a.test_serial import SerialTest

from sprint_4.src.csprng import generate_random_bytes

CHUNK_SIZE = 64 * 1024  # 64 KB


def fast_berlekamp_massey(sequence: np.ndarray) -> int:
    """Ускоренная реализация алгоритма Берлекэмпа — Мэсси."""
    bits = [int(x) & 1 for x in sequence]
    c = 1
    b = 1
    length = 0
    m = -1
    window = 0
    for i, bit in enumerate(bits):
        window = (window << 1) | bit
        if (c & window).bit_count() & 1:
            t = c
            c ^= b << (i - m)
            if 2 * length <= i:
                length = i + 1 - length
                m = i
                b = t
    return length


def fast_psi_sq_mv1(block_size: int, sequence_size: int, padded_sequence: np.ndarray) -> float:
    """Ускоренное вычисление psi^2 для теста approximate entropy."""
    n = sequence_size
    idx = np.zeros(n, dtype=np.int64)
    for k in range(block_size):
        idx = (idx << 1) | padded_sequence[k:k + n].astype(np.int64)
    counts = np.bincount(idx, minlength=1 << block_size)
    return (float(1 << block_size) / n) * np.sum(counts.astype(np.float64) ** 2) - n


def fast_approximate_entropy_execute(self, bits: np.ndarray) -> Result:
    """Исправленная реализация теста approximate entropy."""
    n = bits.size
    blocks_length = min(2, max(3, int(math.floor(math.log(n, 2))) - 6))
    phi = []
    for iteration in range(blocks_length, blocks_length + 2):
        padded = np.concatenate((bits, bits[0:iteration - 1]))
        idx = np.zeros(n, dtype=np.int64)
        for k in range(iteration):
            idx = (idx << 1) | padded[k:k + n].astype(np.int64)
        counts = np.bincount(idx, minlength=2 ** iteration).astype(np.float64)
        c_i = counts / float(n)
        positive = c_i[c_i > 0.0]
        phi.append(np.sum(positive * np.log(positive / 10.0)))
    chi_square = 2 * n * (math.log(2) - (phi[0] - phi[1]))
    score = scipy.special.gammaincc(2 ** (blocks_length - 1), chi_square / 2.0)
    return Result(self.name, bool(score >= self.significance_value), np.array(score))


def fixed_linear_complexity_execute(self, bits: np.ndarray) -> Result:
    """Исправленная реализация теста linear complexity."""
    block_size = self._pattern_length  # 512
    blocks_number = int(bits.size // block_size)
    complexities = np.array(
        [
            fast_berlekamp_massey(bits[i * block_size:(i + 1) * block_size])
            for i in range(blocks_number)
        ],
        dtype=np.int64,
    )
    mu = (
        (block_size / 2.0)
        + (((-1) ** (block_size + 1)) + 9.0) / 36.0
        - ((block_size / 3.0) + (2.0 / 9.0)) / (2 ** block_size)
    )
    tickets = (((-1.0) ** block_size) * (complexities - mu)) + (2.0 / 9.0)
    v = np.zeros(7, dtype=np.int64)
    v[0] = np.count_nonzero(tickets <= -2.5)
    v[1] = np.count_nonzero((tickets > -2.5) & (tickets <= -1.5))
    v[2] = np.count_nonzero((tickets > -1.5) & (tickets <= -0.5))
    v[3] = np.count_nonzero((tickets > -0.5) & (tickets <= 0.5))
    v[4] = np.count_nonzero((tickets > 0.5) & (tickets <= 1.5))
    v[5] = np.count_nonzero((tickets > 1.5) & (tickets <= 2.5))
    v[6] = np.count_nonzero(tickets > 2.5)
    expected = blocks_number * self._probabilities
    chi_square = float(np.sum((v - expected) ** 2 / expected))
    score = scipy.special.gammaincc(6.0 / 2.0, chi_square / 2.0)
    return Result(self.name, bool(score >= self.significance_value), np.array(score))


def fixed_overlapping_template_execute(self, bits: np.ndarray) -> Result:
    """Исправленная реализация теста overlapping template."""
    m = self._template_bits_length  # 10
    blocks_number = self._blocks_number  # 968
    block_len = self._substring_bits_length  # 1062
    v = np.zeros(self._freedom_degrees + 1, dtype=np.int64)
    for i in range(blocks_number):
        block = bits[i * block_len:(i + 1) * block_len]
        matches = np.ones(block_len - m + 1, dtype=bool)
        for k in range(m):
            matches &= (block[k:k + matches.size] == 1)
        count = int(matches.sum())
        v[min(count, self._freedom_degrees)] += 1
    eta = (block_len - m + 1.0) / (2.0 ** m) / 2.0
    probs = list(self._get_probabilities(np.arange(self._freedom_degrees), eta))
    probs.append(1.0 - sum(probs))
    probs_arr = np.array(probs)
    expected = blocks_number * probs_arr
    chi_square = float(np.sum((v - expected) ** 2 / expected))
    score = scipy.special.gammaincc(5.0 / 2.0, chi_square / 2.0)
    return Result(self.name, bool(score >= self.significance_value), np.array(score))


def fixed_random_excursion_execute(self, bits: np.ndarray) -> Result:
    """Исправленная реализация теста random excursion."""
    steps = bits.astype(np.int64) * 2 - 1
    cumulative = np.cumsum(steps)
    sprime = np.concatenate(([0], cumulative, [0]))
    zero_idx = np.flatnonzero(sprime == 0)
    cycles = [
        sprime[zero_idx[i]:zero_idx[i + 1] + 1]
        for i in range(len(zero_idx) - 1)
    ]
    cycles_number = len(cycles)
    scores = []
    for state in (-4, -3, -2, -1, 1, 2, 3, 4):
        visits = np.array(
            [np.count_nonzero(cycle == state) for cycle in cycles], dtype=np.int64
        )
        nu = np.zeros(6, dtype=np.int64)
        for k in range(5):
            nu[k] = np.count_nonzero(visits == k)
        nu[5] = np.count_nonzero(visits >= 5)
        pi = self._probabilities_xk[abs(state) - 1]
        expected = cycles_number * pi
        chi_square = float(np.sum((nu - expected) ** 2 / expected))
        score = scipy.special.gammaincc(5.0 / 2.0, chi_square / 2.0)
        scores.append(score)
    passed = all(score >= self.significance_value for score in scores)
    return Result(self.name, bool(passed), np.array(scores))


def fixed_random_excursion_variant_execute(self, bits: np.ndarray) -> Result:
    """Исправленная реализация теста random excursion variant."""
    steps = bits.astype(np.int64) * 2 - 1
    cumulative = np.cumsum(steps)
    sprime = np.concatenate(([0], cumulative, [0]))
    j = int(np.count_nonzero(sprime[1:] == 0))
    if j == 0:
        return Result(self.name, False, np.array([0.0]))
    clipped = sprime[(sprime >= -9) & (sprime <= 9)] + 9
    counts = np.bincount(clipped, minlength=19)
    scores = []
    for state in range(-9, 10):
        if state == 0:
            continue
        numerator = abs(int(counts[state + 9]) - j)
        denominator = math.sqrt(2.0 * j * ((4.0 * abs(state)) - 2.0))
        scores.append(math.erfc(numerator / denominator))
    passed = all(score >= self.significance_value for score in scores)
    return Result(self.name, bool(passed), np.array(scores))


def apply_fast_tests() -> None:
    """Заменить медленные функции nistrng исправленными версиями."""
    SerialTest._psi_sq_mv1 = staticmethod(fast_psi_sq_mv1)
    ApproximateEntropyTest._execute = fast_approximate_entropy_execute
    LinearComplexityTest._berlekamp_massey = staticmethod(fast_berlekamp_massey)
    LinearComplexityTest._execute = fixed_linear_complexity_execute
    OverlappingTemplateMatchingTest._execute = fixed_overlapping_template_execute
    RandomExcursionTest._execute = fixed_random_excursion_execute
    RandomExcursionVariantTest._execute = fixed_random_excursion_variant_execute


def generate_data(num_bytes: int) -> bytes:
    """Сгенерировать случайные данные через CSPRNG."""
    chunks = []
    remaining = num_bytes
    while remaining > 0:
        size = min(CHUNK_SIZE, remaining)
        chunks.append(generate_random_bytes(size))
        remaining -= size
    return b"".join(chunks)


def main() -> int:
    """Запустить NIST SP 800-22 и вывести результаты."""
    parser = argparse.ArgumentParser(
        description="Run NIST SP 800-22 tests (Python nistrng) on CryptoCore CSPRNG output."
    )
    parser.add_argument(
        "--size-mb", type=int, default=1,
        help="size of random test data in MiB (default: 1)",
    )
    parser.add_argument(
        "--data-file", type=Path, default=None,
        help="optional path to save generated random data",
    )
    parser.add_argument(
        "--no-fast", action="store_true",
        help="use original (slow) nistrng implementations instead of vectorized ones",
    )
    args = parser.parse_args()

    num_bytes = args.size_mb * 1024 * 1024
    t0 = time.time()
    data = generate_data(num_bytes)
    print(f"Generated {len(data)} random bytes ({len(data) * 8} bits) in {time.time() - t0:.2f}s")
    if args.data_file is not None:
        args.data_file.write_bytes(data)
        print(f"Saved random data to {args.data_file}")

    bits = pack_sequence(np.frombuffer(data, dtype=np.uint8)).astype(np.int64)

    if not args.no_fast:
        apply_fast_tests()
        print("Using vectorized Serial, Approximate Entropy and Linear Complexity")

    rows = []
    for name in SP800_22R1A_BATTERY:
        t = time.time()
        # Каждому тесту — своя копия битов: некоторые тесты nistrng
        # модифицируют переданный массив на месте.
        res = run_by_name_battery(name, bits.copy(), SP800_22R1A_BATTERY, True)
        elapsed = time.time() - t
        if res is None:
            rows.append((name, None, None, elapsed))
        else:
            result_obj = res[0]
            rows.append((name, result_obj.passed, result_obj.score, elapsed))

    print()
    print(f"{'Test':38s} {'Status':8s} {'p-value':>10s} {'time':>8s}")
    print("-" * 68)
    passed = 0
    for name, ok, score, elapsed in rows:
        if ok is None:
            status = "SKIPPED"
            score_str = "-"
        else:
            status = "PASS" if ok else "FAIL"
            if ok:
                passed += 1
            score_str = f"{score:.6f}"
        print(f"{name:38s} {status:8s} {score_str:>10s} {elapsed:7.2f}s")

    total = len(rows)
    print("-" * 68)
    print(f"Passed {passed}/{total} tests (p-value >= 0.01)")
    return 0 if passed >= total - 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
