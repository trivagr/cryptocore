#!/usr/bin/env python3

from __future__ import annotations

import sys

from src.cli_parser import CliError, Config, parse_args
from src.file_io import FileIOError, read_file, write_file
from src.models.ecb import CryptoError, ecb_decrypt, ecb_encrypt


def run(config: Config) -> None:

    if config.mode != "ecb":
        raise CryptoError(f"mode '{config.mode}' is not implemented yet")
    data = read_file(config.input_path)
    if config.is_encrypt:
        result = ecb_encrypt(data, config.key)
    else:
        result = ecb_decrypt(data, config.key)
    write_file(config.output_path, result)


def main(argv: list[str] | None = None) -> int:

    try:
        config = parse_args(argv)
    except CliError as exc:
        print(f"cryptocore: error: {exc}", file=sys.stderr)
        return 2

    for message in config.warnings:
        print(f"cryptocore: warning: {message}", file=sys.stderr)

    try:
        run(config)
    except (FileIOError, CryptoError) as exc:
        print(f"cryptocore: error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
