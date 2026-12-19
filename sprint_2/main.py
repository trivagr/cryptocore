#!/usr/bin/env python3

from __future__ import annotations

import sys

from src.cli_parser import CliError, Config, parse_args
from src.file_io import FileIOError, read_file, write_file
from src.iv import generate_iv, prepend_iv, split_iv
from src.models.cbc import cbc_decrypt, cbc_encrypt
from src.models.cfb import cfb_decrypt, cfb_encrypt
from src.models.common import CryptoError
from src.models.ctr import ctr_decrypt, ctr_encrypt
from src.models.ecb import ecb_decrypt, ecb_encrypt
from src.models.ofb import ofb_decrypt, ofb_encrypt

_ENCRYPT = {
    "ecb": ecb_encrypt,
    "cbc": cbc_encrypt,
    "cfb": cfb_encrypt,
    "ofb": ofb_encrypt,
    "ctr": ctr_encrypt,
}
_DECRYPT = {
    "ecb": ecb_decrypt,
    "cbc": cbc_decrypt,
    "cfb": cfb_decrypt,
    "ofb": ofb_decrypt,
    "ctr": ctr_decrypt,
}


def _run_ecb(config: Config, data: bytes) -> bytes:
    if config.is_encrypt:
        return _ENCRYPT["ecb"](data, config.key)
    return _DECRYPT["ecb"](data, config.key)


def _run_iv_mode(config: Config, data: bytes) -> bytes:
    if config.is_encrypt:
        iv = generate_iv()
        ciphertext = _ENCRYPT[config.mode](data, config.key, iv)
        return prepend_iv(iv, ciphertext)

    if config.iv is not None:
        iv, ciphertext = config.iv, data
    else:
        iv, ciphertext = split_iv(data)
    return _DECRYPT[config.mode](ciphertext, config.key, iv)


def run(config: Config) -> None:
    data = read_file(config.input_path)
    if config.mode == "ecb":
        result = _run_ecb(config, data)
    else:
        result = _run_iv_mode(config, data)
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
