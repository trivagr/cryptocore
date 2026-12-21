#!/usr/bin/env python3
"""Точка входа CLI CryptoCore: шифрование/расшифрование файлов, dgst и derive."""


from __future__ import annotations

import sys
from dataclasses import replace
from hmac import compare_digest

from src.aead import (
    AuthenticationError,
    pack_gcm_container,
    read_gcm_file,
    unpack_gcm_container,
    write_gcm_file,
)
from src.cli_parser import (
    CliError,
    Config,
    DeriveConfig,
    DgstConfig,
    parse_args,
    parse_derive_args,
    parse_dgst_args,
)
from src.csprng import generate_random_bytes
from src.file_io import (
    FileIOError,
    iter_file_chunks,
    read_file,
    write_file,
    write_file_atomic,
)
from src.hash import create_hash, format_digest_line
from src.iv import generate_iv, prepend_iv, split_iv
from src.kdf import (
    pbkdf2_hmac_sha256,
    read_password,
    resolve_salt,
    wipe_bytes,
    write_key_file,
)
from src.mac import HMAC, format_hmac_line
from src.models.cbc import cbc_decrypt, cbc_encrypt
from src.models.cfb import cfb_decrypt, cfb_encrypt
from src.models.common import AES128_KEY_SIZE, CryptoError
from src.models.ctr import ctr_decrypt, ctr_encrypt
from src.models.ecb import ecb_decrypt, ecb_encrypt
from src.models.gcm import GCM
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

_HASH_CHUNK_SIZE = 8192


def _run_ecb(config: Config, data: bytes) -> bytes:
    """Выполнить ECB-шифрование или расшифрование данных."""
    if config.is_encrypt:
        return _ENCRYPT["ecb"](data, config.key)
    return _DECRYPT["ecb"](data, config.key)


def _run_iv_mode(config: Config, data: bytes) -> bytes:
    """Выполнить шифрование/расшифрование в режиме с 16-байтным IV."""
    if config.is_encrypt:
        iv = generate_iv()
        ciphertext = _ENCRYPT[config.mode](data, config.key, iv)
        return prepend_iv(iv, ciphertext)

    if config.iv is not None:
        iv, ciphertext = config.iv, data
    else:
        iv, ciphertext = split_iv(data)
    return _DECRYPT[config.mode](ciphertext, config.key, iv)


def _with_key(config: Config) -> Config:
    """Вернуть конфигурацию с ключом, сгенерировав случайный ключ при его отсутствии."""
    if config.key is not None:
        return config
    key = generate_random_bytes(AES128_KEY_SIZE)
    print(f"[INFO] Generated random key: {key.hex()}", flush=True)
    return replace(config, key=key)


def _decrypt_gcm_explicit_nonce(config: Config, data: bytes) -> bytes:
    """Расшифровать GCM-данные с явно заданным nonce (ct||tag или контейнер)."""
    cipher = GCM(config.key, nonce=config.iv)
    try:
        return cipher.decrypt(config.iv + data, config.aad)
    except AuthenticationError:
        prefix = data[:GCM.nonce_size]
        if (
            len(data) >= GCM.nonce_size + GCM.tag_size
            and prefix == config.iv
        ):
            return cipher.decrypt(data, config.aad)
        raise


def _run_gcm(config: Config) -> None:
    """Выполнить GCM-шифрование или расшифрование с файловым контейнером."""
    if config.is_encrypt:
        data = read_file(config.input_path)
        config = _with_key(config)
        container = GCM(config.key).encrypt(data, config.aad)
        nonce, ciphertext, tag = unpack_gcm_container(container)
        write_gcm_file(config.output_path, nonce, ciphertext, tag)
        return

    if config.iv is not None:
        data = read_file(config.input_path)
        config = _with_key(config)
        result = _decrypt_gcm_explicit_nonce(config, data)
        write_file_atomic(config.output_path, result)
        return

    nonce, ciphertext, tag = read_gcm_file(config.input_path)
    config = _with_key(config)
    container = pack_gcm_container(nonce, ciphertext, tag)
    result = GCM(config.key, nonce=nonce).decrypt(container, config.aad)
    write_file_atomic(config.output_path, result)


def run(config: Config) -> None:
    """Запустить операцию шифрования/расшифрования для конфигурации."""
    if config.mode == "gcm":
        _run_gcm(config)
        return
    data = read_file(config.input_path)
    config = _with_key(config)
    if config.mode == "ecb":
        result = _run_ecb(config, data)
    else:
        result = _run_iv_mode(config, data)
    write_file(config.output_path, result)


def run_dgst(config: DgstConfig) -> int:
    """Выполнить подкоманду dgst: хеш или HMAC, вывод/проверку."""
    if config.hmac:
        hasher = HMAC(config.key)
    else:
        hasher = create_hash(config.algorithm)

    if config.is_stdin:
        stream = sys.stdin.buffer
        try:
            while True:
                chunk = stream.read(_HASH_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
        except OSError as exc:
            raise FileIOError(f"cannot read stdin: {exc}") from exc
    else:
        for chunk in iter_file_chunks(config.input_name, _HASH_CHUNK_SIZE):
            hasher.update(chunk)

    if config.hmac:
        computed = hasher.hexdigest()
        if config.verify_path is not None:
            expected_text = read_file(config.verify_path).decode("utf-8", errors="replace")
            parts = expected_text.split()
            if not parts:
                raise FileIOError(f"expected HMAC file is empty: {config.verify_path}")
            expected = parts[0].lower()
            if compare_digest(computed, expected):
                print("[OK] HMAC verification successful")
                return 0
            print("[ERROR] HMAC verification failed", file=sys.stderr)
            return 1
        line = format_hmac_line(computed, config.input_name)
    else:
        line = format_digest_line(hasher.hexdigest(), config.input_name)

    payload = (line + "\n").encode("utf-8")
    if config.output_path is not None:
        write_file(config.output_path, payload)
    else:
        sys.stdout.buffer.write(payload)
    return 0


def run_derive(config: DeriveConfig) -> int:
    """Выполнить подкоманду derive: получить ключ, вывести и записать его."""
    salt = resolve_salt(config.salt)
    password = read_password(
        config.password, config.password_file, config.password_env
    )
    try:
        key = pbkdf2_hmac_sha256(
            password, salt, config.iterations, config.length
        )
    finally:
        wipe_bytes(password)
    if config.output_path is not None:
        write_key_file(config.output_path, key)
    print(f"{key.hex()}  {salt.hex()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Точка входа CLI: разобрать аргументы и вернуть код завершения."""
    if argv is None:
        argv = sys.argv[1:]

    if argv and argv[0] == "derive":
        try:
            derive_config = parse_derive_args(argv[1:])
        except CliError as exc:
            print(f"cryptocore: error: {exc}", file=sys.stderr)
            return 2
        try:
            return run_derive(derive_config)
        except (FileIOError, CryptoError, ValueError) as exc:
            print(f"cryptocore: error: {exc}", file=sys.stderr)
            return 1

    if argv and argv[0] == "dgst":
        try:
            dgst_config = parse_dgst_args(argv[1:])
        except CliError as exc:
            print(f"cryptocore: error: {exc}", file=sys.stderr)
            return 2
        try:
            return run_dgst(dgst_config)
        except FileIOError as exc:
            print(f"cryptocore: error: {exc}", file=sys.stderr)
            return 1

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
