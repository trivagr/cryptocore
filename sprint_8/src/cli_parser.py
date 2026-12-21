"""Разбор и валидация аргументов командной строки для шифрования, dgst и derive."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

from .hash import SUPPORTED_ALGORITHMS as SUPPORTED_HASH_ALGORITHMS

SUPPORTED_ALGORITHMS = ("aes",)
SUPPORTED_MODES = ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm")
SUPPORTED_KDF_ALGORITHMS = ("pbkdf2",)
DEFAULT_KDF_ITERATIONS = 100000
DEFAULT_KDF_LENGTH = 32
DEFAULT_SALT_BYTES = 16

AES128_KEY_BYTES = 16
AES128_KEY_HEX_CHARS = AES128_KEY_BYTES * 2  # 32
IV_BYTES = 16
IV_HEX_CHARS = IV_BYTES * 2  # 32
GCM_NONCE_BYTES = 12
GCM_NONCE_HEX_CHARS = GCM_NONCE_BYTES * 2  # 24
_HEX_DIGITS = "0123456789abcdefABCDEF"


class CliError(Exception):
    """Неверные, недостающие или конфликтующие аргументы CLI."""


@dataclass(frozen=True)
class Config:



    """Конфигурация операции шифрования/расшифрования файла."""
    algorithm: str
    mode: str
    operation: str  # "encrypt" | "decrypt"
    key: bytes | None
    iv: bytes | None
    input_path: Path
    output_path: Path
    aad: bytes = b""
    warnings: tuple[str, ...] = ()

    @property
    def is_encrypt(self) -> bool:
        """Вернуть True, если операция — шифрование."""
        return self.operation == "encrypt"


@dataclass(frozen=True)
class DgstConfig:
    """Конфигурация подкоманды dgst (хеш или HMAC)."""
    algorithm: str
    input_name: str
    output_path: Path | None = None
    hmac: bool = False
    key: bytes | None = None
    verify_path: Path | None = None

    @property
    def is_stdin(self) -> bool:
        """Вернуть True, если входные данные читаются из stdin."""
        return self.input_name == "-"


@dataclass(frozen=True)
class DeriveConfig:
    """Конфигурация подкоманды derive (KDF)."""
    algorithm: str
    password: str | None
    salt: bytes | None
    iterations: int
    length: int
    output_path: Path | None = None
    password_file: Path | None = None
    password_env: str | None = None


class _ArgumentParser(argparse.ArgumentParser):


    """ArgumentParser, преобразующий ошибки разбора в CliError."""
    def error(self, message: str) -> None:  # type: ignore[override]
        """Преобразовать ошибку argparse в CliError."""
        raise CliError(message)


def build_parser() -> argparse.ArgumentParser:

    """Создать парсер основной команды шифрования/расшифрования."""
    parser = _ArgumentParser(
        prog="cryptocore",
        description="CryptoCore: AES-128 file encryption (ECB, CBC, CFB, OFB, CTR, GCM), "
                    "message digests (subcommand 'dgst') and key derivation "
                    "(subcommand 'derive').",
    )
    parser.add_argument(
        "--algorithm",
        required=True,
        metavar="ALGORITHM",
        help="cipher algorithm; supported: aes",
    )
    parser.add_argument(
        "--mode",
        required=True,
        metavar="MODE",
        help="block cipher mode; supported: ecb, cbc, cfb, ofb, ctr, gcm",
    )
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument(
        "--encrypt", action="store_true", help="encrypt the input file"
    )
    operation.add_argument(
        "--decrypt", action="store_true", help="decrypt the input file"
    )
    parser.add_argument(
        "--key",
        metavar="HEX",
        help="AES-128 key as 32 hex characters (16 bytes); "
             "optional for encryption (a random key is generated)",
    )
    parser.add_argument(
        "--iv",
        metavar="HEX",
        help="16-byte IV as 32 hex characters for non-GCM modes, or 12-byte "
             "GCM nonce as 24 hex characters (decryption only)",
    )
    parser.add_argument(
        "--nonce",
        metavar="HEX",
        help="12-byte GCM nonce as 24 hex characters; alias of --iv for gcm "
             "(decryption only)",
    )
    parser.add_argument(
        "--aad",
        metavar="HEX",
        help="associated data for gcm as a hexadecimal string (optional, default empty)",
    )
    parser.add_argument(
        "--input",
        required=True,
        dest="input_file",
        metavar="FILE",
        help="path to the input file",
    )
    parser.add_argument(
        "--output",
        dest="output_file",
        metavar="FILE",
        help="path to the output file (default: <input>.enc or <input>.dec)",
    )
    return parser


def _parse_key(value: str) -> bytes:

    """Разобрать 32-символьный hex-ключ AES-128."""
    if len(value) != AES128_KEY_HEX_CHARS:
        raise CliError(
            f"--key must be exactly {AES128_KEY_HEX_CHARS} hex characters "
            f"({AES128_KEY_BYTES} bytes), got {len(value)}"
        )
    try:
        key = bytes.fromhex(value)
    except ValueError:
        raise CliError("--key must be a hexadecimal string (0-9, a-f)") from None
    if len(key) != AES128_KEY_BYTES:
        raise CliError(f"--key must decode to {AES128_KEY_BYTES} bytes")
    return key


def _weak_key_reason(key: bytes) -> str | None:

    """Вернуть описание слабого ключа или None для стойкого ключа."""
    if len(set(key)) == 1:
        return "all bytes are identical"

    steps = {(key[i + 1] - key[i]) % 256 for i in range(len(key) - 1)}
    if steps == {1}:
        return "sequential ascending bytes"
    if steps == {255}:
        return "sequential descending bytes"

    for period in range(1, len(key) // 2 + 1):
        if len(key) % period == 0 and key == key[:period] * (len(key) // period):
            return f"repeating {period}-byte pattern"
    return None


def _parse_iv(value: str) -> bytes:

    """Разобрать 16-байтный IV из 32 hex-символов."""
    if len(value) != IV_HEX_CHARS:
        raise CliError(
            f"--iv must be exactly {IV_HEX_CHARS} hex characters "
            f"({IV_BYTES} bytes), got {len(value)}"
        )
    try:
        iv = bytes.fromhex(value)
    except ValueError:
        raise CliError("--iv must be a hexadecimal string (0-9, a-f)") from None
    if len(iv) != IV_BYTES:
        raise CliError(f"--iv must decode to {IV_BYTES} bytes")
    return iv


def _parse_nonce(value: str, option: str) -> bytes:

    """Разобрать 12-байтный GCM nonce из 24 hex-символов."""
    if len(value) != GCM_NONCE_HEX_CHARS:
        raise CliError(
            f"{option} for gcm must be exactly {GCM_NONCE_HEX_CHARS} hex characters "
            f"({GCM_NONCE_BYTES} bytes), got {len(value)}"
        )
    if any(ch not in "0123456789abcdefABCDEF" for ch in value):
        raise CliError(f"{option} must be a hexadecimal string (0-9, a-f)")
    return bytes.fromhex(value)


def _parse_aad(value: str) -> bytes:

    """Разобрать associated data из hex-строки (допускается пустая)."""
    if value == "":
        return b""
    if len(value) % 2 != 0:
        raise CliError("--aad must contain an even number of hex characters")
    if any(ch not in "0123456789abcdefABCDEF" for ch in value):
        raise CliError("--aad must be a hexadecimal string (0-9, a-f)")
    return bytes.fromhex(value)


def _validate_choice(value: str, allowed: tuple[str, ...], option: str) -> str:

    """Проверить значение на допустимость (без учёта регистра)."""
    normalized = value.lower()
    if normalized not in allowed:
        raise CliError(
            f"unsupported {option} '{value}'; supported: {', '.join(allowed)}"
        )
    return normalized


def parse_args(argv: list[str] | None = None) -> Config:

    """Разобрать и провалидировать аргументы шифрования/расшифрования."""
    args = build_parser().parse_args(argv)

    algorithm = _validate_choice(args.algorithm, SUPPORTED_ALGORITHMS, "algorithm")
    mode = _validate_choice(args.mode, SUPPORTED_MODES, "mode")

    operation = "encrypt" if args.encrypt else "decrypt"
    warnings: list[str] = []
    iv: bytes | None = None
    aad = b""

    if args.iv is not None and args.nonce is not None:
        raise CliError("--iv and --nonce cannot be used together")
    if args.nonce is not None and mode != "gcm":
        raise CliError("--nonce is only allowed with --mode gcm")
    if args.aad is not None and mode != "gcm":
        raise CliError("--aad is only allowed with --mode gcm")
    if mode == "gcm" and args.aad is not None:
        aad = _parse_aad(args.aad)

    key: bytes | None
    if args.key is not None:
        key = _parse_key(args.key)
        weak_reason = _weak_key_reason(key)
        if weak_reason is not None:
            warnings.append(f"provided key looks weak: {weak_reason}")
    elif operation == "decrypt":
        raise CliError("--key is required for decryption")
    else:
        key = None

    if mode == "gcm":
        nonce_value = args.nonce if args.nonce is not None else args.iv
        if nonce_value is not None:
            if operation == "encrypt":
                option = "--nonce" if args.nonce is not None else "--iv"
                warnings.append(
                    f"{option} is ignored during encryption; "
                    f"a random nonce will be generated"
                )
            else:
                option = "--nonce" if args.nonce is not None else "--iv"
                iv = _parse_nonce(nonce_value, option)
    elif args.iv is not None:
        if mode == "ecb":
            warnings.append("--iv is ignored for ecb mode")
        elif operation == "encrypt":
            warnings.append(
                "--iv is ignored during encryption; a random IV will be generated"
            )
        else:
            iv = _parse_iv(args.iv)

    input_path = Path(args.input_file)
    if args.output_file:
        output_path = Path(args.output_file)
    else:
        suffix = ".enc" if operation == "encrypt" else ".dec"
        output_path = input_path.with_name(input_path.name + suffix)

    if input_path.absolute() == output_path.absolute():
        raise CliError("--output must differ from --input")

    return Config(
        algorithm=algorithm,
        mode=mode,
        operation=operation,
        key=key,
        iv=iv,
        input_path=input_path,
        output_path=output_path,
        aad=aad,
        warnings=tuple(warnings),
    )


def _validate_hash_algorithm(value: str) -> str:
    """Проверить и нормализовать алгоритм хеширования."""
    normalized = value.lower().replace("_", "-")
    if normalized not in SUPPORTED_HASH_ALGORITHMS:
        raise CliError(
            f"unsupported algorithm '{value}'; "
            f"supported: {', '.join(SUPPORTED_HASH_ALGORITHMS)}"
        )
    return normalized


def build_dgst_parser() -> argparse.ArgumentParser:
    """Создать парсер подкоманды dgst."""
    parser = _ArgumentParser(
        prog="cryptocore dgst",
        description="Compute a message digest (hash) of a file or stdin.",
    )
    parser.add_argument(
        "--algorithm",
        required=True,
        metavar="ALGORITHM",
        help="hash algorithm; supported: sha256, sha3-256",
    )
    parser.add_argument(
        "--input",
        required=True,
        dest="input_file",
        metavar="FILE",
        help="path to the input file, or '-' for stdin",
    )
    parser.add_argument(
        "--output",
        dest="output_file",
        metavar="FILE",
        help="write the digest line to FILE instead of stdout",
    )
    parser.add_argument(
        "--hmac",
        action="store_true",
        help="compute HMAC-SHA256 using --key",
    )
    parser.add_argument(
        "--key",
        metavar="HEX",
        help="HMAC key as a hexadecimal string of arbitrary length",
    )
    parser.add_argument(
        "--verify",
        dest="verify_file",
        metavar="FILE",
        help="verify a file containing an expected HMAC value",
    )
    return parser


def _parse_hmac_key(value: str) -> bytes:
    """Разобрать hex-ключ HMAC произвольной длины."""
    if len(value) % 2 != 0:
        raise CliError("--key must contain an even number of hex characters")
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise CliError("--key must be a hexadecimal string (0-9, a-f)") from None


def parse_dgst_args(argv: list[str] | None = None) -> DgstConfig:
    """Разобрать и провалидировать аргументы dgst."""
    args = build_dgst_parser().parse_args(argv)

    algorithm = _validate_hash_algorithm(args.algorithm)
    input_name = args.input_file
    if not input_name:
        raise CliError("--input must not be empty")

    hmac_mode = bool(args.hmac)
    key: bytes | None = None
    if hmac_mode:
        if algorithm != "sha256":
            raise CliError("--hmac supports only --algorithm sha256")
        if args.key is None:
            raise CliError("--key is required with --hmac")
        key = _parse_hmac_key(args.key)
    elif args.key is not None:
        raise CliError("--key is only allowed with --hmac")

    verify_path = Path(args.verify_file) if args.verify_file else None
    if verify_path is not None:
        if not hmac_mode:
            raise CliError("--verify requires --hmac")
        if args.output_file:
            raise CliError("--verify cannot be combined with --output")

    output_path = Path(args.output_file) if args.output_file else None
    if output_path is not None and input_name != "-":
        if Path(input_name).absolute() == output_path.absolute():
            raise CliError("--output must differ from --input")

    return DgstConfig(
        algorithm=algorithm,
        input_name=input_name,
        output_path=output_path,
        hmac=hmac_mode,
        key=key,
        verify_path=verify_path,
    )


def build_derive_parser() -> argparse.ArgumentParser:
    """Создать парсер подкоманды derive."""
    parser = _ArgumentParser(
        prog="cryptocore derive",
        description="Derive a key from a password using PBKDF2-HMAC-SHA256.",
    )
    password_group = parser.add_mutually_exclusive_group(required=True)
    password_group.add_argument(
        "--password",
        metavar="PASSWORD",
        help="password string",
    )
    password_group.add_argument(
        "--password-file",
        dest="password_file",
        metavar="FILE",
        help="read the password from FILE (one trailing newline is stripped)",
    )
    password_group.add_argument(
        "--password-env",
        dest="password_env",
        metavar="VAR",
        help="read the password from environment variable VAR",
    )
    parser.add_argument(
        "--salt",
        metavar="HEX",
        help="salt as a hexadecimal string (default: random 16-byte salt)",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_KDF_ITERATIONS,
        metavar="COUNT",
        help=f"PBKDF2 iteration count (default: {DEFAULT_KDF_ITERATIONS})",
    )
    parser.add_argument(
        "--length",
        type=int,
        default=DEFAULT_KDF_LENGTH,
        metavar="LENGTH",
        help=f"derived key length in bytes (default: {DEFAULT_KDF_LENGTH})",
    )
    parser.add_argument(
        "--algorithm",
        default="pbkdf2",
        metavar="ALGORITHM",
        help="KDF algorithm; supported: pbkdf2 (default: pbkdf2)",
    )
    parser.add_argument(
        "--output",
        dest="output_file",
        metavar="FILE",
        help="write the raw derived key bytes to FILE",
    )
    return parser


def _parse_salt(value: str) -> bytes:
    """Разобрать hex-строку salt (допускается пустая)."""
    if len(value) % 2 != 0:
        raise CliError("--salt must contain an even number of hex characters")
    if any(ch not in _HEX_DIGITS for ch in value):
        raise CliError("--salt must be a hexadecimal string (0-9, a-f)")
    return bytes.fromhex(value)


def parse_derive_args(argv: list[str] | None = None) -> DeriveConfig:
    """Разобрать и провалидировать аргументы derive."""
    args = build_derive_parser().parse_args(argv)

    algorithm = _validate_choice(
        args.algorithm, SUPPORTED_KDF_ALGORITHMS, "algorithm"
    )
    if args.iterations < 1:
        raise CliError("--iterations must be at least 1")
    if args.length < 1:
        raise CliError("--length must be at least 1")
    blocks_needed = (args.length + 31) // 32
    if blocks_needed > 0xFFFFFFFF:
        raise CliError("--length is too large")

    salt = _parse_salt(args.salt) if args.salt is not None else None
    output_path = Path(args.output_file) if args.output_file else None

    password_file: Path | None = None
    if args.password_file is not None:
        if not args.password_file:
            raise CliError("--password-file must not be empty")
        password_file = Path(args.password_file)

    password_env: str | None = None
    if args.password_env is not None:
        if not args.password_env:
            raise CliError("--password-env must not be empty")
        password_env = args.password_env

    return DeriveConfig(
        algorithm=algorithm,
        password=args.password,
        salt=salt,
        iterations=args.iterations,
        length=args.length,
        output_path=output_path,
        password_file=password_file,
        password_env=password_env,
    )
