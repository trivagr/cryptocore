"""Бинарное чтение и запись файлов, включая атомарную запись."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


class FileIOError(Exception):
    """Ошибка чтения или записи файла."""


def read_file(path: str | Path) -> bytes:

    """Прочитать файл целиком в bytes, преобразуя ошибки ОС в FileIOError."""
    path = Path(path)
    if path.is_dir():
        raise FileIOError(f"input path is a directory: {path}")
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise FileIOError(f"input file not found: {path}") from None
    except IsADirectoryError:
        raise FileIOError(f"input path is a directory: {path}") from None
    except PermissionError:
        raise FileIOError(f"permission denied while reading: {path}") from None
    except OSError as exc:
        raise FileIOError(f"cannot read {path}: {exc}") from exc


def write_file(path: str | Path, data: bytes) -> None:

    """Записать bytes в файл, преобразуя ошибки ОС в FileIOError."""
    path = Path(path)
    if path.is_dir():
        raise FileIOError(f"output path is a directory: {path}")
    if not path.parent.exists():
        raise FileIOError(f"output directory does not exist: {path}")
    try:
        path.write_bytes(bytes(data))
    except IsADirectoryError:
        raise FileIOError(f"output path is a directory: {path}") from None
    except FileNotFoundError:
        raise FileIOError(f"output directory does not exist: {path}") from None
    except PermissionError:
        raise FileIOError(f"permission denied while writing: {path}") from None
    except OSError as exc:
        raise FileIOError(f"cannot write {path}: {exc}") from exc


def write_file_atomic(path: str | Path, data: bytes) -> None:

    """Атомарно записать bytes через временный файл и os.replace."""
    path = Path(path)
    if path.is_dir():
        raise FileIOError(f"output path is a directory: {path}")
    if not path.parent.exists():
        raise FileIOError(f"output directory does not exist: {path}")
    payload = bytes(data)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as file:
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    except IsADirectoryError:
        raise FileIOError(f"output path is a directory: {path}") from None
    except FileNotFoundError:
        raise FileIOError(f"output directory does not exist: {path}") from None
    except PermissionError:
        raise FileIOError(f"permission denied while writing: {path}") from None
    except OSError as exc:
        raise FileIOError(f"cannot write {path}: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def iter_file_chunks(path: str | Path, chunk_size: int = 8192):
    """Итерировать содержимое файла кусками chunk_size байт."""
    path = Path(path)
    if path.is_dir():
        raise FileIOError(f"input path is a directory: {path}")
    try:
        with path.open("rb") as file:
            while True:
                chunk = file.read(chunk_size)
                if not chunk:
                    break
                yield chunk
    except FileNotFoundError:
        raise FileIOError(f"input file not found: {path}") from None
    except IsADirectoryError:
        raise FileIOError(f"input path is a directory: {path}") from None
    except PermissionError:
        raise FileIOError(f"permission denied while reading: {path}") from None
    except OSError as exc:
        raise FileIOError(f"cannot read {path}: {exc}") from exc
