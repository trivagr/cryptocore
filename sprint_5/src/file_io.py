from __future__ import annotations

from pathlib import Path


class FileIOError(Exception):
    """Ошибка чтения или записи файла."""


def read_file(path: str | Path) -> bytes:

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


def iter_file_chunks(path: str | Path, chunk_size: int = 8192):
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
