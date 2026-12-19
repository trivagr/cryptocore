from __future__ import annotations

SUPPORTED_ALGORITHMS = ("sha256", "sha3-256")


def format_digest_line(digest_hex: str, input_name: str) -> str:
    return f"{digest_hex.lower()}  {input_name}"
