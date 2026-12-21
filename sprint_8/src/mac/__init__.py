"""Пакет MAC: HMAC-SHA256 и форматирование строки HMAC."""

from .hmac import HMAC

__all__ = ["HMAC", "format_hmac_line"]


def format_hmac_line(hmac_hex: str, input_name: str) -> str:
    """Сформировать строку HMAC в формате <HEX> <INPUT>."""
    return f"{hmac_hex.lower()} {input_name}"
