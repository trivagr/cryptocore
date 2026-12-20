from .hmac import HMAC

__all__ = ["HMAC", "format_hmac_line"]


def format_hmac_line(hmac_hex: str, input_name: str) -> str:
    return f"{hmac_hex.lower()} {input_name}"
