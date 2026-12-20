from __future__ import annotations

from ..models.common import CryptoError


class AuthenticationError(CryptoError):
    pass


from .encrypt_then_mac import EncryptThenMAC

__all__ = ["AuthenticationError", "EncryptThenMAC"]
