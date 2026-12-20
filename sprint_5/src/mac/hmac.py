from __future__ import annotations

from ..hash.sha256 import SHA256


class HMAC:
    block_size = 64
    digest_size = 32

    def __init__(self, key: bytes, hash_function: str = "sha256") -> None:
        if hash_function.lower() != "sha256":
            raise ValueError(f"unsupported hash function: {hash_function}")
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError("key must be bytes-like")
        self.hash_function = "sha256"
        self.key = self._process_key(bytes(key))
        self._ipad = self._xor_bytes(self.key, b"\x36" * self.block_size)
        self._opad = self._xor_bytes(self.key, b"\x5c" * self.block_size)
        self._inner = SHA256()
        self._inner.update(self._ipad)

    def _process_key(self, key: bytes) -> bytes:
        if len(key) > self.block_size:
            hasher = SHA256()
            hasher.update(key)
            key = hasher.digest()
        if len(key) < self.block_size:
            key = key + b"\x00" * (self.block_size - len(key))
        return key

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def update(self, message: bytes) -> None:
        self._inner.update(message)

    def digest(self) -> bytes:
        inner_digest = self._inner.digest()
        outer = SHA256()
        outer.update(self._opad)
        outer.update(inner_digest)
        return outer.digest()

    def hexdigest(self) -> str:
        return self.digest().hex()

    def compute(self, message: bytes) -> str:
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        inner = SHA256()
        inner.update(self._ipad)
        inner.update(bytes(message))
        outer = SHA256()
        outer.update(self._opad)
        outer.update(inner.digest())
        return outer.hexdigest()
