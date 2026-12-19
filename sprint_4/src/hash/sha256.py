from __future__ import annotations


class SHA256:
    name = "sha256"
    digest_size = 32
    block_size = 64

    def __init__(self) -> None:
        pass

    def update(self, data: bytes) -> None:
        raise NotImplementedError("SHA-256 is not implemented yet")

    def digest(self) -> bytes:
        raise NotImplementedError("SHA-256 is not implemented yet")

    def hexdigest(self) -> str:
        return self.digest().hex()
