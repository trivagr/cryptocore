from __future__ import annotations


class SHA3_256:
    name = "sha3-256"
    digest_size = 32
    block_size = 136

    def __init__(self) -> None:
        pass

    def update(self, data: bytes) -> None:
        raise NotImplementedError("SHA3-256 is not implemented yet")

    def digest(self) -> bytes:
        raise NotImplementedError("SHA3-256 is not implemented yet")

    def hexdigest(self) -> str:
        return self.digest().hex()
