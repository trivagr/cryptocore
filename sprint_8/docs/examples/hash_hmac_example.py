"""Пример вычисления SHA-256, SHA3-256 и HMAC-SHA256."""

from __future__ import annotations

from sprint_8.src.hash.sha256 import SHA256
from sprint_8.src.hash.sha3_256 import SHA3_256
from sprint_8.src.mac.hmac import HMAC

KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
MESSAGE = b"CryptoCore hash and HMAC example"


def main() -> None:
    """Вывести хеши и HMAC для тестового сообщения."""
    sha256 = SHA256()
    sha256.update(MESSAGE)
    sha3 = SHA3_256()
    sha3.update(MESSAGE)

    mac = HMAC(KEY)
    mac.update(MESSAGE)

    print(f"sha256={sha256.hexdigest()}")
    print(f"sha3_256={sha3.hexdigest()}")
    print(f"hmac_sha256={mac.hexdigest()}")


if __name__ == "__main__":
    main()
