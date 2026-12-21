"""Пример получения ключа из пароля (PBKDF2) и иерархии ключей."""

from __future__ import annotations

from sprint_8.src.kdf import derive_key, pbkdf2_hmac_sha256, resolve_salt

PASSWORD = "MySecurePassword123!"
SALT = bytes.fromhex("a1b2c3d4e5f601234567890123456789")


def main() -> None:
    """Показать PBKDF2, случайный salt и производные ключи по контекстам."""
    master_key = pbkdf2_hmac_sha256(PASSWORD, SALT, 1000, 32)
    print(f"pbkdf2_master={master_key.hex()}")

    random_salt = resolve_salt(None)
    print(f"random_salt_len={len(random_salt)}")

    encryption_key = derive_key(master_key, "encryption", 32)
    authentication_key = derive_key(master_key, "authentication", 32)
    print(f"encryption_key={encryption_key.hex()}")
    print(f"authentication_key={authentication_key.hex()}")
    print(f"contexts_differ={encryption_key != authentication_key}")


if __name__ == "__main__":
    main()
