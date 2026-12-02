import hashlib
import logging
import os
import re
import secrets

logger = logging.getLogger(__name__)


def get_min_length() -> int:
    
    raw_value = os.environ.get("MIN_PASSWORD_LENGTH", "8")
    try:
        min_len = int(raw_value)
    except ValueError as exc:
        raise ValueError("MIN_PASSWORD_LENGTH must be an integer") from exc

    if min_len < 4:
        raise ValueError("MIN_PASSWORD_LENGTH must be at least 4")
    return min_len


def check_strength(password: str) -> tuple[int, list[str]]:

    if not isinstance(password, str) or not password:
        logger.warning("Empty or non-string password passed to check_strength")
        raise ValueError("password must be a non-empty string")

    min_len = get_min_length()
    rules = {
        f"{min_len}+ characters": len(password) >= min_len,
        "lowercase": bool(re.search(r"[a-z]", password)),
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "symbol": bool(re.search(r"[^\w\s]", password)),
    }
    missing = [name for name, passed in rules.items() if not passed]
    score = len(rules) - len(missing)
    logger.info("Password evaluated with score %d/5", score)
    return score, missing


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:

    if not isinstance(password, str) or not password:
        logger.warning("Invalid password provided for hashing")
        raise ValueError("password must be a non-empty string")

    actual_salt = salt if salt is not None else os.urandom(16)
    if len(actual_salt) < 8:
        raise ValueError("salt must be at least 8 bytes")

    digest = hashlib.scrypt(password.encode("utf-8"), salt=actual_salt, n=2**14, r=8, p=1)
    logger.info("Password hashed successfully")
    return actual_salt.hex(), digest.hex()


def generate_token(length: int = 16) -> str:

    if isinstance(length, bool) or not isinstance(length, int) or length < 8:
        logger.warning("Invalid token length requested: %s", length)
        raise ValueError("length must be an integer >= 8")

    return secrets.token_urlsafe(length)