import pytest

from passcheck.checker import (
    check_strength,
    generate_token,
    get_min_length,
    hash_password,
)


def test_check_strength_strong() -> None:
    score, missing = check_strength("Strong!Pass1")
    assert score == 5
    assert missing == []


def test_check_strength_weak_and_edge_cases() -> None:
    score, missing = check_strength("abc")
    assert score == 1
    assert "8+ characters" in missing
    assert "uppercase" in missing
    assert "digit" in missing
    assert "symbol" in missing

    with pytest.raises(ValueError):
        check_strength("")


def test_hash_password_deterministic_with_salt() -> None:
    salt = b"12345678"
    salt_hex_1, digest_1 = hash_password("Secret123!", salt=salt)
    salt_hex_2, digest_2 = hash_password("Secret123!", salt=salt)
    assert salt_hex_1 == salt.hex()
    assert salt_hex_2 == salt.hex()
    assert digest_1 == digest_2


def test_hash_password_edge_cases() -> None:
    with pytest.raises(ValueError):
        hash_password("")
    with pytest.raises(ValueError):
        hash_password("Valid123!", salt=b"short")


def test_generate_token_and_edge_cases() -> None:
    token = generate_token(16)
    assert isinstance(token, str)
    assert len(token) >= 16

    with pytest.raises(ValueError):
        generate_token(4)
    with pytest.raises(ValueError):
        generate_token(True)


def test_get_min_length_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MIN_PASSWORD_LENGTH", "12")
    assert get_min_length() == 12

    monkeypatch.setenv("MIN_PASSWORD_LENGTH", "not-a-number")
    with pytest.raises(ValueError):
        get_min_length()