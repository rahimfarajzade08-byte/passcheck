# passcheck

A small command-line utility for checking password strength, hashing passwords with scrypt, and generating URL-safe tokens.

## Requirements (User Stories)

1. **Check password strength**
   - *Story:* As a user, I want to check if my password meets basic complexity rules, so that I avoid weak passwords.
   - *Acceptance criteria:* Returns a score from 0 to 5 and lists any missing rules (minimum length, lowercase, uppercase, digit, symbol).

2. **Configure minimum length via environment**
   - *Story:* As an administrator, I want to set the minimum password length through an environment variable, so that policy changes do not require editing source code.
   - *Acceptance criteria:* Reads `MIN_PASSWORD_LENGTH` from the environment and defaults to `8` if unset; raises an error if the value is invalid.

3. **Hash passwords safely**
   - *Story:* As a developer, I want to hash passwords with a random salt using scrypt, so that plain-text passwords are never stored.
   - *Acceptance criteria:* Generates a 16-byte random salt when none is provided and returns hex-encoded `(salt, hash)` strings.

4. **Generate secure tokens**
   - *Story:* As a user, I want to generate random URL-safe tokens, so that I can create temporary reset links or API keys.
   - *Acceptance criteria:* Accepts a byte length (minimum 8) and returns a cryptographically random URL-safe string.

5. **Reject invalid inputs clearly**
   - *Story:* As a user, I want clear error messages when I enter empty or invalid arguments, so that I know how to fix my input.
   - *Acceptance criteria:* Raises `ValueError` for empty passwords or out-of-range lengths and logs validation warnings.

## Design

- `src/passcheck/checker.py`: Core pure functions (`get_min_length`, `check_strength`, `hash_password`, `generate_token`) with input validation and logging.
- `src/passcheck/main.py`: CLI entry point using `argparse` to run checks, hash a password, or generate a token.
- `tests/test_checker.py`: Unit tests and edge cases written with `pytest`.

## Setup & Usage

```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txtw