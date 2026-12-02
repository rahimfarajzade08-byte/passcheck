import argparse
import logging
import sys

from passcheck.checker import check_strength, generate_token, hash_password

logger = logging.getLogger(__name__)

def main() -> int:

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    parser = argparse.ArgumentParser(description="Password strength and hashing utility")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_cmd = subparsers.add_parser("check", help="Check password strength")
    check_cmd.add_argument("password", help="Password to evaluate")

    hash_cmd = subparsers.add_parser("hash", help="Hash a password with scrypt")
    hash_cmd.add_argument("password", help="Password to hash")

    token_cmd = subparsers.add_parser("token", help="Generate a random URL-safe token")
    token_cmd.add_argument("--length", type=int, default=16, help="Number of random bytes")

    args = parser.parse_args()

    try:
        if args.command == "check":
            score, missing = check_strength(args.password)
            print(f"Score: {score}/5")
            if missing:
                print("Missing:", ", ".join(missing))
        elif args.command == "hash":
            salt_hex, digest_hex = hash_password(args.password)
            print(f"Salt: {salt_hex}")
            print(f"Hash: {digest_hex}")
        elif args.command == "token":
            print(generate_token(args.length))
    except ValueError as err:
        logger.error("%s", err)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())