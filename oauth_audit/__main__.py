"""Allow ``python -m oauth_audit``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
