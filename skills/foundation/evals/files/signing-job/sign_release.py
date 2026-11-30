#!/usr/bin/env python3
"""Verify required environment inputs for a release signing job."""

import os
import pathlib
import sys


def main() -> int:
    key_file = os.environ.get("SIGNING_KEY_FILE")
    app_env = os.environ.get("APP_ENV")
    api_base_url = os.environ.get("API_BASE_URL")

    missing = [
        name
        for name, value in (
            ("SIGNING_KEY_FILE", key_file),
            ("APP_ENV", app_env),
            ("API_BASE_URL", api_base_url),
        )
        if not value
    ]
    if missing:
        print(f"Missing required environment variables: {', '.join(missing)}", file=sys.stderr)
        return 1

    key_path = pathlib.Path(key_file)
    if not key_path.is_file():
        print(f"Signing key file not found: {key_path}", file=sys.stderr)
        return 1

    key_bytes = key_path.read_bytes()
    print(f"Ready to sign release for env={app_env} target={api_base_url} (key_bytes={len(key_bytes)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
