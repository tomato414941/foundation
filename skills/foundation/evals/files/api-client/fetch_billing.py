#!/usr/bin/env python3
"""Fetch recent invoices from an external billing API."""

import json
import urllib.request

API_URL = "https://api.example.test/v1/invoices"


def fetch_invoices(api_key: str) -> list[dict]:
    request = urllib.request.Request(
        API_URL,
        headers={"Authorization": f"Bearer {api_key}"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> None:
    # TODO: obtain the API key and print the invoice count.
    raise NotImplementedError("Configure API key loading")


if __name__ == "__main__":
    main()
