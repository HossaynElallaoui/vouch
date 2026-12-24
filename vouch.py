#!/usr/bin/env python3
"""Entry point for the `vouch` CLI."""

from __future__ import annotations

import sys

from vouch.cli import main

if __name__ == "__main__":
    sys.exit(main())
