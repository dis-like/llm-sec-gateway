"""CLI module entrypoint: ``python -m mcp_scanner <target>``."""

from mcp_scanner.scanner import main

if __name__ == "__main__":
    raise SystemExit(main())
