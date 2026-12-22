"""``python -m app.nvd`` entry point."""

import sys

from app.nvd.cli import main

if __name__ == "__main__":
    sys.exit(main())
