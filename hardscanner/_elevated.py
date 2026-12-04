"""Absolute-path entry point executed with Python -I after OS authentication."""

import sys
from pathlib import Path

# Isolated Python deliberately excludes the working directory. Import exactly
# this installation; pkexec may have changed cwd to the administrator's home.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hardscanner.elevation import elevated_main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(elevated_main())
