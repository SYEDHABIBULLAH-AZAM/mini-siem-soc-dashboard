"""Streamlit Community Cloud entry point for the synthetic demo."""

import sys
from pathlib import Path

# Streamlit can put the entry point directory ahead of the repository root.
repo_root = str(Path(__file__).resolve().parents[1])
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

from app import main


if __name__ == "__main__":
    main(synthetic_only=True)
