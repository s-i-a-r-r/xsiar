"""Optional desktop entry. The Python library and CLI have no Qt dependency."""

import sys


def main():
    try:
        from .desktop import launch
    except ImportError:
        print(
            'Install the GUI extra with python -m pip install ".[gui]" from the repository.',
            file=sys.stderr,
        )
        return 1
    return launch()
