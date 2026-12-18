"""Optional desktop entry. The Python library and CLI have no Qt dependency."""

import sys

from . import __version__


def main():
    try:
        from .desktop import launch
    except ImportError:
        package = (
            ".[gui]"
            if __version__ == "source" or ".dev" in __version__
            else f"xsiar[gui]=={__version__}"
        )
        print(
            f'Install desktop support in the same environment with python -m pip install "{package}". '
            "For a source build, run this in the checkout. Then run xsiar gui.",
            file=sys.stderr,
        )
        return 1
    return launch()
