"""jwtdoctor — diagnose a JWT locally instead of pasting it into a website."""

from jwtdoctor.core import Issue, Report, check

__version__ = "0.1.0"
__all__ = ["Issue", "Report", "__version__", "check"]
