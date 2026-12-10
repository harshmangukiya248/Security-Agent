"""secscout: a target-agnostic security scanner (profile, scan, triage, report)."""

__version__ = "0.1.0"

from secscout.engine import scan  # noqa: E402
from secscout.models import Finding, ScanReport  # noqa: E402
from secscout.scope import ScopeViolation  # noqa: E402

__all__ = ["Finding", "ScanReport", "ScopeViolation", "__version__", "scan"]
