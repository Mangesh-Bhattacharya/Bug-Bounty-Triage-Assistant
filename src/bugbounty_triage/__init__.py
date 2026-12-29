"""Bug bounty triage assistant: dedupe, lab checklist, CVSS, ticket."""
from .cvss import cvss31_base_score, cvss40_base_score, severity
from .triage import deduplicate, load_existing, load_report, ticket_markdown, triage

__all__ = [
           "cvss31_base_score",
           "cvss40_base_score",
           "deduplicate",
           "load_existing",
           "load_report",
           "severity",
           "ticket_markdown",
           "triage",
]
__version__ = "0.1.0"
