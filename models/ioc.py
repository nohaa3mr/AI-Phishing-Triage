from dataclasses import dataclass


@dataclass(frozen=True)
class IOC:
    """A normalized indicator of compromise."""

    ioc_type: str
    value: str
    normalized_value: str
    source: str
    evidence: str
