from abc import ABC, abstractmethod

from utils.platform_utils import Vulnerability


class Scanner(ABC):
    """Base class for all vulnerability scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable name of this scanner."""

    @abstractmethod
    def scan(self) -> list[Vulnerability]:
        """Run the scan and return found vulnerabilities."""
