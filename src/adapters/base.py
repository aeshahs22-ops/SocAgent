"""Abstract Adapter interface. Only code in src/adapters/ knows about data sources."""
from abc import ABC, abstractmethod

from src.schema import UnifiedAlert


class Adapter(ABC):
    """Turns records from one data source into UnifiedAlert objects."""

    @abstractmethod
    def convert(self, record: dict, idx: int) -> UnifiedAlert:
        """Convert one raw record. idx is its position (from 1); adapters with
        content-based IDs, like SigmaAdapter, may ignore it."""

    def convert_all(self, records: list[dict]) -> list[UnifiedAlert]:
        """Convert every record, passing positions 1, 2, 3, ... as idx."""
        return [self.convert(rec, idx) for idx, rec in enumerate(records, start=1)]
