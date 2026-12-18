import pytest

from src.adapters.base import Adapter
from src.schema import UnifiedAlert


class FakeAdapter(Adapter):
    """Minimal adapter used only in this test."""

    def convert(self, record, idx):
        return UnifiedAlert(
            alert_id=f"fake-{idx:04d}",
            timestamp=record["time"],
            source="fake",
            rule_name=record["rule"],
            rule_severity="low",
            raw_log=record,
        )


def test_adapter_is_abstract():
    with pytest.raises(TypeError):
        Adapter()


def test_convert_all_numbers_from_one():
    records = [
        {"time": "2020-09-21T19:03:43Z", "rule": "Rule A"},
        {"time": "2020-09-21T19:04:10Z", "rule": "Rule B"},
    ]
    alerts = FakeAdapter().convert_all(records)
    assert [a.alert_id for a in alerts] == ["fake-0001", "fake-0002"]
    assert all(isinstance(a, UnifiedAlert) for a in alerts)
