from pathlib import Path

import pytest

SAMPLE = (
    Path(__file__).parent.parent / "examples" / "sample_flow_logs.txt"
).read_text()


@pytest.fixture
def sample_logs() -> str:
    return SAMPLE
