import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# The sample IPS log is written in UTC. Pin the interpretation so the suite
# gives the same result on a laptop in PT and on a CI runner in UTC -- the
# exact class of bug SOC_IPS_LOG_TZ exists to prevent.
os.environ.setdefault("SOC_IPS_LOG_TZ", "UTC")

SAMPLES = ROOT / "samples"


@pytest.fixture
def sample_ips_log() -> str:
    return str(SAMPLES / "ips_events.log")


@pytest.fixture
def sample_access_log() -> str:
    return str(SAMPLES / "access.log")


@pytest.fixture
def store(tmp_path):
    from soc_core.store import EventStore

    with EventStore(str(tmp_path / "events.db")) as s:
        yield s
