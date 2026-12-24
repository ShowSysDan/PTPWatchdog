import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "netd"))


@pytest.fixture
def netd(monkeypatch, tmp_path):
    """The helper module with its config in a temporary folder."""
    import ptpwatchdog_netd as mod
    monkeypatch.setattr(mod, "CONFIG", str(tmp_path / "network.json"))
    monkeypatch.setattr(mod, "INTERFACES", str(tmp_path / "interfaces"))
    monkeypatch.setattr(mod, "PROC_NET", str(tmp_path / "proc"))
    monkeypatch.setattr(mod, "RESOLV_CONF", str(tmp_path / "resolv.conf"))
    return mod
