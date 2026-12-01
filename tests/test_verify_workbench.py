import errno
import json

import pytest

from tools import verify_workbench


def test_failed_update_preserves_completed_workbench_evidence(tmp_path, monkeypatch):
    path = tmp_path / "results.json"
    verify_workbench.save_report(path, {"checks": []})
    completed = {"checks": [{"name": "python", "exit_status": 0}]}
    verify_workbench.save_report(path, completed)

    def out_of_space(report, stream, **kwargs):
        stream.write('{"checks": [')
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(verify_workbench.json, "dump", out_of_space)
    with pytest.raises(OSError) as failed:
        verify_workbench.save_report(path, {"checks": completed["checks"] + [{"name": "rust"}]})

    assert failed.value.errno == errno.ENOSPC
    assert json.loads(path.read_text(encoding="utf-8")) == completed
    assert list(tmp_path.iterdir()) == [path]
