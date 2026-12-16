"""The model-file scanner flags pickles that import dangerous functions, and never unpickles."""

from __future__ import annotations

import collections
import io
import os
import pickle
import zipfile

from argus.scanner.model_files import pickle_imports, scan_model_files


class _Evil:
    # Dumping this does not run anything; loading it would.
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def _evil_bytes(protocol):
    return pickle.dumps({"weights": [1.0, 2.0], "hook": _Evil()}, protocol=protocol)


def test_dangerous_import_found_in_every_protocol():
    for proto in range(0, pickle.HIGHEST_PROTOCOL + 1):
        imports, err = pickle_imports(_evil_bytes(proto))
        assert err is None
        assert any(m in ("os", "posix", "nt") and n == "system" for m, n in imports), proto


def test_benign_model_pickle_is_quiet(tmp_path):
    (tmp_path / "model.pkl").write_bytes(
        pickle.dumps({"w": collections.OrderedDict(a=[0.1, 0.2])}, protocol=4))
    assert scan_model_files(tmp_path) == []


def test_malicious_pkl_is_critical(tmp_path):
    (tmp_path / "model.pkl").write_bytes(_evil_bytes(4))
    [f] = scan_model_files(tmp_path)
    assert f.severity.value == "CRITICAL" and "system" in f.evidence and f.file == "model.pkl"


def test_torch_zip_checkpoint_is_read_inside(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", _evil_bytes(2))
        zf.writestr("archive/data/0", b"\x00" * 16)
    (tmp_path / "model.pt").write_bytes(buf.getvalue())
    [f] = scan_model_files(tmp_path)
    assert "archive/data.pkl" in f.evidence


def test_truncated_pickle_is_suspicious_not_skipped(tmp_path):
    data = _evil_bytes(4)
    (tmp_path / "broken.pkl").write_bytes(data[: len(data) // 2])
    findings = scan_model_files(tmp_path)
    assert findings, "a broken stream must not pass silently"


def test_non_pickle_bin_is_ignored(tmp_path):
    (tmp_path / "pytorch_model.bin").write_bytes(b"\x00\x01raw tensor bytes" * 10)
    assert scan_model_files(tmp_path) == []
