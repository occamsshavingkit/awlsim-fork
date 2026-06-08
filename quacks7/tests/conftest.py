# -*- coding: utf-8 -*-
#
# QuackS7 test suite -- shared pytest fixtures.
#
# Log-isolation fixture: redirect gap_log and reject_log writes away from the
# live /var/lib/quacks7 directories so test runs never pollute the real
# worklist.
#
# Both modules honour QUACKS7_LOG_DIR (checked first) and also have
# _PRIMARY_DIR / _FALLBACK_DIR defaults.  Tests in test_reject_log.py already
# patch _PRIMARY_DIR / _FALLBACK_DIR directly; those tests do NOT set
# QUACKS7_LOG_DIR.  The fixture below redirects via _PRIMARY_DIR so the two
# isolation paths are compatible (the env-var path would shadow _PRIMARY_DIR
# if QUACKS7_LOG_DIR were also set here).
#

import pathlib
import pytest


@pytest.fixture(autouse=True)
def _isolate_quacks7_logs(tmp_path, monkeypatch):
    """Redirect gap_log and reject_log to tmp_path for every test.

    Only applies when the test has not already patched _PRIMARY_DIR itself
    (test_reject_log.py patches it inside each test method using
    unittest.mock.patch.object, so those tests are unaffected as long as we
    don't also set QUACKS7_LOG_DIR — that would take priority).
    """
    try:
        import quacks7.mc7.gap_log as gap_log
        monkeypatch.setattr(gap_log, "_PRIMARY_DIR",
                            pathlib.Path(str(tmp_path)) / "mc7-gaps")
        monkeypatch.setattr(gap_log, "_FALLBACK_DIR",
                            pathlib.Path(str(tmp_path)) / "mc7-gaps-fb")
        monkeypatch.setattr(gap_log, "_resolved_dir", None)
    except ImportError:
        pass
    try:
        import quacks7.mc7.reject_log as reject_log
        monkeypatch.setattr(reject_log, "_PRIMARY_DIR",
                            pathlib.Path(str(tmp_path)) / "reject-log")
        monkeypatch.setattr(reject_log, "_FALLBACK_DIR",
                            pathlib.Path(str(tmp_path)) / "reject-log-fb")
        monkeypatch.setattr(reject_log, "_resolved_dir", None)
    except ImportError:
        pass
