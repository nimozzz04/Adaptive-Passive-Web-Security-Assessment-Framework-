import pytest

import live_intelligence_validation


def test_live_intelligence_validation_requires_explicit_opt_in(monkeypatch):
    monkeypatch.delenv("RUN_LIVE_INTELLIGENCE_VALIDATION", raising=False)
    with pytest.raises(RuntimeError, match="RUN_LIVE_INTELLIGENCE_VALIDATION=1"):
        live_intelligence_validation.run_live_validation()
