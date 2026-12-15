"""--depth presets map onto real scan switches (previously the flag was ignored)."""

import pytest

from argus.pipeline import apply_depth


def test_no_depth_leaves_flags_alone():
    assert apply_depth(None, deep=False, no_llm=False, taint=False) == (False, False, False)


def test_quick_skips_the_ai_layer():
    assert apply_depth("quick", deep=False, no_llm=False, taint=False) == (False, True, False)


def test_quick_never_removes_an_explicit_deep_flag():
    deep, no_llm, taint = apply_depth("Quick", deep=True, no_llm=False, taint=False)
    assert deep and not no_llm


def test_standard_is_the_default_ai_triage():
    assert apply_depth("standard", deep=False, no_llm=False, taint=False) == (False, False, False)


def test_deep_adds_review_and_taint():
    assert apply_depth("deep", deep=False, no_llm=False, taint=False) == (True, False, True)


def test_unknown_depth_is_rejected():
    with pytest.raises(ValueError):
        apply_depth("extreme", deep=False, no_llm=False, taint=False)
