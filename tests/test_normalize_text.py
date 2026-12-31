"""normalize_text must keep the exact semantics of the former regex implementation."""

from __future__ import annotations

import re
import sys

import pytest

from argus.models import normalize_text


def _regex_reference(value: str, limit: int) -> str:
    return re.sub(r"\s+", " ", value or "").strip()[:limit]


def test_matches_regex_for_every_code_point():
    mismatched = [
        code
        for code in range(sys.maxunicode + 1)
        if normalize_text(f"a{chr(code)}b{chr(code)}") != _regex_reference(f"a{chr(code)}b{chr(code)}", 100_000)
    ]
    assert mismatched == []


@pytest.mark.parametrize("value", ["", "   ", None, "  a \n\n b\t", "中\u3000文", "a\u200bb"])
@pytest.mark.parametrize("limit", [0, 1, 2, 100])
def test_edges_and_limits(value, limit):
    assert normalize_text(value, limit) == _regex_reference(value, limit)
