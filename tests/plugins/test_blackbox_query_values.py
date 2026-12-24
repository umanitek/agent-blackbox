"""``kernel.query_values``: the one reader of the values a caller wrote in a request's query.

Every route reads a page cursor and a number the same way, so a value one route refuses is never read as something
else by another (the review of the v1 routes: three readers had grown, each with its own gaps).

Contracts:
* ``page_offset``: absent is 0; ASCII digits are the number (a longer one than ``int`` reads is the ceiling); anything
  else (``"²"``, ``"-1"``, ``"1.5"``, Arabic digits) is ``BadQueryValue`` naming the parameter;
* ``finite_number``: absent is 0; an ASCII number that parses and is finite is that number; ``nan``, ``inf``, an
  overflow (``1e999``), text, and what ``float`` reads but no caller writes (Arabic digits, ``1_000``, spaces) is
  ``BadQueryValue`` naming the parameter;
* ``finite_numbers``: a query's named numbers, refused at the first that is not one, by its name.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import query_values


@pytest.mark.parametrize("cursor, offset", [(None, 0), ("", 0), ("0", 0), ("40", 40), ("1" * 5000, query_values.CEILING)])
def test_a_page_cursor_is_its_ascii_digits(cursor, offset):
    assert query_values.page_offset(cursor) == offset


@pytest.mark.parametrize("cursor", ["²", "-1", "1.5", "٣", "abc", " 4"])
def test_anything_else_is_not_a_cursor(cursor):
    with pytest.raises(query_values.BadQueryValue) as refused:
        query_values.page_offset(cursor, "after")
    assert refused.value.param == "after"


@pytest.mark.parametrize("text, number", [(None, 0.0), ("", 0.0), ("3", 3.0), ("2.5", 2.5), ("1e3", 1000.0)])
def test_a_finite_number_is_that_number(text, number):
    assert query_values.finite_number(text, "wait") == number


@pytest.mark.parametrize("text", ["nan", "NaN", "inf", "-inf", "1e999", "ten", "٣", "1_000", "١٢", " 3", "3\n", "-4", "+4"])
def test_a_number_that_is_not_finite_is_refused_by_name(text):
    with pytest.raises(query_values.BadQueryValue) as refused:
        query_values.finite_number(text, "wait")
    assert refused.value.param == "wait"


def test_a_querys_numbers_are_refused_at_the_first_that_is_not_one():
    query = {"limit": "20", "wait": "nan", "since": "inf"}
    with pytest.raises(query_values.BadQueryValue) as refused:
        query_values.finite_numbers(query, "limit", "wait", "since")
    assert refused.value.param == "wait"
    assert query_values.finite_numbers({"limit": "20"}, "limit", "wait") == {"limit": 20.0, "wait": 0.0}


@pytest.mark.parametrize("text, number", [(None, None), ("", None), ("0", 0), ("40", 40), ("9" * 5000, query_values.CEILING)])
def test_a_whole_value_is_its_number_and_none_when_left_out(text, number):
    assert query_values.whole_value(text, "limit") == number


@pytest.mark.parametrize("text", ["²", "٣", "-1", "+1", "1.5", "abc", " 4", "4 "])
def test_a_whole_value_that_is_not_ascii_digits_is_refused_by_name(text):
    with pytest.raises(query_values.BadQueryValue) as refused:
        query_values.whole_value(text, "limit")
    assert refused.value.param == "limit"
