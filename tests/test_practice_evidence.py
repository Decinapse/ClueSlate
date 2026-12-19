"""Regression tests for evidence comparison and per-question citations."""
from hashlib import sha256

import pytest

from test_core import app, case
from clueslate.lab.cases import LABS
from clueslate.lab.progress import load
from clueslate.ui.pages.practice import Compare, PracticePage, first_difference


@pytest.mark.parametrize("left,right,first,second", [
    (b"abc", b"ab ", "0x63 ('c')", "0x20 (space)"),
    (b"ab", b"ab ", "end of file", "0x20 (space)"),
    (b"abc", b"ab", "0x63 ('c')", "end of file"),
    (b"ab\r\n", b"ab\n", "0x0D (carriage return)", "0x0A (line feed)"),
    (b"ab\x00", b"ab\xff", "0x00", "0xFF"),
])
def test_first_byte(left, right, first, second):
    result = first_difference(left, right)
    assert "byte 3 (offset 2)" in result
    assert f"First file {first}" in result
    assert f"Second file {second}" in result
    assert "Every byte matches" in first_difference(left, left)
    assert "byte 1 (offset 0)" in first_difference(b"", b"x")


def test_changed_selection_discards_temporary_space(app):
    lab = LABS[0]
    dlg = Compare(lab, 0, None)
    try:
        assert "('W')" in dlg.difference.text() and "('E')" in dlg.difference.text()
        dlg.selectors[1].setCurrentIndex(2)
        assert "Every byte matches" in dlg.difference.text()
        dlg.modify.click()
        assert "end of file" in dlg.difference.text() and "space" in dlg.difference.text()
        assert dlg.values[1].text() == sha256(lab.files[2].data + b" ").hexdigest()
        dlg.selectors[0].setCurrentIndex(1)
        assert not dlg.modify.isChecked()
        assert dlg.values[1].text() == lab.files[2].digest
        dlg.modify.click()
        dlg.selectors[1].setCurrentIndex(1)
        assert not dlg.modify.isChecked()
        assert dlg.status.text().startswith("Same bytes")
    finally:
        dlg.close()


def test_cite_open_record_and_resume(app, case):
    page = PracticePage(case)
    try:
        page.refresh()
        page.cards[0].click()
        assert "choose an answer and cite an exhibit" in page.readiness.text()
        page.picker.setCurrentIndex(1)
        assert page.cite_open.text() == "Cite B"
        page.cite_open.click()
        assert not page.next.isEnabled() and "choose an answer" in page.readiness.text()
        page.picker.setCurrentIndex(2)
        assert page.citation.currentIndex() == 2
        page.options[1].click()
        assert page.next.isEnabled() and "exhibit B" in page.readiness.text()
        page.next.click()
        assert not page.next.isEnabled() and page.citation.currentIndex() == 0
        page.options[0].click()
        assert "cite an exhibit" in page.readiness.text()
        page.picker.setCurrentIndex(0)
        page.cite_open.click()
        assert load(case.db, LABS[0]).answers[:2] == [[1, "B"], [0, "A"]]
        page.citation.setCurrentIndex(0)
        assert not page.next.isEnabled()
        page.prev.click()
        assert page.next.isEnabled() and page.citation.currentIndex() == 2
        assert page.next.accessibleDescription() == page.readiness.text()
        page.home()
        page.open_lab(0)
        assert "exhibit B" in page.readiness.text()
    finally:
        page.close()
