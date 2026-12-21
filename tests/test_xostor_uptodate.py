# -*- coding: utf-8 -*-
"""XOSTOR Faulty Resources: once something is faulty, any resource left with no UpToDate
copy anywhere is named - the faulty listing alone does not say a volume has no good data
left to read."""

import collector
import checks
import model
from result import FLAG, OK

from test_backup_routes import FakeXe


def fact(value):
    return {"ok": True, "value": value}


def err(error):
    return {"ok": False, "error": error}


def pool(**facts):
    p = model.Pool()
    p.payload = dict(facts)
    return p


FAULTY = """+--------------------------------------------------------------------------+
| ResourceName | Node  | Layers       | Usage  | Conns | State                  |
|==========================================================================|
| xcp-volume-d3 | xcp01 | DRBD,STORAGE | Unused | Ok    | Diskless, SkipDisk (R) |
| xcp-volume-d3 | xcp02 | DRBD,STORAGE | Unused | Ok    | Diskless, SkipDisk (R) |
| xcp-volume-15 | xcp01 | DRBD,STORAGE | Unused | Ok    | Diskless, SkipDisk (R) |
+--------------------------------------------------------------------------+
"""

# trimmed from a real cluster: d3 has nothing but Diskless and SkipDisk rows (its plain
# Diskless client on xcp05 is not in the faulty listing at all); 15 is the same; 12 has a
# SkipDisk client but an UpToDate copy on xcp03, so it is merely faulty
FULL = """+--------------------------------------------------------------------------+
| ResourceName | Node  | Layers       | Usage  | Conns | State                  |
|==========================================================================|
| xcp-volume-12 | xcp01 | DRBD,STORAGE | Unused | Ok    | Diskless, SkipDisk (R) |
| xcp-volume-12 | xcp03 | DRBD,STORAGE | Unused | Ok    |               UpToDate |
| xcp-volume-15 | xcp01 | DRBD,STORAGE | Unused | Ok    | Diskless, SkipDisk (R) |
| xcp-volume-15 | xcp02 | DRBD,STORAGE | Unused | Ok    |               Diskless |
| xcp-volume-d3 | xcp01 | DRBD,STORAGE | Unused | Ok    | Diskless, SkipDisk (R) |
| xcp-volume-d3 | xcp02 | DRBD,STORAGE | Unused | Ok    | Diskless, SkipDisk (R) |
| xcp-volume-d3 | xcp05 | DRBD,STORAGE | Unused | Ok    |               Diskless |
| xcp-volume-ok | xcp04 | DRBD,STORAGE | Unused | Ok    |             TieBreaker |
| xcp-volume-ok | xcp05 | DRBD,STORAGE | Unused | Ok    |               UpToDate |
+--------------------------------------------------------------------------+
"""

EMPTY = """+------------------------------------------------------+
| ResourceName | Node | Port | Usage | Conns | State |
|======================================================|
+------------------------------------------------------+
"""


def test_resources_with_no_uptodate_copy_are_named_with_every_replica():
    lost = checks._linstor_no_uptodate(FULL)
    assert lost == [
        ("xcp-volume-15", [("xcp01", "Diskless, SkipDisk (R)"), ("xcp02", "Diskless")]),
        ("xcp-volume-d3", [("xcp01", "Diskless, SkipDisk (R)"),
                           ("xcp02", "Diskless, SkipDisk (R)"), ("xcp05", "Diskless")]),
    ]


def test_an_unreadable_full_listing_names_nobody_rather_than_none():
    assert checks._linstor_no_uptodate("") is None
    assert checks._linstor_no_uptodate("+---+\n| Node | State |\n|===|\n| a | b |\n") is None


def test_the_line_says_how_many_have_no_uptodate_copy():
    line = checks.xostor_faulty_resources(pool(linstor_faulty=fact(FAULTY),
                                               linstor_resources=fact(FULL)))
    assert line.status == FLAG
    assert "2 Resources With No UpToDate Copy" in line.text
    assert line.detail_text.startswith(FAULTY.rstrip("\n"))
    assert "  xcp-volume-d3\n    xcp01: Diskless, SkipDisk (R)\n" in line.detail_text
    assert "    xcp05: Diskless" in line.detail_text
    assert "xcp-volume-12" not in line.detail_text.split("no UpToDate copy anywhere")[1]


def test_faulty_but_every_resource_still_has_an_uptodate_copy():
    healthy = FULL.replace("|               Diskless |", "|               UpToDate |")
    line = checks.xostor_faulty_resources(pool(linstor_faulty=fact(FAULTY),
                                               linstor_resources=fact(healthy)))
    assert line.status == FLAG
    assert "No UpToDate Copy" not in line.text and "no UpToDate copy" not in line.detail_text


def test_a_full_listing_that_did_not_come_back_is_said_not_hidden():
    line = checks.xostor_faulty_resources(pool(linstor_faulty=fact(FAULTY),
                                               linstor_resources=err("linstor r l failed (rc 1)")))
    assert line.status == FLAG
    assert "could not check" in line.text
    assert "not checked (linstor r l failed (rc 1))" in line.detail_text


def test_nothing_faulty_needs_no_full_listing():
    assert checks.xostor_faulty_resources(pool(linstor_faulty=fact(EMPTY))).status == OK


def _collect(monkeypatch, faulty):
    asked = []

    def fake(controllers, args, timeout=None):
        asked.append(list(args))
        if args == ["r", "l", "--faulty"]:
            return collector.fact(faulty)
        if args == ["r", "l"]:
            return collector.fact(FULL)
        return collector.err("not stubbed")

    monkeypatch.setattr(collector, "xe", FakeXe({"pool-list": (1, ""), "sr-list": (0, "sr-1")}))
    monkeypatch.setattr(collector, "_qcow2_vdis", lambda uuids, cap: (collector.fact([]), 0))
    monkeypatch.setattr(collector, "_linstor", fake)
    return collector.collect_pool({}, ""), asked


def test_the_full_listing_is_asked_for_only_once_something_is_faulty(monkeypatch):
    out, asked = _collect(monkeypatch, FAULTY)
    assert ["r", "l"] in asked
    assert out["linstor_resources"] == collector.fact(FULL)

    out, asked = _collect(monkeypatch, EMPTY)
    assert ["r", "l"] not in asked
    assert "linstor_resources" not in out
