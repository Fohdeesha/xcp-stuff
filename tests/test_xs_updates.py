# -*- coding: utf-8 -*-
"""Missing Patches on XenServer, where yum has no enabled repos and xapi has the answer."""

import json
import socket
import threading

import pytest

import checks
import collector
import model
from result import FLAG, OK, UNKNOWN

NOW = 1797206400          # 2026-12-14 00:00:00 UTC
REPO = "741d5f5a-ac15-df3a-a145-2d3f3c6c82e7"

POOL = """uuid ( RO)                : 11111111-1111-1111-1111-111111111111
         repositories (SRW): %s
    last-update-sync ( RO): %s

"""
OLD_POOL = "uuid ( RO)    : 11111111-1111-1111-1111-111111111111\n\n"


def host_rows(**states):
    return "\n\n".join(
        "uuid ( RO)                             : %s\n"
        "                        name-label ( RW): %s\n"
        "     latest-synced-updates-applied ( RO): %s" % (name, name, state)
        for name, state in sorted(states.items()))


UPDATES = {
    "hosts": [
        {"ref": "OpaqueRef:a", "RPMS": [], "updates": [], "livepatches": []},
        {"ref": "OpaqueRef:b", "RPMS": ["xen-1.x86_64", "kernel-2.x86_64"],
         "updates": ["UPDATE-2", "UPDATE-1"], "livepatches": []},
        {"ref": "OpaqueRef:c", "RPMS": ["xen-1.x86_64"], "updates": ["UPDATE-1"],
         "livepatches": []}],
    "updates": [{"id": "UPDATE-1", "title": "Fix xen", "severity": "High"},
                {"id": "UPDATE-2", "title": "", "summary": "Fix kernel"}],
    "hash": "x"}


def line(**over):
    v = {"source": "xapi", "supported": True, "last_sync": "20261213T00:00:00Z",
         "repositories": REPO, "now": NOW, "hosts": host_rows(a="yes", b="yes"),
         "available": {"behind": 0, "packages": 0, "updates": []}, "available_error": ""}
    v.update(over)
    p = model.Pool()
    p.payload = {"yum_check": {"ok": True, "value": v}}
    return checks.missing_patches(p)


# --------------------------------------------------------------------------------------
# the report line
# --------------------------------------------------------------------------------------

def test_up_to_date_says_when_it_last_synced():
    got = line()
    assert got.status == OK
    assert "0 (last synced 1d 0h ago)" in got.text


def test_an_update_two_hosts_miss_is_counted_once():
    got = line(hosts=host_rows(a="yes", b="no", c="no"),
               available=collector.parse_xs_updates(json.dumps(UPDATES)))
    assert got.status == FLAG
    assert "2 available on 2 of 3 hosts" in got.text
    assert "Not up to date: b, c" in got.detail_text
    assert "UPDATE-1 [High] Fix xen" in got.detail_text
    assert "UPDATE-2 Fix kernel" in got.detail_text


def test_a_member_that_cannot_count_still_names_the_hosts():
    got = line(hosts=host_rows(a="yes", b="no"), available=None,
               available_error="only the pool master can count them")
    assert got.status == FLAG
    assert "Available on 1 of 2 hosts (not counted: only the pool master" in got.text
    assert "Not up to date: b" in got.detail_text
    assert line(available=None, available_error="timed out").status == OK


def test_pending_packages_that_belong_to_no_update_are_not_zero():
    got = line(hosts=host_rows(a="no"), available={"behind": 1, "packages": 3, "updates": []})
    assert got.status == FLAG and "3 packages available on 1 of 1 host" in got.text


def test_pending_updates_flag_even_when_the_hosts_could_not_be_read():
    got = line(hosts="", available=collector.parse_xs_updates(json.dumps(UPDATES)))
    assert got.status == FLAG and "2 available (" in got.text


@pytest.mark.parametrize("over, why", [
    ({"supported": False}, "does not track"),
    ({"repositories": ""}, "no update channel"),
    ({"last_sync": "19700101T00:00:00Z"}, "never synced"),
    ({"last_sync": "soon"}, "could not read the last sync date"),
    ({"last_sync": "20261101T00:00:00Z"}, "none as of the last sync"),
    ({"hosts": host_rows(a="yes", b="unknown")}, "up to date: b"),
    ({"hosts": ""}, "no host's update state"),
])
def test_what_was_not_established_is_never_green(over, why):
    got = line(**over)
    assert got.status == UNKNOWN and why in got.text


def test_a_dashed_date_reads_the_same():
    assert line(last_sync="2026-12-13T00:00:00Z").status == OK


# --------------------------------------------------------------------------------------
# the collector
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("osr, want", [
    ({"ok": True, "value": {"NAME": "XenServer"}}, "xapi"),
    ({"ok": True, "value": {"NAME": "Citrix Hypervisor"}}, "xapi"),
    ({"ok": True, "value": {"NAME": "XCP-ng"}}, "yum"),
    ({"ok": False, "error": "x"}, "yum"),
])
def test_only_xenserver_is_asked_through_xapi(monkeypatch, osr, want):
    monkeypatch.setattr(collector, "os_release", lambda: osr)
    monkeypatch.setattr(collector, "collect_xs_updates", lambda: "xapi")
    monkeypatch.setattr(collector, "collect_yum_check_update", lambda: "yum")
    assert collector.collect_missing_patches() == want


def _xapi(monkeypatch, pool, role="master", got=(json.dumps(UPDATES), "")):
    asked = []

    def xe(args, **_kw):
        asked.append(args[0])
        return collector.Ran(0, pool if args[0] == "pool-list" else host_rows(a="no"), "", False)

    def get(path, _timeout):
        asked.append(path)
        return got
    monkeypatch.setattr(collector, "xe", xe)
    monkeypatch.setattr(collector, "read_file", lambda path, limit=None: role)
    monkeypatch.setattr(collector, "xapi_local_get", get)
    return collector.collect_xs_updates(), asked


def test_the_master_lists_the_updates(monkeypatch):
    f, asked = _xapi(monkeypatch, POOL % (REPO, "20261213T14:31:11Z"))
    v = f["value"]
    assert asked == ["pool-list", "/updates", "host-list"]
    assert v["repositories"] == REPO and v["last_sync"] == "20261213T14:31:11Z"
    assert v["available"]["behind"] == 2 and v["available"]["packages"] == 2


def test_a_member_does_not_ask_for_the_updates(monkeypatch):
    f, asked = _xapi(monkeypatch, POOL % (REPO, "20261213T14:31:11Z"), role="slave:10.0.0.1")
    assert "/updates" not in asked
    assert "pool master" in f["value"]["available_error"] and f["value"]["hosts"]


@pytest.mark.parametrize("pool, supported", [
    (OLD_POOL, False),
    (POOL % ("", "19700101T00:00:00Z"), True),
    (POOL % (REPO, "19700101T00:00:00Z"), True),
])
def test_nothing_more_is_asked_when_there_is_nothing_to_know(monkeypatch, pool, supported):
    f, asked = _xapi(monkeypatch, pool)
    assert asked == ["pool-list"] and f["value"]["supported"] is supported


def test_an_unreadable_answer_is_not_an_empty_one(monkeypatch):
    for bad in ("", "<html>", "[]", "{}", '{"hosts": [{}], "updates": []}'):
        assert collector.parse_xs_updates(bad) is None
    f, _ = _xapi(monkeypatch, POOL % (REPO, "20261213T14:31:11Z"), got=("<html>", ""))
    assert f["value"]["available"] is None and "could not be read" in f["value"]["available_error"]


def _serve(monkeypatch, tmp_path, answer, hold=None):
    path = str(tmp_path / "xapi")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)
    seen = []

    def one():
        conn, _ = server.accept()
        seen.append(conn.recv(4096))
        conn.sendall(answer)
        if hold:
            hold.wait(10)
        conn.close()
        server.close()
    worker = threading.Thread(target=one)
    worker.daemon = True
    worker.start()
    monkeypatch.setattr(collector, "XAPI_SOCKET", path)
    return seen


def test_the_socket_is_read_to_the_end(monkeypatch, tmp_path):
    body = json.dumps(UPDATES) + " " * 200000
    seen = _serve(monkeypatch, tmp_path, ("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n"
                                          + body).encode("ascii"))
    assert collector.xapi_local_get("/updates", 5) == (body, "")
    assert seen[0].startswith(b"GET /updates HTTP/1.0\r\n")


def test_the_socket_reports_why_it_failed(monkeypatch, tmp_path):
    _serve(monkeypatch, tmp_path, b"HTTP/1.1 404 Not Found\r\n\r\n<html>")
    assert collector.xapi_local_get("/updates", 5) == (None, "HTTP 404 Not Found")
    monkeypatch.setattr(collector, "XAPI_SOCKET", str(tmp_path / "absent"))
    assert "No such file" in collector.xapi_local_get("/updates", 5)[1]


def test_a_xapi_that_never_finishes_times_out(monkeypatch, tmp_path):
    hold = threading.Event()
    _serve(monkeypatch, tmp_path, b"HTTP/1.1 200 OK\r\n\r\n{", hold)
    assert collector.xapi_local_get("/updates", 0.3) == (None, "timed out")
    hold.set()
