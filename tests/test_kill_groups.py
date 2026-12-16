# -*- coding: utf-8 -*-
"""Stopping a command stops everything it started, with real processes.

The shell a command runs under dies on SIGTERM at once. What it started may not, and used
to be left running for that reason, holding the pipes run_local_cmd was reading.
"""

import os
import threading
import time

import pytest

import transport

# a child that ignores SIGTERM, under a shell that does not; each prints its pid
STUBBORN = ("sh -c 'trap \"\" TERM; echo $$; while :; do sleep 0.1; done' & "
            "wait")


def gone(pid, within=3.0):
    """A killed orphan is a zombie until init reaps it: that counts as gone."""
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        try:
            with open("/proc/%d/stat" % pid) as fh:
                if fh.read().rpartition(")")[2].split()[0] in ("Z", "X"):
                    return True
        except (FileNotFoundError, ProcessLookupError):
            return True
        time.sleep(0.02)
    return False


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    if not os.path.isdir("/proc/self"):
        pytest.skip("needs /proc")
    monkeypatch.setattr(transport, "_STOPPING", [False])
    monkeypatch.setattr(transport, "_LIVE", set())
    monkeypatch.setattr(transport, "TERM_GRACE", 0.5)


def test_a_timeout_kills_a_child_that_ignores_sigterm_and_keeps_its_output():
    started = time.monotonic()
    rc, out, _err = transport.run_local_cmd(["sh", "-c", STUBBORN], timeout=0.5)
    assert transport.is_timeout(rc)
    assert time.monotonic() - started < 5        # not the 10s wait for the pipes to close
    assert gone(int(out))                        # and what it had printed is not dropped


def test_a_child_that_outlives_its_shell_still_gets_the_grace(monkeypatch, tmp_path):
    """SIGKILL the moment the shell is gone would cut short a child that is cleaning up."""
    monkeypatch.setattr(transport, "TERM_GRACE", 5.0)
    done = tmp_path / "cleaned-up"
    child = ("trap 'sleep 0.3; echo x > \"%s\"; exit' TERM; while :; do sleep 0.05; done"
             % done)
    started = time.monotonic()
    rc, _out, _err = transport.run_local_cmd(
        ["sh", "-c", 'sh -c "$1" & wait', "sh", child], timeout=0.5)
    assert transport.is_timeout(rc) and done.exists()
    assert time.monotonic() - started < 4        # and it is not waited for once gone


def test_an_interrupted_run_kills_it_too():
    answer = []
    worker = threading.Thread(target=lambda: answer.append(
        transport.run_local_cmd(["sh", "-c", STUBBORN], timeout=30)))
    worker.daemon = True
    worker.start()
    time.sleep(0.5)
    transport.kill_all_children()
    worker.join(5)
    assert not worker.is_alive()
    assert gone(int(answer[0][1]))
