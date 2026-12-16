# -*- coding: utf-8 -*-
"""Hosts are gathered several at a time, and nothing about the report may depend on it.

The whole value of the collect-then-render split is that the gathering order stops being
observable. These tests hold it to that: the same payloads land on the same hosts, the
stderr notes come out in host order however the hosts finished, and the concurrency is
real rather than a pool that quietly runs one at a time.
"""

import io
import sys
import threading
import time

import pytest

import main
import model
import transport


class TtyErr(io.StringIO):
    """A stderr that claims to be a terminal, which is the only thing progress asks."""

    def isatty(self):
        return True


class FakeTransport(object):
    """Stands in for the real one: records what it was asked, answers what it was told."""

    def __init__(self, behaviour):
        self.behaviour = behaviour       # address -> callable(address) -> payload
        self.seen = []
        self.lock = threading.Lock()

    def collect(self, address, spec):
        with self.lock:
            self.seen.append((address, tuple(spec.get("want", ()))))
        return self.behaviour[address](address)


def make_run(addresses, behaviour, pool_cmd_host=None):
    run = main.Run()
    run.run_env = "xoa"
    run.pool_mode = True
    run.hosts = [model.Host(addr) for addr in addresses]
    run.all_addresses = list(addresses)
    run.hosts[0].is_master = True
    run.pool_cmd_host = pool_cmd_host if pool_cmd_host is not None else addresses[0]
    run.transport = FakeTransport(behaviour)
    return run


def payload_for(address):
    return {"hostname": {"ok": True, "value": "h-" + address.replace(".", "-")},
            "pool": {"pool_uuid": {"ok": True, "value": "u"}},
            "yum_check": {"ok": True, "value": 0}}


# --------------------------------------------------------------------------------------
# the worker count
# --------------------------------------------------------------------------------------

def test_worker_count_never_exceeds_the_hosts_or_the_cap(monkeypatch):
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    monkeypatch.setattr(main.config, "MAX_PARALLEL_HOSTS", 8)
    assert main.parallel_workers(1) == 1
    assert main.parallel_workers(3) == 3
    assert main.parallel_workers(40) == 8      # a big pool is capped, not unleashed


def test_worker_count_honours_the_override(monkeypatch):
    monkeypatch.setattr(main.config, "MAX_PARALLEL_HOSTS", 8)
    monkeypatch.setenv("HEALTH_MAX_PARALLEL", "2")
    assert main.parallel_workers(40) == 2
    # =1 is the documented way back to strictly sequential collection, which is what the
    # concurrent path is diffed against
    monkeypatch.setenv("HEALTH_MAX_PARALLEL", "1")
    assert main.parallel_workers(40) == 1
    # an override above the cap is the user's call; the cap is a default, not a ceiling
    monkeypatch.setenv("HEALTH_MAX_PARALLEL", "20")
    assert main.parallel_workers(40) == 20


def test_nonsense_overrides_fall_back_to_the_cap(monkeypatch):
    monkeypatch.setattr(main.config, "MAX_PARALLEL_HOSTS", 8)
    for value in ("", "0", "-4", "lots", "3.5", " 2"):
        monkeypatch.setenv("HEALTH_MAX_PARALLEL", value)
        assert main.parallel_workers(40) == 8, value


def test_zero_hosts_still_asks_for_a_valid_pool_size(monkeypatch):
    # ThreadPoolExecutor rejects max_workers=0, and an empty host list is reachable
    # through -s against an address xapi does not know
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    assert main.parallel_workers(0) == 1


# --------------------------------------------------------------------------------------
# it is actually concurrent
# --------------------------------------------------------------------------------------

def test_hosts_really_are_collected_at_the_same_time(monkeypatch):
    """Each host waits for the other two before answering.

    If the pool ran them one at a time this deadlocks, the barrier times out and every
    collect raises - so a silently-serial implementation cannot pass by being fast.
    """
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    barrier = threading.Barrier(len(addresses), timeout=15)

    def rendezvous(address):
        barrier.wait()
        return payload_for(address)

    run = make_run(addresses, {a: rendezvous for a in addresses})
    main.collect_hosts(run)
    assert [h.reachable for h in run.hosts] == [True, True, True]


# --------------------------------------------------------------------------------------
# ...and nothing observable depends on that
# --------------------------------------------------------------------------------------

def test_payloads_land_on_the_right_hosts_however_they_finish(monkeypatch, capsys):
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    delays = {"10.0.0.1": 0.30, "10.0.0.2": 0.15, "10.0.0.3": 0.0}
    done = []
    lock = threading.Lock()

    def behave(address):
        # all three start together, so the delays decide the finishing order - the exact
        # reverse of the order the report will print them in
        time.sleep(delays[address])
        with lock:
            done.append(address)
        if address == "10.0.0.2":
            raise transport.CollectError("nope: %s" % address)
        return payload_for(address)

    run = make_run(addresses, {a: behave for a in addresses})
    main.collect_hosts(run)

    # the fake made them finish in the reverse of the report order, which is the point
    assert done == ["10.0.0.3", "10.0.0.2", "10.0.0.1"]
    assert run.hosts[0].name == "h-10-0-0-1"
    assert run.hosts[2].name == "h-10-0-0-3"
    # ...and the one that failed is the one that failed
    assert run.hosts[1].payload is None
    assert "nope: 10.0.0.2" in run.hosts[1].error
    assert run.hosts[0].error is None


def test_failure_notes_come_out_in_host_order_not_finishing_order(monkeypatch, capsys):
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

    def behave(address):
        # .3 fails immediately, .1 fails last: printed as they land, the order would be
        # the other way round and would differ between runs
        if address == "10.0.0.1":
            time.sleep(0.25)
        if address in ("10.0.0.1", "10.0.0.3"):
            raise transport.CollectError("down")
        return payload_for(address)

    run = make_run(addresses, {a: behave for a in addresses})
    main.collect_hosts(run)
    err = capsys.readouterr().err
    assert err == ("Failed when trying to check 10.0.0.1: down\n"
                   "Failed when trying to check 10.0.0.3: down\n")


def test_each_host_gets_its_own_reference_clock(monkeypatch):
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2"]

    def behave(address):
        time.sleep(0.2 if address == "10.0.0.1" else 0.0)
        return payload_for(address)

    run = make_run(addresses, {a: behave for a in addresses})
    main.collect_hosts(run)
    # taken when THAT host's document arrived, so the slow host's is the later one -
    # a single shared stamp would make the drift figures wrong by the collection time
    assert run.hosts[0].local_now > run.hosts[1].local_now


def test_only_the_pool_cmd_host_is_asked_the_pool_questions(monkeypatch):
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    run = make_run(addresses, {a: payload_for for a in addresses},
                   pool_cmd_host="10.0.0.2")
    main.collect_hosts(run)
    asked = dict(run.transport.seen)
    assert asked["10.0.0.1"] == ("host",)
    assert asked["10.0.0.2"] == ("host", "pool", "yumcheck")
    assert asked["10.0.0.3"] == ("host",)


STUCK = "gave up after 240s stuck in 'df -hP'"


def stuck(_address):
    """What a collector that gave up in the host phase sends: no pool key at all."""
    return {"hostname": {"ok": True, "value": "h"}, "__incomplete__": STUCK}


def stuck_when_asked_again(address):
    """Fine as a host, stuck on the pool questions: the second call is the pool one."""
    calls = []

    def answer(addr):
        calls.append(addr)
        return {"hostname": {"ok": True, "value": "h"}} if len(calls) == 1 else stuck(addr)
    return answer


def pool_calls(run):
    return [a for a, want in run.transport.seen if want == ("pool", "yumcheck")]


def test_a_stuck_pool_cmd_host_has_the_pool_asked_elsewhere():
    """It answered in part, so it is reachable - and the pool section used to be lost for
    it, with healthy members never asked. One that got stuck itself is asked last."""
    run = make_run(["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                   {"10.0.0.1": stuck, "10.0.0.2": stuck, "10.0.0.3": payload_for})
    main.collect_hosts(run)
    assert pool_calls(run) == ["10.0.0.3"]
    assert run.pool.fact("pool_uuid").value == "u" and run.pool.fact("yum_check").ok
    assert run.pool_cmd_host == "10.0.0.3"


def test_when_nobody_else_can_answer_the_stuck_host_is_still_the_reason():
    hosts = ["10.0.0.%d" % n for n in range(1, 6)]
    behaviour = {h: stuck_when_asked_again(h) for h in hosts}
    behaviour["10.0.0.1"] = stuck
    run = make_run(hosts, behaviour)
    main.collect_hosts(run)
    assert pool_calls(run) == ["10.0.0.2", "10.0.0.3"]       # two more, not the whole pool
    for key in ("pool_uuid", "yum_check"):
        assert run.pool.fact(key).error == "not asked - 10.0.0.1 " + STUCK


def test_an_unreachable_pool_cmd_host_does_not_settle_for_a_partial_answer():
    def dead(_address):
        raise transport.CollectError("no route to host")
    run = make_run(["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                   {"10.0.0.1": dead, "10.0.0.2": stuck_when_asked_again("10.0.0.2"),
                    "10.0.0.3": payload_for})
    main.collect_hosts(run)
    assert pool_calls(run) == ["10.0.0.2", "10.0.0.3"]
    assert run.pool.fact("pool_uuid").ok


def refused(_address):
    raise transport.CollectError("connection refused")


def then_refused(address):
    """Fine as a host, then its second connection - the pool one - is refused."""
    calls = []

    def answer(addr):
        calls.append(addr)
        return {"hostname": {"ok": True, "value": "h"}} if len(calls) == 1 else refused(addr)
    return answer


def test_an_unreachable_pool_cmd_host_has_the_healthy_members_asked_first():
    """Two members known to be stuck would use up the limit before the one that is not."""
    run = make_run(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
                   {"10.0.0.1": refused, "10.0.0.2": stuck, "10.0.0.3": stuck,
                    "10.0.0.4": payload_for})
    main.collect_hosts(run)
    assert pool_calls(run) == ["10.0.0.4"] and run.pool.fact("pool_uuid").ok


def test_a_refused_connection_does_not_count_against_the_stuck_limit():
    run = make_run(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
                   {"10.0.0.1": stuck, "10.0.0.2": then_refused("10.0.0.2"),
                    "10.0.0.3": then_refused("10.0.0.3"), "10.0.0.4": payload_for})
    main.collect_hosts(run)
    assert pool_calls(run) == ["10.0.0.2", "10.0.0.3", "10.0.0.4"]
    assert run.pool.fact("pool_uuid").ok


def test_one_that_timed_out_does_count(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(main, "_now", lambda: clock[0])

    def slow(address):
        def answer(addr):
            if clock[0] == 1000.0 and addr not in seen:
                seen.add(addr)
                return {"hostname": {"ok": True, "value": "h"}}
            clock[0] += main.config.REMOTE_CMD_TIMEOUT
            raise transport.CollectError("timed out after 300s")
        return answer
    seen = set()
    hosts = ["10.0.0.%d" % n for n in range(1, 6)]
    behaviour = {h: slow(h) for h in hosts}
    behaviour["10.0.0.1"] = stuck
    run = make_run(hosts, behaviour)
    main.collect_hosts(run)
    assert pool_calls(run) == ["10.0.0.2", "10.0.0.3"]


def test_when_no_member_can_be_asked_the_pool_lines_say_so():
    run = make_run(["10.0.0.1", "10.0.0.2"],
                   {"10.0.0.1": refused, "10.0.0.2": then_refused("10.0.0.2")})
    main.collect_hosts(run)
    for key in ("pool_uuid", "yum_check"):
        assert run.pool.fact(key).error == "no reachable pool member to ask"


def test_a_host_stuck_after_the_pool_questions_keeps_its_answer():
    def stuck_in_yum(address):
        doc = payload_for(address)
        del doc["yum_check"]
        doc["__incomplete__"] = STUCK
        return doc
    run = make_run(["10.0.0.1", "10.0.0.2"],
                   {"10.0.0.1": stuck_in_yum, "10.0.0.2": payload_for})
    main.collect_hosts(run)
    assert pool_calls(run) == []
    assert run.pool.fact("pool_uuid").ok
    assert run.pool.fact("yum_check").error == "not asked - 10.0.0.1 " + STUCK


def test_the_cap_actually_caps_and_the_rest_queue(monkeypatch):
    """More hosts than workers: every host is still collected, and never more than the
    cap at once. The cap is the whole reason a forty-host pool does not open forty ssh
    connections, so 'it finished' is not on its own evidence that it held."""
    monkeypatch.setenv("HEALTH_MAX_PARALLEL", "2")
    addresses = ["10.0.0.%d" % i for i in range(1, 7)]
    live = [0]
    peak = [0]
    lock = threading.Lock()

    def behave(address):
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        time.sleep(0.05)
        with lock:
            live[0] -= 1
        return payload_for(address)

    run = make_run(addresses, {a: behave for a in addresses})
    main.collect_hosts(run)
    assert [h.reachable for h in run.hosts] == [True] * 6
    assert peak[0] == 2, "peak concurrency was %d, cap was 2" % peak[0]


def test_serial_and_concurrent_reach_the_same_state(monkeypatch):
    addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    seen = {}
    for workers in ("1", "4"):
        monkeypatch.setenv("HEALTH_MAX_PARALLEL", workers)
        run = make_run(addresses, {a: payload_for for a in addresses})
        main.collect_hosts(run)
        seen[workers] = [(h.address, h.name, h.error) for h in run.hosts]
        assert run.pool.payload["pool_uuid"] == {"ok": True, "value": "u"}
    assert seen["1"] == seen["4"]


# --------------------------------------------------------------------------------------
# interruption
# --------------------------------------------------------------------------------------

def test_an_interrupted_run_kills_the_children_it_left_behind(monkeypatch):
    """The workers are blocked in communicate() and never see the ctrl-C themselves.

    Without the kill, shutdown(wait=True) sits until the last collector finishes on its
    own - up to REMOTE_CMD_TIMEOUT, which is five minutes.
    """
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    killed = []
    monkeypatch.setattr(transport, "kill_all_children", lambda: killed.append(True))

    addresses = ["10.0.0.1", "10.0.0.2"]

    def behave(address):
        if address == "10.0.0.1":
            raise KeyboardInterrupt()
        return payload_for(address)

    run = make_run(addresses, {a: behave for a in addresses})
    with pytest.raises(KeyboardInterrupt):
        main.collect_hosts(run)
    assert killed == [True]


def test_an_interrupt_drops_the_hosts_that_had_not_started(monkeypatch):
    """shutdown(wait=True) does not discard queued work.

    With more hosts than workers, a ctrl-C used to start a brand new ssh for every host
    the pool had not reached yet and then wait out all of them - the interrupt landing on
    the first host, and the run carrying on collecting the other seven.
    """
    monkeypatch.setenv("HEALTH_MAX_PARALLEL", "2")
    monkeypatch.setattr(transport, "kill_all_children", lambda: None)
    addresses = ["10.0.0.%d" % i for i in range(1, 9)]

    def behave(address):
        if address == "10.0.0.1":
            raise KeyboardInterrupt()
        time.sleep(1.0)      # long enough that the pool cannot drain past the interrupt
        return payload_for(address)

    run = make_run(addresses, {a: behave for a in addresses})
    with pytest.raises(KeyboardInterrupt):
        main.collect_hosts(run)

    seen = set(address for address, _ in run.transport.seen)
    # .1 raised and .2 was already in flight beside it; the six behind them were queued
    assert seen <= {"10.0.0.1", "10.0.0.2", "10.0.0.3"}, sorted(seen)


def test_an_unexpected_exception_still_stops_the_run(monkeypatch):
    """A CollectError is a host that could not be reached; anything else is a bug in us,
    and it must not be quietly turned into an unreachable host."""
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    monkeypatch.setattr(transport, "kill_all_children", lambda: None)
    addresses = ["10.0.0.1", "10.0.0.2"]

    def behave(address):
        if address == "10.0.0.2":
            raise ValueError("boom")
        return payload_for(address)

    run = make_run(addresses, {a: behave for a in addresses})
    with pytest.raises(ValueError):
        main.collect_hosts(run)


# --------------------------------------------------------------------------------------
# progress: what a person watching the terminal is told while it blocks
# --------------------------------------------------------------------------------------

def test_a_captured_run_says_nothing_new(monkeypatch, capsys):
    """The whole guarantee that lets progress exist at all.

    stdout carries the report and the --json document; the regression protocol diffs two
    builds' captured output. Neither may gain a byte because a host was slow.
    """
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2"]
    run = make_run(addresses, {a: payload_for for a in addresses})
    main.collect_hosts(run)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_a_terminal_is_told_which_hosts_answered_and_which_failed(monkeypatch):
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2"]

    def behave(address):
        if address == "10.0.0.2":
            raise transport.CollectError("down")
        return payload_for(address)

    fake = TtyErr()
    monkeypatch.setattr(sys, "stderr", fake)
    run = make_run(addresses, {a: behave for a in addresses})
    main.collect_hosts(run)
    text = fake.getvalue()

    assert "Collecting from 2 host(s)" in text
    assert "10.0.0.1, 10.0.0.2" in text
    assert "10.0.0.1 answered" in text
    # a host that could not be reached says so as it happens, not only in the note the
    # run holds back until every other host is in
    assert "10.0.0.2 failed" in text


def test_the_wait_names_the_hosts_still_outstanding(monkeypatch):
    """The line that fills the gap: 'answered' only prints when a host finishes, so a
    single slow host leaves the phase silent for up to REMOTE_CMD_TIMEOUT."""
    monkeypatch.setattr(main.config, "PROGRESS_INTERVAL", 0.05)
    monkeypatch.delenv("HEALTH_MAX_PARALLEL", raising=False)
    addresses = ["10.0.0.1", "10.0.0.2"]

    def behave(address):
        if address == "10.0.0.2":
            time.sleep(0.4)
        return payload_for(address)

    fake = TtyErr()
    monkeypatch.setattr(sys, "stderr", fake)
    run = make_run(addresses, {a: behave for a in addresses})
    main.collect_hosts(run)
    text = fake.getvalue()

    assert "still waiting on 10.0.0.2" in text
    # ...and only the one that is actually outstanding
    assert "still waiting on 10.0.0.1" not in text


def test_an_interrupt_exits_130_instead_of_a_traceback(monkeypatch):
    """Run as `python3 <(curl ...)`, the traceback cannot even show its own source: the
    file is a descriptor that is already gone."""
    fake = TtyErr()
    monkeypatch.setattr(sys, "stderr", fake)

    def boom(*_args, **_kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(main, "main", boom)
    assert main.entry() == 130
    assert fake.getvalue() == "\nInterrupted.\n"
