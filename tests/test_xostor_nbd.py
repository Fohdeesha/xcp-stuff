# -*- coding: utf-8 -*-
"""XOSTOR NBD Backups: XO delta jobs that read XOSTOR disks with preferNbd on.

NBD on XOSTOR is not supported yet (stuck/inconsistent LINSTOR resources, tapdisks left
open or paused, datapaths left activated), so support needs the jobs that do it. XO's
own rules, pinned: only delta jobs (IncrementalXapi), preferNbd merged settings[''] ->
settings[schedule] -> settings[vm], smart mode matched with value-matcher and xo:no-bak.
"""

import json

import checks
import model
import parsers
import result

OK, FLAG, UNKNOWN = result.OK, result.FLAG, result.UNKNOWN

POOL = "cab1ae78-be82-2e7c-3828-43c0a567881b"
OTHER_POOL = "55d4887f-c4e2-54c7-ecae-3bcab5599abc"

VBDS = """uuid ( RO)             : b1
       vm-uuid ( RO): vm-x1
      vdi-uuid ( RO): vdi-x1


uuid ( RO)             : b2
       vm-uuid ( RO): vm-x2
      vdi-uuid ( RO): vdi-x2


uuid ( RO)             : b3
       vm-uuid ( RO): vm-local
      vdi-uuid ( RO): vdi-local
"""

VMS = """uuid ( RO)           : vm-x1
     name-label ( RW): db01
    power-state ( RO): running
           tags (SRW): prod; nbd


uuid ( RO)           : vm-x2
     name-label ( RW): web01
    power-state ( RO): halted
           tags (SRW): xo:no-bak=health check


uuid ( RO)           : vm-local
     name-label ( RW): local01
    power-state ( RO): running
           tags (SRW): prod
"""

NETS_NBD = """uuid ( RO)          : n1
    name-label ( RW): Pool-wide network associated with eth0
       purpose (SRO): nbd


uuid ( RO)          : n2
    name-label ( RW): storage
       purpose (SRO):
"""

NETS_NONE = """uuid ( RO)          : n1
    name-label ( RW): Pool-wide network associated with eth0
       purpose (SRO):
"""


def raw(networks=NETS_NBD):
    return {"vdis": ["vdi-x1", "vdi-x2"], "vbds": VBDS, "vms": VMS, "networks": networks}


def vms():
    return parsers.xostor_vms(raw(), POOL)


def job(ident, vms_pattern, mode="delta", settings=None, kind="backup"):
    rec = {"id": ident, "type": kind, "name": "job " + ident, "mode": mode,
           "vms": json.dumps(vms_pattern)}
    if settings is not None:
        rec["settings"] = json.dumps(settings)
    return rec


def sched(ident, job_id, enabled=True):
    return {"id": ident, "jobId": job_id, "enabled": enabled}


NBD_ON = {"": {"preferNbd": True}}


def pool(**facts):
    p = model.Pool()
    p.payload = dict(facts)
    return p


def fact(value):
    return {"ok": True, "value": value}


# --------------------------------------------------------------------------------------

def test_only_vms_with_a_disk_on_xostor_are_read():
    got = vms()
    assert [v["uuid"] for v in got] == ["vm-x1", "vm-x2"]
    assert got[0]["tags"] == ["prod", "nbd"]
    assert got[0]["power_state"] == "Running"
    assert got[0]["$pool"] == POOL


def test_value_matcher_arrays_match_any_element():
    # xo-web's tag pattern: {__or: [[tag], ...]}
    assert parsers.xo_value_match({"__or": [["nbd"]]}, ["prod", "nbd"])
    assert not parsers.xo_value_match({"__or": [["dev"]]}, ["prod", "nbd"])
    assert not parsers.xo_value_match(["prod"], "prod")
    assert parsers.xo_value_match({"__not": {"__or": [["dev"]]}}, ["prod"])


def test_hand_picked_vm_with_nbd_is_found():
    found = parsers.xostor_nbd_jobs([job("j1", {"id": {"__or": ["vm-x1", "vm-other"]}},
                                         settings=NBD_ON)],
                                    [sched("s1", "j1")], vms())
    assert found == [{"name": "job j1", "id": "j1", "vms": ["db01"], "maybe": False}]


def test_full_jobs_never_use_nbd():
    assert parsers.xostor_nbd_jobs([job("j1", {"id": "vm-x1"}, mode="full", settings=NBD_ON)],
                                   [sched("s1", "j1")], vms()) == []


def test_nbd_off_or_disabled_schedule_is_not_reported():
    j = job("j1", {"id": "vm-x1"}, settings={"": {"preferNbd": False}})
    assert parsers.xostor_nbd_jobs([j], [sched("s1", "j1")], vms()) == []
    j = job("j1", {"id": "vm-x1"}, settings=NBD_ON)
    assert parsers.xostor_nbd_jobs([j], [sched("s1", "j1", enabled=False)], vms()) == []


def test_schedule_and_vm_overrides_follow_xo():
    # job-wide off, one running schedule turns it on
    j = job("j1", {"id": "vm-x1"}, settings={"": {}, "s1": {"preferNbd": True}})
    assert parsers.xostor_nbd_jobs([j], [sched("s1", "j1")], vms())[0]["vms"] == ["db01"]
    # the schedule that turns it on is disabled
    assert parsers.xostor_nbd_jobs([j], [sched("s1", "j1", False), sched("s2", "j1")],
                                   vms()) == []
    # job-wide on, the VM turns it off
    j = job("j1", {"id": "vm-x1"}, settings={"": {"preferNbd": True},
                                             "vm-x1": {"preferNbd": False}})
    assert parsers.xostor_nbd_jobs([j], [sched("s1", "j1")], vms()) == []


def test_smart_mode_matches_pool_tags_and_no_bak():
    on_pool = {"type": "VM", "$pool": {"__or": [POOL]}}
    found = parsers.xostor_nbd_jobs([job("j1", on_pool, settings=NBD_ON)],
                                    [sched("s1", "j1")], vms())
    # web01 is tagged xo:no-bak=...: XO never backs it up
    assert found[0]["vms"] == ["db01"]
    other = {"type": "VM", "$pool": {"__or": [OTHER_POOL]}}
    assert parsers.xostor_nbd_jobs([job("j1", other, settings=NBD_ON)],
                                   [sched("s1", "j1")], vms()) == []
    tagged = {"type": "VM", "tags": {"__or": [["dev"]]}}
    assert parsers.xostor_nbd_jobs([job("j1", tagged, settings=NBD_ON)],
                                   [sched("s1", "j1")], vms()) == []


def test_an_expression_selection_is_a_maybe():
    j = job("j1", "tags:prod", settings=NBD_ON)
    j["vms"] = "tags:prod"      # a complex-matcher expression is stored as a plain string
    found = parsers.xostor_nbd_jobs([j], [sched("s1", "j1")], vms())
    assert found == [{"name": "job j1", "id": "j1", "vms": [], "maybe": True}]


def test_unreadable_schedules_count_every_job():
    j = job("j1", {"id": "vm-x1"}, settings=NBD_ON)
    assert parsers.xostor_nbd_jobs([j], None, vms())[0]["vms"] == ["db01"]


def test_nbd_networks():
    assert parsers.nbd_networks(NETS_NBD) == ["Pool-wide network associated with eth0"]
    assert parsers.nbd_networks(NETS_NONE) == []


# --------------------------------------------------------------------------------------
# the report line

def reader(jobs, schedules, why="", sched_why=""):
    return lambda: ((jobs, why), (schedules, sched_why))


def test_check_flags_and_names_the_jobs():
    p = pool(xostor_nbd=fact(raw()), pool_uuid=fact(POOL))
    line = checks.xostor_nbd_backups(p, reader([job("j1", {"id": "vm-x1"}, settings=NBD_ON)],
                                               [sched("s1", "j1")]))
    assert line.status == FLAG
    assert "Yes, 1 Job(s)" in line.text
    assert "job j1" in line.detail_text and "db01" in line.detail_text
    assert "do go over NBD" in line.detail_text


def test_check_without_nbd_network_still_flags_but_says_so():
    p = pool(xostor_nbd=fact(raw(NETS_NONE)), pool_uuid=fact(POOL))
    line = checks.xostor_nbd_backups(p, reader([job("j1", {"id": "vm-x1"}, settings=NBD_ON)],
                                               [sched("s1", "j1")]))
    assert line.status == FLAG
    assert "falls back to a plain export" in line.detail_text


def test_check_ok_and_unknown():
    p = pool(xostor_nbd=fact(raw()), pool_uuid=fact(POOL))
    assert checks.xostor_nbd_backups(p, reader([], [])).status == OK
    assert checks.xostor_nbd_backups(p, reader([], [], why="redis down")).status == UNKNOWN
    p = pool(xostor_nbd={"ok": False, "error": "xe failed"})
    assert checks.xostor_nbd_backups(p, reader([], [])).status == UNKNOWN
    empty = dict(raw(), vdis=[])
    p = pool(xostor_nbd=fact(empty), pool_uuid=fact(POOL))
    assert checks.xostor_nbd_backups(p, reader([], [])).status == OK


def test_an_unreadable_pool_uuid_is_never_a_green_no():
    unread = {"ok": False, "error": "could not read the pool uuid from xapi"}
    p = pool(xostor_nbd=fact(raw()), pool_uuid=unread)

    def check(pattern):
        return checks.xostor_nbd_backups(
            p, reader([job("j1", pattern, settings=NBD_ON)], [sched("s1", "j1")]))

    line = check({"$pool": {"__or": [POOL]}})
    assert line.status == result.FLAG and "Maybe, 1 Job(s)" in line.text
    # what does not depend on the pool is still settled
    assert check({"$pool": {"__or": [POOL]}, "power_state": "Nonesuch"}).status == result.OK
