# -*- coding: utf-8 -*-
"""XOSTOR Node Free Space: one node of a LINSTOR storage pool low on space, or the nodes far
apart in how full they are, while the SR's pool-wide figure still looks fine."""

import collector
import checks
import model
from result import FLAG, OK, UNKNOWN

from test_backup_routes import FakeXe


def fact(value):
    return {"ok": True, "value": value}


def err(error):
    return {"ok": False, "error": error}


def pool(**facts):
    p = model.Pool()
    p.payload = dict(facts)
    return p


HEAD = """+------------------------------------------------------------------------------------------------------------------------------------------------------+
| StoragePool                      | Node               | Driver   | PoolName                  | FreeCapacity | TotalCapacity | CanSnapshots | State | SharedName |
|======================================================================================================================================================|
"""
FOOT = "+------------------------------------------------------------------------------------------------------------------------------------------------------+\n"
DISKLESS = "| DfltDisklessStorPool             | %s | DISKLESS |                           |              |               | False        | Ok    | x |\n"
THIN = "| xcp-sr-linstor_group_thin_device | %s | LVM_THIN | linstor_group/thin_device | %12s | %13s | True         | Ok    | x |\n"


def table(*nodes):
    rows = "".join(DISKLESS % n for n, _ in nodes)
    rows += "".join(THIN % (n, free, "17.47 TiB") for n, free in nodes)
    return HEAD + rows + FOOT


# both real clusters this check was written for
FULL = table(("xcp01", "1.79 GiB"), ("xcp02", "0 KiB"), ("xcp03", "0 KiB"),
             ("xcp04", "1.79 GiB"), ("xcp05", "883.51 GiB"))
UNEVEN = table(("xcp01", "1.91 TiB"), ("xcp02", "1.68 TiB"), ("xcp03", "1.93 TiB"),
               ("xcp04", "1.10 TiB"), ("xcp05", "5.02 TiB"), ("xcp06", "6.59 TiB"))


def test_sizes():
    assert checks._linstor_size("0 KiB") == 0
    assert checks._linstor_size("1.79 GiB") == 1.79 * 2 ** 30
    assert checks._linstor_size("17.47 TiB") == 17.47 * 2 ** 40
    assert checks._linstor_size("") is None and checks._linstor_size("n/a") is None


def test_diskless_pools_are_left_out():
    pools = checks._linstor_storage_pools(UNEVEN)
    assert pools is not None
    assert list(pools) == ["xcp-sr-linstor_group_thin_device"]
    assert [row[0] for row in pools["xcp-sr-linstor_group_thin_device"]] == [
        "xcp01", "xcp02", "xcp03", "xcp04", "xcp05", "xcp06"]


def test_full_nodes_are_flagged():
    line = checks.xostor_node_free_space(pool(linstor_storage_pools=fact(FULL)))
    assert line.status == FLAG
    assert "5 Nodes Under 10% Free" in line.text
    assert line.detail_text is not None
    assert "xcp02" in line.detail_text and "<-- low" in line.detail_text


def test_one_low_node_and_an_unbalanced_pool():
    line = checks.xostor_node_free_space(pool(linstor_storage_pools=fact(UNEVEN)))
    assert line.status == FLAG
    assert "2 Nodes Under 10% Free" in line.text      # xcp04 6.3%, xcp02 9.6%
    assert "Unbalanced (62%-94% Used)" in line.text
    assert line.detail_text is not None
    assert "unbalanced: xcp04 93.7% used, xcp06 62.3% used" in line.detail_text


def test_one_low_node_is_named():
    line = checks.xostor_node_free_space(pool(linstor_storage_pools=fact(
        table(("a", "5.00 TiB"), ("b", "1.10 TiB"), ("c", "4.00 TiB")))))
    assert line.status == FLAG and line.text.startswith("b Has 6.3% Free")


def test_balanced_with_room_is_ok():
    even = table(*(("xcp0%d" % i, "5.%d TiB" % i) for i in range(1, 5)))
    line = checks.xostor_node_free_space(pool(linstor_storage_pools=fact(even)))
    assert line.status == OK and "(xcp01)" in line.text


def test_an_uneven_but_mostly_empty_pool_is_not_a_finding():
    # 10% vs 40% used: far apart, but nothing is close to filling
    line = checks.xostor_node_free_space(pool(linstor_storage_pools=fact(
        table(("a", "15.72 TiB"), ("b", "10.48 TiB")))))
    assert line.status == OK


def test_unreadable_answers_are_unknown():
    assert checks.xostor_node_free_space(pool(
        linstor_storage_pools=err("linstor CLI not found"))).status == UNKNOWN
    assert checks.xostor_node_free_space(pool(linstor_storage_pools=fact(""))).status == UNKNOWN
    only_diskless = HEAD + DISKLESS % "xcp01" + FOOT
    assert checks.xostor_node_free_space(pool(
        linstor_storage_pools=fact(only_diskless))).status == UNKNOWN
    garbled = table(("a", "5.00 TiB"), ("b", "??"))
    line = checks.xostor_node_free_space(pool(linstor_storage_pools=fact(garbled)))
    assert line.status == UNKNOWN and "b" in line.text


def test_the_storage_pools_are_collected(monkeypatch):
    asked = []

    def fake(_controllers, args, **_kwargs):
        asked.append(list(args))
        return collector.fact(UNEVEN) if args == ["sp", "l"] else collector.err("not stubbed")

    monkeypatch.setattr(collector, "xe", FakeXe({"pool-list": (1, ""), "sr-list": (0, "sr-1")}))
    monkeypatch.setattr(collector, "_qcow2_vdis", lambda *_: (collector.fact([]), 0))
    monkeypatch.setattr(collector, "_linstor", fake)
    out = collector.collect_pool({}, "")
    assert ["sp", "l"] in asked
    assert out["linstor_storage_pools"] == collector.fact(UNEVEN)
