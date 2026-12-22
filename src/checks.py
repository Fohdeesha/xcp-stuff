# -*- coding: utf-8 -*-
"""One function per report line. Facts in, a Line out. No I/O except the XOA-side pings.

Every one of these can be handed a fact that says "we could not look", and every one of
them answers that with UNKNOWN rather than with a pass. That is the invariant the whole
tool is built around, and here it is the only way the code is shaped.
"""

import re
import time

import colors
import config
import parsers
import result
from parsers import round_1dp
from result import flag, info, ok, pinned, raw, unknown


# --------------------------------------------------------------------------------------
# info block
# --------------------------------------------------------------------------------------

def hypervisor_version(host):
    """The line key is always 'Hypervisor Version:' and the product name rides in the
    value. Keying it on the parsed name meant the LABEL changed to 'Hypervisor Version:'
    exactly when os-release could not be read - so anything reading the report line by
    line lost the host on the one result it most needed to see."""
    f = host.fact("os_release")
    if not f.ok:
        return unknown("Hypervisor Version", "Unknown")
    name = f.value.get("NAME", "")
    version = f.value.get("VERSION", "")
    if not name or not version:
        return unknown("Hypervisor Version", "Unknown")

    parts = version.split(".")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        major, minor = int(parts[0]), int(parts[1])
        if major > 8 or (major == 8 and minor >= 3):
            # pinned, so -f prints it even though this branch cannot flag: it is the
            # identity anchor for the host block, and under -f every other line in that
            # block is a finding. Without it a findings-only report would not say which
            # version produced them - and now that -f hides informational lines
            # (Last Booted, Multipathing, NTP), it is the ONLY line that would.
            return pinned(info("Hypervisor Version", "%s %s" % (name, version)))
    # 8.2 reached end of life on 2025-09-16 and receives no security updates at all
    return flag("Hypervisor Version", "%s %s" % (name, version))


def last_booted(host):
    """/proc/stat btime, not 'uptime -s': btime is the boot second the kernel recorded,
    while uptime -s recomputes now-minus-uptime on every run and drifts with clock
    adjustments - the two disagreed by a second on two test hosts, so the report named
    two different boot times for the same boot."""
    f = host.fact("boot_disp")
    line = raw("Last Booted", f.value if f.ok and f.value else "Unknown")
    line.label = "Last Booted: "
    return line


def last_patched(host):
    f = host.fact("update_disp")
    if f.ok and f.value:
        return raw("Last Patched", f.value)
    upd = host.fact("update_epoch")
    return raw("Last Patched", "Unknown (%s)" % upd.error if not upd.ok and upd.error
               else "Unknown")


def host_enabled(host):
    value = host.enabled or "Unknown"
    if value == "true":
        return ok("Host Enabled", value)
    if value == "false":
        return flag("Host Enabled", value)
    # not a finding: the address simply was not one xapi knows
    return info("Host Enabled", value, "yellow")


def multipathing(host):
    """The xapi setting, which never flags - so it stays an always-printed fact, in the
    same class as Dom0 Memory."""
    value = host.multipathing or "Unknown"
    return info("Multipathing", value, "yellow" if value == "Unknown" else "green")


def xapi_status(host):
    """Whether this host's toolstack answers an API call.

    It is the line that explains the others: every xe-sourced fact in the block (Host
    Enabled, Multipathing, DNS/GW on Non-Mgmt PIFs, and the pool lines when this is the
    host they were asked of) is Unknown when xapi does not answer, and this is where the
    reason is. Everything that is not xe - the logs, dmesg, disks, memory, multipath,
    pool.conf - was still read, which is what makes a report on a broken pool possible.

    It reads the collector's identity call, so it costs nothing: every host is asked for
    its own address with `xe host-param-get` before anything else. A slave keeps no
    database of its own and reads through its master, so on a slave 'Responding' covers
    the master connection too - a slave whose master is gone does not answer, which is
    the reading wanted from a pool whose master change failed.
    """
    uuid = host.fact("self_uuid")
    if not uuid.ok:
        return unknown("XAPI Status", "Unknown (%s, so xapi was not asked)" % uuid.error)
    f = host.fact("self_address")
    if f.ok:
        return ok("XAPI Status", "Responding")
    return flag("XAPI Status", "Not responding", " - %s" % f.error)


def ntp(host):
    """One line, two facts. An explicit 'no' is a real finding, and so is a half that was
    not established: timedatectl unread or unparseable is a fact we failed to establish,
    which flags the exit code like any other (v3.28 - it used to be an exit-neutral
    yellow, on a reason left over from the bash script's xe-map source). systemd's 'n/a'
    (no NTP service known) arrives here as 'no'."""
    from colors import green, yellow
    state = host.ntp_state()
    enabled, synced = state["ntp"], state["sync"]
    text = "Enabled - %s Synced - %s" % (
        (green if enabled == "yes" else yellow)(enabled),
        (green if synced == "yes" else yellow)(synced))
    if state.get("error"):
        text += " (%s)" % state["error"]
    line = result.Line("NTP", text, result.OK)
    if enabled == "no" or synced == "no":
        line.status = result.FLAG
    elif enabled != "yes" or synced != "yes":
        line.status = result.UNKNOWN
    return line


def dom0_ram_allocations(hosts):
    """Every reachable host's dom0 MemTotal, compared.

    Within RAM_MATCH_TOLERANCE_MB counts as the same: MemTotal is dom0_mem less kernel
    reservations that differ with hardware by tens of MiB, and rounding to the nearest
    GiB (what this did) split two hosts 20 MiB apart across an N.5 GiB boundary while
    calling two 480 MiB apart equal. A host whose memory was not read is not a
    difference - but it is not agreement either, so a match then says Unknown and names
    it; and one reading compares nothing.
    """
    readings, unread = [], []
    for host in hosts:
        total = host.mem_total_mb()
        if total is None:
            unread.append(host.label)
        else:
            readings.append((host.label, total))
    if not readings:
        return unknown("Dom0 RAM Allocations", "Unknown (no host's memory could be read)")
    low, high = min(t for _l, t in readings), max(t for _l, t in readings)
    if high - low > config.RAM_MATCH_TOLERANCE_MB:
        return flag("Dom0 RAM Allocations", "Mismatched").with_detail(
            "Dom0 RAM Allocations", "\n".join("  %s  %.1fG" % (label, total / 1024.0)
                                              for label, total in readings))
    if unread:
        return unknown("Dom0 RAM Allocations", "Unknown - matched on %d of %d hosts, not "
                       "read: %s" % (len(readings), len(readings) + len(unread),
                                     ", ".join(unread)))
    if len(readings) < 2:
        return ok("Dom0 RAM Allocations", "N/A - Nothing to compare")
    return ok("Dom0 RAM Allocations", "Matched")


def pool_time_sync(hosts):
    """Every reachable host has NTP on, says it is synchronised, and agrees with this
    machine's clock inside TIME_SYNC_ALLOWANCE_SECS.

    "Mismatched" only for what was established - an explicit no, or a drift measured over
    the allowance - naming the host and why. A host whose state or clock was not read is
    Unknown with its reason: it was claimed as a mismatch before, which it was not known to
    be. With no host read at all there is nothing to call matched.
    """
    bad, unread = [], []
    for host in hosts:
        state = host.ntp_state()
        if state.get("error") or "Unknown" in (state["ntp"], state["sync"]):
            unread.append("%s (%s)" % (host.label, state.get("error") or
                                       "NTP state not in timedatectl's output"))
            continue
        if state["ntp"] != "yes" or state["sync"] != "yes":
            bad.append("%s: NTP enabled %s, synchronised %s"
                       % (host.label, state["ntp"], state["sync"]))
            continue
        drift = host.clock_drift()
        if drift is None:
            unread.append("%s (its clock was not read)" % host.label)
        elif drift > config.TIME_SYNC_ALLOWANCE_SECS:
            bad.append("%s: %ds from this machine's clock (allowed %ds)"
                       % (host.label, int(drift), config.TIME_SYNC_ALLOWANCE_SECS))
    if bad:
        detail = list(bad)
        if unread:
            detail.append("not read: " + "; ".join(unread))
        return flag("Pool Time Synchronization", "Mismatched").with_detail(
            "Pool Time Synchronization", "\n".join("  " + d for d in detail))
    if unread:
        return unknown("Pool Time Synchronization", "Unknown - not read: %s"
                       % "; ".join(unread))
    if not hosts:
        return unknown("Pool Time Synchronization", "Unknown (no host was read)")
    return ok("Pool Time Synchronization", "Matched")


# --------------------------------------------------------------------------------------
# gated per-host checks
# --------------------------------------------------------------------------------------

def dom0_disk_usage(host):
    """Local filesystems over DOM0_MAX_USED. The collector reads usage without df, from
    /proc/mounts and statvfs, so a dead network mount can neither hang this line nor
    leave a df behind; a local mount it could not read makes a clean answer Unknown."""
    f = host.fact("df")
    if not f.ok:
        return unknown("Dom0 Disk Usage", "Unknown (%s)" % f.error)
    v = f.value
    text, failed = ((v.get("text") or "", v.get("failed") or []) if isinstance(v, dict)
                    else (v or "", []))
    bad = parsers.parse_df(text, config.DOM0_MAX_USED)
    if bad:
        return flag("Dom0 Disk Usage", "Fail", " - " + ", ".join(bad))
    if failed:
        return unknown("Dom0 Disk Usage", "Unknown - could not read %s" % ", ".join(failed))
    return ok("Dom0 Disk Usage", "OK")


def read_only_filesystems(host):
    """A filesystem that should be writable and is mounted read-only.

    That is mostly the kernel's answer to an I/O error it could not get past
    (errors=remount-ro), and every write there fails from then on: /var/log stops logging,
    a local SR stops taking VM writes. /proc/mounts says what is in effect, and fstab says
    what was asked for, which is what keeps the read-only mounts a dom0 makes on purpose
    out of it. The root filesystem is judged whatever fstab says, and a /proc/mounts with
    no root in it is not read as a clean one. Without fstab the host's other filesystems
    are not judged, so a clean answer is Unknown, while a read-only mount found anyway is
    still reported.
    """
    mounts = host.fact("proc_mounts")
    if not mounts.ok:
        return unknown("Read-Only Filesystems", "Unknown (%s)" % mounts.error)
    fstab = host.fact("fstab")
    bad = parsers.read_only_mounts(mounts.value, fstab.value if fstab.ok else None,
                                   config.RO_FS_SR_DIRS, config.RO_FS_EXTRA,
                                   config.RO_FS_NATIVE_RO)
    if bad is None:
        return unknown("Read-Only Filesystems", "Unknown (/proc/mounts names no root filesystem)")
    if bad:
        return flag("Read-Only Filesystems", "Yes",
                    " - " + ", ".join(_ro_name(row) for row in bad)).with_detail(
            "Read-Only Filesystems", _ro_detail(bad, fstab, host.fact("dmesg")))
    if not fstab.ok:
        return unknown("Read-Only Filesystems", "Unknown (%s)" % fstab.error)
    return ok("Read-Only Filesystems", "None")


def _ro_name(row):
    for d in config.RO_FS_SR_DIRS:
        if row["target"].startswith(d):
            return "SR %s" % row["target"][len(d):][:8]
    return row["target"]


def _ro_detail(bad, fstab, dmesg):
    lines = []
    for row in bad:
        asked = "; fstab asks for %s" % row["fstab"] if row["fstab"] else ""
        lines.append("  %s  %s on %s, mounted %s%s"
                     % (row["target"], row["type"], row["source"], row["options"], asked))
    if not fstab.ok:
        lines.append("  fstab was not read (%s), so only /, SR mounts and %s were judged"
                     % (fstab.error, ", ".join(config.RO_FS_EXTRA)))
    lines.append("The kernel remounts a filesystem read-only after an I/O error it cannot get "
                 "past (errors=remount-ro); every write to it fails from then on.")
    if not dmesg.ok:
        lines.append("dmesg was not read (%s)." % dmesg.error)
        return "\n".join(lines)
    said = [l.strip() for l in dmesg.value.splitlines()
            if any(p in l.lower() for p in config.RO_FS_DMESG)]
    devs = sorted(set(row["source"].rsplit("/", 1)[-1] for row in bad))
    about = [l for l in said if set(devs) & set(
        l.replace("(", " ").replace(")", " ").replace("-", " ").replace(":", " ").split())]
    if about:
        lines.append("What dmesg says about %s:" % ", ".join(devs))
        lines.extend("  " + l for l in about[-6:])
    elif said:
        # a device-mapper source shows up in dmesg as dm-N, which /proc/mounts does not
        # name, so these may well be about it - or about something else entirely
        lines.append("dmesg has lines about a filesystem going read-only, none naming %s:"
                     % ", ".join(devs))
        lines.extend("  " + l for l in said[-6:])
    else:
        lines.append("dmesg holds no line about a filesystem going read-only: the ring may "
                     "have wrapped since, and kern.log may still have it.")
    return "\n".join(lines)


def dom0_memory(host):
    """Two lines from one fact. A percentage computed off a missing meminfo used to read
    exactly like a healthy host, with only an stderr line to say otherwise."""
    mem = host.memory()
    if mem is None:
        return [unknown("Dom0 Memory", "Unknown"),
                unknown("Dom0 Memory Usage", "Unknown (could not read host memory)")]
    total_mb, used_mb = mem
    total_gb = total_mb / 1024.0
    pct = (used_mb / float(total_mb)) * 100 if total_mb else 0.0
    lines = [info("Dom0 Memory", "%.1fG" % total_gb)]
    # rounded to one decimal FIRST, then to the nearest whole percent - the printed value
    # is what the threshold is applied to, so the two can never disagree at the boundary
    if int(round_1dp(pct) + 0.5) > config.DOM0_MEM_USED_MAX_PCT:
        lines.append(flag("Dom0 Memory Usage", "%.1f%%" % pct))
    else:
        lines.append(ok("Dom0 Memory Usage", "%.1f%%" % pct))
    return lines


def mtu_issues(host):
    f = host.fact("dmesg")
    if not f.ok:
        return unknown("MTU Issues", "Unknown (could not read dmesg)")
    found = parsers.find_mtu_keywords(f.value, config.MTU_DMESG_KEYWORDS,
                                      config.DMESG_IGNORE_RULES)
    if not found:
        return ok("MTU Issues", "None")
    # every matching keyword is named, so the line says which one tripped it
    listed = ", ".join("'%s'" % k for k in found)
    return flag("MTU Issues", "Detected (%s), check output from dmesg -T" % listed)


def dmesg_block(text, hits, rollup=True):
    """Every detail block cut from the dmesg ring is rendered one way: LOG_ERROR_CONTEXT
    lines of context, the rollup of repeated lines, and the cap - rolled up AND bounded,
    because the rollup folds a ring full of one message and the cap is for a ring full of
    thousands of different ones (see parsers.truncate_block). Both settings live in config
    and reach every line that reads the ring through here."""
    return parsers.context_block(text, hits, config.LOG_ERROR_CONTEXT, rollup=rollup,
                                 max_lines=config.DMESG_MAX_LINES,
                                 rollup_min=config.DMESG_ROLLUP_MIN)


def dmesg_content_of(text):
    """The 'Dmesg Content' line for a ring already in hand.

    The XOA section reads the appliance's own ring and used to carry a copy of this - one
    reading and one wording for the host line and the appliance line."""
    hits = parsers.dmesg_issue_lines(text, config.DMESG_ISSUE_WORDS,
                                     config.DMESG_ISSUE_PHRASES, config.DMESG_IGNORE_RULES)
    if not hits:
        return ok("Dmesg Content", "Clean")
    return flag("Dmesg Content", "Issues Found, See Output Below").with_detail(
        "Dmesg Issues", dmesg_block(text, hits))


def dmesg_content(host):
    f = host.fact("dmesg")
    if not f.ok:
        return unknown("Dmesg Content", "Unknown (could not read dmesg)")
    return dmesg_content_of(f.value)


def oom_events(host):
    f = host.fact("dmesg")
    if not f.ok:
        return unknown("OOM Events", "Unknown (could not read dmesg)")
    hits = parsers.find_phrase_lines(f.value, config.OOM_PHRASE)
    if not hits:
        return ok("OOM Events", "No")
    # the same ring, so the same bound: a host that has been killing processes all week
    # shows its most recent kills, not every one of them. No rollup: every kill names its
    # own pid, so there is nothing to fold
    return flag("OOM Events", "Yes, See Below").with_detail(
        "OOM Events", dmesg_block(f.value, hits, rollup=False))


def crash_logs(host):
    f = host.fact("crash_dumps")
    if not f.ok:
        return unknown("Crash Logs Present", "Unknown (%s)" % f.error)
    if f.value["count"]:
        if f.value["latest"]:
            return flag("Crash Logs Present",
                        "Yes (newest %s) - check /var/crash" % f.value["latest"])
        return flag("Crash Logs Present", "Yes - check /var/crash")
    return ok("Crash Logs Present", "No")


def task_timeout_override(host):
    """Is xapi's pending_task_timeout overridden by a drop-in on this host?

    A fact about the configuration, not a finding: an override is a normal thing for
    support to have set deliberately, so 'Yes' is yellow and exit-code neutral - the same
    class as 'XOSTOR In Use: Yes'. The values are echoed because which one it is, is the
    whole content of the line.

    'Unknown' is a departure from the bash script this came from, which printed no line at
    all when the read failed. A missing line reads as 'not applicable', which is a claim
    of its own - and there it also flagged the exit code while saying nothing.
    """
    f = host.fact("task_timeout")
    if not f.ok:
        return unknown("XAPI Task Timeout Override", "Unknown (%s)" % f.error)
    values = f.value or []
    if not values:
        return ok("XAPI Task Timeout Override", "No")
    return info("XAPI Task Timeout Override", "Yes - " + ",".join(values), "yellow")


def coredumps(host):
    """Anything in the systemd coredump drop dir means a dom0 process died. The filename
    is the payload - systemd names them core.<comm>.<...> - so the list says WHICH."""
    f = host.fact("coredumps")
    if not f.ok:
        return unknown("Coredumps Present", "Unknown (%s)" % f.error)
    rows = f.value or []
    if not rows:
        return ok("Coredumps Present", "No")
    shown = parsers.cap_lines(rows, config.COREDUMP_MAX_LINES, "older coredump(s)")
    return flag("Coredumps Present", "Yes - %d file(s), see below" % len(rows)).with_detail(
        "Coredumps (%s)" % config.COREDUMP_DIR, "\n".join(shown))


_CERT_ROLES = {"host": "host certificate", "pool": "pool certificate", "ca": "trusted CA"}


def _cert_date(epoch):
    return time.strftime("%Y-%m-%d", time.gmtime(epoch))


def _cert_days(seconds):
    days = int(seconds // 86400)
    return "under a day" if days < 1 else _plural(days, "day")


def certificate_verdict(key, certs, unreadable, now):
    """One line for a set of certificates: certs is [(label, parse_x509 result)],
    unreadable is [(label, why)], now the clock they are judged by.

    Expired, expiring within CERT_EXPIRY_WARN_DAYS, and not valid yet are findings. A
    certificate that could not be read is Unknown, never a pass: it is the one most
    likely to be the problem."""
    warn = config.CERT_EXPIRY_WARN_DAYS * 86400
    expired, expiring, early, details = 0, 0, 0, []
    for label, cert in sorted(certs, key=lambda c: c[1]["not_after"]):
        name = "%s, CN=%s" % (label, cert["subject"]) if cert["subject"] else label
        left = cert["not_after"] - now
        if cert["not_before"] > now:
            early += 1
            details.append("%s: not valid until %s, in %s" % (
                name, _cert_date(cert["not_before"]), _cert_days(cert["not_before"] - now)))
        if left <= 0:
            expired += 1
            details.append("%s: EXPIRED %s, %s ago" % (
                name, _cert_date(cert["not_after"]), _cert_days(-left)))
        elif left <= warn:
            expiring += 1
            details.append("%s: expires %s, in %s" % (
                name, _cert_date(cert["not_after"]), _cert_days(left)))
    details += ["%s: could not be checked (%s)" % (label, why) for label, why in unreadable]

    parts = []
    if expired:
        parts.append("%d expired" % expired)
    if expiring:
        parts.append("%d expiring within %d days" % (expiring, config.CERT_EXPIRY_WARN_DAYS))
    if early:
        parts.append("%d not valid yet" % early)
    if parts:
        return flag(key, ", ".join(parts) + ", See Below").with_detail(
            "---%s---" % key.lower(), "\n".join(details))
    if unreadable:
        if len(unreadable) == 1:
            return unknown(key, "Unknown (%s: %s)" % unreadable[0])
        return unknown(key, "Unknown (%d could not be checked), See Below"
                       % len(unreadable)).with_detail("---%s---" % key.lower(),
                                                      "\n".join(details))
    if not certs:
        return unknown(key, "Unknown (no certificate found)")
    soonest = min((cert for _label, cert in certs), key=lambda c: c["not_after"])
    return ok(key, "OK (%s, soonest expires %s, in %s)" % (
        _plural(len(certs), "certificate"), _cert_date(soonest["not_after"]),
        _cert_days(soonest["not_after"] - now)))


def tls_certificates(host):
    """The host's TLS certificate, its pool-internal one and its trusted CAs, judged by the
    host's own clock: an expired host certificate is XO losing the pool the moment it
    reconnects, an expired pool one is members refusing each other once TLS verification
    is on."""
    key = "TLS Certificates"
    f = host.fact("tls_certs")
    if not f.ok:
        return unknown(key, "Unknown (%s)" % f.error)
    v = f.value or {}
    certs, unreadable = [], []
    for entry in v.get("files") or []:
        label = "%s %s" % (_CERT_ROLES.get(entry.get("role"), "certificate"), entry["path"])
        if entry.get("missing"):
            # the pool certificate came with 8.2, and no CA need be installed - but every
            # host has a TLS certificate
            if entry.get("role") == "host":
                unreadable.append((label, "not there"))
            continue
        if entry.get("error"):
            unreadable.append((label, entry["error"]))
            continue
        bodies = entry.get("certs") or []
        if not bodies:
            unreadable.append((label, "no certificate in it"))
        for i, body in enumerate(bodies):
            # a chain file holds the issuers after the leaf; number them past the first
            shown = label if len(bodies) == 1 else "%s #%d" % (label, i + 1)
            cert = parsers.parse_pem_body(body)
            if cert is None:
                unreadable.append((shown, "could not be decoded"))
            else:
                certs.append((shown, cert))
    return certificate_verdict(key, certs, unreadable, v.get("now") or time.time())


def host_collection(host):
    """Printed only when the host's collector stopped part way - stuck on a command it
    could not kill, or failed - and sent back what it had. A complete document prints
    nothing here: None is "no line", and a host that answered whole needs none."""
    why = (host.payload or {}).get("__incomplete__")
    if not why:
        return None
    return flag("Host Collection", "Incomplete", " - " + why)


def failed_units(host):
    """A systemd unit in the failed state: a service that did not start, or died since.

    systemctl's own answer, with the units FAILED_UNITS_IGNORE matches left out - SM's GC
    runs, whose health is judged from SMlog rather than from the state of the last run's
    unit, and the units expected to sit failed (XOSTOR's database resource on the hosts
    that do not hold it, mcelog on AMD). A unit stays failed until it is started again,
    reset or the host reboots, so the finding can be days old: the detail says what
    systemd says, and that is all it claims.

    attach-static-vdis is left out only when its failure was about nothing: no static-VDI
    entry existed when it failed (a host booted with HA off, which its script fails on
    before xen-api ae4d3ec4). When that is not established it stays in, and says why.
    """
    f = host.fact("failed_units")
    if not f.ok:
        return unknown("Failed Systemd Units", "Unknown (%s)" % f.error)
    units = [(u, d) for u, d in parsers.parse_failed_units(f.value)
             if not parsers.unit_ignored(u, config.FAILED_UNITS_IGNORE)]
    notes = []
    if any(u == config.STATIC_VDIS_UNIT for u, _d in units):
        sv, boot = host.fact("static_vdis"), host.fact("boot_epoch")
        moot = parsers.static_vdis_failure_moot(sv.value if sv.ok else None,
                                                boot.value if boot.ok else None)
        if moot:
            units = [x for x in units if x[0] != config.STATIC_VDIS_UNIT]
        elif moot is False:
            notes.append("%s failed while a static-VDI entry already existed: a VDI HA needs "
                         "(statefile or metadata) did not attach at boot" % config.STATIC_VDIS_UNIT)
        else:
            notes.append("whether %s failed about anything was not established (%s), so it is "
                         "reported" % (config.STATIC_VDIS_UNIT,
                                       sv.error if not sv.ok else boot.error if not boot.ok
                                       else "an entry's creation time or the exit time was not read"))
    if not units:
        return ok("Failed Systemd Units", "None")
    lines = ["  %s  %s" % (parsers.unit_display(u), d) for u, d in units]
    lines.extend("  " + n for n in notes)
    lines.append("systemctl status <unit> says when and why; systemctl reset-failed <unit> "
                 "clears one that no longer matters.")
    return flag("Failed Systemd Units", "Yes",
                " - " + ", ".join(parsers.unit_display(u) for u, _d in units)).with_detail(
        "Failed Systemd Units", "\n".join(lines))


def lacp(host):
    """rc 0 with empty output means 'no LACP bonds'; a failure means ovs-vswitchd is not
    answering. Collapsing those into one green 'No' made a host whose OVS was down read
    as healthy."""
    f = host.fact("lacp")
    if not f.ok:
        return unknown("LACP Negotiation Issues", "Unknown (could not query Open vSwitch)")
    text = f.value
    if not text.strip():
        return ok("LACP Negotiation Issues", "No")
    if parsers.parse_lacp(text):
        return flag("LACP Negotiation Issues", "Yes, See Below").with_detail(
            "LACP Output", text)
    return ok("LACP Negotiation Issues", "No")


def tap_status(host):
    """A timed-out 'tap-ctl list' means blktap itself is wedged - distinct from every
    other failure of that call, so it gets its own message rather than a generic Unknown.

    The green value says 'Responding' and counts the rows, because responding is the whole
    of what the call established. It deliberately does not read the per-tapdisk 'state='
    field: blktap offers 'tap-ctl pause'/'unpause' as ordinary operations, so SMAPI parks
    tapdisks in non-zero states during snapshot and coalesce, and judging that number would
    flag a healthy host through every backup window. The count is evidence rather than a
    verdict - a host that should have tapdisks and reports zero is visible in the report
    without this line having to guess what the right number is.
    """
    f = host.fact("tap_status")
    if f.ok:
        rows = [ln for ln in (f.value or "").splitlines() if ln.strip()]
        return ok("Tapdisk Status", "Responding (%d tapdisk(s))" % len(rows))
    if "timed out" in (f.error or ""):
        return unknown("Tapdisk Status", "Timeout issues, unable to determine tap status")
    return unknown("Tapdisk Status", "Unknown (%s)" % f.error)


def _maps(count):
    """'1 map' / '3 maps'. Each count gets its own word: pluralising every phrase off the
    total once printed 'no usable path on 1 maps'."""
    return "%d map" % count if count == 1 else "%d maps" % count


def _multipath_detail(summary, unmanaged, rechecked):
    """One block per map, then anything device-mapper holds that multipathd does not."""
    lines = []
    for entry in summary["maps"]:
        usable = entry["ok"] + entry["standby"]
        head = "%s (%d/%d path(s) usable" % (entry["name"], usable, len(entry["paths"]))
        if entry["dm_st"]:
            head += ", dm-st %s" % entry["dm_st"]
        if entry["queueing"]:
            head += ", queueing %s" % entry["queueing"]
        if entry["path_faults"]:
            head += ", %d path failure(s) since map load" % entry["path_faults"]
        if entry["map_failures"]:
            head += ", %d all-paths-down event(s)" % entry["map_failures"]
        if not entry["listed"]:
            head += ", NOT LISTED BY multipathd"
        lines.append("--- %s) ---" % head)
        rows = []
        for path in entry["paths"]:
            row = "  %-6s %-6s %-7s %-7s %-8s prio=%s" % (
                path["dev"], path["dev_t"], path["dm_st"], path["chk_st"],
                path["dev_st"], path["prio"])
            if path["state"] == "bad":
                row += "   <- NOT USABLE"
            elif path["state"] == "standby":
                row += "   (standby)"
            rows.append(row)
        if not rows:
            rows.append("  (no paths)")
        lines.extend(parsers.cap_lines(rows, config.MULTIPATH_MAX_LINES, "path(s) not listed"))
        lines.append("")
    if unmanaged:
        lines.append("--- in device-mapper but not managed by multipathd ---")
        lines.extend(["  " + name for name in unmanaged])
        lines.append("")
    if rechecked:
        lines.append("(a path was mid-check, so this state was read a second time)")
    return "\n".join(lines).rstrip("\n")


def _multipath_read(host):
    """(summary, unmanaged, rechecked, reason).

    summary is None when nothing could be established, and `reason` says why - the pool
    line needs exactly the same judgement as the per-host one, and two copies of it would
    be two chances to disagree about what counts as an answer.
    """
    f = host.fact("multipath")
    if not f.ok:
        return None, [], False, f.error
    node = f.value or {}
    daemon = result.wrap(node, "daemon")
    dm = result.wrap(node, "dm")
    maps_f = result.wrap(node, "maps")
    paths_f = result.wrap(node, "paths")
    rechecked = result.wrap(node, "rechecked")

    dm_maps = parsers.parse_dm_multipath_maps(dm.value) if dm.ok else None

    if not daemon.ok or not parsers.multipathd_alive(daemon.value):
        extra = ""
        if dm_maps:
            # the dangerous version of a dead daemon: the maps exist, so I/O is still
            # being routed down paths nothing is checking or failing over
            extra = "; %d map(s) present in device-mapper" % len(dm_maps)
        return None, [], False, "multipathd is not answering%s" % extra

    if not maps_f.ok:
        return None, [], False, maps_f.error
    if not paths_f.ok:
        return None, [], False, paths_f.error
    if parsers.MP_HELP_MARKER in (maps_f.value or "") or \
            parsers.MP_HELP_MARKER in (paths_f.value or ""):
        # rc 0 plus the help text is how multipathd rejects a query it does not
        # understand, so rc cannot be trusted to tell a refused query from an empty one
        return None, [], False, "multipathd did not accept the query"

    summary = parsers.multipath_summary(
        parsers.parse_multipath_paths(paths_f.value),
        parsers.parse_multipath_maps(maps_f.value),
        config.MULTIPATH_OK_DM_STATES, config.MULTIPATH_OK_CHK_STATES,
        config.MULTIPATH_OK_DEV_STATES, config.MULTIPATH_STANDBY_CHK_STATES)

    known = set(entry["name"] for entry in summary["maps"])
    if dm_maps is None:
        # the kernel's side was not read: unmanaged is None - "not looked for" - and never
        # an empty list, which would read as "looked, there are none"
        return (summary, None, bool(rechecked.ok and rechecked.value),
                "dmsetup ls --target multipath was not read (%s)" % dm.error)
    unmanaged = [name for name in dm_maps if name not in known]
    return summary, unmanaged, bool(rechecked.ok and rechecked.value), None


def multipath_health(host):
    """The paths themselves, as opposed to `Multipathing`, which is the xapi setting.

    Green here needs three things established: that multipathd answered at all, what it
    says about every path of every map, and - for the "there is simply no multipath here"
    answer - that the kernel agrees there are no maps. An empty answer from a daemon that
    is not running looks exactly like a host with no multipath, and that is the shape of
    every silent green this tool has ever shipped.
    """
    summary, unmanaged, rechecked, reason = _multipath_read(host)
    if summary is None:
        return unknown("Multipath Path Health", "Unknown (%s)" % reason)
    dm_unread = unmanaged is None
    unmanaged = unmanaged or []
    detail = _multipath_detail(summary, unmanaged, rechecked)

    if not summary["maps"]:
        if unmanaged:
            return flag("Multipath Path Health",
                        "%d device-mapper map(s) multipathd does not manage, See Below"
                        % len(unmanaged)).with_detail("Multipath Paths", detail)
        if dm_unread:
            # an alive multipathd answering empty is exactly what a daemon that came up
            # without adopting the kernel's maps looks like: without the kernel's side
            # there is no telling it from a host with no multipath, so no green
            return unknown("Multipath Path Health", "Unknown - multipathd lists no maps, "
                                                    "but %s" % reason)
        return ok("Multipath Path Health", "N/A - No multipath maps")

    usable = summary["ok_paths"] + summary["standby_paths"]
    total = summary["total_paths"]

    problems = []
    if summary["dead_maps"]:
        problems.append("no usable path on %s" % _maps(len(summary["dead_maps"])))
    if summary["bad_paths"]:
        problems.append("%d of %d path(s) not usable" % (summary["bad_paths"], total))
    if summary["suspended_maps"]:
        problems.append("%s suspended" % _maps(len(summary["suspended_maps"])))
    if unmanaged:
        problems.append("%s multipathd does not manage" % _maps(len(unmanaged)))
    if problems:
        # a map with nothing left to send I/O down is not degraded, it is down: I/O is
        # queueing or erroring on it right now, which is a different phone call
        lead = "Down" if summary["dead_maps"] else "Degraded"
        return flag("Multipath Path Health",
                    "%s - %s, See Below" % (lead, ", ".join(problems))
                    ).with_detail("Multipath Paths", detail)

    text = "OK - %d/%d paths usable on %s" % (usable, total, _maps(len(summary["maps"])))
    if summary["standby_paths"]:
        # normal on an active/passive array, and worth saying out loud so nobody reads
        # 4/4 and assumes four paths are carrying I/O
        text += " (%d standby)" % summary["standby_paths"]
    if dm_unread:
        # every path multipathd knows is fine; what it does not know was not looked for
        text += " - maps multipathd does not manage not looked for (dmsetup not read)"
    return ok("Multipath Path Health", text)


def multipath_path_counts(hosts):
    """Every host's view of the same LUN, compared.

    The per-host line can only say whether a path is up; it cannot know how many there
    are meant to be. Two hosts of one pool looking at one SAN can: a host that sees one
    path where its peers see two is a missing session, a dead HBA or a NIC that never came
    up - the "iSCSI multipath not connected on one host" case - and it is invisible from
    the host itself, where one working path looks perfectly healthy.

    Counts CONFIGURED paths, not usable ones: a failed path is still a row (measured), so
    a path failure moves the per-host line and leaves this one alone, which is what keeps
    the two lines from reporting the same fault twice in different words.
    """
    known, unreadable = [], []
    for host in hosts:
        summary, _unmanaged, _rechecked, _reason = _multipath_read(host)
        if summary is None:
            unreadable.append(host)
            continue
        known.append((host, dict((entry["name"], len(entry["paths"]))
                                 for entry in summary["maps"])))

    caveat = ""
    if unreadable:
        # every one of these already has its own Unknown in its host block, so this line
        # reports what it CAN compare rather than throwing the comparison away
        caveat = " (%d of %d hosts readable)" % (len(known), len(known) + len(unreadable))

    if not known:
        return unknown("Multipath Path Counts",
                       "Unknown (no host's multipath state could be read)")
    if not any(maps for _host, maps in known):
        return ok("Multipath Path Counts", "N/A - No multipath maps in pool" + caveat)
    if len(known) < 2:
        return ok("Multipath Path Counts", "N/A - Nothing to compare" + caveat)

    all_maps = sorted(set(name for _host, maps in known for name in maps))
    blocks, mismatched = [], 0
    for name in all_maps:
        counts = [(host, maps.get(name)) for host, maps in known]
        highest = max(count for _host, count in counts if count is not None)
        if all(count == highest for _host, count in counts):
            continue
        mismatched += 1
        blocks.append("--- %s ---" % name)
        for host, count in counts:
            if count is None:
                blocks.append("  %s: map not present" % host.label)
            elif count < highest:
                blocks.append("  %s: %d path(s)   <- fewer than %d" % (host.label, count,
                                                                       highest))
            else:
                blocks.append("  %s: %d path(s)" % (host.label, count))
        blocks.append("")
    if not mismatched:
        return ok("Multipath Path Counts", "Matched" + caveat)
    return flag("Multipath Path Counts",
                "Mismatched on %d map(s), See Below%s" % (mismatched, caveat)
                ).with_detail("Multipath Path Counts", "\n".join(blocks).rstrip("\n"))


def _dmesg_phrase_blocks(text, phrases, ctx):
    """The most recent hit of each phrase in the dmesg ring, shaped like a log-scan block.

    Same shape and same "last occurrence with context" rule as the file scanner, so both
    sources render through one renderer and read the same way.
    """
    text = text or ""
    lines = text.splitlines()
    blocks = []
    for phrase in phrases:
        hits = parsers.find_phrase_lines(text, phrase)
        if not hits:
            continue
        label = "dmesg ring"
        if len(hits) > 1:
            # the count is the point: one blip and a fabric that flaps daily look
            # identical when only the newest line is shown
            label += ", %d occurrences, most recent shown" % len(hits)
        n = hits[-1]
        start, end = max(1, n - ctx), min(len(lines), n + ctx)
        blocks.append({"phrase": phrase, "file": label, "line": n,
                       "context": lines[start - 1:end]})
    return blocks


def multipath_events(host):
    """Kernel-side, timestamped path failures - what the current-state check cannot see.

    Read from BOTH sources, because neither contains the other:

      * `kern.log` + its rotation - survives a reboot, but is a ~2-rotation window, and on
        a quiet dom0 the live file is routinely 0 bytes with everything in `.1`.
      * the **dmesg ring** - covers the whole uptime on a quiet host (measured on 8.3.0:
        70 KB, unwrapped, back to the boot three days earlier, holding path failures that
        were in NEITHER kern.log file), but wraps on a busy one and is gone after a reboot.

    So an event can be in either, or both. Both are shown, each labelled with where it came
    from, and no attempt is made to merge them: `dmesg -T` recomputes its timestamps from
    (now - uptime) on every run, so the same failure is stamped a second or two away from
    syslog's copy and cannot be matched on reliably.

    Deliberately not the per-map path_faults counter, which never resets until the map
    reloads: that would leave a permanent yellow behind a switch reboot last month. These
    two windows both close by themselves.
    """
    blocks, failed = _scan_result(host.fact("multipath_scan"))
    dmesg = host.fact("dmesg")

    if dmesg.ok:
        blocks = blocks + _dmesg_phrase_blocks(dmesg.value, config.MULTIPATH_EVENT_PHRASES,
                                               config.LOG_ERROR_CONTEXT)
    if blocks:
        # a finding is established whatever the other source did or did not manage to say
        detail = _render_scan_blocks(blocks, failed)
        if len(blocks) > 1:
            detail += ("\n\n(the same event can appear under both sources - dmesg -T "
                       "recomputes its timestamps each run, so they sit a second or two "
                       "from syslog's)")
        return flag("Multipath Path Events", "Yes, See Error Output").with_detail(
            "Multipath Path Events", detail)
    # nothing found, so every source has to have actually been read before this is a "None"
    if failed:
        return unknown("Multipath Path Events", "Unknown (%s)" % "; ".join(failed))
    if not dmesg.ok:
        return unknown("Multipath Path Events", "Unknown (could not read dmesg)")
    return ok("Multipath Path Events", "None")


def silly_mtus(host):
    f = host.fact("iplink")
    if not f.ok:
        return unknown("Silly MTUs", "Unknown (%s)" % f.error)
    odd = ["%s=%s" % (name, mtu) for name, mtu in parsers.parse_link_mtus(f.value)
           if mtu != "1500"]
    if odd:
        return flag("Silly MTUs", "Yes", " - Non-standard MTUs found: " + ", ".join(odd))
    return ok("Silly MTUs", "OK - All 1500")


def dns_gw_non_mgmt_pifs(host):
    f = host.fact("pifs_dns_gw")
    if not f.ok:
        return unknown("DNS/GW on Non-Mgmt PIFs", "Unknown (%s)" % f.error)
    if parsers.parse_dns_gw_pifs(f.value):
        return flag("DNS/GW on Non-Mgmt PIFs", "Yes")
    return ok("DNS/GW on Non-Mgmt PIFs", "No")


def overlapping_subnets(host):
    f = host.fact("ipaddr")
    if not f.ok:
        return unknown("Overlapping Subnets", "Unknown (%s)" % f.error)
    if parsers.has_overlapping_subnets(parsers.parse_ipv4_addrs(f.value)):
        return flag("Overlapping Subnets", "Yes")
    return ok("Overlapping Subnets", "No")


def duplicate_ips(host):
    """One address on two interfaces of this host - two NICs, or a NIC and a bridge, both
    answering for it. Overlapping Subnets trips on that too, but cannot say which address
    or where; this names both. Both families; loopback and link-local are left out (see
    parsers.parse_ip_addrs)."""
    f = host.fact("ipaddr")
    if not f.ok:
        return unknown("Duplicate IPs", "Unknown (%s)" % f.error)
    dups = parsers.duplicate_addresses(parsers.parse_ip_addrs(f.value))
    if not dups:
        return ok("Duplicate IPs", "None")
    return flag("Duplicate IPs", "Yes", " - " + "; ".join(
        "%s on %s" % (addr, ", ".join(names)) for addr, names in dups))


def duplicate_ips_across_hosts(hosts, xoa_addrs=None):
    """One address on two machines: two pool hosts, or a host and the XOA.

    hosts is every host in scope, reachable or not; an unreachable one is named as not
    compared (Unreachable Hosts flags it already), while a reachable host whose addresses
    could not be read leaves a clean answer Unknown - it is one of the machines the
    comparison is about. xoa_addrs is the appliance's own 'ip -o addr show' as a Fact, or
    None in a host run, which has no XOA. Each machine counts once per address: one address
    twice on one machine is the host line's finding, not this one's.
    """
    machines, unread, unreachable = [], [], []
    for h in hosts:
        if not h.reachable:
            unreachable.append(h.address)
            continue
        f = h.fact("ipaddr")
        if f.ok:
            machines.append((h.label, parsers.parse_ip_addrs(f.value)))
        else:
            unread.append("%s (%s)" % (h.label, f.error))
    host_count = len(machines)
    if xoa_addrs is not None:
        if xoa_addrs.ok:
            machines.append(("this XOA", parsers.parse_ip_addrs(xoa_addrs.value)))
        else:
            unread.append("this XOA (%s)" % xoa_addrs.error)

    owners = {}
    for label, entries in machines:
        for ifname, addr in entries:
            names = owners.setdefault(addr, {}).setdefault(label, [])
            if ifname not in names:
                names.append(ifname)
    clashes = sorted((addr, o) for addr, o in owners.items() if len(o) > 1)

    scope = _plural(host_count, "host") + (" + this XOA" if len(machines) > host_count else "")
    tail = ""
    if unreachable:
        tail = ", %s not compared (unreachable)" % " ".join(unreachable)
    if clashes:
        lines = []
        for addr, o in clashes:
            lines.append("  %s" % addr)
            for label in sorted(o):
                lines.append("    %s  (%s)" % (label, ", ".join(o[label])))
        if unread:
            lines.append("  not read: " + "; ".join(unread))
        return flag("Duplicate IPs Across Hosts", "Yes", " - " + ", ".join(addr for addr, _o in clashes)).with_detail(
            "Duplicate IPs Across Hosts", "\n".join(lines))
    if unread:
        return unknown("Duplicate IPs Across Hosts", "Unknown - none among %s, but not read: %s"
                       % (scope, "; ".join(unread)))
    if len(machines) < 2:
        return ok("Duplicate IPs Across Hosts", "N/A - Nothing to compare" + tail)
    return ok("Duplicate IPs Across Hosts", "None (%s, %d address%s)%s"
              % (scope, len(owners), "" if len(owners) == 1 else "es", tail))


def _scan_result(f):
    """(blocks, failed) of a log-scan fact. `failed` names every scan that did not happen;
    a fact that is itself an error is one failure with its reason. Nothing found plus
    anything failed is not "nothing found". (An older collector's plain list of blocks
    recorded no failures - it could not tell them apart.)"""
    if not f.ok:
        return [], [f.error]
    v = f.value
    if isinstance(v, dict):
        return list(v.get("blocks") or []), list(v.get("failed") or [])
    return list(v or []), []


def _render_scan_blocks(blocks, failed=None):
    """The scanner's blocks, laid out the way the report has always shown them, and the
    scans that did not happen after them - a finding stands, but the reader is told what
    was not looked at."""
    out = []
    for block in blocks:
        out.append("--- %s (%s) ---" % (block["phrase"], block["file"]))
        if block.get("note"):
            out.append("  (%s - the matching line alone)" % block["note"])
        for line in block["context"]:
            out.append("  " + line)
        out.append("")
    if failed:
        out.append("Not read: " + "; ".join(failed))
    # blocks are separated by a blank line, but the blob itself does not end with one:
    # the detail printer adds its own spacing
    return "\n".join(out).rstrip("\n")


def log_errors(host):
    blocks, failed = _scan_result(host.fact("log_scan"))
    if blocks:
        return flag("Log Errors", "Yes, See Error Output").with_detail(
            "Log Errors", _render_scan_blocks(blocks, failed))
    if failed:
        return unknown("Log Errors", "Unknown (%s)" % "; ".join(failed))
    return ok("Log Errors", "None")


def lun_assignments(host):
    blocks, failed = _scan_result(host.fact("lun_scan"))
    if blocks:
        return flag("LUN Assignments", "Changed - see below").with_detail(
            "LUN Assignment Changes", _render_scan_blocks(blocks, failed))
    if failed:
        return unknown("LUN Assignments", "Unknown (%s)" % "; ".join(failed))
    return ok("LUN Assignments", "Unchanged")


def smapi_hidden_leaves(host):
    f = host.fact("smapi")
    if not f.ok:
        return unknown("SMAPI Hidden Leaves", "Unknown (%s)" % f.error)
    if not f.value:
        return ok("SMAPI Hidden Leaves", "None")
    return flag("SMAPI Hidden Leaves", "Yes, See Error Output").with_detail(
        "SMAPI Hidden Leaves", "\n".join(f.value))


def rebooted_after_updates(host):
    """Both dates print as evidence: the pair IS the answer. A bare Yes/No beside a
    'Last Patched' line derived differently is what made this look self-contradictory."""
    boot = host.fact("boot_epoch")
    upd = host.fact("update_epoch")
    boot_disp = host.fact("boot_disp")
    upd_disp = host.fact("update_disp")

    if not boot.ok or not boot.value:
        return unknown("Rebooted After Updates", "Unknown (could not read boot time)")

    if not upd.ok or not upd.value:
        # rpm is still a backstop: if nothing at all has been installed since boot then
        # certainly no update has. If something HAS landed we cannot tell what kind it
        # was, and that is an Unknown, not a green Yes off no evidence.
        newest = host.fact("newest_rpm")
        if newest.ok and newest.value and boot.value >= newest.value:
            return ok("Rebooted After Updates",
                      "Yes (nothing installed since boot %s)" % (boot_disp.value or ""))
        return unknown("Rebooted After Updates",
                       "Unknown (no update found in yum.log or yum.log.1)")

    pair = "updated %s, booted %s" % (upd_disp.value or "?", boot_disp.value or "?")
    if boot.value >= upd.value:
        return ok("Rebooted After Updates", "Yes (%s)" % pair)
    return flag("Rebooted After Updates", "No (%s)" % pair)


def yum_patch_level(host, is_master, master_manifest):
    """Every host's manifest is fetched once and hashed here, so both sides of the
    comparison are always the same bytes through the same digest. Hashing remotely and
    re-fetching on mismatch meant two different snapshots, which produced a
    'Mismatch, See Below' over an empty difference block."""
    if is_master:
        own = host.fact("rpm_manifest")
        if not own.ok or not (own.value or "").strip():
            # the green value claims a baseline exists, and every slave is Unknown "no
            # baseline" for exactly this reason - the master's line has to say so too
            return unknown("Yum Patch Level", "Unknown (the master's package list could not "
                                              "be read, so no host was compared)")
        # guarded like the slaves' Match line: unguarded, -f showed the master's baseline
        # while hiding every slave's passing line, reading as though they were not checked
        return ok("Yum Patch Level", "Reference (Master)")
    if not master_manifest:
        return unknown("Yum Patch Level", "Unknown (no baseline)")
    f = host.fact("rpm_manifest")
    if not f.ok or not f.value.strip():
        return unknown("Yum Patch Level", "Unknown (could not retrieve)")
    if f.value == master_manifest:
        return ok("Yum Patch Level", "Match")
    diff = parsers.manifest_diff(master_manifest, f.value)
    shown = parsers.cap_lines(diff, config.PKG_DIFF_MAX_LINES, "more difference(s)")
    summary = parsers.manifest_diff_summary(diff)
    status = "Mismatch (%s), See Below" % summary if summary else "Mismatch, See Below"
    return flag("Yum Patch Level", status).with_detail(
        "Yum Patch Level Differences", "\n".join(shown))


def _xostor_signature(host):
    """(tracked package versions, loaded drbd version) for one host, or None when either
    fact is missing - unknown is not a difference, same rule as the RAM and NTP lines."""
    manifest = host.fact("rpm_manifest")
    module = host.fact("drbd_module")
    if not manifest.ok or not manifest.value.strip() or not module.ok:
        return None
    pkgs = parsers.manifest_packages(manifest.value)
    tracked = tuple((n, tuple(pkgs[n])) for n in config.XOSTOR_PACKAGES if n in pkgs)
    return tracked, module.value


def _drbd_stale(loaded, kmod_versions):
    """The running module is not any installed kmod-drbd - updated, not yet rebooted."""
    return parsers.leading_version(loaded) not in \
        [parsers.leading_version(v) for v in kmod_versions]


def xostor_version_consistency(hosts, details_shown=True):
    """One pool-level yes/no: do the hosts agree on XOSTOR package versions and the
    loaded DRBD module, and is each host running the kmod-drbd it has installed?

    Deliberately no detail - the per-host 'XOSTOR Packages' / 'XOSTOR DRBD Module' lines
    carry it. This line exists so a discrepancy is not missed by someone reading only
    the pool section. details_shown is False when those per-host lines are switched off
    for slaves, and then the line must not send the reader to look for them.
    """
    sigs = [s for s in (_xostor_signature(h) for h in hosts) if s is not None]
    if not sigs:
        return unknown("XOSTOR Version Consistency", "Unknown (could not read versions from any host)")
    stale = any(loaded and dict(tracked).get("kmod-drbd")
                and _drbd_stale(loaded, dict(tracked)["kmod-drbd"])
                for tracked, loaded in sigs)
    if stale or len(set(sigs)) > 1:
        return flag("XOSTOR Version Consistency", "Mismatched, See Host Results" if details_shown else "Mismatched")
    if len(sigs) < len(hosts):
        return unknown("XOSTOR Version Consistency", "Matched on %d of %d hosts (rest unreadable)"
                       % (len(sigs), len(hosts)))
    return ok("XOSTOR Version Consistency", "Matched")


def xostor_versions(host, pool_uses_xostor):
    """'XOSTOR Packages' and 'XOSTOR DRBD Module' for one host.

    Shown when the pool says XOSTOR is in use, or when this host carries DRBD/LINSTOR
    bits anyway - single mode has no pool view, and a host with a stray module loaded is
    worth seeing. The module line compares what is RUNNING (/sys/module/drbd/version)
    with what is INSTALLED (kmod-drbd): an updated kmod is inert until the next reboot,
    and a pool part-way through that is exactly when DRBD versions disagree.
    """
    manifest = host.fact("rpm_manifest")
    module = host.fact("drbd_module")
    pkgs = parsers.manifest_packages(manifest.value) if manifest.ok else {}
    tracked = [(n, pkgs[n]) for n in config.XOSTOR_PACKAGES if n in pkgs]
    loaded = module.value if module.ok else ""
    if not pool_uses_xostor and not tracked and not loaded:
        if module.ok:
            # DRBD established as not loaded on a pool that does not use XOSTOR: nothing to
            # say, whatever the manifest did (Yum Patch Level carries a failed one). The
            # mixed case used to fall through and FLAG "DRBD Module: Not Loaded" about a
            # feature this pool does not use
            return None
        if not manifest.ok:
            return None   # cannot tell whether XOSTOR applies; the pool line says if so
        # module unreadable means /sys/module/drbd exists: DRBD is here, so say so

    lines = []
    if not manifest.ok or not manifest.value.strip():
        lines.append(unknown("XOSTOR Packages", "Unknown (could not read rpm manifest)"))
    elif not tracked:
        lines.append(flag("XOSTOR Packages", "None Installed"))
    else:
        lines.append(info("XOSTOR Packages", ", ".join(
            "%s %s" % (n, " + ".join(v)) for n, v in tracked)))

    if not module.ok:
        lines.append(unknown("XOSTOR DRBD Module", "Unknown (%s)" % module.error))
        return lines
    kmod = pkgs.get("kmod-drbd") or []
    if not loaded:
        lines.append(flag("XOSTOR DRBD Module", "Not Loaded"))
        return lines
    if not manifest.ok:
        lines.append(unknown("XOSTOR DRBD Module", "Loaded %s (installed kmod-drbd unknown)" % loaded))
        return lines
    if not kmod:
        lines.append(flag("XOSTOR DRBD Module", "Loaded %s, but kmod-drbd is not installed" % loaded))
        return lines
    if not _drbd_stale(loaded, kmod):
        lines.append(ok("XOSTOR DRBD Module", "Loaded %s (matches kmod-drbd)" % loaded))
    else:
        lines.append(flag("XOSTOR DRBD Module", "Loaded %s, Installed kmod-drbd %s (reboot pending?)"
                          % (loaded, " + ".join(kmod))))
    return lines


# --------------------------------------------------------------------------------------
# pool-level
# --------------------------------------------------------------------------------------

def pool_host_list(state_db, seed, count):
    """Where the host list came from, when it was not xapi - and only then.

    Every 'Unreachable Hosts' and 'Hosts in Pool' figure is counted off this list, so a
    run that took it from a file has to say so: the file is a saved copy, and a host
    joined or ejected since it was written is not in it. A run whose list came from xapi
    has nothing to say here, and a green line saying so would be padding.
    """
    where = seed or "this host"
    path = state_db.get("path") or "state.db"
    if state_db.get("forced"):
        # asked for by name, so it is a warning worth keeping under -f, not a finding
        return info("Pool Host List",
                    "Read from %s on %s (HEALTH_HOST_LIST=statedb)" % (path, where), "yellow")
    # the variable parts - an error, a path, a timestamp - sit on lines of their own, so
    # the prose around them wraps the same whatever length they turn out to be
    detail = (
        "xapi on %s did not answer when asked for the pool's hosts:\n"
        "    %s\n"
        "\n"
        "so the hosts checked are the ones in its saved copy of the pool database:\n"
        "    %s, last written %s (%s's clock)\n"
        "\n"
        "A master writes that file itself and a slave holds the copy its master last sent\n"
        "it, so a host joined to or ejected from the pool since then is not reflected here.\n"
        "Host Enabled and Multipathing are only ever read from xapi, so they are Unknown\n"
        "for every host in this run."
        % (where, state_db.get("reason") or "no reason given", path,
           state_db.get("saved") or "at an unknown time", where))
    return unknown("Pool Host List",
                   "Unknown - xapi on %s did not answer, so %d host(s) were read from its "
                   "saved database, See Below" % (where, count)
                   ).with_detail("Pool Host List", detail)


def _pool_conf_target(pointer, hosts):
    """The member a slave's pool.conf points at, or None if it names none of them.

    xapi itself only ever writes an IP here: pool-join and emergency-reset-master resolve
    the address they were given first (Helpers.gethostbyname, via emergency_reset_master),
    and designate-new-master writes the new master's own address. So this is an address
    match in practice - but a hand-edited file may carry a name, and a slave pointing at
    its master by name must not read as pointing at nothing, so names are tried after the
    addresses. An FQDN is tried by its first label as well, since xapi's own hostname is
    usually the short one.
    """
    want = (pointer or "").strip().lower()
    if not want:
        return None
    for host in hosts:
        if host.address.lower() == want:
            return host
    parts = want.split(".")
    short = want if (len(parts) == 4 and all(p.isdigit() for p in parts)) else parts[0]
    for host in hosts:
        names = set(name.lower() for name in (host.hostname, host.name) if name)
        if want in names or short in names:
            return host
    return None


def _first_line(text):
    return ((text or "").replace("\r", "").strip().splitlines() or [""])[0].strip()


def pool_roles(hosts):
    """Every reachable member's pool.conf, judged against the others'.

    pool.conf is what xapi reads at startup to decide what it is - the master, a slave of
    some address, or broken - and it is a file, so this answers with the toolstack down on
    every host, which is exactly when it is wanted. A master change that failed part way
    leaves the pool in this state: hosts that disagree about who the master is, each xapi
    acting on its own copy, and none of them able to say so over the API.

    Only what holds whatever the addressing is flagged: more than one master; a host that
    says broken, or holds something xapi would read as broken; a slave pointing at itself,
    or at a host whose own pool.conf says it is not the master; slaves split between
    masters; and, when every host was reached, no master at all. A host that was not
    reached is not guessed at - 'Unreachable Hosts' already names it.

    The raw files are in the pool.conf block at the end of a full report. This line says
    whether they agree, and its detail carries them too, because -f drops that block.
    """
    reached = [h for h in hosts if h.reachable]
    if not reached:
        return unknown("Pool Roles", "Unknown (no host was reached)")

    entries, unread = [], []
    for host in reached:
        f = host.fact("pool_conf")
        if not f.ok:
            unread.append((host, f.error))
            continue
        role, pointer = parsers.parse_pool_conf(f.value)
        entries.append({"host": host, "role": role, "pointer": pointer,
                        "text": _first_line(f.value) or "(empty)",
                        "target": _pool_conf_target(pointer, hosts) if role == "slave"
                        else None})
    own = dict((e["host"], e) for e in entries)
    masters = [e["host"] for e in entries if e["role"] == "master"]
    slaves = [e for e in entries if e["role"] == "slave"]

    problems = []
    for e in entries:
        if e["role"] == "broken":
            problems.append("%s says broken" % e["host"].name)
        elif e["role"] is None:
            problems.append("%s holds '%s', which xapi reads as broken"
                            % (e["host"].name, e["text"]))
    if len(masters) > 1:
        problems.append("%d hosts say master (%s)"
                        % (len(masters), ", ".join(h.name for h in masters)))
    for e in slaves:
        target = e["target"]
        if not e["pointer"]:
            # 'slave:' with nothing after it: xapi reads it as a slave of no address
            problems.append("%s holds '%s', a slave of no address" % (e["host"].name, e["text"]))
            continue
        if target is e["host"]:
            problems.append("%s points at itself" % e["host"].name)
            continue
        theirs = own.get(target)
        if theirs is not None and theirs["role"] != "master":
            problems.append("%s points at %s, which says %s"
                            % (e["host"].name, target.name, theirs["text"]))
        elif len(masters) == 1 and target is not masters[0]:
            problems.append("%s points at %s, not at %s"
                            % (e["host"].name, e["pointer"], masters[0].name))
    if not masters:
        pointed_at = sorted(set(e["target"].address if e["target"] else e["pointer"]
                                for e in slaves))
        if len(pointed_at) > 1:
            problems.append("the slaves point at different masters (%s)"
                            % ", ".join(pointed_at))
        if not unread and len(reached) == len(hosts):
            problems.append("no host says master")

    if problems:
        summary = problems[0] + ("; and %d more" % (len(problems) - 1)
                                 if len(problems) > 1 else "")
        return flag("Pool Roles", "Mismatch - %s, See Below" % summary).with_detail(
            "Pool Roles", _pool_roles_detail(hosts, own, unread, problems))
    if unread:
        return unknown("Pool Roles", "Unknown (pool.conf could not be read on %s)"
                       % ", ".join(h.name for h, _error in unread)).with_detail(
            "Pool Roles", _pool_roles_detail(hosts, own, unread, []))
    if not masters:
        # the reachable hosts are all slaves and agree - on a host this run could not
        # read, or on an address that is no member's. Either way the master's own
        # pool.conf was never seen, so agreement is all that was established
        return unknown("Pool Roles", "Unknown (no reachable host says master; the slaves "
                                     "point at %s)" % slaves[0]["pointer"]).with_detail(
            "Pool Roles", _pool_roles_detail(hosts, own, unread, []))
    if len(reached) < len(hosts):
        return ok("Pool Roles", "Consistent (%d of %d hosts reached)"
                  % (len(reached), len(hosts)))
    return ok("Pool Roles", "Consistent")


def _pool_roles_detail(hosts, own, unread, problems):
    """What each host's pool.conf says, one line each, under whatever was wrong with it."""
    out = ["  - %s" % p for p in problems]
    if out:
        out.append("")
    why_unread = dict(unread)
    width = max(len(h.label) for h in hosts)
    for host in hosts:
        if host in own:
            said = own[host]["text"]
        elif host in why_unread:
            said = "(could not be read: %s)" % why_unread[host]
        else:
            said = "(not reached)"
        out.append("%s  %s" % (host.label.ljust(width), said))
    return "\n".join(out)


def ha_enabled(pool):
    f = pool.fact("ha_enabled")
    if not f.ok:
        return unknown("HA Enabled", "Unknown")
    value = f.value.strip()
    if value == "false":
        return ok("HA Enabled", "No")
    if value == "true":
        return flag("HA Enabled", "Yes (%s)" % _ha_statefile_sr_text(pool))
    return unknown("HA Enabled", "Unknown")


def _ha_statefile_sr_text(pool):
    """'SR: <name> (<uuid>)' for the SR(s) holding HA's statefile, or why it is not known."""
    f = pool.fact("ha_statefile_srs")
    if not f.ok:
        return "statefile SR unknown: %s" % f.error
    if not f.value:
        return "no statefile listed"
    named = []
    for row in f.value:
        if row.get("sr"):
            named.append("%s (%s)" % (row.get("name") or "?", row["sr"]))
        else:
            named.append("SR of statefile VDI %s unknown" % row.get("vdi", "?"))
    return "SR: %s" % ", ".join(sorted(set(named)))


def sr_attachment(pool):
    """A shared SR that a live host cannot use: VMs on it will not start there, migrate
    there or back up from there, and nothing else in the report says so.

    That flags when some live hosts have it and another does not. An SR plugged on no live
    host at all - shared or local - is yellow and does not flag: an SR detached on purpose
    reads exactly like one whose storage was down at boot, and the owner's call
    (2026-11-07) is that a deliberate detach must not fail the run. Yellow still survives
    -f, so the outage case is on screen. Hosts xapi does not see as live are not judged,
    their own local SRs included: their PBD state is the last one recorded, not the
    present. With no live host at all nothing was judged, which is Unknown.
    """
    f = pool.fact("sr_attachment")
    if not f.ok:
        return unknown("SR Attachment", "Unknown (%s)" % f.error)
    v = f.value if isinstance(f.value, dict) else {}
    res = parsers.parse_sr_attachment(v.get("pbds") or "", v.get("srs") or "", v.get("hosts") or "")
    if res is None:
        return unknown("SR Attachment", "Unknown (the PBD, SR or host listing from xe could not "
                                        "be read, or xapi sees no host as live)")
    lines = []
    for sr_name, sr_uuid, everywhere, missing in res["shared"]:
        if everywhere:
            lines.append("  %s (%s): shared, and plugged on no live host" % (sr_name, sr_uuid))
        for host_name, why, pbd in missing:
            lines.append("  %s (%s): %s on %s%s" % (
                sr_name, sr_uuid, why, host_name,
                "  ->  xe pbd-plug uuid=%s" % pbd if pbd else ""))
    for sr_name, sr_uuid, host_name, pbd in res["local"]:
        lines.append("  %s (%s): local, %s" % (
            sr_name, sr_uuid, "not plugged on %s  ->  xe pbd-plug uuid=%s" % (host_name, pbd)
            if host_name else "and it has no PBD at all"))
    if res["down"]:
        lines.append("  not judged on %s: xapi does not see %s as live"
                     % (", ".join(res["down"]), "it" if len(res["down"]) == 1 else "them"))
    detail = "\n".join(lines)
    partial = [s for s in res["shared"] if not s[2]]
    detached = ["%s (shared, on no live host)" % s[0] for s in res["shared"] if s[2]] + \
        ["%s on %s" % (n, h) if h else "%s (no PBD)" % n for n, _u, h, _p in res["local"]]
    if partial:
        names = []
        for sr_name, _uuid, _everywhere, missing in partial:
            for why in ("not plugged", "no PBD"):
                hosts = [m[0] for m in missing if m[1] == why]
                if hosts:
                    names.append("%s %s on %s" % (sr_name, "not plugged" if why == "not plugged"
                                                  else "has no PBD", ", ".join(hosts)))
        return flag("SR Attachment", "Fail", " - " + "; ".join(names)).with_detail(
            "SR Attachment", detail)
    if detached or res["down"]:
        parts = []
        if detached:
            parts.append("Detached - " + ", ".join(detached))
        if res["down"]:
            parts.append("not judged on %s" % ", ".join(res["down"]))
        text = "; ".join(parts)
        return info("SR Attachment", text[:1].upper() + text[1:], "yellow").with_detail(
            "SR Attachment", detail)
    return ok("SR Attachment", "OK")


def long_running_tasks(pool):
    """A xapi task not finished after TASK_PENDING_MAX_HOURS - pending, or cancelling.

    It holds whatever it was working on - a VM, a VDI, an SR operation - and every later
    operation on that object waits behind it or fails with an 'operation in progress'
    that names nothing. One reading only, so the line says how long a task has been
    unfinished, never that it is stuck: progress is shown, not judged. xapi destroys one
    older than pending_task_timeout (24 h by default) only if its progress has not moved
    since its previous GC pass (see config.TASK_PENDING_MAX_HOURS), so a task that keeps
    creeping can be seen here at any age.
    """
    f = pool.fact("tasks")
    if not f.ok:
        return unknown("Long-Running Tasks", "Unknown (%s)" % f.error)
    v = f.value if isinstance(f.value, dict) else {}
    now = v.get("now")
    old = parsers.parse_pending_tasks(v.get("text") or "", now,
                                      config.TASK_PENDING_MAX_HOURS * 3600) \
        if isinstance(now, (int, float)) else None
    if old is None:
        return unknown("Long-Running Tasks",
                       "Unknown (the task listing from xe could not be read)")
    if not old:
        return ok("Long-Running Tasks", "None")
    names = {}
    att = pool.fact("sr_attachment")
    if att.ok and isinstance(att.value, dict):
        for rec in parsers.parse_xe_records(att.value.get("hosts") or ""):
            names[rec.get("uuid")] = rec.get("name-label") or rec.get("uuid")
    lines = ["  %s (%s): %s for %.1fh, progress %s, on %s" % (
        name, uuid, status, age / 3600.0, progress, names.get(host, host))
        for name, uuid, age, progress, host, status in old]
    lines.append("A task xapi has not finished holds what it works on; if it is not "
                 "moving, xe task-cancel uuid=<uuid> asks it to stop (a 'cancelling' one "
                 "already was asked, and did not stop).")
    return flag("Long-Running Tasks", "Yes",
                " - %d pending over %dh: %s" % (len(old), config.TASK_PENDING_MAX_HOURS,
                                                ", ".join(t[0] for t in old[:3]) +
                                                (", ..." if len(old) > 3 else ""))).with_detail(
        "Long-Running Tasks", "\n".join(lines))


def leaf_coalesce_disabled(pool):
    """Disks SM's GC is not leaf-coalescing, and SRs where it leaf-coalesces nothing.

    other-config:leaf-coalesce=false on a VDI is written by SM when a storage migration
    starts mirroring that disk (see config.LEAF_COALESCE_BUSY_VM_OPS for the trace). A
    migration that fails or is cancelled leaves it there until the disk's next snapshot -
    SM's snapshot path removes the key before deciding whether to set it again - or until
    someone removes it; until then GC skips the disk. A disk whose VM or VDI is
    mid-migration, -export or -import right now is where the flag belongs, so it is
    counted aside. On an SR, any of three other-config switches set to false stops it for
    every disk there (parsers.GC_SR_SWITCHES), and only a person sets those.

    The VM list is what busy-ness is judged by; without it every flagged disk is reported
    and the detail says why. The VBD list only names the VMs, so without it the disks are
    still reported, unnamed.
    """
    f = pool.fact("leaf_coalesce")
    if not f.ok:
        return unknown("Leaf-Coalesce Disabled", "Unknown (%s)" % f.error)
    v = f.value if isinstance(f.value, dict) else {}
    vms = pool.fact("vms")
    disks, busy = parsers.leaf_coalesce_vdis(
        v.get("vdis") or "", v.get("vbds"), vms.value if vms.ok else None,
        config.LEAF_COALESCE_BUSY_VM_OPS, config.LEAF_COALESCE_BUSY_VDI_OPS)
    srs = parsers.leaf_coalesce_srs(v.get("srs") or "")
    aside = (" (%s mid-migration/export/import, as expected)" % _plural(busy, "disk")
             if busy else "")
    if not disks and not srs:
        if v.get("srs") is None:
            return unknown("Leaf-Coalesce Disabled", "Unknown - no disk has it%s, but the SRs were not read (%s)"
                           % (aside, v.get("sr_error") or "not collected"))
        return ok("Leaf-Coalesce Disabled", "None" + aside)

    lines = []
    what = {"gc": "garbage collection disabled for it - nothing is coalesced or cleaned up",
            "coalesce": "coalescing disabled for every disk on it",
            "leaf-coalesce": "leaf-coalesce disabled for every disk on it"}
    for uuid, name, off in srs:
        lines.append("  SR %s (%s): %s (other-config %s)"
                     % (name, uuid, what[off[0]], ", ".join("%s=false" % k for k in off)))
    rows = []
    for d in disks:
        where = ", ".join("%s (%s)" % (n or "?", u) for u, n in d["vms"]) or "no VM"
        rows.append("  %s: %s (%s) on %s%s" % (where, d["name"], d["uuid"], d["sr"] or "?",
                                               "  [snapshot]" if d["snapshot"] else ""))
    lines.extend(parsers.cap_lines(rows, config.LEAF_COALESCE_MAX_LINES, "disk(s)"))
    if busy:
        lines.append("  %s left out: mid-migration/export/import right now"
                     % _plural(busy, "flagged disk"))
    if v.get("vbds") is None and disks:
        lines.append("  the VBD list was not read (%s), so the disks' VMs are not named"
                     % (v.get("vbd_error") or "not collected"))
    if not vms.ok and disks:
        lines.append("  whether any of these is mid-migration was not established (%s), so "
                     "all are listed" % vms.error)
    if v.get("srs") is None:
        lines.append("  the SRs were not read (%s)" % (v.get("sr_error") or "not collected"))
    if disks:
        lines.append("Left behind by a storage migration that did not finish: GC skips the "
                     "disk until its next snapshot, or until the key goes - xe "
                     "vdi-param-remove uuid=<vdi> param-name=other-config "
                     "param-key=leaf-coalesce.")
    if srs:
        lines.append("An SR switch stays until removed: xe sr-param-remove uuid=<sr> "
                     "param-name=other-config param-key=<switch>.")
    vm_count = len(set(u for d in disks for u, _n in d["vms"]))
    parts = []
    if disks:
        parts.append(_plural(len(disks), "disk") +
                     (" on %s" % _plural(vm_count, "VM") if vm_count else ""))
    if srs:
        parts.append(_plural(len(srs), "SR"))
    return flag("Leaf-Coalesce Disabled", "Yes", " - %s, see below" % ", ".join(parts)).with_detail(
        "Leaf-Coalesce Disabled", "\n".join(lines))


def windows_vms_not_optimized(pool):
    """Windows VMs made from the wrong template, or missing the viridian enlightenments.

    The 8.3 Windows templates set every key in config.WINDOWS_PLATFORM_KEYS; 'Other install
    media' sets none, and a VM made from an older Windows template carries viridian alone.
    Without them Windows runs on emulated timers and interrupt paths. Halted VMs are judged
    too, since the platform is read at the next boot; XO replicas are not (see
    parsers.windows_vm_findings, which also says which VMs it cannot recognise).
    """
    f = pool.fact("vms")
    if not f.ok:
        return unknown("Windows VMs Not Optimized", "Unknown (%s)" % f.error)
    windows, findings = parsers.windows_vm_findings(f.value or "", config.WINDOWS_PLATFORM_KEYS)
    if not windows:
        return ok("Windows VMs Not Optimized", "N/A - No Windows VMs found")
    if not findings:
        return ok("Windows VMs Not Optimized", "None (%s checked)" % _plural(windows, "Windows VM"))
    rows = ["  %s (%s): %s" % (name or "?", uuid, "; ".join(problems))
            for name, uuid, problems in findings]
    lines = parsers.cap_lines(rows, config.WINDOWS_MAX_LINES, "VM(s)")
    lines.append("Platform keys take effect at the VM's next boot: xe vm-param-set uuid=<vm> "
                 + " ".join("platform:%s=true" % k for k in config.WINDOWS_PLATFORM_KEYS))
    return flag("Windows VMs Not Optimized", "Yes", " - %d of %s, see below"
                % (len(findings), _plural(windows, "Windows VM"))).with_detail(
        "Windows VMs Not Optimized", "\n".join(lines))


def migration_compression(pool):
    """Read with 'pool-list params=... --minimal', never 'pool-param-get param-name=':
    the param does not exist before 8.3, and param-get on a missing param makes xapi log
    a CLI_failed_to_find_param exception into the very log this tool greps."""
    if not pool.fact("pool_uuid").ok:
        return unknown("Migration Compression", "Unknown (pool UUID not available)")
    f = pool.fact("migration_compression")
    if not f.ok:
        return unknown("Migration Compression", "Unknown (could not read the pool record)")
    value = f.value.strip()
    if value == "false":
        return ok("Migration Compression", "Disabled")
    if value == "true":
        return flag("Migration Compression", "Enabled")
    if value == "":
        # pre-8.3 pool: the field is absent, so the feature cannot be on
        return ok("Migration Compression", "Not supported (pre-8.3)")
    return unknown("Migration Compression", "Unknown")


def missing_patches(pool):
    """'yum check-update' on the host the pool questions were asked of. A yum that could
    not reach its repos is Unknown with yum's own reason - which is usually the mirror,
    and 'Update Mirror Access' on that host says which part of the path failed. On
    XenServer the answer is xapi's instead."""
    f = pool.fact("yum_check")
    if not f.ok:
        return unknown("Missing Patches", "Unknown (%s)" % f.error if f.error else "Unknown")
    if isinstance(f.value, dict):
        return _missing_patches_xs(f.value)
    if f.value == 0:
        return ok("Missing Patches", "0")
    return flag("Missing Patches", "%d available" % f.value)


def _missing_patches_xs(v):
    """XenServer: the updates xapi lists as of the pool's last sync, and each host's
    latest-synced-updates-applied. 'Up to date' only means up to date with that sync, so
    the date is always printed, and an old one is not enough for a green zero."""
    key = "Missing Patches"
    if not v.get("supported"):
        return unknown(key, "Unknown (this XenServer version does not track its updates in "
                            "xapi, check for hotfixes manually)")
    if not v.get("repositories"):
        return unknown(key, "Unknown (no update channel is configured on this pool)")
    # xapi writes dates with and without the dashes, depending on its version
    synced = parsers.xapi_utc((v.get("last_sync") or "").replace("-", ""))
    if synced is None:
        return unknown(key, "Unknown (could not read the last sync date %r)" % v.get("last_sync"))
    if not synced:
        return unknown(key, "Unknown (this pool has never synced with its update channel)")
    age = v["now"] - synced
    when = "last synced %s ago" % parsers.format_age(age)

    rows = parsers.parse_xe_records(v.get("hosts") or "")
    states = [(r.get("name-label") or r["uuid"], r.get("latest-synced-updates-applied"))
              for r in rows]
    behind = sorted(name for name, state in states if state == "no")
    undecided = sorted(name for name, state in states if state not in ("yes", "no"))
    avail = v.get("available")
    updates = avail["updates"] if avail else []

    if behind or (avail and avail["behind"]):
        if updates:
            text = "%d available" % len(updates)
        elif avail and avail["packages"]:
            text = "%s available" % _plural(avail["packages"], "package")
        else:
            text = "Available"
        if behind:
            text += " on %d of %s" % (len(behind), _plural(len(states), "host"))
        if not avail:
            when = "not counted: %s; %s" % (v.get("available_error") or "no reason given", when)
        lines = []
        if behind:
            lines.append("Not up to date: %s" % ", ".join(behind))
        if undecided:
            lines.append("Unknown: %s" % ", ".join(undecided))
        lines += parsers.cap_lines(
            [" ".join(x for x in (u["id"], "[%s]" % u["severity"] if u["severity"] else "",
                                  u["title"]) if x) for u in updates],
            config.XS_UPDATES_MAX_LINES, "more update(s)")
        if not lines:
            return flag(key, "%s (%s)" % (text, when))
        return flag(key, "%s (%s), See Below" % (text, when)).with_detail(
            "---missing patches---", "\n".join(lines))
    if undecided:
        return unknown(key, "Unknown (xapi cannot say whether %s up to date: %s)"
                       % ("this host is" if len(undecided) == 1 else "these hosts are",
                          ", ".join(undecided)))
    if not states:
        return unknown(key, "Unknown (no host's update state could be read)")
    if age > config.XS_UPDATE_SYNC_MAX_DAYS * 86400:
        return unknown(key, "Unknown (none as of the last sync, but that was %s ago)"
                       % parsers.format_age(age))
    return ok(key, "0 (%s)" % when)


def update_mirror_access(host):
    """Whether this host can fetch repo metadata from the mirrors the XCP-ng redirector
    sends it to - the usual cause of a 'yum update' that cannot find anything, and one
    'Missing Patches' can only call Unknown. Every mirror with a share of this host's
    redirects is tried, not just the one picked this time: the pick is weighted-random,
    so a single bad mirror fails some yum runs and not others.

    A host whose repos point somewhere else (a local mirror) is said, not flagged.
    """
    f = host.fact("update_mirror")
    if not f.ok:
        return unknown("Update Mirror Access", "Unknown (%s)" % f.error)
    v = f.value or {}
    if v.get("skipped"):
        return info("Update Mirror Access", "N/A (repos use %s)" % (", ".join(v.get("repo_hosts") or [])
                                                  or "no enabled repos"))
    redirector = _url_host_of(v.get("url", "")) or config.UPDATE_MIRROR_REDIRECTOR
    seen = "Public IP: %s%s" % (v.get("public_ip") or "unknown",
                                " - %s" % v["asn"] if v.get("asn") else "")
    head = ["Repo URL:  %s" % (v.get("repo_url") or v.get("url", "?")), seen,
            "Via yum proxy: %s" % ("yes" if v.get("proxy") else "no")]
    if v.get("repo_url") and v.get("repo_url") != v.get("url"):
        head.insert(1, "Probed:    %s (the redirector sends http requests there)"
                    % v.get("url", "?"))
    if v.get("redirector_error"):
        # yum falls back to the repo's other hosts; the line still flags (the mirror
        # network is down for this host) and says whether the fallback answers
        fallbacks = v.get("fallbacks") or []
        answering = [x.get("host", "?") for x in fallbacks if x.get("ok")]
        text = "Cannot reach %s" % redirector
        if answering:
            text += " (yum falls back to %s, which answers)" % ", ".join(answering)
        elif fallbacks:
            text += " (nor its fallback %s)" % ", ".join(x.get("host", "?") for x in fallbacks)
        lines = head + ["", "%s: %s" % (redirector, v["redirector_error"])]
        for x in fallbacks:
            lines.append("fallback %s: %s" % (x.get("host", "?"),
                                              "OK" if x.get("ok") else x.get("error")))
        return flag("Update Mirror Access", text + ", See Below").with_detail(
            "---update mirror access---", "\n".join(lines))
    if v.get("page_error"):
        # it answered: an unreadable mirror list establishes nothing about reachability
        return unknown("Update Mirror Access", "Unknown (%s)" % v["page_error"])

    mirrors = v.get("mirrors") or []
    tried = [m for m in mirrors if m.get("tried", True)]
    bad = [m for m in tried if not m.get("ok")]
    untried = [m for m in mirrors if not m.get("tried", True)]
    first_hop = v.get("first_hop_error") or ""
    selected = v.get("selected") or ""
    if not mirrors:
        return unknown("Update Mirror Access", "Unknown (no mirror was tried)")
    rows = ["%-40s %-6s %s" % ("Mirror", "Share", "Result")]
    for m in mirrors:
        share = "%d%%" % m["share"] if m.get("share") is not None else "-"
        name = m.get("host", "?") + (" *" if m.get("host") == selected else "")
        rows.append("%-40s %-6s %s" % (name, share, "OK" if m.get("ok") else m.get("error")))
    if selected:
        rows.append("(* = the mirror %s picked for this host)" % redirector)
    if v.get("not_probed"):
        rows.append("(%d more with a share were not tried: at most %d are)"
                    % (v["not_probed"], len(mirrors)))
    if first_hop:
        rows = ["%s (yum's own first request): %s" % (v.get("repo_url"), first_hop), ""] + rows
    if bad or first_hop:
        parts = []
        if first_hop:
            parts.append("Cannot reach %s" % re.sub(r"^(\w+://[^/]+).*$", r"\1",
                                                    v.get("repo_url") or ""))
        if bad:
            parts.append(("All %s" % _plural(len(tried), "mirror") if len(bad) == len(tried)
                          else "%d of %s" % (len(bad), _plural(len(mirrors), "mirror")))
                         + " Unreachable")
        return flag("Update Mirror Access", "; ".join(parts) + ", See Below").with_detail(
            "---update mirror access---", "\n".join(head + [""] + rows))
    if untried:
        # a mirror the budget never let us try is not established either way
        return unknown("Update Mirror Access", "Unknown - %d of %s not tried (out of time)"
                       % (len(untried), _plural(len(mirrors), "mirror"))).with_detail(
            "---update mirror access---", "\n".join(head + [""] + rows))
    how_many = (("%d of %d mirrors" % (len(mirrors), len(mirrors) + v["not_probed"]))
                if v.get("not_probed") else _plural(len(mirrors), "mirror"))
    return ok("Update Mirror Access", "Yes (%s, via %s)" % (how_many, selected or mirrors[0].get("host")))


def _url_host_of(url):
    m = re.match(r"^[a-zA-Z]+://([^/:?#]+)", url or "")
    return m.group(1) if m else ""


def vlan0(pool):
    f = pool.fact("vlan0")
    if not f.ok:
        return unknown("VLAN 0 Check", "Unknown (%s)" % f.error)
    if f.value.strip():
        return flag("VLAN 0 Check", "Yes")
    return ok("VLAN 0 Check", "No")


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def xostor_missing_devices(host):
    """PVs of the XOSTOR volume group whose device LVM can no longer find.

    Two sources, checked against each other. pvs: a disk that dropped out from under
    linstor_group leaves the VG partial, and LVM still lists the PV from the metadata on
    the disks that remain, as '[unknown]' / attr 'm'. /etc/lvm/backup/linstor_group: the
    PVs the VG is meant to have, by uuid - which is what catches every disk gone at once,
    when pvs has no metadata left to show the VG from at all. DRBD may be carrying on from
    the peers' replicas, so nothing else on the host need look wrong yet. Only asked when
    the pool uses XOSTOR.

    No PVs and no backup file is said, not flagged: a diskless XOSTOR node is a supported
    layout. No PVs and an unreadable backup is Unknown - that pair cannot tell a diskless
    node from one that lost everything.
    """
    vg = config.XOSTOR_VG
    f = host.fact("pvs")
    if not f.ok:
        return unknown("XOSTOR Missing Devices", "Unknown (%s)" % f.error)
    rows = [r for r in parsers.parse_pvs(f.value.get("rows")) if r[1] == vg]
    present = dict((r[3], r[0]) for r in rows if not parsers.pv_missing(r[0], r[2]))
    flagged = [r for r in rows if parsers.pv_missing(r[0], r[2])]

    b = host.fact("lvm_backup")
    known = parsers.parse_lvm_backup_pvs(b.value) if b.ok and b.value else []

    detail = []
    if known:
        lost = [(u, d) for u, d in known if u not in present]
        total = len(known)
        for u, d in known:
            state = "present as %s" % present[u] if u in present else "MISSING"
            detail.append("%-40s %-16s %s" % (u, d or "?", state))
        # a PV pvs calls missing that the backup does not know of is still missing
        extra = [r for r in flagged if r[3] not in dict(known)]
        for r in extra:
            detail.append("%-40s %-16s MISSING (not in %s backup)"
                          % (r[3] or "?", r[0], vg))
        n_missing = len(lost) + len(extra)
        total += len(extra)
    else:
        if not rows:
            if b.ok and b.value is None:
                # no backup file at all: the VG never lived here - a diskless node
                return info("XOSTOR Missing Devices", "None (no %s PVs on this host)" % vg)
            if b.ok:
                # the backup file exists, so the VG did live here, and it names no PV that
                # could be read: that pair cannot tell a diskless node from one that lost
                # every disk at once - the very case the backup half is for
                return unknown("XOSTOR Missing Devices", "Unknown (no %s PVs, and its LVM "
                               "backup names none)" % vg)
            return unknown("XOSTOR Missing Devices", "Unknown (no %s PVs, and %s)" % (vg, b.error))
        total, n_missing = len(rows), len(flagged)
        detail = ["%-40s %-16s %s" % (r[3] or "?", r[0], r[2]) for r in rows]
        if not b.ok:
            detail.append("(%s backup unreadable: %s)" % (vg, b.error))

    if not n_missing:
        return ok("XOSTOR Missing Devices", "None (%s present)" % _plural(total, "PV"))
    warnings = [w.strip() for w in (f.value.get("warnings") or "").splitlines() if w.strip()]
    if warnings:
        detail += [""] + warnings
    what = "All %s" % _plural(total, "PV") if n_missing == total and total > 1 else \
        "%d of %s" % (n_missing, _plural(total, "PV"))
    return flag("XOSTOR Missing Devices", "%s in %s Missing, See Below" % (what, vg)).with_detail(
        "---xostor missing devices---", "\n".join(["%-40s %-16s %s" % (
            "PV UUID", "Device (hint)", "State")] + detail))


def xostor_missing_devices_pool(hosts, details_shown=True):
    """One pool-level line rolling up every host's 'XOSTOR Missing Devices', so a lost
    disk is not missed by someone reading only the pool section - the same reason
    'XOSTOR Version Consistency' exists. Built from the host line itself, so the two can
    never disagree. Names the hosts, since that is the first thing to know; the PVs are
    in each host's own detail. details_shown is False when slaves do not print the
    per-host line, and then the reader is not sent to look for it.
    """
    return _pool_rollup("XOSTOR Missing Devices", hosts, xostor_missing_devices,
                        details_shown)


def _pool_rollup(key, hosts, host_check, details_shown=True, flagged_as="Yes, on",
                 clean="None", all_na=None):
    """One pool line built from each host's own line for the same check, so the two can
    never disagree: the hosts it flags, then the hosts it could not read, else clean.
    An INFO host line (not applicable there) counts as neither. 'See Host Results' only
    when every flagged host prints its line - the master always does, a slave only when
    details_shown (its POOL_RUN toggle) says so. With all_na given, a pool where EVERY
    host's line was not-applicable says that (green info) rather than the clean value,
    which would claim something no host was asked.
    """
    flagged, unread, na = [], [], 0
    for h in hosts:
        line = host_check(h)
        if line.status == result.FLAG:
            flagged.append(h)
        elif line.status == result.UNKNOWN:
            unread.append(h.name)
        elif line.status == result.INFO:
            na += 1
    if all_na and hosts and na == len(hosts):
        return info(key, all_na)
    if flagged:
        text = "%s: %s" % (flagged_as, ", ".join(h.name for h in flagged))
        if details_shown or all(h.is_master for h in flagged):
            text += " - See Host Results"
        if unread:
            text += " (unreadable on: %s)" % ", ".join(unread)
        return flag(key, text)
    if unread:
        return unknown(key, "Unknown on: %s" % ", ".join(unread))
    return ok(key, clean)


def pending_reboot_pool(hosts, details_shown=True):
    """Hosts that took updates after their last boot, named in the pool section so they
    are not missed by someone reading only that - each host's own 'Rebooted After
    Updates' line holds the dates."""
    return _pool_rollup("Hosts Pending Reboot", hosts, rebooted_after_updates,
                        details_shown, flagged_as="Yes")


def update_mirror_access_pool(hosts, details_shown=True):
    """Hosts that cannot reach the XCP-ng update mirrors. Hosts on a local mirror are
    left out rather than counted as fine or failing."""
    return _pool_rollup("Update Mirror Access", hosts, update_mirror_access,
                        details_shown, flagged_as="Failing on", clean="OK",
                        all_na="N/A (no host uses the XCP-ng mirrors)")


def xostor_in_use(pool):
    f = pool.fact("xostor_srs")
    if not f.ok:
        return unknown("XOSTOR In Use", "Unknown (%s)" % f.error)
    if not f.value:
        return ok("XOSTOR In Use", "No")
    # a fact about the pool, not a finding - printing it yellow while returning 0 was the
    # one place that broke the rule that anything yellow flags the exit code
    return info("XOSTOR In Use", "Yes")


NBD_XOSTOR_RISK = ("NBD backups of XOSTOR disks are not supported yet. Left on, they have "
                   "left LINSTOR resources stuck deleting or inconsistent, tapdisks left "
                   "open or paused, and datapaths left activated.")


def xostor_nbd_backups(pool, read_jobs):
    """XO delta backup jobs that read this pool's XOSTOR VMs with NBD on.

    read_jobs() -> ((jobs, why), (schedules, why)) from XO's database; it is only passed
    from XOA, the one place that has the jobs."""
    key = "XOSTOR NBD Backups"
    f = pool.fact("xostor_nbd")
    if not f.ok:
        return unknown(key, "Unknown (%s)" % f.error)
    uuid = pool.fact("pool_uuid")
    vms = parsers.xostor_vms(f.value, uuid.value if uuid.ok else "")
    if not vms:
        return ok(key, "No (no VM has a disk on XOSTOR)")
    (jobs, why), (schedules, sched_why) = read_jobs()
    if why:
        return unknown(key, "Unknown (could not read XO's backup jobs: %s)" % why)
    found = parsers.xostor_nbd_jobs(jobs, None if sched_why else schedules, vms)
    if not found:
        return ok(key, "No")
    nets = parsers.nbd_networks(f.value.get("networks"))

    sure = any(not j["maybe"] for j in found)
    text = "%s, %d Job(s) - See Below" % ("Yes" if sure else "Maybe", len(found))

    lines = [NBD_XOSTOR_RISK,
             "Turn off 'Use NBD protocol to transfer disk if available' in these jobs "
             "(job-wide, and in any schedule or VM that overrides it):", ""]
    for j in found:
        lines.append("  %s  (job %s)" % (j["name"], j["id"]))
        if j["maybe"]:
            lines.append("      its VM selection could not be matched here - it may include "
                         "XOSTOR VMs")
        for name in j["vms"]:
            lines.append("      " + name)
    lines.append("")
    if nets:
        lines.append("NBD is on for network(s) %s in this pool, so these backups do go "
                     "over NBD." % ", ".join("'%s'" % n for n in nets))
    else:
        lines.append("No network in this pool has NBD on, so XO falls back to a plain export "
                     "for now - these jobs start using NBD as soon as one does.")
    if sched_why:
        lines.append("XO's schedules could not be read (%s), so disabled jobs are listed too."
                     % sched_why)
    return flag(key, text).with_detail(key, "\n".join(lines))


def xostor_ram(hosts):
    """Every XOSTOR node's dom0 RAM against XOSTOR_MIN_RAM_GB - every node runs DRBD and a
    LINSTOR satellite. It judged only the host the pool questions were asked of, so a
    slave short of RAM printed a green value that read as the pool's."""
    short, unread, sizes = [], [], []
    for host in hosts:
        total = host.mem_total_mb()
        if total is None:
            unread.append(host.label)
            continue
        total_gb = total / 1024.0
        sizes.append(total_gb)
        if int(round_1dp(total_gb) + 0.00001) < config.XOSTOR_MIN_RAM_GB:
            short.append("%s %.1fG" % (host.label, total_gb))
    if short:
        return flag("XOSTOR RAM", "Not Enough on: %s (Need >=%dG)"
                    % (", ".join(short), config.XOSTOR_MIN_RAM_GB))
    if unread:
        return unknown("XOSTOR RAM", "Unknown (could not read dom0 memory on: %s)"
                       % ", ".join(unread))
    if not sizes:
        return unknown("XOSTOR RAM", "Unknown (no host's dom0 memory was read)")
    if len(sizes) == 1:
        return ok("XOSTOR RAM", "%.1fG" % sizes[0])
    return ok("XOSTOR RAM", "%.1fG or more on all %d hosts" % (min(sizes), len(sizes)))


def _linstor_unknown(label, f):
    """One wording for a linstor fact that did not come back, whichever line asked."""
    if "not found" in (f.error or ""):
        return unknown(label, "Unknown (linstor CLI not found)")
    return unknown(label, "Unknown (%s)" % f.error)


def _linstor_table(text):
    """(header cells, [row cells, ...]) of one of linstor's ASCII tables, ANSI stripped.

    Deliberate twin of collector.linstor_table_column, which reads the Node column of the
    same 'n l' table on the hypervisor: one runs where the report is built and one where
    linstor is, so they cannot be shared. Keep the rule-row test, the cell splitting and
    the ANSI stripping identical in both. The first row that is not a rule is the header.
    """
    header, rows = None, []
    for text_line in text.splitlines():
        line = colors.strip_ansi(text_line)
        if not line.startswith("|") or not set(line) - set("|-=+ "):
            continue
        cells = [c.strip() for c in line.split("|")[1:-1]]
        if header is None:
            header = cells
        else:
            rows.append(cells)
    return header or [], rows


def _linstor_column(text, name):
    """The values under one header, in row order; [] when the table has no such column."""
    header, rows = _linstor_table(text)
    if name not in header:
        return []
    col = header.index(name)
    return [row[col] for row in rows if col < len(row)]


def _linstor_node_offline(text):
    """Any node whose State column of 'linstor n l' says something other than Online."""
    return any(state != "Online" for state in _linstor_column(text, "State"))


def _linstor_has_rows(text):
    """'r l --faulty' prints its header whether or not anything is faulty; rows are the
    finding."""
    return bool(_linstor_table(text)[1])


def xostor_faulty_resources(pool):
    """Rows of 'linstor r l --faulty' are the finding. Its header prints whether or not
    anything is faulty, so output with no header is not a table at all - a banner, an
    error on rc 0, a client whose borders this does not read - and establishes nothing."""
    f = pool.fact("linstor_faulty")
    if not f.ok:
        return _linstor_unknown("XOSTOR Faulty Resources", f)
    header, rows = _linstor_table(f.value)
    if not header:
        return unknown("XOSTOR Faulty Resources",
                       "Unknown (no table in 'linstor r l --faulty' output)")
    if not rows:
        return ok("XOSTOR Faulty Resources", "No")
    text, detail = "Yes, See Below", f.value.rstrip("\n")
    full = pool.fact("linstor_resources")
    lost = _linstor_no_uptodate(full.value) if full.ok else None
    if lost is None:
        why = full.error if not full.ok else "no ResourceName/Node/State columns in 'linstor r l' output"
        text = "Yes, See Below (could not check for resources with no UpToDate copy)"
        detail += "\n\nResources with no UpToDate copy: not checked (%s)" % why
    elif lost:
        text = "Yes - %s With No UpToDate Copy, See Below" % _plural(len(lost), "Resource")
        detail += "\n\nResources with no UpToDate copy anywhere (every replica below):"
        for name, replicas in lost:
            detail += "\n  %s\n%s" % (name, "\n".join(
                "    %s: %s" % (node, state) for node, state in replicas))
    return flag("XOSTOR Faulty Resources", text).with_detail(
        "---xostor faulty resources---", detail)


def _linstor_no_uptodate(text):
    """[(resource, [(node, state), ...]), ...] for every resource in a full 'linstor r l'
    whose rows hold no UpToDate disk - every copy lost, Diskless, a TieBreaker or out of
    reach - in table order. None when the table has no ResourceName/Node/State columns:
    an unreadable table names no resource, and must not read as 'none lost'.

    The State cell is the disk state, with flags after a comma ('Diskless, SkipDisk (R)');
    only its first word decides.
    """
    header, rows = _linstor_table(text)
    if not all(col in header for col in ("ResourceName", "Node", "State")):
        return None
    rc, nc, sc = (header.index(c) for c in ("ResourceName", "Node", "State"))
    by_res = {}
    order = []
    for row in rows:
        if len(row) <= max(rc, nc, sc) or not row[rc]:
            continue
        if row[rc] not in by_res:
            by_res[row[rc]] = []
            order.append(row[rc])
        by_res[row[rc]].append((row[nc], row[sc]))
    return [(name, by_res[name]) for name in order
            if not any(state.split(",")[0].strip() == "UpToDate"
                       for _node, state in by_res[name])]


def xostor_nodes(pool):
    """Any node whose State is not Online. Green needs a State column and at least one
    node: the line prints only on a pool that uses XOSTOR, so no nodes is never the right
    answer - it is a table this could not read (the collector's twin says the same)."""
    f = pool.fact("linstor_nodes")
    if not f.ok:
        return _linstor_unknown("XOSTOR Faulty Nodes", f)
    header, rows = _linstor_table(f.value)
    if "State" not in header or not rows:
        return unknown("XOSTOR Faulty Nodes",
                       "Unknown (no node rows with a State column in 'linstor n l' output)")
    if _linstor_node_offline(f.value):
        return flag("XOSTOR Faulty Nodes", "Yes, See Below").with_detail(
            "---xostor node status---", f.value)
    return ok("XOSTOR Faulty Nodes", "No")


_LINSTOR_SIZE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*([KMGTPE]i)?B$")
_LINSTOR_SIZE_UNITS = {None: 1, "Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30,
                       "Ti": 1 << 40, "Pi": 1 << 50, "Ei": 1 << 60}


def _linstor_size(cell):
    """Bytes in a linstor size cell ('1.79 GiB', '0 KiB', '17.47 TiB'); None otherwise."""
    m = _LINSTOR_SIZE_RE.match(cell.strip())
    if not m:
        return None
    return float(m.group(1)) * _LINSTOR_SIZE_UNITS[m.group(2)]


def _linstor_storage_pools(text):
    """{pool: [(node, free_bytes, total_bytes, free_cell, total_cell), ...]} out of
    'linstor sp l', in table order, leaving out diskless pools (they hold no data). A row
    whose sizes cannot be read keeps None for both numbers, so it is said rather than lost.
    None when the table has no StoragePool/Node/FreeCapacity/TotalCapacity columns."""
    header, rows = _linstor_table(text)
    cols = ("StoragePool", "Node", "FreeCapacity", "TotalCapacity")
    if not all(c in header for c in cols):
        return None
    pc, nc, fc, tc = (header.index(c) for c in cols)
    dc = header.index("Driver") if "Driver" in header else None
    out = {}
    for row in rows:
        if len(row) <= max(pc, nc, fc, tc) or not row[pc] or not row[nc]:
            continue
        if (dc is not None and dc < len(row) and row[dc] == "DISKLESS") or (
                dc is None and not row[fc] and not row[tc]):
            continue
        free, total = _linstor_size(row[fc]), _linstor_size(row[tc])
        if free is None or not total:
            free = total = None
        out.setdefault(row[pc], []).append((row[nc], free, total, row[fc], row[tc]))
    return out


def xostor_node_free_space(pool):
    """Per node, the free space of each LINSTOR storage pool ('linstor sp l').

    Two findings. A node under XOSTOR_SP_MIN_FREE_PCT free: a thin volume growing there,
    or a replica placed there, runs it out while the SR's pool-wide figure still looks
    fine. And a pool whose nodes are far apart in how full they are (used % of the
    fullest minus that of the emptiest over XOSTOR_SP_MAX_SPREAD_PCT points, once the
    fullest is at least XOSTOR_SP_SPREAD_MIN_USED_PCT used): placement keeps landing on
    the same nodes, and they will be the first to fill.
    """
    label = "XOSTOR Node Free Space"
    f = pool.fact("linstor_storage_pools")
    if not f.ok:
        return _linstor_unknown(label, f)
    pools = _linstor_storage_pools(f.value)
    if pools is None:
        return unknown(label, "Unknown (no StoragePool/Node/FreeCapacity/TotalCapacity "
                              "columns in 'linstor sp l' output)")
    if not pools:
        return unknown(label, "Unknown (no diskful storage pool in 'linstor sp l' output)")
    many = len(pools) > 1
    low, spread, unread, lines = [], [], [], []
    for name, nodes in pools.items():
        lines.append("%s:" % name)
        width = max(len(node) for node, *_rest in nodes)
        used_pcts = []
        for node, free, total, free_cell, total_cell in nodes:
            who = "%s (%s)" % (node, name) if many else node
            if free is None:
                unread.append(who)
                lines.append("  %-*s  free '%s' of '%s' - not readable"
                             % (width, node, free_cell, total_cell))
                continue
            free_pct = 100.0 * free / total
            used_pcts.append((100.0 - free_pct, node))
            mark = ""
            if free_pct < config.XOSTOR_SP_MIN_FREE_PCT:
                low.append((free_pct, who))
                mark = "  <-- low"
            lines.append("  %-*s  %10s free of %10s  %5.1f%% free  %5.1f%% used%s"
                         % (width, node, free_cell, total_cell, free_pct,
                            100.0 - free_pct, mark))
        if len(used_pcts) > 1:
            hi, lo = max(used_pcts), min(used_pcts)
            if (hi[0] - lo[0] > config.XOSTOR_SP_MAX_SPREAD_PCT
                    and hi[0] >= config.XOSTOR_SP_SPREAD_MIN_USED_PCT):
                spread.append((name, hi, lo))
                lines.append("  unbalanced: %s %.1f%% used, %s %.1f%% used (%.1f points apart)"
                             % (hi[1], hi[0], lo[1], lo[0], hi[0] - lo[0]))
    detail = "\n".join(lines)
    parts = []
    if low:
        low.sort()
        if len(low) == 1:
            parts.append("%s Has %.1f%% Free" % (low[0][1], low[0][0]))
        else:
            parts.append("%s Under %d%% Free" % (_plural(len(low), "Node"),
                                                 config.XOSTOR_SP_MIN_FREE_PCT))
    for name, hi, lo in spread:
        parts.append("Unbalanced%s (%.0f%%-%.0f%% Used)"
                     % (" " + name if many else "", lo[0], hi[0]))
    if parts:
        text = "%s, See Below" % "; ".join(parts)
        if unread:
            text += " (%s not readable)" % _plural(len(unread), "node")
        return flag(label, text).with_detail("---xostor node free space---", detail)
    if unread:
        return unknown(label, "Unknown (free space not readable for %s), See Below"
                       % ", ".join(unread)).with_detail("---xostor node free space---", detail)
    lowest = min((100.0 * free / total, node) for nodes in pools.values()
                 for node, free, total, _f, _t in nodes)
    return ok(label, "OK - Lowest %.1f%% Free (%s)" % lowest)


def _linstor_node_addresses(text):
    """{address: node} out of the Addresses column of 'linstor n l'.

    A cell reads '192.0.2.84:3366 (PLAIN)' - the satellite's address, its port and the
    connection type. An older table without an Addresses column simply names nobody.
    """
    header, rows = _linstor_table(text)
    if "Node" not in header or "Addresses" not in header:
        return {}
    node_col, addr_col = header.index("Node"), header.index("Addresses")
    out = {}
    for row in rows:
        if max(node_col, addr_col) >= len(row) or not row[node_col]:
            continue
        for token in row[addr_col].replace(",", " ").split():
            if not token.startswith("("):        # '(PLAIN)' is the connection type
                out.setdefault(parsers.split_host_port(token)[0], row[node_col])
    return out


def xostor_controller(pool, host_names=None):
    """Where the linstor controller is - the address, and which host that is.

    The name comes from the pool's own xapi host list first: those are the names the host
    blocks carry, and the addresses the collector asked linstor through are those same
    management addresses. Then from the Addresses column of 'linstor n l', which names
    every node - a solo host run only knows its own name from xapi, and the controller may
    well be a host it never looks at. Neither answering leaves the address on its own: the
    line is about where the controller is, and a name is a convenience that must not turn
    a known address into an Unknown.
    """
    f = pool.fact("linstor_controller")
    if not f.ok:
        return _linstor_unknown("XOSTOR Controller IP", f)
    names = dict(host_names or {})
    nodes = pool.fact("linstor_nodes")
    node_names = _linstor_node_addresses(nodes.value) if nodes.ok else {}
    text = []
    for line in f.value.splitlines():
        if line.startswith("Error:"):
            continue
        address = line[len("linstor://"):] if line.startswith("linstor://") else line
        key = parsers.split_host_port(address)[0]
        name = names.get(key) or node_names.get(key)
        text.append("%s (%s)" % (address, name) if name else address)
    value = "\n".join(text)
    if not value.strip():
        return flag("XOSTOR Controller IP", "None")
    return ok("XOSTOR Controller IP", value)


def xostor_pref_nic(pool):
    """XOSTOR replication should run over the same dedicated NIC/bond on every node - a
    node missing PrefNic falls back to the default route, and nodes disagreeing means
    replication traffic for the same resource takes different paths depending on which
    node initiates it. Neither is visible from any single node's own report.

    The fact carries both the nodes that were ASKED and the answers that came back, and
    they are compared before anything green is printed. A node whose properties could not
    be read has not been shown to agree with the others, so a run that heard from two of
    five nodes cannot say 'all nodes' - it says which three it could not read. The unread
    set is what a partial linstor answer, a controller that went away mid-run, or the
    collector's whole-run budget running out all arrive as.

    A PrefNic genuinely absent on a node that DID answer stays a finding either way: it is
    established, so an unread peer elsewhere in the cluster does not suppress it. Every
    node appears in the detail block, unread ones included, so the reading is auditable.
    """
    f = pool.fact("linstor_pref_nics")
    if not f.ok:
        return unknown("XOSTOR PrefNic", "Unknown (%s)" % f.error)
    value = f.value or {}
    nodes = sorted(value.get("nodes") or [])
    nics = value.get("nics") or {}
    if not nodes:
        return unknown("XOSTOR PrefNic", "Unknown (no linstor nodes found)")

    unread = [name for name in nodes if name not in nics]
    detail = "\n".join(
        "%s: %s" % (name, "(could not read)" if name in unread else (nics[name] or "(not set)"))
        for name in nodes)

    if len(unread) == len(nodes):
        return unknown("XOSTOR PrefNic",
                       "Unknown (could not read PrefNic on any of %d node(s))" % len(nodes))
    missing = sorted(name for name in nics if not nics[name])
    values = set(nic for nic in nics.values() if nic)
    if missing and not values:
        # set on none of the nodes read: SM reads an absent PrefNic as 'default'
        # (linstorvolumemanager.py), so this is the cluster consistently using LINSTOR's
        # default interface - no dedicated storage NIC. Worth a look, not a finding (the
        # maintainer's call). With nodes unread, a mix cannot be ruled out.
        if unread:
            return unknown("XOSTOR PrefNic", "Unknown (not set on the nodes read; could "
                                             "not read: %s)" % ", ".join(unread)).with_detail(
                "---xostor prefnic---", detail)
        return info("XOSTOR PrefNic", "Default interface on all %d nodes (no PrefNic set)"
                    % len(nodes), "yellow")
    if missing:
        return flag("XOSTOR PrefNic", "Not set on: %s" % ", ".join(missing)).with_detail(
            "---xostor prefnic---", detail)
    values = set(nic for nic in nics.values() if nic)
    if len(values) > 1:
        return flag("XOSTOR PrefNic", "Inconsistent Across Nodes, See Below").with_detail(
            "---xostor prefnic---", detail)
    if unread:
        return unknown("XOSTOR PrefNic",
                       "Unknown (could not read: %s)" % ", ".join(unread)).with_detail(
            "---xostor prefnic---", detail)
    return ok("XOSTOR PrefNic", "%s (all %d nodes)" % (values.pop(), len(nodes)))


def xostor_qcow2(pool):
    f = pool.fact("qcow2")
    if not f.ok:
        return unknown("XOSTOR QCOW2 VDIs", "Unknown (%s)" % f.error)
    rows = f.value or []
    if not rows:
        return ok("XOSTOR QCOW2 VDIs", "None")
    total = pool.fact("qcow2_total")
    count = total.value if total.ok else len(rows)
    shown = list(rows)
    if count > len(rows):
        shown.append("(plus %d more qcow2 VDI(s) not listed)" % (count - len(rows)))
    return flag("XOSTOR QCOW2 VDIs", "Yes, See Below").with_detail(
        "---xostor qcow2 vdis---", "\n".join(shown))


def _network_line(pool, key, label, other_config_key):
    """Shared body of the Migration Network / Backup Network lines: (line, None) when that
    settles it, (None, the network) when the caller has more to say."""
    oc = pool.fact("other_config")
    if not oc.ok:
        return unknown(label, "Unknown (could not read pool other-config)"), None
    if other_config_key not in parsers.parse_other_config(oc.value):
        return ok(label, "Not configured"), None

    net = (pool.networks() or {}).get(other_config_key)
    if net is None:
        return unknown(label, "Unknown (could not check bond membership)"), None
    bond = result.wrap(net, "bond")
    if not bond.ok:
        return unknown(label, "Unknown (could not check bond membership)"), None

    state = parsers.parse_bond_slave_of(bond.value)
    if state == parsers.BOND_MEMBER:
        return flag(label, "Set to bond member"), None
    if state == parsers.BOND_NO_PIFS:
        return flag(label, "Configured, but that network has no PIFs (deleted network?)"), None
    return None, net


def migration_network(pool):
    line, _net = _network_line(pool, "migration", "Migration Network", "xo:migrationNetwork")
    if line is not None:
        return line
    return ok("Migration Network", "Configured")


def backup_network(pool, run_env, pinger, routes=None):
    """The ping half asks 'can the XOA reach every host on this network', because that is
    what XO needs to move backup traffic. Asking it from a pool host answers a different
    question, so host mode does not ask it at all rather than mislabelling the answer.

    For the same reason a silent ping is only a finding when it is the XOA that moves the
    traffic. A job pinned to an XO Proxy runs there and reaches the hosts from there, and
    an HTTP proxy on the pool's server record carries every request the XOA itself makes,
    exports included - so a pool whose backups all go one of those ways can be unreachable
    from the XOA by design (issue #71). `routes(pool_uuid, vm_uuids, sr_uuids)` says which
    it is; it is only asked once a ping has gone unanswered, so a pool the XOA reaches
    costs nothing more than it did.
    """
    line, net = _network_line(pool, "backup", "Backup Network", "xo:backupNetwork")
    if net is None:
        return line

    if run_env == "host":
        return ok("Backup Network",
                  "Configured (reachability from XOA not checked - run this from XOA for that)")

    ips = result.wrap(net, "ips")
    if not ips.ok:
        return unknown("Backup Network", "Unknown (could not read backup network PIFs)")
    if not ips.value:
        return flag("Backup Network", "Configured but no usable IP was found on the network")
    missing = net.get("pifs_without_ip") or 0
    if missing:
        # XO sends that host's exports (and a proxy's) to its backup-network PIF IP, taken
        # verbatim: with none, there is nowhere to send them - whoever runs the job
        return flag("Backup Network", "Configured but %d PIF(s) on it have no IP" % missing,
                    " - those hosts' backups have no address on this network")

    silent = pinger(ips.value)
    if not silent:
        return ok("Backup Network", "Configured and reachable from XOA")
    elsewhere = _backup_moved_elsewhere(pool, routes)
    if elsewhere:
        # nothing was learned about the path the traffic really takes, and the line says
        # so: what is green is the configuration, the way host mode's line is
        return ok("Backup Network", "Configured, %s (not tested from here) - No ping answer "
                                    "from XOA itself for: %s" % (elsewhere, ", ".join(silent)))
    # ICMP only, so a ping-filtering network reads yellow - the wording claims exactly
    # what was tested and nothing more
    return flag("Backup Network", "Configured but not fully reachable",
                " - No ping answer from XOA for: " + ", ".join(silent))


def _backup_moved_elsewhere(pool, routes):
    """What carries this pool's backup traffic instead of the XOA's own connection, as a
    phrase - or '' when the XOA moves it itself, or when XO's configuration could not be
    read, which leaves the finding exactly as it was."""
    if routes is None:
        return ""
    scope = pool.payload.get("backup_scope") or {}
    vms, srs = result.wrap(scope, "vms"), result.wrap(scope, "srs")
    uuid = pool.fact("pool_uuid")
    info = routes(uuid.value if uuid.ok else "",
                  set(vms.value) if vms.ok else None,
                  set(srs.value) if srs.ok else None)
    if info.get("error") or (info["xoa"] and not info["http_proxy"]):
        return ""
    parts = []
    if info["proxies"]:
        parts.append("backups run through XO Proxy %s"
                     % ", ".join("'%s'" % name for name in info["proxies"]))
    if info["xoa"]:
        parts.append("XOA connects to this pool through HTTP proxy %s" % info["http_proxy"])
    return " and ".join(parts)


# --------------------------------------------------------------------------------------
# stuck mounts
# --------------------------------------------------------------------------------------

def stuck_processes(host):
    """Processes wedged in uninterruptible sleep - the consequence, whatever the cause.

    This is the primary signal for a mount that has stopped answering, and it is primary
    because it costs nothing and cannot itself hang: every input is served out of kernel
    memory by procfs. It is also filesystem-agnostic, which is the point - a dead NFS
    server, a dead SMB share, a dropped iSCSI LUN and a failing local disk all arrive
    here identically, and none of them needed to be anticipated by name.

    Kernel threads are reported separately from userspace processes. Some kernel threads
    sit in D quite normally, so the line says outright when that is all there is - but a
    kworker parked in a filesystem's work queue corroborates the rest, and dropping it
    would throw away the clearest evidence of which subsystem is stuck.

    What the collector establishes is that each of these was in D and made no progress at
    all for the whole window it watched. Age is NOT that: it is how long the process has
    existed, an upper bound on how long it has been wedged, and the wording keeps the two
    apart. They coincide for a `df` that wedged the moment it ran, and they are days apart
    for a daemon that has been up since boot.
    """
    facts = host.fact("stuck_procs")
    if not facts.ok:
        return unknown("Stuck Processes", "Unknown (%s)" % facts.error)

    rows = facts.value.get("rows") or []
    total = facts.value.get("total") or 0
    if not total:
        return ok("Stuck Processes", "None")

    user_count = facts.value.get("userspace")
    modules = sorted(set(row.get("module") or "" for row in rows) - set([""]))
    oldest = max((row.get("age") or 0) for row in rows)

    what = "%d stuck" % total
    if user_count == 0:
        # worth saying in the summary line rather than only in the block: it is the
        # difference between "this host has lost commands" and "one kworker is parked"
        what += ", all kernel threads"
    summary = "%s (oldest started %s ago)" % (what, parsers.format_age(oldest))
    if modules:
        summary += " in " + ", ".join(modules)
    # the userspace tally comes from the collector, which counted every one of them.
    # Counting it here would count only the capped sample and print that as the whole
    return flag("Stuck Processes", "Yes - " + summary).with_detail(
        "Stuck Processes", _stuck_detail(rows, total, user_count,
                                         facts.value.get("watched"),
                                         facts.value.get("own_probes")))


def _stuck_what(row):
    """What a stuck row is: its command, or for one with none, what the kernel says it is.

    The kernel's PF_KTHREAD flag decides (row["kernel"]) when the collector read it; an
    older collector's row has no such key, and then an empty command line is read as a
    kernel thread, as it always was. A userspace task can have an empty command line too
    - one stuck in exit on a dead mount has already released its memory - and is named by
    its comm instead."""
    frame = row.get("frame") or ""
    kernel = row.get("kernel")
    cmd = row.get("cmd") or ""
    if kernel is True or (kernel is None and not cmd):
        return "[kernel thread] " + frame
    if not cmd:
        return "[%s] (command line not readable) %s" % (row.get("comm") or "?", frame)
    if row.get("own"):
        return "%s   <- left by an earlier health check" % cmd
    return cmd


def _stuck_detail(rows, total, user_count, watched, own_probes):
    if user_count is None:
        head = "%d process(es) in uninterruptible sleep." % total
    else:
        head = ("%d process(es) in uninterruptible sleep; %d of them userspace, the rest "
                "kernel threads." % (total, user_count))
    lines = [head,
             "None of these can be killed - not even with SIGKILL - until whatever they "
             "are waiting on answers."]
    if watched:
        # the measured claim, and the one that says this is not just a busy disk
        lines.append("Each of them consumed no CPU and completed no I/O for the whole %s "
                     "it was watched." % parsers.format_age(watched))
    lines.append("Age is how long the process has existed, which is an upper bound on how "
                 "long it has been stuck, not a measurement of it.")
    if own_probes:
        # named rather than hidden, and counted rather than dropped: they are genuinely
        # stuck, and a reader who does not know where they came from would read a growing
        # count as the host getting worse on its own
        lines.append("%d of them were left by this script's earlier runs - mount probes "
                     "parked on a mount that stopped answering, or commands a run could "
                     "not kill - marked below. Each one names what it was asking about."
                     % own_probes)
    lines.append("")
    for row in rows:
        lines.append("  %-8s %-9s %-10s %s"
                     % (row.get("pid"), parsers.format_age(row.get("age") or 0),
                        row.get("module") or "-", _stuck_what(row)))
    if len(rows) < total:
        # never a silent cut: 25 rows under a heading saying 589 still reads as "here they
        # are" unless the block says outright that it is showing a slice
        lines.append("")
        lines.append("(oldest %d of %d shown)" % (len(rows), total))
    elif len(rows) > 1:
        lines.append("")
        lines.append("(listed oldest first)")
    return "\n".join(lines)


def mount_stalls(host):
    """The server-side half: what the kernel said when a mount stopped answering.

    Read from kern.log and the dmesg ring for the same reason Multipath Path Events reads
    both - neither contains the other. It names the SERVER, which the process scan cannot:
    a stuck process says a mount is wedged, this says which one and since when.

    It cannot be relied on alone, and the reason is worth writing down. The kernel's own
    hung-task detector is enabled on 8.3 (hung_task_timeout_secs=120) but
    kernel.hung_task_warnings defaults to 10 and counts DOWN - after ten it stops logging
    for the rest of the uptime. A host wedged for days can therefore be completely silent
    here while dozens of processes pile up, which is why the process scan leads.
    """
    blocks, failed = _scan_result(host.fact("mount_stall_scan"))
    dmesg = host.fact("dmesg")

    if dmesg.ok:
        blocks = blocks + _dmesg_phrase_blocks(dmesg.value, config.MOUNT_STALL_PHRASES,
                                               config.LOG_ERROR_CONTEXT)
    if blocks:
        return flag("Mount Stalls", "Yes, See Error Output").with_detail(
            "Mount Stalls", _render_scan_blocks(blocks, failed))
    if failed:
        return unknown("Mount Stalls", "Unknown (%s)" % "; ".join(failed))
    if not dmesg.ok:
        return unknown("Mount Stalls", "Unknown (could not read dmesg)")
    return ok("Mount Stalls", "None")


def network_mounts(host):
    """Does each network mount still answer a stat()?

    The only one of the three that can name a mount nothing has touched yet - and the only
    one with a cost, since the probe of a dead mount becomes a stuck process itself. It is
    run anyway, on every host, including one that is already full of stuck processes: this
    is the line that says WHICH mount to go and fix, and on a host in that state the cost
    it was once spared has already been paid many times over.

    A mount is left unprobed only when the run budget has no room to wait for an answer,
    and that reads Unknown rather than green - nothing was established about it.
    """
    facts = host.fact("network_mounts")
    if not facts.ok:
        return unknown("Network Mounts", "Unknown (%s)" % facts.error)

    rows = facts.value
    if not rows:
        return ok("Network Mounts", "None")

    dead = [row for row in rows if row.get("state") == "no answer"]
    unprobed = [row for row in rows if row.get("state") == "not probed"]
    errored = [row for row in rows if row.get("state") == "error"]

    if dead:
        return flag("Network Mounts",
                    "%d of %d not responding" % (len(dead), len(rows))).with_detail(
            "Network Mounts", _mount_detail(rows))
    if unprobed:
        # not probed is not "fine": there was not enough of the run budget left to wait
        # for an answer (MOUNT_PROBE_RESERVE) - the only reason since v3.12, never the
        # state of the host
        return unknown("Network Mounts",
                       "Unknown - %d mount(s) not probed (%s)"
                       % (len(unprobed), unprobed[0].get("why") or "no reason given")
                       ).with_detail("Network Mounts", _mount_detail(rows))
    if errored:
        return flag("Network Mounts",
                    "%d of %d could not be checked" % (len(errored), len(rows))).with_detail(
            "Network Mounts", _mount_detail(rows))
    return ok("Network Mounts", "%d responding" % len(rows))


def _mount_detail(rows):
    lines = []
    for row in rows:
        when = ""
        if row.get("seconds") is not None:
            when = "  %ss" % row["seconds"]
        lines.append("  %-10s %-11s %s on %s%s"
                     % (row.get("type") or "-", row.get("state") or "-",
                        row.get("source") or "-", row.get("target") or "-", when))
        if row.get("why"):
            lines.append("               %s" % row["why"])
    return "\n".join(lines)
