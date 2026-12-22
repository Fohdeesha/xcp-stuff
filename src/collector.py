# -*- coding: utf-8 -*-
"""The remote collector: everything that has to happen ON a hypervisor.

This file is shipped to the host over ssh stdin (or run locally in host mode) and
answers with one JSON document, so a whole host is one round trip instead of ~20.

Two hard rules govern it:

  * It must parse and run under **Python 2.7.5 and 3.6.8**. 8.2.1 dom0 has no python3
    at all and 8.3.0 has both (measured 2026-08-25), so the lowest common denominator
    is what keeps 8.2.1 pools checkable from XOA. No f-strings, no print(), no
    subprocess.run, no pathlib, no typing.
  * Every fact is wrapped by fact()/err() so the wire format itself distinguishes
    "we looked and this is the answer" from "we could not look". The report can then
    never print green off something that was never established - the single most
    important invariant this tool has.

It shells out for the things C is better at (grep over a 30 MB xensource.log, sed for
context extraction) and does everything else natively. It never uses a shell: every
command is an argv list, so quoting bugs are structurally impossible.
"""

import base64
import errno
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from xml.etree import ElementTree

BEGIN_MARKER = "<<<HEALTHPY-JSON-BEGIN>>>"
END_MARKER = "<<<HEALTHPY-JSON-END>>>"

DEFAULT_CMD_TIMEOUT = 60

# Whole-run budget. Every command's timeout is clamped to what is left of it, so a host
# whose xapi is wedged answers with a partial document full of explicit errors instead of
# hanging until the transport gives up and the report loses the host entirely.
DEADLINE = [None]  # type: list

# Where a host's time actually went. Every command run on a host goes through run() or
# grep_scan(), so this is complete by construction rather than by remembering to
# instrument each caller. It is returned only when the spec asks for it (HEALTH_DEBUG),
# but it is always collected: a list append per command is nothing next to the command.
#
# The reason it exists: a host that takes four minutes used to be a host that took four
# minutes, with nothing to say which of its ~60 commands took them. Working that out from
# the outside costs one round trip per candidate, and a wrong guess looks exactly like a
# right one until you have run it.
TIMINGS = []

# The command running right now, and the document as it is built. Both exist for the
# watchdog: when a command cannot be killed, these are the only things left to answer with.
# One-element lists and a module dict rather than plain globals, so every writer can set
# them without a `global` statement (2.7 has no nonlocal).
CURRENT = [""]
PARTIAL = {}

# Commands that outlived their own SIGKILL. Not a report line - the fact each one was
# collecting already says Unknown with the reason, and the trap ledger is explicit about
# not reporting one thing twice in different words. It rides along only in the watchdog's
# payload, where "these had already been abandoned before the fatal one" is additive.
ABANDONED = []

# How long to wait for a killed command to actually die before giving up on it. A child
# that CAN be killed is gone in milliseconds; anything still there after this is in
# uninterruptible sleep and is not coming back on any timescale worth waiting for.
KILL_GRACE = 5

# How long past the budget the watchdog waits before giving up on the main thread. The
# transport allows REMOTE_CMD_TIMEOUT (300s) against a 240s budget, so this has to leave
# the abandoned document time to travel.
WATCHDOG_GRACE = 15


_TEXT = type(u"")


def _arg_text(arg):
    """One argv element as text. str() would ASCII-encode a 2.7 unicode argument - a mount
    point with an accented name - and raise."""
    if isinstance(arg, _TEXT):
        return arg
    if isinstance(arg, bytes):
        return arg.decode("utf-8", "replace")
    return str(arg)


def _argv_text(argv):
    """Enough of an argv to identify it, on one line.

    The argv rather than a description of it, so the command can be pasted straight into a
    shell on the host. Whitespace is collapsed because rpm's --qf formats carry literal
    newlines, and a long one is elided in the MIDDLE rather than the tail: the path is at
    the end, and "a grep took 90 seconds" is not an answer without the file it was reading.
    """
    text = " ".join(" ".join(_arg_text(arg).split()) for arg in argv)
    if len(text) > 110:
        text = text[:60] + " ... " + text[-45:]
    return text


def _mono():
    """Seconds on a clock nothing can step. The run budget is measured on it: chronyd or
    an admin correcting the wall clock mid-run - on exactly the hosts the NTP lines are
    about - would otherwise make the budget jump, refusing every later command at once or
    outliving the transport's own timeout. time.monotonic on 3.3+; on 2.7 the kernel's
    uptime, which is the same clock."""
    if hasattr(time, "monotonic"):
        return time.monotonic()
    try:
        f = open("/proc/uptime", "rb")
        try:
            return float(f.read().split()[0])
        finally:
            f.close()
    except (IOError, OSError, ValueError, IndexError):
        return time.time()


def timed(argv, started):
    """Record one command's elapsed seconds, with enough argv to identify it. `started`
    is a _mono() reading."""
    TIMINGS.append([round(_mono() - started, 2), _argv_text(argv)])


def budget_left():
    if DEADLINE[0] is None:
        return None
    return DEADLINE[0] - _mono()


# --------------------------------------------------------------------------------------
# fact envelope
# --------------------------------------------------------------------------------------

def fact(value):
    return {"ok": True, "value": value}


def err(reason):
    return {"ok": False, "error": reason}


# --------------------------------------------------------------------------------------
# process helpers
# --------------------------------------------------------------------------------------

class Ran(object):
    """Result of one subprocess: rc, decoded stdout/stderr, and whether it timed out."""

    def __init__(self, rc, out, error, timed_out):
        self.rc = rc
        self.out = out
        self.err = error
        self.timed_out = timed_out

    @property
    def ok(self):
        return self.rc == 0 and not self.timed_out

    def why(self):
        if self.rc is None:
            # never started - see xe() - so there is no exit status, only the reason
            return self.err
        if self.timed_out:
            return "timed out"
        msg = self.err.strip().splitlines()
        if msg:
            return "exit %d: %s" % (self.rc, msg[0][:200])
        return "exit %d" % self.rc


def _decode(b):
    """Bytes to text, never raising. Remote logs are not guaranteed to be UTF-8."""
    if b is None:
        return ""
    if isinstance(b, bytes):
        return b.decode("utf-8", "replace")
    return b


# Every child running right now, so a SIGTERM to the collector can take them with it: each
# is in its own session (setsid), so nothing else would. A dict used as a set, and without
# a lock on purpose: the handler runs ON the main thread, so one that thread was holding
# when the signal came would never be released (an RLock is no better on 2.7, where it is
# Python code a signal can land inside). Each use is one dict operation, atomic as it is.
LIVE = {}


def _popen(argv, stdout=subprocess.PIPE):
    devnull = open(os.devnull, "rb")
    try:
        kwargs = {
            "stdout": stdout,
            "stderr": subprocess.PIPE,
            "stdin": devnull,
            "close_fds": True,
        }
        if hasattr(os, "setsid"):
            # own process group, so a timeout kills the whole tree and not just the
            # front of a pipeline - the same reason bash used 'timeout -k 5'. On 3.x the
            # setsid happens in C: preexec_fn runs Python between fork and exec, which is
            # not safe in a process that always has other threads (the watchdog)
            if sys.version_info[0] >= 3:
                kwargs["start_new_session"] = True
            else:
                kwargs["preexec_fn"] = os.setsid
        if os.name == "posix":
            # bytes, so an argument that is not ASCII (an accented mount point) reaches
            # exec whatever the locale: 2.7 would encode unicode as ASCII and raise, and
            # 3.6 under LANG=C encodes with the ascii filesystem codec and raises too
            argv = [a.encode("utf-8") if isinstance(a, _TEXT) else a for a in argv]
        proc = subprocess.Popen(argv, **kwargs)
        LIVE[proc.pid] = proc
        return proc, devnull
    except Exception:
        devnull.close()
        raise


def _forget(proc):
    LIVE.pop(proc.pid, None)


def _kill(proc):
    """SIGKILL the child's process group. True when the signal was delivered (or the group
    is already gone); False when it could not be sent, so run() does not blame the host's
    storage for a kill that never happened. setsid made the child its group's leader, so
    its pid is the group id."""
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, 9)
        else:
            proc.kill()
        return True
    except OSError as exc:
        return exc.errno == errno.ESRCH


def kill_live_children():
    """Every running child's group, SIGKILLed - for the SIGTERM/SIGHUP handler."""
    for proc in list(LIVE.values()):
        _kill(proc)


def run(argv, timeout=DEFAULT_CMD_TIMEOUT):
    """Run argv (no shell, ever) and return a Ran. Reads to EOF - see the xe/EPIPE note.

    A command that will not die is one we stop waiting for. The timeout used to be a
    threading.Timer firing SIGKILL while the main thread sat in communicate(), which
    assumes the signal lands: a process in uninterruptible sleep (D state) does NOT die on
    SIGKILL - the signal stays pending until it leaves D, which may be never - so
    communicate() never returned, the collector never finished, and the transport lost the
    WHOLE HOST to its own timeout.

    Measured: a dom0 with a dead CIFS mount parks `df -hP` in D state permanently (wchan
    open_shroot / smb2_reconnect). Five health check runs left five stuck df processes and
    not one of them produced a document; the host reported only "timed out after 300s",
    naming neither the command nor the mount.

    So communicate() happens on a daemon thread and this joins it with a deadline. When
    the kill does not take, the thread and its pipes are abandoned deliberately - the child
    cannot be reaped, so there is nothing to clean up - and the collector goes on to the
    next fact. One line then reads Unknown with the reason, instead of every line about
    that host disappearing.
    """
    started = _mono()
    timeout = _clamp(timeout)
    if timeout is None:
        timed(argv, started)
        # never started, so no exit status: rc None is why()'s "say the reason" shape, and
        # "timed out" would claim the command ran and hung
        return Ran(None, "", "not run - the run budget was used up", False)
    try:
        proc, devnull = _popen(argv)
    except (OSError, ValueError) as exc:
        # ValueError: an argument Popen could not encode (UnicodeEncodeError is one)
        timed(argv, started)
        return Ran(127, "", "%s: %s" % (argv[0], exc), False)

    # named before it can block, cleared after: if this one never returns, it is the only
    # record of what the collector was doing when it stopped
    CURRENT[0] = _argv_text(argv)
    box = {}

    def reader():
        try:
            box["out"], box["err"] = proc.communicate()
        except (IOError, OSError, ValueError) as exc:
            # the pipes are ours and nobody else touches them, so this is a broken pipe or
            # a closed file - never a command result, and never silently a success
            box["failed"] = "%s: %s" % (argv[0], exc)

    worker = threading.Thread(target=reader)
    worker.daemon = True
    worker.start()
    worker.join(timeout)

    killed = worker.is_alive()
    delivered = True
    if killed:
        delivered = _kill(proc)
        worker.join(KILL_GRACE)      # a killable child dies here and the thread ends

    abandoned = worker.is_alive()
    timed(argv, started)
    CURRENT[0] = ""
    devnull.close()

    if abandoned:
        ABANDONED.append(_argv_text(argv))
        if not delivered:
            return Ran(124, "", "timed out, and the kill could not be sent", True)
        return Ran(124, "", "did not die when killed - uninterruptible, so the host's "
                            "storage or a mount is most likely wedged", True)
    _forget(proc)
    if "failed" in box:
        return Ran(127, "", box["failed"], False)
    return Ran(proc.returncode, _decode(box.get("out")), _decode(box.get("err")), killed)


def _clamp(timeout):
    """Shrink a command timeout to whatever is left of the whole-run budget."""
    left = budget_left()
    if left is None:
        return timeout
    if left <= 0.5:
        return None
    return min(timeout, left)


def which(name):
    """PATH lookup without shutil.which (absent on 2.7) and without a shell."""
    for part in (os.environ.get("PATH") or "").split(os.pathsep):
        if not part:
            continue
        candidate = os.path.join(part, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


# The first xe call xapi let run out its whole timeout, once one has. A one-element list
# for the same reason as CURRENT: written without a `global` statement.
XAPI_WEDGED = [""]


def xe(args, timeout=DEFAULT_CMD_TIMEOUT, canary=True):
    """One xe command - or, once xapi has sat on one until it timed out, not.

    A wedged xapi accepts the connection and never answers, so every call waits out its
    whole timeout: 60s apiece, a dozen of them on the host the pool questions ride on,
    and the host spends its entire run budget learning the same thing again. The calls
    after the first are therefore not made, and each fact says why rather than waiting to.

    A timeout only counts when it was the call's own. One the run budget cut short says
    the budget is gone, not that xapi is, and run() already answers every later call with
    exactly that. A refused connection does not count either: it fails in milliseconds,
    so every call can go on reporting its own reason, which is the more useful answer.

    canary=False is for the listings whose size grows with the pool (every VM, VDI, VBD,
    task): one of them taking its whole timeout on a big, busy pool says the pool is big,
    not that xapi is wedged, and must not cost every later question its answer.
    """
    if XAPI_WEDGED[0]:
        return Ran(None, "", "not asked - xapi did not answer %s" % XAPI_WEDGED[0], False)
    full = _clamp(timeout) == timeout
    r = run(["xe"] + list(args), timeout=timeout)
    if canary and r.timed_out and full:
        XAPI_WEDGED[0] = "'xe %s' within %ds" % (args[0], timeout)
    return r


# Reads that had not answered when read_bounded() stopped waiting: path -> its thread.
PENDING_READS = {}


def read_bounded(paths, timeout=2.0):
    """read_file on every path at once, each on its own thread: {path: (text or None,
    answered)}, after `timeout` seconds - for ALL of them - or what the run budget has left.

    For the /proc files of a process in D state that take THAT process's locks - io and
    stack take its cred_guard_mutex, which execve holds while it opens the binary, and
    cmdline takes its mmap_sem (linux 4.19 fs/proc/base.c) - so a process exec'ing off a
    dead mount blocks a plain read of them, with no timeout, on the very host this is
    diagnosing. Together rather than in turn, because such a host has them by the dozen,
    and at 2s apiece they used up the whole run before the mounts were looked at.

    A read that does not answer is left behind on its daemon thread. Asked for again while
    it is still blocked, it is simply still unanswered: no second thread, and no wait. One
    that has answered since is read afresh, so the caller sees that it moved.

    `answered` is None for a read that was never made - no budget left, or no thread to be
    had - which says nothing about the process, where False says it is blocked.
    """
    out = dict((path, (None, None)) for path in paths)  # type: dict
    timeout = _clamp(timeout)
    if timeout is None or not out:
        return out
    box, workers = {}, {}

    def reader(path):
        box[path] = read_file(path)

    CURRENT[0] = "read " + min(out) + (" and %d more" % (len(out) - 1) if len(out) > 1 else "")
    try:
        for path in out:
            if path in PENDING_READS:
                if PENDING_READS[path].is_alive():
                    out[path] = (None, False)
                    continue
                del PENDING_READS[path]
            worker = threading.Thread(target=reader, args=(path,))
            worker.daemon = True
            try:
                worker.start()
            except (RuntimeError, threading.ThreadError):
                continue            # no thread to be had; 2.7's is no RuntimeError
            workers[path] = worker
        deadline = _mono() + timeout
        for path, worker in workers.items():
            worker.join(max(0.0, deadline - _mono()))
            if worker.is_alive():
                out[path] = (None, False)
                PENDING_READS[path] = worker
                ABANDONED.append("read " + path)
            else:
                out[path] = (box.get(path), True)
    finally:
        CURRENT[0] = ""
    return out


def read_file(path, limit=None):
    """Whole file as text, or None if it cannot be read."""
    try:
        f = open(path, "rb")
    except (IOError, OSError):
        return None
    try:
        data = f.read() if limit is None else f.read(limit)
    except (IOError, OSError):
        return None
    finally:
        f.close()
    return _decode(data)


# --------------------------------------------------------------------------------------
# identity
# --------------------------------------------------------------------------------------

def os_release():
    text = read_file("/etc/os-release")
    if text is None:
        return err("could not read /etc/os-release")
    out = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return fact(out)


def inventory_uuid():
    text = read_file("/etc/xensource-inventory")
    if text is None:
        return None
    m = re.search(r"^INSTALLATION_UUID='([^']*)'", text, re.M)
    return m.group(1) if m else None


def short_hostname():
    r = run(["hostname", "-s"], timeout=10)
    name = r.out.strip() if r.ok else ""
    if not name:
        r = run(["hostname"], timeout=10)
        name = r.out.strip() if r.ok else ""
    return name.split(".")[0] if name else ""


def collect_identity():
    out = {}
    out["now"] = fact(time.time())
    name = short_hostname()
    # an empty name is "could not tell", not a host called ""
    out["hostname"] = fact(name) if name else err("hostname answered nothing")
    out["os_release"] = os_release()

    uuid = inventory_uuid()
    if uuid and re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", uuid):
        out["self_uuid"] = fact(uuid)
        r = xe(["host-param-get", "uuid=" + uuid, "param-name=address"], timeout=20)
        if r.ok:
            out["self_address"] = fact(r.out.strip())
        else:
            out["self_address"] = err("xe host-param-get address failed (%s)" % r.why())
    else:
        out["self_uuid"] = err("no INSTALLATION_UUID in /etc/xensource-inventory")
        out["self_address"] = err("host uuid unknown")

    pc = read_file("/etc/xensource/pool.conf")
    if pc is None:
        out["pool_conf"] = err("could not read /etc/xensource/pool.conf")
    else:
        out["pool_conf"] = fact(pc.replace("\r", "").strip())
    return out


def collect_pool_hosts():
    """One labelled xe call for the whole pool.

    Deliberately NOT 'host-list params=... --minimal': --minimal with several params
    prints a single value and accepts unknown param names silently, which would fill
    every host map with garbage. The labelled form is parsed by label, never by
    position - the field order xapi prints is not the order asked for.
    """
    r = xe(["host-list", "params=uuid,name-label,hostname,address,enabled,multipathing"])
    if not r.ok:
        return err("xe host-list failed (%s)" % r.why())
    return fact(r.out)


# xapi's whole database, as it last saved it. Every member has one: a master writes its
# own, and a slave holds the copy its master last sent it - on the lab's two-host 8.3 pool
# the slave's was seconds older than the master's. Same path and format on 8.2.1 and 8.3.0.
STATE_DB = "/var/lib/xcp/state.db"


def parse_state_db_hosts(data):
    """(rows, None) from a state.db's bytes, or (None, why). Rows are the host table's
    uuid, name-label, hostname and address.

    The file is one line of XML, 0.7-1.8 MB on the lab pools and a great deal more on a
    big one, and only the host table is wanted - so that table is cut out by its markers
    and nothing else is parsed. That is exact as well as cheap: '<' cannot appear
    unescaped inside an attribute value, so the first '</table>' after the table opens is
    where it closes, whatever the rows hold. What is cut out goes through a real XML
    parser, so escaped names come back as the names they are.

    Bytes rather than text: 2.7's ElementTree will not take a unicode string holding
    anything outside ASCII, and a host's name-label may well.
    """
    start = data.find(b'<table name="host">')
    if start < 0:
        return None, "it has no host table"
    end = data.find(b"</table>", start)
    if end < 0:
        return None, "its host table never closes"
    try:
        table = ElementTree.fromstring(data[start:end + len(b"</table>")])
    except SyntaxError as exc:
        # ElementTree.ParseError is a SyntaxError on 2.7 and 3.x alike, and this is the
        # one thing fromstring raises for a fragment it cannot read
        return None, "its host table does not parse (%s)" % exc
    rows = []
    for row in table.findall("row"):
        uuid = row.get("uuid") or ""
        if not uuid:
            continue
        rows.append({"uuid": uuid,
                     "name_label": row.get("name__label") or "",
                     "hostname": row.get("hostname") or "",
                     "address": row.get("address") or ""})
    if not rows:
        return None, "its host table has no hosts in it"
    return rows, None


def collect_state_db_hosts():
    """The pool's members from xapi's database FILE, for when xapi will not answer.

    The file answers with the toolstack dead on every host, which is exactly what a failed
    master change leaves behind - and the report is then about hosts it can still ssh to,
    rather than nothing at all. What it cannot say is whether the copy is current, so the
    time it was last written travels with it, rendered here in the host's own clock.
    """
    try:
        f = open(STATE_DB, "rb")
    except (IOError, OSError) as exc:
        return err("could not read %s (%s)" % (STATE_DB, exc.strerror or exc))
    try:
        data = f.read()
        mtime = os.fstat(f.fileno()).st_mtime
    except (IOError, OSError) as exc:
        return err("could not read %s (%s)" % (STATE_DB, exc.strerror or exc))
    finally:
        f.close()
    rows, why = parse_state_db_hosts(data)
    if rows is None:
        return err("could not read the pool's hosts from %s: %s" % (STATE_DB, why))
    return fact({"path": STATE_DB, "hosts": rows,
                 "saved": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime))})


# --------------------------------------------------------------------------------------
# per-host facts
# --------------------------------------------------------------------------------------

def collect_meminfo():
    text = read_file("/proc/meminfo")
    if text is None:
        return err("could not read /proc/meminfo")
    return fact(text)


def collect_timedatectl():
    r = run(["timedatectl"], timeout=20)
    if not r.ok:
        return err("timedatectl failed (%s)" % r.why())
    return fact(r.out)


def collect_dmesg():
    r = run(["dmesg", "-T"], timeout=60)
    if not r.ok:
        return err("could not read dmesg (%s)" % r.why())
    return fact(r.out)


# Filesystems df leaves out by default (no blocks, or not storage at all). tmpfs and
# devtmpfs stay in, as df shows them; the report skips them by name.
DF_PSEUDO = set(["proc", "sysfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs",
                 "tracefs", "pstore", "mqueue", "hugetlbfs", "configfs", "fusectl",
                 "binfmt_misc", "autofs", "rpc_pipefs", "nfsd", "bpf", "rootfs",
                 "selinuxfs", "xenfs", "efivarfs"])


def collect_df(network_types=None):
    """Every local filesystem's usage in df's own layout - without running df.

    df statfs()es every mount, network SRs included, and coreutils 8.22 also stat()s every
    mount point to tell duplicates apart - even under -l (measured on 8.3: three calls on
    /run/sr-mount NFS paths). A mount whose server has gone parks it in D state for good:
    the line is lost to a timeout, and every run leaves one more unkillable df that the
    next run counts as a stuck process. Network mounts are Network Mounts' business, which
    probes them deliberately and names the dead one. So this reads /proc/mounts - kernel
    memory, never blocking - and statvfs()es local filesystems only, whose counters are in
    memory too.

    Use% is df's own arithmetic: used / (used + available to non-root), rounded up. A
    local mount that cannot be read is listed in "failed" - not left out, which would read
    as a filesystem with room on it.
    """
    text = read_file("/proc/mounts")
    if text is None:
        return err("could not read /proc/mounts")
    network = set(network_types or [])
    rows, failed, by_dev = [], [], {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        source, target, fstype = parts[0], _unescape_mount(parts[1]), parts[2]
        if fstype in network or fstype in DF_PSEUDO or fstype.startswith("fuse"):
            continue
        if target.startswith("/run/sr-mount/") or target.startswith("/var/run/sr-mount/"):
            continue                      # SRs: storage, not dom0's (and the report agrees)
        try:
            st = os.statvfs(target)
            dev = os.stat(target).st_dev
        except OSError as exc:
            failed.append("%s (%s)" % (target, exc.strerror or exc))
            continue
        if not st.f_blocks:
            continue
        unit = float(st.f_frsize or st.f_bsize or 1024) / 1024
        used = st.f_blocks - st.f_bfree
        total = used + st.f_bavail
        pct = "-" if total <= 0 else "%d%%" % ((used * 100 + total - 1) // total)
        row = [source, int(st.f_blocks * unit), int(used * unit), int(st.f_bavail * unit),
               pct, target]
        # one filesystem mounted twice (a bind mount) is one row, under its shortest path
        # - df's own rule - so a full disk is not reported twice
        if dev in by_dev:
            index = by_dev[dev]
            if len(target) < len(rows[index][5]):
                rows[index] = row
            continue
        by_dev[dev] = len(rows)
        rows.append(row)
    lines = ["Filesystem 1K-blocks Used Available Use% Mounted on"]
    lines.extend("%s %d %d %d %s %s" % tuple(row) for row in rows)
    return fact({"text": "\n".join(lines) + "\n", "failed": failed})


def collect_failed_units():
    """systemctl's own list of failed units. rc 0 with no line is a real 'none'; a
    systemctl that fails is an error, never an empty list."""
    r = run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=20)
    if not r.ok:
        return err("systemctl --failed failed (%s)" % r.why())
    return fact(r.out)


STATIC_VDIS_DIR = "/etc/xensource/static-vdis"
STATIC_VDIS_UNIT = "attach-static-vdis.service"


def collect_static_vdis():
    """When attach-static-vdis last exited, and when each entry it attaches was created.

    Before xen-api ae4d3ec4 (2026-08-03) its script loops over the directory without
    nullglob, so on an EMPTY directory - a host booted while HA was off, as a rolling pool
    reboot leaves it - it tries to attach a VDI with no uuid and fails, about nothing. Telling
    that apart from a statefile that really did not attach needs the two times: the exit as
    microseconds of uptime (no wall-clock string, so no timezone to parse), and each entry's
    vdi-uuid file mtime, which 'static-vdis add' writes once - the entry directory's own
    mtime moves whenever its disk link is made or removed. Dot names are skipped, as the
    script's glob skips them.
    """
    r = run(["systemctl", "show", STATIC_VDIS_UNIT, "-p", "ExecMainExitTimestampMonotonic"],
            timeout=20)
    if not r.ok:
        return err("systemctl show %s failed (%s)" % (STATIC_VDIS_UNIT, r.why()))
    m = re.search(r"^ExecMainExitTimestampMonotonic=(\d+)\s*$", r.out, re.M)
    if not m:
        return err("systemctl show %s gave no ExecMainExitTimestampMonotonic" % STATIC_VDIS_UNIT)
    entries = []
    if os.path.isdir(STATIC_VDIS_DIR):
        try:
            names = sorted(n for n in os.listdir(STATIC_VDIS_DIR) if not n.startswith("."))
        except OSError as exc:
            return err("could not list %s (%s)" % (STATIC_VDIS_DIR, exc))
        for name in names:
            try:
                created = os.stat(os.path.join(STATIC_VDIS_DIR, name, "vdi-uuid")).st_mtime
            except OSError:
                created = None
            entries.append({"name": name, "created": created})
    return fact({"exit_mono_us": int(m.group(1)), "entries": entries})


def collect_text_file(path):
    """A small file shipped whole, as text, to be judged on the other side.

    /proc/mounts is the kernel's own mount table, so reading it cannot block on a mount
    that has stopped answering; /etc/fstab is a plain file on the root filesystem.
    """
    text = read_file(path)
    if text is None:
        return err("could not read %s" % path)
    return fact(text)


# --------------------------------------------------------------------------------------
# stuck mounts, and the processes they take down with them
# --------------------------------------------------------------------------------------

def parse_proc_stat(text):
    """(state, starttime_ticks, cpu_ticks) from one /proc/PID/stat, or (None, None, None).

    The comm field is the trap, and a real one rather than a hypothetical: it is the
    executable name in parentheses, unescaped, and may contain both spaces and
    parentheses - a process can genuinely be called `(foo) bar)`. Splitting on whitespace,
    or on the FIRST ')', mis-numbers every field after it, and here that would silently
    read some other number as the state. rfind(')') is the documented way round it: comm
    is the only parenthesised field, and nothing after it can contain one.

    Fields after that closing paren are 3..52, so state is [0], utime and stime are [11]
    and [12], and starttime is [19]. The CPU pair is read here rather than by a second
    reader because it has to come from the SAME line as the state: two reads would let the
    process move between them, and the entire value of the number is that it did not.

    starttime and cpu are answered together or not at all, so a caller that has a
    starttime always has a cpu figure to go with it.
    """
    close = text.rfind(")")
    if close < 0:
        return (None, None, None)
    rest = text[close + 1:].split()
    if len(rest) < 20:
        return (None, None, None)
    try:
        return (rest[0], int(rest[19]), int(rest[11]) + int(rest[12]))
    except ValueError:
        return (rest[0], None, None)


_MOUNT_ESCAPES = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}


def _unescape_mount(field):
    """Undo /proc/mounts' octal escaping - a mount point with a space in it is written
    with a backslash and 040, and would otherwise arrive with the escape still in it."""
    if "\\" not in field:
        return field
    out = []
    i = 0
    while i < len(field):
        if field[i] == "\\" and field[i + 1:i + 4] in _MOUNT_ESCAPES:
            out.append(_MOUNT_ESCAPES[field[i + 1:i + 4]])
            i += 4
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def parse_mounts(text, network_types):
    """[(source, target, fstype)] for the network mounts in /proc/mounts, in file order.

    /proc/mounts is served by the kernel out of its own mount table, so reading it cannot
    block on a mount that has stopped answering - which stat() of the same path very much
    can. That difference is the whole basis of this check.
    """
    wanted = set(network_types or [])
    found = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[2] not in wanted:
            continue
        found.append((_unescape_mount(parts[0]), _unescape_mount(parts[1]), parts[2]))
    return found


def fs_module_of(stack_text):
    """The module a kernel stack is blocked in, e.g. 'cifs' or 'nfs'; "" if none.

    /proc/PID/stack prints module-owned frames as `symbol+0x1/0x2 [module]`, which turns
    "something is stuck" into "stuck in the SMB client" without any guessing. The wchan
    column is NOT a substitute: it resolves through a symbol table that can be wrong, and
    was - naming one cifs symbol for every stuck process on a host, kernel threads that
    never touch cifs included.
    """
    for line in (stack_text or "").splitlines():
        text = line.strip()
        # the module is a trailing [name]; every frame ALSO opens with an address column
        # spelled [<0>], and taking the last '[' without this ends up returning that
        if not text.endswith("]"):
            continue
        start = text.rfind("[")
        if start < 0:
            continue
        module = text[start + 1:-1].strip()
        if re.match(r"^\w+$", module):
            return module
    return ""


def _proc_pids():
    try:
        return sorted(int(name) for name in os.listdir("/proc") if name.isdigit())
    except (IOError, OSError):
        return None


def _clock_ticks():
    """USER_HZ - the unit /proc/PID/stat counts both of its times in. 100 on everything
    this runs on, but asked for rather than assumed, and defaulted rather than raising."""
    try:
        return float(os.sysconf("SC_CLK_TCK")) or 100.0
    except (ValueError, OSError, AttributeError):
        return 100.0


def _uptime():
    """Seconds since boot, the clock /proc/PID/stat's starttime is measured against."""
    text = read_file("/proc/uptime") or ""
    try:
        return float(text.split()[0])
    except (IndexError, ValueError):
        return None


# What _proc_io gives for an io that is blocked. One that was never read is None.
IO_BLOCKED = "(io not readable)"


def _proc_io(pids):
    """{pid: /proc/PID/io as it stands, or ""} - the byte and syscall counters, unparsed.

    Compared verbatim against a later reading, so there is nothing to parse: every counter
    in it only ever grows, and it grows only when the process gets somewhere. It is the
    half of the progress test that CPU time cannot cover, since a process can be almost
    purely I/O-bound and tick over a hundredth of a second of CPU in ten.

    "" when the kernel was built without CONFIG_TASK_IO_ACCOUNTING, which is not an error:
    it then contributes no evidence in either direction and the CPU figure decides alone.

    Read on bounded threads: io takes the process's cred_guard_mutex, which a process
    exec'ing off a dead mount holds. One that does not answer is IO_BLOCKED, and the CPU
    figure decides (see _still_stuck) - and a process whose io cannot be read is itself
    evidence of where it is stuck.
    """
    reads = read_bounded(["/proc/%d/io" % pid for pid in pids])
    found = {}
    for pid in pids:
        text, answered = reads["/proc/%d/io" % pid]
        found[pid] = (text or "") if answered else None if answered is None else IO_BLOCKED
    return found


def _still_stuck(before, now):
    """What to compare the next look with, or None if the process got somewhere between
    these two (starttime, cpu_ticks, io) - or is gone, or no longer in D.

    An io not read this time is no evidence that it moved: dropping the process for it
    would print a green None over a wedge. The last reading is kept for the next look. One
    that was blocked and has now answered did move; one never read before says nothing."""
    if now is None or now[:2] != before[:2]:
        return None
    if now[2] is None or now[2] == IO_BLOCKED:
        return before if before[2] is not None else now
    if before[2] is None or before[2] == now[2]:
        return now
    return None


# PF_KTHREAD from include/linux/sched.h (4.19): the kernel's own word on what a kernel
# thread is. An empty cmdline is not the same thing - a userspace task that has already
# released its memory (stuck in exit on a dead mount, after a kill -9) has one too.
PF_KTHREAD = 0x00200000


def proc_flags(text):
    """The flags field (9th) of one /proc/PID/stat, or None."""
    close = (text or "").rfind(")")
    if close < 0:
        return None
    rest = text[close + 1:].split()
    try:
        return int(rest[6])
    except (IndexError, ValueError):
        return None


def proc_comm(text):
    """The comm field of /proc/PID/stat - the name between the parentheses."""
    text = text or ""
    start, close = text.find("("), text.rfind(")")
    return text[start + 1:close] if 0 <= start < close else ""


def _d_state_procs(pids=None):
    """{pid: (starttime, cpu_ticks, io)} for the processes in uninterruptible sleep now.

    /proc/PID/stat is served out of kernel memory without taking the process's locks, so
    the scan itself cannot block on the very mount being investigated - which is the whole
    reason this is the primary signal rather than stat()ing mount points and seeing what
    hangs. io is the exception, and is read on bounded threads (see _proc_io).

    The value carries the identity AND the progress evidence, which _still_stuck compares
    between two samples: the same process (starttime pins it - a pid freed and reused in
    between is a different process and must not inherit the first one's history), which
    has not consumed a tick of CPU or completed a byte of I/O since the last look.

    `pids` narrows the scan to a set already under suspicion, which is all the later
    samples need and saves re-reading every process on the host.
    """
    if pids is None:
        pids = _proc_pids()
        if pids is None:
            return None
    found = {}
    for pid in pids:
        text = read_file("/proc/%d/stat" % pid)
        if not text:
            continue                      # exited between listdir and open: not an error
        state, starttime, cpu = parse_proc_stat(text)
        if state == "D" and starttime is not None:
            found[pid] = (starttime, cpu)
    io = _proc_io(sorted(found))
    return dict((pid, seen + (io[pid],)) for pid, seen in found.items())


def _proc_cmdlines(pids):
    """{pid: its command line, or "" when it is empty or could not be read}.

    NUL-separated, and deliberately not /proc/PID/cmdline's neighbours cwd/exe/root: those
    are symlinks INTO the filesystem, so resolving one belonging to a process stuck on a
    dead mount blocks this collector in exactly the way it is here to detect. cmdline
    itself takes the process's mmap_sem, so it is read on bounded threads too.
    """
    reads = read_bounded(["/proc/%d/cmdline" % pid for pid in pids])
    return dict((pid, " ".join(
        part for part in (reads["/proc/%d/cmdline" % pid][0] or "").split("\0")
        if part).strip()) for pid in pids)


# argv prefixes of the commands this collector runs that can be left parked in D state by
# a run - abandoned when their SIGKILL did not take. A later run names them as this tool's
# own leavings, the way it names the mount probe, rather than counting one more foreign
# stuck process per run.
# Each is anchored on the exact argv the collector builds (cmdline is NUL-separated, read
# back space-joined), so an admin's own `sed -n` or `rpm -qa` is never taken for ours.
OWN_COMMANDS = [re.compile(p) for p in (
    r"^df -hP$",
    r"^pvs --noheadings --separator \| -o pv_name,vg_name,pv_attr,pv_uuid$",
    r"^tap-ctl list$",
    r"^multipathd show (daemon|maps raw format|paths raw format) ",
    r"^multipathd show daemon$",
    r"^dmsetup ls --target multipath$",
    r"^grep -ainF -e .* -- /var/log/",
    r"^grep -ai hidden leaf /var/log/SMlog$",
    r"^sed -n \d+,\d+p;\d+q /var/log/",
    r"^yum (--setopt=exit_on_lock=1 )?check-update -q$",
    r"^rpm -qa? --qf ",
    r"^ovs-appctl lacp/show$",
    r"^dmesg -T$",
)]


def _own_command(cmd):
    return bool(cmd) and (MOUNT_PROBE_MARK in cmd or any(p.match(cmd) for p in OWN_COMMANDS))


# The mount probe never returns on a dead mount, so it is left parked in D state and the
# NEXT run finds it - and would count the script's own leavings as if the host had
# degraded further on its own. stat's format string is part of its argv, so putting a mark
# in it makes those processes identifiable in /proc with certainty, rather than by
# guessing at what a bare `stat` in D state belongs to. Only stat's exit status is read,
# so the mark changes nothing else.
MOUNT_PROBE_MARK = "health-mount-probe"


def collect_stuck_processes(spec):
    """Processes wedged in uninterruptible sleep, watched long enough to tell them apart
    from processes doing work.

    D state is where a process waits on storage, so a healthy host is full of it in
    passing: every disk read, every coalesce, every backup is in D for some of its life.
    Two facts separate a wedge from work and BOTH are required.

    Persistence: the same process must be in D at every sample across the window.

    Progress: it must have got nowhere in that time - not one tick of CPU, not one byte
    through /proc/PID/io. That is a fact rather than a heuristic, and it is the one that
    matters: a process parked in D executes no instructions and completes no I/O, while
    anything making progress is being woken constantly to hand off the next buffer. Read
    live as a false positive (issue #70) before this existed: a vhd-util coalesce one
    minute into its run, in D at both samples, reported as stuck.

    The age floor is a noise filter and nothing more - a process's age is how long it has
    existed, an upper bound on how long it has been stuck. It is applied here, before the
    first wait, rather than at the end: whatever is in D on the usual host is a disk read
    a second old, and dropping it up front means that host pays no wall clock at all.

    Kernel threads are counted separately rather than dropped: some sit in D quite
    normally, but a kworker stuck in a filesystem's work queue is exactly the corroboration
    that the mount, and not the process, is the problem.
    """
    settings = spec or {}
    delay = settings.get("recheck_delay") or 0
    rounds = max(1, (settings.get("samples") or 2) - 1)
    min_age = settings.get("min_age") or 0
    cap = settings.get("max_lines") or 0

    ticks = _clock_ticks()
    started = _uptime()
    if started is None:
        return err("could not read /proc/uptime")
    procs = _d_state_procs()
    if procs is None:
        return err("could not read /proc")

    # "old enough by the END of the window", so the floor is applied exactly once and a
    # process on the boundary is not dropped for being seen a few seconds too early
    floor = min_age - (delay * rounds)
    watching = dict((pid, seen) for pid, seen in procs.items()
                    if started - (seen[0] / ticks) >= floor)

    watched = 0.0
    for _ in range(rounds):
        if not watching:
            break                         # nothing left to watch: stop paying for looks
        pause = min(delay, max(1, budget_left() or delay))
        time.sleep(pause)
        watched += pause
        again = _d_state_procs(sorted(watching))
        if again is None:
            return err("could not read /proc")
        if _clamp(delay or 1) is None:
            # that look read no io at all, and the rest of the window cannot be watched
            return err("not finished - the run budget was used up")
        # still in D, still the same process, and not a tick of CPU or a byte of I/O since
        # the last sample
        kept = dict((pid, _still_stuck(seen, again.get(pid)))
                    for pid, seen in watching.items())
        watching = dict((pid, seen) for pid, seen in kept.items() if seen is not None)

    now = _uptime()
    if now is None:
        return err("could not read /proc/uptime")

    rows = []
    cmdlines = _proc_cmdlines(sorted(watching))
    for pid, seen in watching.items():
        stat = read_file("/proc/%d/stat" % pid) or ""
        flags = proc_flags(stat)
        cmd = cmdlines[pid][:120]
        rows.append({
            "pid": pid,
            "age": int(now - (seen[0] / ticks)),
            "cmd": cmd,
            "comm": proc_comm(stat)[:40],
            # None when the flags could not be read: the report then falls back to the
            # empty-cmdline reading, saying which it used
            "kernel": (bool(flags & PF_KTHREAD) if flags is not None else None),
            "own": _own_command(cmd),
        })
    rows.sort(key=lambda row: row["age"], reverse=True)
    shown = rows[:cap] if cap else rows
    # stack takes the process's cred_guard_mutex, so bounded like io and cmdline - and read
    # only for the rows that are sent
    stacks = read_bounded(["/proc/%d/stack" % row["pid"] for row in shown])
    for row in shown:
        stack = stacks["/proc/%d/stack" % row["pid"]][0] or ""
        row["module"] = fs_module_of(stack)
        row["frame"] = (stack.splitlines() or [""])[0].strip()[:120]
    # counted here, over ALL of them, because the cap below is what the report sees: a
    # tally taken from the sample would be printed as if it described the whole, and on
    # the host this was built for that is 24 of 25 shown being reported as 24 of 589
    return fact({"total": len(rows),
                 "userspace": len([row for row in rows
                                   if not (row["kernel"] if row["kernel"] is not None
                                           else not row["cmd"])]),
                 # the script's own leavings from earlier runs, counted rather than hidden:
                 # they really are stuck, and they really were left by this tool
                 "own_probes": len([row for row in rows if row["own"]]),
                 "watched": int(watched),
                 "rows": shown})


def collect_network_mounts(spec):
    """Whether each network mount still answers a stat().

    The probe is a separate short-lived process precisely because it may never return: a
    mount whose server has gone parks it in D state for good, and run() abandons it rather
    than waiting. That leaves one unkillable process behind per dead mount, and it is done
    knowingly. Until v3.12 it was skipped entirely on a host that already had stuck
    processes, so as not to add to the mess being reported - but by then the mess is made,
    one more parked stat changes nothing about a host in that state, and this is the only
    check that can say WHICH mount is the one to go and fix. That is worth a process.
    The probes mark themselves, so a later run reports them as what they are.

    The one question still not asked is the one there is no time left to answer. run()
    clamps a command's timeout to what remains of the whole-run budget, so a probe started
    with a second left would report a mount that was merely slow as one that never
    answered. That is a claim, and the mount is listed unprobed instead.

    The reserve is the other half of that: each dead mount costs a full probe_timeout, so
    a host with several of them could spend the entire run parked here and leave yum and
    the pool questions to time out behind it. Probing stops with the reserve intact and
    the rest of the mounts say they were not asked.
    """
    settings = spec or {}
    timeout = settings.get("probe_timeout") or 10
    reserve = settings.get("probe_reserve") or 0
    text = read_file("/proc/mounts")
    if text is None:
        return err("could not read /proc/mounts")
    mounts = parse_mounts(text, settings.get("types") or [])

    rows = []
    for source, target, fstype in mounts:
        row = {"source": source, "target": target, "type": fstype}
        left = budget_left()
        if left is not None and left < timeout + reserve:
            row["state"] = "not probed"
            row["why"] = ("not enough of the run budget left to wait %ds for an answer"
                          % timeout)
        else:
            started = _mono()
            r = run(["stat", "-c", MOUNT_PROBE_MARK + " %i", "--", target],
                    timeout=timeout)
            row["seconds"] = round(_mono() - started, 2)
            if r.ok:
                row["state"] = "ok"
            elif r.timed_out:
                row["state"] = "no answer"
                row["why"] = r.err.strip()[:160]
            else:
                # a stat that FAILED is not a stat that hung: permission, a path that is
                # gone. Reported as its own state rather than folded into either
                row["state"] = "error"
                row["why"] = r.why()[:160]
        rows.append(row)
    return fact(rows)


def collect_iplink():
    r = run(["ip", "-o", "link", "show"], timeout=20)
    if not r.ok:
        return err("ip link show failed (%s)" % r.why())
    return fact(r.out)


def collect_ipaddr():
    """Both families: Overlapping Subnets reads the inet lines, Duplicate IPs all of them."""
    r = run(["ip", "-o", "addr", "show"], timeout=20)
    if not r.ok:
        return err("ip addr show failed (%s)" % r.why())
    return fact(r.out)


def collect_lacp():
    """ovs-appctl answers rc 0 with empty output when there are simply no LACP bonds,
    and rc != 0 when it cannot reach ovs-vswitchd at all. Those are different facts."""
    r = run(["ovs-appctl", "lacp/show"], timeout=30)
    if not r.ok:
        # ovs-vswitchd down, ovs-appctl missing, the control socket refusing: why() says
        # which, rather than one sentence for all of them
        return err("could not query Open vSwitch (%s)" % r.why())
    return fact(r.out)


# multipathd's own format wildcards. 'raw' is what omits the header row - verified on
# 0.4.9-136 on both 8.2.1 and 8.3.0, so every line that comes back is data.
#   paths: %m map  %d dev  %D dev_t  %t dm_st  %T chk_st  %o dev_st  %p prio
#   maps:  %n name %N usable-paths %t dm_st %Q queueing %x map-failures %0 path-faults
#          %f features
MP_PATH_FORMAT = "%m|%d|%D|%t|%T|%o|%p"
MP_MAP_FORMAT = "%n|%N|%t|%Q|%x|%0|%f"
MP_PATH_CHK_FIELD = 4       # index of %T in MP_PATH_FORMAT
MP_QUERY_TIMEOUT = 20


def _mp_transient(text, transient):
    """True when a path that BELONGS TO A MAP is still mid-check.

    A path in no map is reported under a bracketed pseudo-name ('[orphan]', '[undef]',
    '[unknown]') and is permanently 'undef' - every local disk on every host is one of
    those - so the bracket test is what keeps a boot disk from triggering a re-query on
    every host in the pool, forever.
    """
    if not transient:
        return False
    for line in text.splitlines():
        fields = line.split("|")
        if len(fields) <= MP_PATH_CHK_FIELD:
            continue
        if not fields[0] or fields[0].startswith("["):
            continue
        if fields[MP_PATH_CHK_FIELD].strip() in transient:
            return True
    return False


def collect_multipath(opts):
    """Path-level multipath state: from the daemon, cross-checked against the kernel.

    Four questions, ~9 ms each on the test hosts:

      * `multipathd show daemon` - a POSITIVE liveness answer ('pid N running'). Without
        it, "this host has no multipath" and "nobody answered" are the same empty output,
        and the first one is green. A host with no maps prints exactly nothing (measured
        on 8.2.1 and 8.3.0), so the difference has to be established somewhere else.
      * maps and paths, in `raw format`.
      * `dmsetup ls --target multipath` - what the KERNEL holds, which needs no daemon.
        multipathd reporting no maps while device-mapper has some means the daemon is not
        managing them: no failover, and precisely the silent case this check exists for.

    `multipath -ll` is deliberately NOT used. It re-runs the path checkers itself, so it
    does device I/O and can block on the dead path we are asking about, and it disagrees
    with the daemon that actually routes the I/O: with sdd failed, multipathd said
    'failed faulty running' while `multipath -ll` said 'failed ready running' (both
    measured on 8.3.0, 2026-08-27).
    """
    opts = opts or {}
    out = {}

    r = run(["multipathd", "show", "daemon"], timeout=MP_QUERY_TIMEOUT)
    out["daemon"] = fact(r.out) if r.ok else \
        err("multipathd show daemon failed (%s)" % r.why())

    r = run(["dmsetup", "ls", "--target", "multipath"], timeout=MP_QUERY_TIMEOUT)
    out["dm"] = fact(r.out) if r.ok else err("dmsetup ls failed (%s)" % r.why())

    r = run(["multipathd", "show", "maps", "raw", "format", MP_MAP_FORMAT],
            timeout=MP_QUERY_TIMEOUT)
    out["maps"] = fact(r.out) if r.ok else err("multipathd show maps failed (%s)" % r.why())

    r = run(["multipathd", "show", "paths", "raw", "format", MP_PATH_FORMAT],
            timeout=MP_QUERY_TIMEOUT)
    if not r.ok:
        out["paths"] = err("multipathd show paths failed (%s)" % r.why())
        return fact(out)

    text = r.out
    rechecked = False
    delay = opts.get("recheck_delay") or 0
    left = budget_left()
    if delay and _mp_transient(text, opts.get("transient") or []) \
            and (left is None or left > delay + 10):
        # one re-query, not a loop: the point is to let an in-flight check land, not to
        # wait for a path to come back. Still undef the second time is reported as found.
        time.sleep(delay)
        again = run(["multipathd", "show", "paths", "raw", "format", MP_PATH_FORMAT],
                    timeout=MP_QUERY_TIMEOUT)
        if again.ok:
            text = again.out
            rechecked = True
            r2 = run(["multipathd", "show", "maps", "raw", "format", MP_MAP_FORMAT],
                     timeout=MP_QUERY_TIMEOUT)
            if r2.ok:
                out["maps"] = fact(r2.out)
    out["paths"] = fact(text)
    out["rechecked"] = fact(rechecked)
    return fact(out)


TAP_CTL_TIMEOUT = 20


def collect_tap_status():
    """'tap-ctl list' talks to blktap over its control socket - a wedged tapdisk answers
    nothing and hangs the call, which is exactly the failure this exists to surface as its
    own fact rather than as a blank/missing one.

    The rows come back raw and are counted, not judged. Each is
    'pid=N minor=N state=N args=...', and the state field is NOT a health value: blktap
    exposes 'tap-ctl pause' / 'unpause' as ordinary operations (verified on blktap
    3.55.5, 8.3.0), so SMAPI parks tapdisks in non-zero states during snapshot and
    coalesce. Flagging on it would fire through every backup window. What this fact
    establishes is that blktap answered and how many tapdisks it named - so the check
    says exactly that, and nothing about whether each one is happy.
    """
    r = run(["tap-ctl", "list"], timeout=TAP_CTL_TIMEOUT)
    if r.timed_out:
        return err("tap-ctl list timed out after %ds" % TAP_CTL_TIMEOUT)
    if not r.ok:
        return err("tap-ctl list failed (%s)" % r.why())
    return fact(r.out)


def collect_crash_dumps(ignore_name, root="/var/crash"):
    """Files under /var/crash, two levels deep - crash dumps live in subdirectories.

    The newest mtime comes back with the count, so the report can say whether the dumps
    are from last night or from a crash someone already dealt with a year ago."""
    count = 0
    latest = None
    if not os.path.isdir(root):
        return fact({"count": 0, "latest": None})

    def counted(path):
        try:
            st = os.stat(path)
        except OSError:
            return 0, None
        if not os.path.isfile(path):
            return 0, None
        return 1, st.st_mtime

    try:
        for name in os.listdir(root):
            path = os.path.join(root, name)
            if os.path.isfile(path):
                if name != ignore_name:
                    n, mtime = counted(path)
                    count += n
                    if mtime is not None and (latest is None or mtime > latest):
                        latest = mtime
                continue
            if os.path.isdir(path):
                try:
                    for sub in os.listdir(path):
                        if sub == ignore_name:
                            continue
                        n, mtime = counted(os.path.join(path, sub))
                        count += n
                        if mtime is not None and (latest is None or mtime > latest):
                            latest = mtime
                except OSError:
                    return err("could not list %s" % path)
    except OSError as exc:
        return err("could not list %s (%s)" % (root, exc))
    if latest is not None:
        latest = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(latest))
    return fact({"count": count, "latest": latest})


def collect_coredumps(coredump_dir):
    """systemd names these core.<comm>.<...>.xz, so the filename says which process
    died - which is why the list is worth reporting and not just a count."""
    if not os.path.isdir(coredump_dir):
        return fact([])
    rows = []
    try:
        names = os.listdir(coredump_dir)
    except OSError as exc:
        return err("could not list %s (%s)" % (coredump_dir, exc))
    for name in names:
        path = os.path.join(coredump_dir, name)
        try:
            st = os.stat(path)
        except OSError:
            continue
        if not os.path.isfile(path):
            continue
        rows.append("%s %12d  %s" % (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)), st.st_size, name))
    rows.sort(reverse=True)
    return fact(rows)


TASK_TIMEOUT_CONF = "/etc/xapi.conf"
TASK_TIMEOUT_CONF_DIR = "/etc/xapi.conf.d"
_TASK_TIMEOUT_RE = re.compile(r"^\s*pending_task_timeout[ \t]*=[ \t]*(.*)$")


_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def pem_certificate_bodies(text):
    """The base64 body of every CERTIFICATE block, whitespace removed. Only those: the
    host's xapi-ssl.pem holds its private key too, and that never leaves the host."""
    return ["".join(body.split()) for body in _PEM_CERT_RE.findall(text or "")]


def _cert_file(path, role):
    entry = {"path": path, "role": role}
    if not os.path.exists(path):
        entry["missing"] = True
        return entry
    text = read_file(path)
    if text is None:
        entry["error"] = "could not read it"
    else:
        entry["certs"] = pem_certificate_bodies(text)
    return entry


def collect_tls_certificates(opts):
    """Every certificate this host serves or trusts, as PEM bodies for the report to read:
    its TLS certificate (what XO and every API client connect to), its pool-internal one
    (8.2 and later; what the other members check), and the CA certificates installed to
    verify others with. Read off disk, so it answers with xapi down too."""
    opts = opts or {}
    files = [_cert_file(path, role) for path, role in (opts.get("files") or [])]
    ca_dir = opts.get("ca_dir") or ""
    if ca_dir and os.path.isdir(ca_dir):
        try:
            names = sorted(os.listdir(ca_dir))
        except OSError as exc:
            files.append({"path": ca_dir, "role": "ca", "error": "could not list it (%s)" % exc})
            names = []
        for name in names:
            path = os.path.join(ca_dir, name)
            # xapi names what it installs <name>.pem; nothing else there is a certificate
            if name.endswith(".pem") and os.path.isfile(path):
                files.append(_cert_file(path, "ca"))
    return fact({"now": time.time(), "files": files})


def task_timeout_values(text):
    """The pending_task_timeout settings in one xapi config file, read the way xapi
    reads it (xen-api v26.1.19 xcp_service.ml Config_file): everything from the first '#'
    is a comment - inline ones too - trailing whitespace goes, and one pair of surrounding
    quotes is stripped. A commented-out setting cannot match: the key has to start the
    line once the comment is gone.
    """
    values = []
    for line in text.replace("\r", "").split("\n"):
        m = _TASK_TIMEOUT_RE.match(line.split("#", 1)[0].rstrip())
        if not m:
            continue
        value = m.group(1).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if value:
            values.append(value)
    return values


def collect_task_timeout_override():
    """Every pending_task_timeout xapi will read on this host, in the order it reads them -
    /etc/xapi.conf, then every entry of /etc/xapi.conf.d sorted, dot-files included
    (xen-api read_config_file parses everything Sys.readdir returns); the last one wins.

    A value from /etc/xapi.conf itself is labelled with that file: XCP-ng ships the line
    there commented out, so an uncommented one is an edit of the shipped file rather than
    a drop-in. No directory and no matching line are both real answers ('no override'),
    which is why they return an empty list rather than an error - but a file or directory
    we cannot read is NOT, and says so, because 'no override found' would be a claim we
    did not establish.
    """
    values = []
    if os.path.exists(TASK_TIMEOUT_CONF):
        text = read_file(TASK_TIMEOUT_CONF)
        if text is None:
            return err("could not read %s" % TASK_TIMEOUT_CONF)
        values.extend("%s (in %s)" % (v, TASK_TIMEOUT_CONF) for v in task_timeout_values(text))
    if not os.path.isdir(TASK_TIMEOUT_CONF_DIR):
        return fact(values)
    try:
        names = sorted(os.listdir(TASK_TIMEOUT_CONF_DIR))
    except OSError as exc:
        return err("could not list %s (%s)" % (TASK_TIMEOUT_CONF_DIR, exc))
    for name in names:
        path = os.path.join(TASK_TIMEOUT_CONF_DIR, name)
        if not os.path.isfile(path):
            continue
        text = read_file(path)
        if text is None:
            return err("could not read %s" % path)
        values.extend(task_timeout_values(text))
    return fact(values)


def collect_smapi_hidden_leaves():
    """Live SMlog only - reading the rotated copy too was considered and declined."""
    path = "/var/log/SMlog"
    if not os.path.exists(path):
        return fact([])
    r = run(["grep", "-ai", "hidden leaf", path], timeout=60)
    if r.timed_out:
        return err("grep on SMlog timed out")
    if r.rc not in (0, 1):
        return err("grep on SMlog failed (%s)" % r.why())
    return fact(dedupe_hidden_leaves(r.out))


def dedupe_hidden_leaves(text):
    """One line per hidden leaf, the latest, with how often SM logged it.

    Every SMlog line carries its timestamp and [pid][thread], so de-duplicating whole lines
    never collapsed anything: a leaf that stays hidden is logged by every scan of its SR,
    all day ("Scan found hidden leaf (<vdi>), ignoring" - SM 1680f106 LVMSR/FileSR). Keyed
    on the uuid in the parentheses, else on the text after the [pid][thread] prefix.
    """
    order, last, count = [], {}, {}
    for line in (text or "").splitlines():
        m = re.search(r"hidden leaf \(([^)]+)\)", line, re.I)
        if m:
            key = m.group(1)
        else:
            key = re.sub(r"^.*?SM: (\[[^\]]*\])*\s*", "", line)
        if key not in last:
            order.append(key)
        last[key] = line
        count[key] = count.get(key, 0) + 1
    return [last[k] + ("   (logged %d times)" % count[k] if count[k] > 1 else "")
            for k in order]


def collect_rpm_manifest():
    """sshpass is filtered out on every host: older builds installed it on the host a host
    mode sweep ran from, and the hosts that have it still differ from the ones that do not
    - otherwise the script reports its own footprint as pool drift."""
    r = run(["rpm", "-qa", "--qf", "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n"],
            timeout=90)
    if not r.ok:
        return err("rpm -qa failed (%s)" % r.why())
    lines = [ln for ln in r.out.splitlines() if ln.strip() and not ln.startswith("sshpass ")]
    lines.sort()
    return fact("\n".join(lines))


def collect_drbd_module():
    """The DRBD kernel module's own version, which is what is actually running - the
    kmod-drbd rpm can be updated underneath it and stays inert until the next reboot.
    '' means the module is not loaded, which is an answer, not a failure to look."""
    if not os.path.isdir("/sys/module/drbd"):
        return fact("")
    text = read_file("/sys/module/drbd/version")
    if text is None or not text.strip():
        return err("could not read /sys/module/drbd/version")
    return fact(text.strip())


PVS_TIMEOUT = 30


def collect_pvs():
    """Every LVM physical volume this host's LVM knows of, one '|'-separated row each
    (name, VG, attr, uuid), and pvs's own warnings beside them.

    Collected on every host whether or not XOSTOR is in use - which hosts that applies to
    is a pool fact the collector does not have yet - and judged report-side. A PV that has
    gone away still has a row, read out of the VG metadata on the PVs that remain, named
    '[unknown]' with an 'm' in its attr, and its uuid; stderr says which uuid could not be
    found. pvs may exit non-zero over exactly that, so rows are the test of
    whether it answered, not the exit code.
    """
    if which("pvs") is None:
        return err("pvs not found")
    r = run(["pvs", "--noheadings", "--separator", "|",
             "-o", "pv_name,vg_name,pv_attr,pv_uuid"], timeout=PVS_TIMEOUT)
    if r.timed_out:
        return err("pvs timed out")
    if not r.ok and not r.out.strip():
        return err("pvs failed (%s)" % r.why())
    return fact({"rows": r.out, "warnings": r.err})


LVM_BACKUP_DIR = "/etc/lvm/backup"


def collect_lvm_backup(vg):
    """The physical_volumes section of LVM's own metadata backup for one VG.

    LVM rewrites /etc/lvm/backup/<vg> on every metadata change, so it is the list of PVs
    the VG is meant to have - and it survives the case pvs cannot speak to: when every
    disk of the VG is gone there is no metadata left to read, the VG vanishes from pvs,
    and only this file still says it existed. None means no backup file, which on a
    diskless node is the expected answer. Only the PV section is sent; the LV section of a
    busy XOSTOR VG runs to thousands of lines and is not asked about.
    """
    if not vg or "/" in vg:
        return err("bad volume group name %r" % vg)
    path = os.path.join(LVM_BACKUP_DIR, vg)
    if not os.path.exists(path):
        return fact(None)
    text = read_file(path)
    if text is None:
        return err("could not read %s" % path)
    return fact(lvm_section(text, "physical_volumes"))


def lvm_section(text, name):
    """The '<name> { ... }' block of an LVM metadata file, braces included; '' if absent.
    Depth is counted on braces outside quotes - device paths and tags never hold one, but
    a description string could."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip().startswith(name) and line.rstrip().endswith("{"):
            depth = 0
            for j in range(i, len(lines)):
                bare = re.sub(r'"[^"]*"', "", lines[j].split("#", 1)[0])
                depth += bare.count("{") - bare.count("}")
                if depth <= 0:
                    return "\n".join(lines[i:j + 1])
            return "\n".join(lines[i:])
    return ""


YUM_CONF = "/etc/yum.conf"
YUM_REPOS_DIR = "/etc/yum.repos.d"


def parse_yum_ini(text):
    """[(section, {key: value})] from a yum .conf/.repo file, in file order.

    A list, not a dict: 2.7's dict order is hash order, so a python2 and a python3 run of
    the same host could otherwise pick different repos. yum's own parser takes only
    whole-line comments, so a '#' inside a value (a proxy password) is kept, and an
    indented line continues the previous key's value - a second baseurl on its own line.
    """
    out, cur, last = [], None, None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if raw[:1] in (" ", "\t") and cur is not None and last is not None:
            cur[last] = (cur[last] + " " + line).strip()
            continue
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            cur, last = {}, None
            out.append((m.group(1).strip(), cur))
            continue
        if cur is not None and "=" in line:
            k, v = line.split("=", 1)
            last = k.strip().lower()
            cur[last] = v.strip()
    return out


def yum_section(text, name):
    """One section's {key: value} from parse_yum_ini's list, or {}."""
    for section, kv in parse_yum_ini(text):
        if section == name:
            return kv
    return {}


def _yum_true(value):
    """yum's BoolOption: case-folded, and 1 / yes / true are true."""
    return (value or "").strip().lower() in ("1", "yes", "true")


def _url_host(url):
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^@/]*@)?([^/:?#]+)", url or "")
    return m.group(1).lower() if m else ""


def enabled_repo_urls():
    """[(repo id, url)] for every enabled repo's baseurl and mirrorlist, in file order."""
    try:
        names = sorted(n for n in os.listdir(YUM_REPOS_DIR) if n.endswith(".repo"))
    except OSError:
        return None
    urls = []
    for name in names:
        for section, kv in parse_yum_ini(read_file(os.path.join(YUM_REPOS_DIR, name))):
            if not _yum_true(kv.get("enabled", "1")):
                continue
            for key in ("baseurl", "mirrorlist", "metalink"):
                for u in re.split(r"[\s,]+", kv.get(key, "")):
                    if u:
                        urls.append((section, u))
    return urls


def yum_proxy():
    """yum's [main] proxy as a URL curl reads from its environment, credentials folded in,
    or ''. Credentials never go on an argv: argv is in ps, and in the debug timings."""
    main = yum_section(read_file(YUM_CONF), "main")
    proxy = main.get("proxy", "")
    if not proxy or proxy == "_none_":
        return ""
    user = main.get("proxy_username", "")
    if user and "@" not in proxy and "://" in proxy:
        scheme, rest = proxy.split("://", 1)
        proxy = "%s://%s:%s@%s" % (scheme, _url_quote(user),
                                   _url_quote(main.get("proxy_password", "")), rest)
    return proxy


def _url_quote(text):
    """Percent-encode every byte of a URL credential. 2.7's quote maps characters through a
    table keyed by byte strings, so a non-ASCII unicode argument raises KeyError (measured
    on 8.3's python2): it gets UTF-8 bytes, which is what the URL means anyway."""
    try:
        from urllib import quote  # 2.7  # pyright: ignore[reportAttributeAccessIssue]
    except ImportError:
        from urllib.parse import quote        # 3
    if sys.version_info[0] < 3 and isinstance(text, _TEXT):
        text = text.encode("utf-8")
    return quote(text, "")


def _env_value(text):
    """A value os.environ can hold on both interpreters: 2.7's putenv needs bytes."""
    if sys.version_info[0] < 3 and isinstance(text, _TEXT):
        return text.encode("utf-8")
    return text


_MIRRORLIST_IP_RE = re.compile(r"connecting with IP address <i>([^<]+)</i>"
                               r"(?:, which belongs to autonomous system <i>([^<]+)</i>)?")
_MIRRORLIST_ROW_RE = re.compile(
    r"<td>([^<]+)</td>\s*<td[^>]*>\s*<a href=\"([^\"]+)\"(.*?)</tr>", re.S)
_MIRRORLIST_SHARE_RE = re.compile(r">\s*(\d+)%\s*<")


def parse_mirrorlist(html):
    """(public ip, asn, [(mirror host, url, share %)]) out of a mirrorbits '?mirrorlist'
    page. Only the 'Mirrors' table, not 'Excluded Mirrors'. share is the % of this
    client's redirects that mirror gets; None ('n/a') is a fallback that only serves when
    every one with a share fails, so those are the mirrors yum is actually sent to."""
    html = html or ""
    m = _MIRRORLIST_IP_RE.search(html)
    ip, asn = (m.group(1).strip(), (m.group(2) or "").strip()) if m else ("", "")
    start = html.find("<h3>Mirrors</h3>")
    if start < 0:
        return ip, asn, []
    end = html.find("<h3>Excluded Mirrors</h3>", start)
    table = html[start:end if end > 0 else len(html)]
    mirrors = []
    for row in _MIRRORLIST_ROW_RE.finditer(table):
        s = _MIRRORLIST_SHARE_RE.search(row.group(3))
        mirrors.append((row.group(1).strip(), row.group(2).strip(),
                        int(s.group(1)) if s else None))
    return ip, asn, mirrors


def _curl_fail(r):
    """curl's own one-line reason ('curl: (6) Could not resolve host: x'), or why()."""
    if r.timed_out:
        return "timed out"
    for line in r.err.splitlines():
        if line.strip():
            return line.strip().replace("curl: ", "")[:200]
    return r.why()


def _curl(args, timeout):
    return run(["curl", "-sS", "--connect-timeout", str(max(1, min(5, timeout))),
                "-m", str(timeout)] + args, timeout=timeout + 5)


def collect_update_mirror(opts):
    """Can this host reach the XCP-ng update mirrors yum would be sent to?

    The repos point at a mirrorbits redirector (mirrors.xcp-ng.org), which answers every
    file with a redirect to a mirror picked by the client's public IP - so two hosts
    behind different egress, or one behind a firewall that allows the redirector and not
    the mirror, see different things. Asked from the host itself, so the IP the redirector
    geolocates is the one yum is judged by and no '?fromip=' is needed:

      1. '?mirrorlist' - the public IP and ASN the redirector sees, and the mirrors it
         will hand this host, with their share of the redirects;
      2. the plain URL, unfollowed - the mirror it picks right now;
      3. repomd.xml from each mirror with a share (and the one picked), which is the
         first file yum fetches from a repo.

    Goes through yum's [main] proxy when one is set, as yum would. A host whose enabled
    repos do not use the redirector (a local mirror) is not asked about it at all.
    """
    opts = opts or {}
    redirector = (opts.get("redirector") or "").lower()
    if not redirector:
        return err("no redirector configured")
    if which("curl") is None:
        return err("curl not found")
    urls = enabled_repo_urls()
    if urls is None:
        return err("could not read %s" % YUM_REPOS_DIR)
    ours = [(s, u) for s, u in urls if _url_host(u) == redirector]
    if not ours:
        others = sorted(set(_url_host(u) for _s, u in urls if _url_host(u)))
        return fact({"skipped": True, "repo_hosts": others})

    # base repo's own path when it has no unexpanded yum variables in it, and its own URL
    path, repo_url, base_section = "", "", ""
    for section, u in ours:
        if "$" not in u and (section.endswith("-base") or not path):
            path = re.sub(r"^[a-zA-Z]+://[^/]+", "", u).rstrip("/") + "/repodata/repomd.xml"
            repo_url = u.rstrip("/") + "/repodata/repomd.xml"
            base_section = section
    if not path:
        osr = os_release()
        ver = osr["value"].get("VERSION_ID", "") if osr["ok"] else ""
        mm = re.match(r"^(\d+)\.(\d+)", ver)
        if not mm:
            return err("could not tell the XCP-ng version to build a repo URL from")
        path = "/%s/%s.%s/base/x86_64/repodata/repomd.xml" % (mm.group(1), mm.group(1),
                                                              mm.group(2))
    # The redirector answers a plain http request with a 301 to https (measured on 8.3),
    # so yum - whose stock baseurl is http:// - ends up on the https mirror set, which is
    # the set probed below. What it does first is the http hop, tested separately.
    url = "https://%s%s" % (redirector, path)
    # the base repo's other hosts (the stock files list http://updates.xcp-ng.org after the
    # redirector), which yum falls back to when the redirector cannot be reached
    fallbacks = [u.rstrip("/") + "/repodata/repomd.xml" for s, u in urls
                 if s == base_section and _url_host(u) and _url_host(u) != redirector
                 and "$" not in u]

    timeout = int(opts.get("timeout") or 10)
    budget_end = _mono() + int(opts.get("budget") or 60)
    proxy = yum_proxy()
    saved = dict((k, os.environ.get(k)) for k in ("http_proxy", "https_proxy"))
    out = {"url": url, "repo_url": repo_url, "proxy": bool(proxy), "public_ip": "",
           "asn": "", "selected": "", "redirector_error": "", "first_hop_error": "",
           "page_error": "", "fallbacks": [], "not_probed": 0, "mirrors": []}
    try:
        if proxy:
            os.environ["http_proxy"] = os.environ["https_proxy"] = _env_value(proxy)

        r = _curl(["-L", "--max-redirs", "3", url + "?mirrorlist"], timeout)
        if not r.ok:
            out["redirector_error"] = _curl_fail(r)
            for furl in fallbacks:
                row = {"host": _url_host(furl), "url": furl, "ok": False, "error": ""}
                out["fallbacks"].append(row)
                r = _curl(["-L", "--max-redirs", "3", "-w", "\n%{http_code}", furl], timeout)
                if not r.ok:
                    row["error"] = _curl_fail(r)
                    continue
                body, _, code = r.out.rpartition("\n")
                if code.strip() == "200" and "<repomd" in body:
                    row["ok"] = True
                else:
                    row["error"] = "HTTP %s" % code.strip()
            return fact(out)
        ip, asn, listed = parse_mirrorlist(r.out)
        out["public_ip"], out["asn"] = ip, asn

        # yum's own first request, when its repo URL is not https: unfollowed, since all
        # that is asked is whether that hop answers at all (port 80, a proxy's plain GET)
        if repo_url and not repo_url.lower().startswith("https://"):
            r = _curl(["-o", os.devnull, "-w", "%{http_code}", repo_url], timeout)
            if not r.ok:
                out["first_hop_error"] = _curl_fail(r)
            elif r.out.strip()[:1] not in ("2", "3"):
                # a proxy or a portal answering for it: an error status is not a path
                out["first_hop_error"] = "HTTP %s" % r.out.strip()

        r = _curl(["-o", os.devnull, "-w", "%{http_code} %{redirect_url}", url], timeout)
        picked = ""
        if r.ok:
            parts = r.out.strip().split(None, 1)
            if len(parts) == 2 and parts[0].startswith("3"):
                picked = parts[1].strip()
                out["selected"] = _url_host(picked)

        # no shares at all means the page changed shape, not that none are used
        probe = [(h, u, share) for h, u, share in listed if share] or listed[:3]
        if picked and _url_host(picked) not in [_url_host(u) for _h, u, _s in probe]:
            probe.insert(0, (_url_host(picked), picked, None))
        cap = int(opts.get("max_mirrors") or 6)
        out["not_probed"] = max(0, len(probe) - cap)
        probe = probe[:cap]
        if not probe and not listed:
            # it ANSWERED: a page whose mirror list cannot be read is not unreachability
            out["page_error"] = "%s answered, but no mirror list could be read from it" \
                                % redirector
            return fact(out)

        for host, murl, share in probe:
            left = int(budget_end - _mono())
            row = {"host": host, "url": murl, "share": share, "ok": False, "error": "",
                   "tried": True}
            out["mirrors"].append(row)
            if left < 2:
                row["tried"] = False
                row["error"] = "not tried - out of time"
                continue
            t = min(timeout, left)
            r = _curl(["-L", "--max-redirs", "3", "-w", "\n%{http_code}", murl], t)
            if not r.ok:
                row["error"] = _curl_fail(r)
                continue
            body, _, code = r.out.rpartition("\n")
            if code.strip() != "200":
                row["error"] = "HTTP %s" % code.strip()
            elif "<repomd" not in body:
                row["error"] = "HTTP 200 but not repo metadata (captive portal or proxy page?)"
            else:
                row["ok"] = True
        return fact(out)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


XAPI_SOCKET = "/var/lib/xcp/xapi"
XS_UPDATES_TIMEOUT = 120


def collect_missing_patches():
    """XCP-ng is asked through yum. XenServer keeps no yum repo enabled in dom0 - yum
    answers 'There are no enabled repos' however far behind the host is - and has xapi
    track its updates instead."""
    osr = os_release()
    name = osr["value"].get("NAME", "").lower() if osr["ok"] else ""
    if "xenserver" in name or "citrix" in name:
        return collect_xs_updates()
    return collect_yum_check_update()


def xapi_local_get(path, timeout):
    """(body, error) of a GET on xapi's own unix socket.

    xapi takes a connection there as root's, so no password or session is involved. Spoken
    by hand because curl only learned --unix-socket in 7.40, newer than CentOS 7's."""
    if XAPI_WEDGED[0]:
        return None, "not asked - xapi did not answer %s" % XAPI_WEDGED[0]
    timeout = _clamp(timeout)
    if timeout is None:
        return None, "not asked - the run budget was used up"
    started = _mono()
    label = ["GET", path]
    CURRENT[0] = _argv_text(label)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    chunks = []
    try:
        sock.settimeout(timeout)
        sock.connect(XAPI_SOCKET)
        sock.sendall(("GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n" % path).encode("ascii"))
        while True:
            # settimeout is per call: the deadline is for the whole answer
            left = timeout - (_mono() - started)
            if left <= 0:
                return None, "timed out"
            sock.settimeout(left)
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    except socket.timeout:
        return None, "timed out"
    except (IOError, OSError) as exc:
        return None, "%s: %s" % (XAPI_SOCKET, exc)
    finally:
        sock.close()
        timed(label, started)
        CURRENT[0] = ""
    head, _, body = b"".join(chunks).partition(b"\r\n\r\n")
    status = _decode(head).split("\r\n")[0]
    m = re.match(r"^HTTP/\d\.\d (\d+)", status)
    if not m:
        return None, "no HTTP answer from xapi"
    if m.group(1) != "200":
        return None, "HTTP %s" % status.split(None, 1)[1].strip()
    return _decode(body), ""


def parse_xs_updates(text):
    """xapi's /updates document, reduced to what the report needs, or None if it is not one.

    'packages' is kept beside the updates because a pending RPM can belong to no update."""
    try:
        doc = json.loads(text)
        hosts = doc["hosts"]
        ids, packages, behind = set(), set(), 0
        for h in hosts:
            rpms = h.get("RPMS") or []
            ids.update(h["updates"])
            packages.update(rpms)
            if h["updates"] or rpms or h.get("livepatches"):
                behind += 1
        info = dict((u["id"], u) for u in doc["updates"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return {"behind": behind, "packages": len(packages),
            "updates": [{"id": i, "title": info.get(i, {}).get("title")
                         or info.get(i, {}).get("summary") or "",
                         "severity": info.get(i, {}).get("severity") or ""}
                        for i in sorted(ids)]}


def _xe_param(text, name):
    """A param's value in xe's labelled output; None when the param is not there at all."""
    m = re.search(r"^[ \t]*%s[ \t]*\([^)]*\)[ \t]*:[ \t]*(.*)$" % re.escape(name), text, re.M)
    return m.group(1).strip() if m else None


def collect_xs_updates():
    """What xapi knows of a XenServer (8.4 and later) pool's missing updates.

    All of it is relative to the pool's last sync with its update channel, so that date
    goes along. Nothing here starts a sync. The updates themselves are only known to the
    pool master; every member can say which hosts are up to date."""
    # the list form: param-get on a param an older xapi lacks logs an exception there
    r = xe(["pool-list", "params=uuid,repositories,last-update-sync"])
    if not r.ok:
        return err("xe pool-list last-update-sync failed (%s)" % r.why())
    synced = _xe_param(r.out, "last-update-sync")
    out = {"source": "xapi", "supported": synced is not None, "last_sync": synced or "",
           "repositories": _xe_param(r.out, "repositories") or "", "now": time.time(),
           "hosts": "", "available": None, "available_error": ""}
    # the epoch is xapi's 'never synced'; asking then would only log an error on the host
    if not out["supported"] or not out["repositories"] or out["last_sync"].startswith("1970"):
        return fact(out)

    if (read_file("/etc/xensource/pool.conf") or "").strip() != "master":
        out["available_error"] = "only the pool master can count them"
    else:
        body, why = xapi_local_get("/updates", XS_UPDATES_TIMEOUT)
        if body is not None:
            out["available"] = parse_xs_updates(body)
            why = "" if out["available"] else "xapi's /updates answer could not be read"
        out["available_error"] = why

    # after /updates, which refreshes this field when xapi has nothing cached
    r = xe(["host-list", "params=uuid,name-label,latest-synced-updates-applied"])
    if r.ok:
        out["hosts"] = r.out
    elif out["available"] is None:
        return err("xe host-list latest-synced-updates-applied failed (%s)" % r.why())
    return fact(out)


def collect_yum_check_update():
    """yum check-update: rc 0 = nothing to do, rc 100 = updates listed, anything else
    means yum itself failed (broken repo, no network) - which must never read as zero.

    exit_on_lock: with another yum holding /var/run/yum.pid (an admin's yum update, a
    patch install from XO) yum otherwise waits for it, and this spent its whole timeout
    learning nothing. It now exits at once with its own reason, which why() carries."""
    r = run(["yum", "--setopt=exit_on_lock=1", "check-update", "-q"], timeout=180)
    if r.timed_out:
        return err("yum check-update timed out")
    if r.rc == 0:
        return fact(0)
    if r.rc != 100:
        return err("yum check-update failed (%s)" % r.why())
    return fact(count_yum_updates(r.out))


def count_yum_updates(text):
    """Count the update rows in 'yum check-update -q' output.

    yum wraps a long package name onto its own line with the version indented on the
    next one; those two lines are one update. Obsoleting Packages ends the list.
    """
    count = 0
    pending = False
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.startswith("Loaded plugins:"):
            continue
        if line.startswith("Obsoleting Packages"):
            break
        fields = line.split()
        if len(fields) == 1 and not line[0].isspace():
            pending = True
            continue
        if pending and line[0].isspace():
            pending = False
            count += 1
            continue
        count += 1
    return count


# --------------------------------------------------------------------------------------
# patch / boot facts - one event, three report lines
# --------------------------------------------------------------------------------------

_YUM_UPDATE_RE = re.compile(r"^(\S+)\s+(\d+)\s+(\d\d:\d\d:\d\d)\s+(Updated|Installed):\s+(\S+)")


# Packages yum installs BESIDE the running version rather than over it, which only a
# reboot activates. XCP-ng ships installonlypkgs= empty (measured on 8.3), so these log
# as Updated anyway; the list matters for a host configured otherwise.
BOOT_PACKAGES = ("kernel", "kernel-alt", "xen-hypervisor")


def _is_patch_line(action, pkg):
    """One predicate shared by Last Patched and Rebooted After Updates.

    An 'Updated:' of anything is a patch. An 'Installed:' only counts for kernel/xen,
    because yum installs a new kernel beside the old one instead of upgrading it. A
    plain 'Installed:' of anything else is a NEW package - installing sshpass must not
    redate the host.
    """
    if action == "Updated":
        return True
    if action != "Installed":
        return False
    # yum.log writes a non-zero epoch in front of the name: 'Installed: 2:xen-...'; the
    # package name is everything before the first '-<digit>' (where the version starts)
    m = re.match(r"^(?:\d+:)?(.+?)-\d", pkg)
    # exact names, not prefixes: kernel-devel or xen-dom0-tools installed for the first
    # time is a new package, not a patch, and must not redate the host
    return bool(m) and m.group(1) in BOOT_PACKAGES


def find_last_update_line(text):
    """Last line in a yum.log that the patch predicate accepts. (mon, day, tod, pkg)."""
    found = None
    for line in text.splitlines():
        m = _YUM_UPDATE_RE.match(line)
        if not m:
            continue
        if _is_patch_line(m.group(4), m.group(5)):
            found = (m.group(1), int(m.group(2)), m.group(3), m.group(5))
    return found


def _rpm_install_time(pkg_nvra):
    """rpm knows exactly when a package landed, with a year - yum.log does not."""
    name = re.sub(r"^\d+:", "", pkg_nvra)
    r = run(["rpm", "-q", "--qf", "%{INSTALLTIME}\n", name], timeout=30)
    if not r.ok:
        return None
    first = r.out.strip().splitlines()
    if not first or not first[0].strip().isdigit():
        return None
    return int(first[0].strip())


def _year_from_logline(mon, day, tod, log_mtime):
    """Fallback when rpm cannot resolve the package (erased since, odd epoch form).

    The year comes from the LOG FILE's mtime, never from today: a rotated .1 can be
    well over a year old. The last matching line always sits near the file's mtime, so
    this is exact - and if it lands after the mtime, it belongs to the year before.
    """
    year = time.localtime(log_mtime).tm_year
    for candidate in (year, year - 1):
        try:
            parsed = time.strptime("%s %d %d %s" % (mon, day, candidate, tod),
                                   "%b %d %Y %H:%M:%S")
        except ValueError:
            return None
        epoch = int(time.mktime(parsed))
        if epoch <= log_mtime + 1:
            return epoch
    return None


def collect_patch_facts():
    out = {}

    stat_text = read_file("/proc/stat")
    boot = None
    if stat_text is not None:
        m = re.search(r"^btime\s+(\d+)", stat_text, re.M)
        if m:
            boot = int(m.group(1))
    if boot is None:
        out["boot_epoch"] = err("no btime in /proc/stat")
    else:
        out["boot_epoch"] = fact(boot)

    # newest rpm install of any kind - a backstop only, and blind to our own footprint
    r = run(["rpm", "-qa", "--qf", "%{INSTALLTIME} %{NAME}\n"], timeout=90)
    if r.ok:
        newest = 0
        for line in r.out.splitlines():
            parts = line.split()
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            if parts[1] in ("sshpass", "gpg-pubkey"):
                continue
            if int(parts[0]) > newest:
                newest = int(parts[0])
        out["newest_rpm"] = fact(newest or None)
    else:
        out["newest_rpm"] = err("rpm -qa failed (%s)" % r.why())

    # yum.log is read together with its rotated copy: logrotate takes it at size 30k
    # with notifempty, so the live file can sit near-empty for months while the whole
    # update history waits in .1
    upd = None
    source = None
    for path in ("/var/log/yum.log", "/var/log/yum.log.1"):
        text = read_file(path)
        if text is None:
            continue
        hit = find_last_update_line(text)
        if hit is None:
            continue
        mon, day, tod, pkg = hit
        upd = _rpm_install_time(pkg)
        if upd is None:
            try:
                mtime = os.stat(path).st_mtime
            except OSError:
                mtime = time.time()
            upd = _year_from_logline(mon, day, tod, mtime)
            source = "%s (log timestamp)" % path
        else:
            source = "%s (rpm)" % path
        break

    if upd is None:
        out["update_epoch"] = err("no update found in yum.log or yum.log.1")
    else:
        out["update_epoch"] = fact(upd)
    out["update_source"] = fact(source)

    # rendered here, on the host, so both dates are in the host's own local time -
    # which is the whole reason the old rendered-timestamp parsing existed
    for src, dst in (("update_epoch", "update_disp"), ("boot_epoch", "boot_disp")):
        f = out[src]
        if f["ok"] and f["value"]:
            out[dst] = fact(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(f["value"])))
        else:
            out[dst] = err("no timestamp")
    return out


# --------------------------------------------------------------------------------------
# log scanning
# --------------------------------------------------------------------------------------

MISSING = "not found"


def grep_scan(path, phrases, timeout=180, ignore=None):
    """The LAST hit of each phrase in one file: (hits, why).

    hits is {phrase_index: (lineno, line)} - the matched line's text rides along, so a hit
    survives even when its context cannot be read afterwards. why is None when the file
    was read through, MISSING when it does not exist, or the reason it could not be read:
    every caller must keep "could not look" apart from "looked, nothing there".

    One grep pass for all phrases together (these files run to 30 MB+), then attribution
    over just the matched lines. Streamed, so a phrase that matches constantly cannot
    blow memory.

    ignore is a list of rules, each a list of substrings: a matched line containing ALL of
    one rule's is no hit at all. It has to be decided here, while the last hit is picked -
    dropped afterwards, it would hide an earlier, real hit of the same phrase.
    """
    rules = []
    for rule in ignore or []:
        subs = [s.lower() for s in rule if s]
        if subs:
            rules.append(subs)
    if not phrases:
        return {}, None
    try:
        if not os.path.exists(path):
            return {}, MISSING
        if not os.access(path, os.R_OK):
            return {}, "not readable"
    except OSError as exc:
        return {}, "could not look (%s)" % exc

    timeout = _clamp(timeout)
    if timeout is None:
        return {}, "not read - the run budget was used up"

    # -a is load-bearing, not defensive. A single NUL or non-UTF-8 byte anywhere in the
    # file makes grep call it binary: 2.20 (dom0) then prints "Binary file X matches"
    # instead of the line numbers, and 3.8 (XOA) prints nothing at all with rc 0 - a match
    # found and silently not reported, which reads as a clean log. Measured on both.
    argv = ["grep", "-ainF"]
    for p in phrases:
        argv += ["-e", p]
    argv += ["--", path]

    started = _mono()
    try:
        proc, devnull = _popen(argv)
    except (OSError, ValueError) as exc:
        return {}, "grep could not be run (%s)" % exc

    state = {"killed": False}

    def on_timeout():
        state["killed"] = True
        _kill(proc)

    timer = threading.Timer(timeout, on_timeout)
    timer.start()
    CURRENT[0] = _argv_text(argv)
    lowered = [p.lower() for p in phrases]
    last = {}
    try:
        assert proc.stdout is not None        # _popen pipes it by default
        for raw in proc.stdout:
            line = _decode(raw)
            sep = line.find(":")
            if sep < 0:
                continue
            num = line[:sep]
            if not num.isdigit():
                continue
            text = line[sep + 1:].rstrip("\r\n")
            body = text.lower()
            if rules and any(all(s in body for s in r) for r in rules):
                continue
            for i, needle in enumerate(lowered):
                if needle and needle in body:
                    last[i] = (int(num), text)
        proc.stdout.close()
        rc = proc.wait()
    finally:
        timer.cancel()
        devnull.close()
        _forget(proc)
        # the attribution loop above runs once per MATCHED line, so this is grep's time
        # plus ours - which is the number that matters on a log full of hits
        timed(argv, started)
        CURRENT[0] = ""
    if state["killed"]:
        return last, "grep did not finish within %ds" % int(timeout)
    # rc 1 is grep's "no match", which is a real answer; 2+ means grep itself failed
    if rc > 1:
        return last, "grep failed (exit %d)" % rc
    return last, None


def context_lines(path, lineno, ctx):
    """+/- ctx lines around lineno.

    sed with a trailing 'q' so it stops at the end of the range: without it sed reads
    on to EOF, and these files run to tens of MB with the interesting hits near the end.
    """
    start = max(1, lineno - ctx)
    end = lineno + ctx
    r = run(["sed", "-n", "%d,%dp;%dq" % (start, end, end), path], timeout=60)
    if not r.ok:
        return None
    return r.out.splitlines()


def collect_log_scan(files, phrases, ctx, ignore=None):
    """For every (file, phrase) pair, the most recent hit with context: {"blocks", "failed"}.

    Each base log is tried first and its rotated .1 only for phrases the live file
    lacks: these rotate daily around 04:00, so right after a rotation the live file is
    nearly empty - but reporting a stale .1 hit beside a current one would be worse.
    One block per phrase, so a phrase that matches constantly ('except') can never
    crowd out a rare, serious one. ignore: see grep_scan.

    "failed" names every scan that did not happen - a live log missing or unreadable, a
    grep killed or refused for lack of budget, a .1 that exists and could not be read -
    so a scan that never ran cannot read as a clean log. A missing .1 is not a failure:
    the log has simply not rotated yet. A hit whose context could not be read is kept,
    with the matched line alone and a note saying so - a found hit is never dropped.
    """
    if not files or not phrases:
        return fact({"blocks": [], "failed": []})
    blocks, failed = [], []
    for base in files:
        live, why = grep_scan(base, phrases, ignore=ignore)
        if why:
            failed.append("%s: %s" % (base, why))
        rotated, rotated_scanned = {}, False
        for i, phrase in enumerate(phrases):
            path = base
            hit = live.get(i)
            if hit is None:
                if not rotated_scanned:
                    rotated_scanned = True
                    rotated, why = grep_scan(base + ".1", phrases, ignore=ignore)
                    if why and why != MISSING:
                        failed.append("%s.1: %s" % (base, why))
                path = base + ".1"
                hit = rotated.get(i)
            if hit is None:
                continue
            lineno, text = hit
            block = {"phrase": phrase, "file": path, "line": lineno}
            lines = context_lines(path, lineno, ctx)
            if lines is None:
                block["context"] = [text]
                block["note"] = "the lines around it could not be read"
            else:
                block["context"] = lines
            blocks.append(block)
    return fact({"blocks": blocks, "failed": failed})


# --------------------------------------------------------------------------------------
# pool-level facts (asked of one host; xapi answers pool-wide from any member)
# --------------------------------------------------------------------------------------

def _pif_ips(network_uuid):
    """(ips fact, number of PIFs with no IP) for one network.

    --minimal with a SINGLE param across many objects is the form that works: it prints
    one comma-separated line with an empty field per PIF that has no IP. Those empty
    fields are counted, not dropped: XO takes a host's backup-network PIF IP verbatim, so
    a host whose PIF has none has its exports sent to an empty address, and dropping it
    left the hosts that DO have one to answer the ping and read green.
    """
    r = xe(["pif-list", "network-uuid=" + network_uuid, "params=IP", "--minimal"])
    if not r.ok:
        return err("xe pif-list params=IP failed (%s)" % r.why()), 0
    ips, missing = [], 0
    out = r.out.strip()
    for piece in (out.split(",") if out else []):
        piece = piece.strip()
        if not piece or piece == "0.0.0.0":
            missing += 1
            continue
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", piece):
            ips.append(piece)
    return fact(ips), missing


def _backup_scope():
    """Every VM and SR uuid in the pool. The single-param --minimal form, which is the one
    that answers correctly across many objects (see the trap ledger on --minimal)."""
    scope = {}
    for key, command in (("vms", "vm-list"), ("srs", "sr-list")):
        r = xe([command, "params=uuid", "--minimal"])
        if r.ok:
            scope[key] = fact(sorted(set(u.strip() for u in r.out.split(",") if u.strip())))
        else:
            scope[key] = err("xe %s failed (%s)" % (command, r.why()))
    return scope


def _xostor_nbd(sr_uuids):
    """What an XOA needs to tell which of its NBD backup jobs read XOSTOR disks: the disks
    on the linstor SRs, the VBDs that plug them into VMs, those VMs' tags and power state
    (what XO's smart mode matches on), and the networks with NBD turned on, which decide
    whether XO's preferNbd actually goes over NBD or falls back to a plain export.

    Raw xe output, parsed report-side. One failed call fails the whole fact: half of the
    chain cannot say which VMs are on XOSTOR."""
    vdis = []
    for sr in sr_uuids:
        r = xe(["vdi-list", "sr-uuid=" + sr, "params=uuid", "--minimal"])
        if not r.ok:
            return err("xe vdi-list sr-uuid=%s failed (%s)" % (sr, r.why()))
        vdis.extend(u.strip() for u in r.out.split(",") if u.strip())
    value = {"vdis": sorted(set(vdis))}
    for key, args in (
            ("vbds", ["vbd-list", "type=Disk", "params=vm-uuid,vdi-uuid"]),
            ("vms", ["vm-list", "is-control-domain=false", "is-a-snapshot=false",
                     "is-a-template=false", "params=uuid,name-label,tags,power-state"]),
            ("networks", ["network-list", "params=uuid,name-label,purpose"])):
        r = xe(args, canary=False)
        if not r.ok:
            return err("xe %s failed (%s)" % (args[0], r.why()))
        value[key] = r.out
    return fact(value)


def _network_info(network_uuid, want_ips):
    """bond-slave-of for every PIF on a network, plus (for backup) their IPs.

    A network uuid that no longer exists is answered rc 0 with NO output at all, which
    is neither 'is a bond member' nor 'is not' - it gets its own state so a stale
    other-config entry cannot read as a healthy 'Configured'.
    """
    info = {"uuid": network_uuid}
    r = xe(["pif-list", "network-uuid=" + network_uuid, "params=bond-slave-of"])
    if not r.ok:
        info["bond"] = err("xe pif-list bond-slave-of failed (%s)" % r.why())
    else:
        info["bond"] = fact(r.out)
    if want_ips:
        info["ips"], info["pifs_without_ip"] = _pif_ips(network_uuid)
    return info


LINSTOR_TIMEOUT = 120
LINSTOR_PROP_TIMEOUT = 30       # one node's properties, not a whole-cluster listing

# ECMA-48 CSI: parameter bytes 0x30-0x3F, intermediates 0x20-0x2F, one final byte 0x40-0x7E
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def strip_ansi(text):
    """Defensive, exactly as colors.strip_ansi is on the XOA side: some tools colourise
    even when their output is a pipe. The collector cannot import colors - it ships alone -
    so it carries its own."""
    return ANSI_RE.sub("", text)


# the first linstor call that ran out its whole timeout, once one has: a controller that
# accepts the connection and never answers would otherwise cost every later call its full
# timeout too, and starve the questions after them
LINSTOR_WEDGED = [""]


def _linstor(controllers, args, timeout=LINSTOR_TIMEOUT):
    if which("linstor") is None:
        return err("linstor CLI not found")
    if LINSTOR_WEDGED[0]:
        return err("not asked - linstor did not answer %s" % LINSTOR_WEDGED[0])
    # ASCII tables whatever the locale: linstor-client >= 1.29 draws UTF-8 box borders
    # under a UTF-8 locale even into a pipe, and the table readers key on '|'. Both options
    # exist back to linstor-client 1.13 (checked); LC_ALL=C alone would also do it.
    argv = (["linstor", "--no-utf8", "--no-color", "--controllers=" + ",".join(controllers)]
            + list(args))
    full = _clamp(timeout) == timeout
    r = run(argv, timeout=timeout)
    if not r.ok:
        if r.timed_out and full:
            LINSTOR_WEDGED[0] = "'linstor %s' within %ds" % (" ".join(args), timeout)
        return err("linstor %s failed (%s)" % (" ".join(args), r.why()))
    return fact(r.out)


def linstor_table_column(text, header):
    """Values under `header` in one of linstor's ASCII tables, in row order.

    The header row is located by its own cell rather than assumed to be row one, since a
    faulty-nodes or resource table uses the same box-drawing style with different columns.
    ANSI is stripped from every cell: checks._linstor_node_offline, which reads the State
    column of this same 'n l' table on the XOA side, has always done so - a coloured Node
    cell here would be a name no subsequent 'n lp <node>' call could match, and every node
    would then read as unqueryable.

    That XOA-side twin cannot be shared with this one: it runs where the report is built
    and this runs on the hypervisor, so the two are deliberate duplicates. Keep the header
    location and the cell-splitting rule identical in both.
    """
    col = None
    values = []
    for raw in text.splitlines():
        line = strip_ansi(raw)
        if not line.startswith("|"):
            continue
        # Any rule row, however it is drawn. Testing for the '|===|' spelling alone let a
        # '|---|' separator through as a data row, and its dashes were then returned as a
        # node name - a name no 'n lp' call can match, which reads downstream as a node
        # that would not answer. Cheap to be exhaustive about instead.
        if not set(line) - set("|-=+ "):
            continue
        cells = [c.strip() for c in line.split("|")[1:-1]]
        if col is None:
            if header in cells:
                col = cells.index(header)
            continue
        if col < len(cells) and cells[col]:
            values.append(cells[col])
    return values


def _linstor_node_names(text):
    return linstor_table_column(text, "Node")


def _linstor_pref_nics(controllers, node_names):
    """PrefNic for every node, one 'linstor -m n lp <node>' call each - list-properties has
    no all-nodes form, unlike 'n l'.

    Returns {node_name: nic_or_None} holding ONLY the nodes that answered. Which nodes
    were asked is carried separately by the caller, because the difference between the two
    is the whole finding: a node whose properties could not be read is not a node with no
    PrefNic, and reporting agreement across the survivors of a partial read would be a
    green line claiming more than was established. The check compares the two sets.

    -m (machine-readable JSON) is used here rather than the plain-text property table:
    that table's border style depends on whether linstor thinks it has a terminal - piped
    through subprocess as this always is, it prints the same ASCII '+'/'|' borders as the
    'n l' node table, not the Unicode box the interactive CLI shows. Parsing JSON sidesteps
    having to track which glyph set a given linstor version/mode falls back to.

    Serial, one call per node: a cluster is a handful of nodes, and the per-call timeout is
    LINSTOR_PROP_TIMEOUT rather than the full LINSTOR_TIMEOUT so that a degraded controller
    cannot spend the whole-run budget here. If it does run out anyway, run() answers
    'run budget exhausted' and those nodes land in the unread set - visible, not silent.
    """
    out = {}
    for name in node_names:
        r = _linstor(controllers, ["-m", "n", "lp", name], timeout=LINSTOR_PROP_TIMEOUT)
        if not r["ok"]:
            continue
        nic = parse_linstor_pref_nic(r["value"])
        if nic is not False:
            out[name] = nic
    return out


def parse_linstor_pref_nic(text):
    """PrefNic out of 'linstor -m node list-properties' JSON.

    The real shape (verified against 8.3.0, 2026-08-30) is a list wrapping ONE list of
    {"key", "value"} property objects - [[{...}, {...}]] - not a bare property list.
    None means the node has no PrefNic property set (linstor omits it rather than
    printing an empty value); False means the JSON itself could not be parsed, which the
    caller treats as 'skip this node' rather than 'not set' - different facts that must
    not collapse into the same flag.
    """
    try:
        outer = json.loads(text)
    except ValueError:
        return False
    if not isinstance(outer, list) or not outer or not isinstance(outer[0], list):
        return False
    for entry in outer[0]:
        if isinstance(entry, dict) and entry.get("key") == "PrefNic":
            return entry.get("value")
    return None


def _qcow2_vdis(sr_uuids, cap):
    """qcow2-format VDIs on XOSTOR SRs.

    Every SR is asked separately: 'sr-list --minimal' answers with a comma-separated
    list when a pool has several linstor SRs, and sr-uuid= will not take that - it
    matches nothing and still answers rc 0, so the pools most likely to have qcow2 VDIs
    were exactly the ones that read as a clean 'None'.
    Records are split at their uuid line, not at blank lines.
    """
    rows = []
    for sr in sr_uuids:
        r = xe(["vdi-list", "sr-uuid=" + sr, "params=uuid,name-label,sm-config"], canary=False)
        if not r.ok:
            # two values, like the success path: the caller unpacks a pair, and a lone
            # err() unpacked into its two KEYS lost the reason entirely
            return err("xe vdi-list failed (%s)" % r.why()), None
        uuid = name = smc = ""
        for line in r.out.splitlines():
            stripped = line.strip()
            if stripped.startswith("uuid ("):
                if uuid and "qcow2" in smc:
                    rows.append("%s  %s" % (uuid, name))
                uuid = line.split(":", 1)[1].strip() if ":" in line else ""
                name = ""
                smc = ""
            elif stripped.startswith("name-label ("):
                name = line.split(":", 1)[1].strip() if ":" in line else ""
            elif stripped.startswith("sm-config ("):
                smc = line
        if uuid and "qcow2" in smc:
            rows.append("%s  %s" % (uuid, name))
    return fact(rows[:cap] if cap and len(rows) > cap else rows), len(rows)


_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def collect_ha_statefile_srs(pool_uuid):
    """[{vdi, sr, name}] for each HA statefile VDI and the SR it lives on - the SR HA was
    enabled with, which every host has to keep reaching or it fences itself. Only uuids
    xapi handed back are ever asked about, so none of these can log a missing-uuid
    exception; a lookup that fails leaves '' in its field rather than losing the rest."""
    r = xe(["pool-param-get", "uuid=" + pool_uuid, "param-name=ha-statefiles"])
    if not r.ok:
        return err("xe pool-param-get ha-statefiles failed (%s)" % r.why())
    rows = []
    for vdi in _UUID_RE.findall(r.out):
        row = {"vdi": vdi, "sr": "", "name": ""}
        rows.append(row)
        v = xe(["vdi-list", "uuid=" + vdi, "params=sr-uuid", "--minimal"])
        m = _UUID_RE.search(v.out) if v.ok else None
        if not m:
            continue
        row["sr"] = m.group(0)
        s = xe(["sr-list", "uuid=" + row["sr"], "params=name-label", "--minimal"])
        if s.ok:
            row["name"] = s.out.strip()
    return fact(rows)


def collect_pool(spec, self_uuid):
    out = {}

    r = xe(["pool-list", "params=uuid", "--minimal"])
    pool_uuid = ""
    if r.ok:
        m = re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", r.out)
        pool_uuid = m.group(0) if m else ""
    if not pool_uuid:
        out["pool_uuid"] = err("could not read the pool uuid from xapi")
    else:
        out["pool_uuid"] = fact(pool_uuid)

    # Everything below needs the uuid. Asking xapi with an empty 'uuid=' makes it log a
    # Db_exn.Read_missing_uuid plus backtrace into xensource.log - which this tool then
    # greps and reports as a problem it caused itself. So they are simply not issued.
    if not pool_uuid:
        for key in ("ha_enabled", "migration_compression", "other_config"):
            out[key] = err("pool uuid not available")
    else:
        r = xe(["pool-param-get", "uuid=" + pool_uuid, "param-name=ha-enabled"])
        out["ha_enabled"] = fact(r.out.strip()) if r.ok else \
            err("xe pool-param-get ha-enabled failed (%s)" % r.why())
        if r.ok and r.out.strip() == "true":
            out["ha_statefile_srs"] = collect_ha_statefile_srs(pool_uuid)

        # the list form, never 'pool-param-get param-name=migration-compression': the
        # param does not exist before 8.3 and param-get on a missing param logs a
        # CLI_failed_to_find_param exception every run. The list form answers empty,
        # quietly, which cleanly means "the feature is not there".
        r = xe(["pool-list", "uuid=" + pool_uuid, "params=migration-compression", "--minimal"])
        out["migration_compression"] = fact(r.out.strip()) if r.ok else \
            err("xe pool-list migration-compression failed (%s)" % r.why())

        # the whole other-config map, never 'param-key=': a missing key makes xapi log
        # a Cli_failure exception, same self-inflicted spam
        r = xe(["pool-param-get", "uuid=" + pool_uuid, "param-name=other-config"])
        out["other_config"] = fact(r.out) if r.ok else \
            err("xe pool-param-get other-config failed (%s)" % r.why())

    # SR Attachment: every PBD, SR and host, each in the labelled form (a multi-param
    # --minimal prints one value) and each with its uuid, which is what the records are
    # split on. None of them names a uuid, so none can make xapi log a missing-uuid
    # exception.
    att = {}
    for key, args in (("pbds", ["pbd-list", "params=uuid,host-uuid,sr-uuid,currently-attached"]),
                      ("srs", ["sr-list", "params=uuid,name-label,type,shared"]),
                      ("hosts", ["host-list", "params=uuid,name-label,host-metrics-live"])):
        r = xe(args)
        if not r.ok:
            att = None
            out["sr_attachment"] = err("xe %s failed (%s)" % (args[0], r.why()))
            break
        att[key] = r.out
    if att is not None:
        out["sr_attachment"] = fact(att)

    # Long-Running Tasks: every task, labelled, with this host's clock beside it - 'created'
    # is UTC, and the age is worked out against the clock of the host xapi answered on,
    # never the XOA's
    r = xe(["task-list", "params=uuid,name-label,status,created,progress,resident-on"],
           canary=False)
    out["tasks"] = fact({"text": r.out, "now": time.time()}) if r.ok else \
        err("xe task-list failed (%s)" % r.why())

    # Windows VMs Not Optimized, and what Leaf-Coalesce Disabled judges busy-ness by: every
    # VM in one labelled call. vm-list leaves templates and snapshots out by itself.
    # reference-label is not known to exist on 8.2 (no 8.2 host left to look), and the list
    # form answers a field that is not there with nothing, quietly (measured on 8.3 with a
    # made-up name: 0 exceptions)
    r = xe(["vm-list", "is-control-domain=false",
            "params=uuid,name-label,power-state,current-operations,platform,"
            "reference-label,other-config,os-version"], canary=False)
    out["vms"] = fact(r.out) if r.ok else err("xe vm-list failed (%s)" % r.why())

    # Leaf-Coalesce Disabled: xe filters on the map key itself (measured: 0 of 127 VDIs back
    # on a pool with none set, 0 exceptions), and the parser checks every record again. The
    # VBDs are only worth a call when there is a disk to name the VMs of.
    lc = {}
    r = xe(["vdi-list", "other-config:leaf-coalesce=false",
            "params=uuid,name-label,sr-name-label,is-a-snapshot,current-operations,other-config"],
           canary=False)
    if not r.ok:
        out["leaf_coalesce"] = err("xe vdi-list failed (%s)" % r.why())
    else:
        lc["vdis"] = r.out
        lc["vbds"] = ""
        if r.out.strip():
            r = xe(["vbd-list", "params=uuid,vdi-uuid,vm-uuid,vm-name-label"], canary=False)
            if r.ok:
                lc["vbds"] = r.out
            else:
                lc["vbds"] = None
                lc["vbd_error"] = "xe vbd-list failed (%s)" % r.why()
        # every SR's other-config, judged report-side: GC honours three SR switches -
        # leaf-coalesce=false, coalesce=false (no coalescing at all) and gc=false (GC
        # aborts for the SR) - SM 1680f106 cleanup.py leafCoalesceForbidden /
        # findCoalesceable / the gc switch. One call; SRs are few.
        r = xe(["sr-list", "params=uuid,name-label,other-config"])
        if r.ok:
            lc["srs"] = r.out
        else:
            lc["srs"] = None
            lc["sr_error"] = "xe sr-list failed (%s)" % r.why()
        out["leaf_coalesce"] = fact(lc)

    r = xe(["sr-list", "type=linstor", "--minimal"])
    if not r.ok:
        out["xostor_srs"] = err("xe sr-list type=linstor failed (%s)" % r.why())
        sr_uuids = []
    else:
        sr_uuids = [s.strip() for s in r.out.strip().split(",") if s.strip()]
        out["xostor_srs"] = fact(sr_uuids)

    if self_uuid:
        r = xe(["pif-list", "VLAN=0", "host-uuid=" + self_uuid, "--minimal"])
        out["vlan0"] = fact(r.out.strip()) if r.ok else \
            err("xe pif-list VLAN=0 failed (%s)" % r.why())
    else:
        out["vlan0"] = err("host uuid unknown")

    # networks named in other-config; resolved here so the whole chain is one round trip
    nets = spec.get("networks") or {}
    oc = out.get("other_config")
    if oc and oc["ok"]:
        parsed = parse_other_config(oc["value"])
        for key in ("xo:migrationNetwork", "xo:backupNetwork"):
            if parsed.get(key):
                nets[key] = parsed[key]
    resolved = {}
    for key, want_ips in (("xo:migrationNetwork", False), ("xo:backupNetwork", True)):
        uuid = nets.get(key)
        if uuid:
            resolved[key] = _network_info(uuid, want_ips)
    out["networks"] = resolved

    # asked for by the XOA only, and only worth asking with a backup network to judge:
    # which of its backup jobs move this pool's data is a question about uuids, since a
    # job names VMs and SRs by uuid and nothing on the XOA says which pool one lives in
    if spec.get("backup_scope") and "xo:backupNetwork" in resolved:
        out["backup_scope"] = _backup_scope()

    if sr_uuids and spec.get("xostor_nbd"):
        # asked for by the XOA only, the one place that has the backup jobs to compare with
        out["xostor_nbd"] = _xostor_nbd(sr_uuids)

    if sr_uuids:
        # xapi's own question first: it needs no controller, and a controller that does
        # not answer must not take it down with the linstor ones
        rows, total = _qcow2_vdis(sr_uuids, spec.get("qcow2_max") or 0)
        out["qcow2"] = rows
        out["qcow2_total"] = fact(total) if total is not None else rows

        controllers = spec.get("controllers") or []
        nodes_r = _linstor(controllers, ["n", "l"])
        out["linstor_nodes"] = nodes_r
        faulty_r = _linstor(controllers, ["r", "l", "--faulty"])
        out["linstor_faulty"] = faulty_r
        if faulty_r["ok"] and linstor_table_column(faulty_r["value"], "ResourceName"):
            # only once something is faulty: whether any resource has lost its last
            # UpToDate copy takes every row of every resource, and the faulty listing
            # leaves out the healthy-looking ones (a plain Diskless client) that decide it
            out["linstor_resources"] = _linstor(controllers, ["r", "l"])
        out["linstor_storage_pools"] = _linstor(controllers, ["sp", "l"])
        out["linstor_controller"] = _linstor(controllers, ["c", "which"])
        if not nodes_r["ok"]:
            out["linstor_pref_nics"] = err("could not list linstor nodes")
        else:
            names = _linstor_node_names(nodes_r["value"])
            if not names:
                # 'n l' answered, but nothing recognisable as a Node column came out of it
                # - a linstor that changed its table format, not a cluster with no nodes.
                # Saying "no nodes found" here would be a reading, and this is a failure.
                out["linstor_pref_nics"] = err(
                    "no node names in 'linstor n l' output")
            else:
                out["linstor_pref_nics"] = fact(
                    {"nodes": names, "nics": _linstor_pref_nics(controllers, names)})
    return out


def parse_other_config(text):
    """The map prints as 'key: value; key: value'. Values looked up here are network
    UUIDs, so splitting records on ';' cannot cut one in half."""
    result = {}
    for entry in text.split(";"):
        entry = entry.strip()
        idx = entry.find(": ")
        if idx <= 0:
            continue
        result[entry[:idx].strip()] = entry[idx + 2:].strip()
    return result


# --------------------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------------------

def guarded(fn, *args):
    """One collector's fact, or an error naming the exception it raised.

    The collector-side twin of result.guard: a collector that blows up on input nobody
    foresaw costs its own fact - which then reads Unknown with the reason - and not every
    fact the host had already established. Broad on purpose, and only here.
    """
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - deliberate: one bad collector, one bad fact
        return err("internal error in the collector: %s: %s" % (type(exc).__name__, exc))


def guarded_many(keys, fn, *args):
    """guarded() for a collector that answers several facts at once: on an exception each
    of its keys carries the error, so none of them is merely missing."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - see guarded()
        why = err("internal error in the collector: %s: %s" % (type(exc).__name__, exc))
        return dict((key, why) for key in keys)


IDENTITY_KEYS = ("now", "hostname", "os_release", "self_uuid", "self_address", "pool_conf")
PATCH_KEYS = ("boot_epoch", "boot_disp", "update_epoch", "update_disp", "update_source",
              "newest_rpm")


def _xostor_here(vg):
    """Positive evidence that XOSTOR has, or had, storage on this host: the DRBD module
    loaded, the LINSTOR volume group present, or LVM's backup of it. pvs is asked only
    then - it opens every block device LVM's filter admits, multipath SAN LUNs included,
    and one with all paths down and I/O queueing (queue_if_no_path, no_path_retry queue -
    measured in the lab's multipathd config) parks it in D state for good."""
    if os.path.isdir("/sys/module/drbd"):
        return True
    if vg and re.match(r"^[A-Za-z0-9_.+-]+$", vg):
        return os.path.exists("/dev/" + vg) or os.path.exists(LVM_BACKUP_DIR + "/" + vg)
    return False


def collect(spec):
    want = set(spec.get("want") or [])
    # built in place, so the watchdog can hand back what was established if this call
    # never returns
    out = PARTIAL
    out["collector"] = {"python": sys.version.split()[0], "pid": os.getpid()}
    ident = guarded_many(IDENTITY_KEYS, collect_identity)
    out.update(ident)

    self_uuid = ident["self_uuid"]["value"] if ident["self_uuid"]["ok"] else ""

    if "pool_hosts" in want:
        if spec.get("host_list") == "statedb":
            out["pool_hosts"] = err("not asked - the run asked for state.db instead")
        else:
            out["pool_hosts"] = guarded(collect_pool_hosts)
        if not out["pool_hosts"]["ok"]:
            # the toolstack did not answer, but what it would have answered from is a
            # file, and every member keeps a copy of it
            out["pool_hosts_db"] = guarded(collect_state_db_hosts)

    if "host" in want:
        out["meminfo"] = guarded(collect_meminfo)
        out["timedatectl"] = guarded(collect_timedatectl)
        out["df"] = guarded(collect_df, (spec.get("mount_probe") or {}).get("types"))
        out["proc_mounts"] = guarded(collect_text_file, "/proc/mounts")
        out["fstab"] = guarded(collect_text_file, "/etc/fstab")
        out["dmesg"] = guarded(collect_dmesg)
        out["iplink"] = guarded(collect_iplink)
        out["ipaddr"] = guarded(collect_ipaddr)
        out["lacp"] = guarded(collect_lacp)
        out["multipath"] = guarded(collect_multipath, spec.get("multipath"))
        out["tap_status"] = guarded(collect_tap_status)
        out["crash_dumps"] = guarded(collect_crash_dumps, spec.get("crash_ignore_file") or "")
        out["coredumps"] = guarded(collect_coredumps, spec.get("coredump_dir") or "")
        out["failed_units"] = guarded(collect_failed_units)
        out["tls_certs"] = guarded(collect_tls_certificates, spec.get("tls_certs"))
        if out["failed_units"]["ok"] and STATIC_VDIS_UNIT in out["failed_units"]["value"]:
            out["static_vdis"] = guarded(collect_static_vdis)
        out["task_timeout"] = guarded(collect_task_timeout_override)
        out["rpm_manifest"] = guarded(collect_rpm_manifest)
        out["drbd_module"] = guarded(collect_drbd_module)
        vg = spec.get("xostor_vg") or ""
        if _xostor_here(vg):
            out["pvs"] = guarded(collect_pvs)
        else:
            out["pvs"] = fact({"rows": "", "warnings": "",
                               "skipped": "no XOSTOR here (no drbd module, no %s volume "
                                          "group or LVM backup of one)" % (vg or "LINSTOR")})
        out["lvm_backup"] = guarded(collect_lvm_backup, vg)
        out.update(guarded_many(PATCH_KEYS, collect_patch_facts))
        if spec.get("update_mirror"):
            out["update_mirror"] = guarded(collect_update_mirror, spec.get("update_mirror"))

        if self_uuid:
            r = xe(["pif-list", "params=gateway,IPv6-gateway,DNS", "management=false",
                    "host-uuid=" + self_uuid])
            out["pifs_dns_gw"] = fact(r.out) if r.ok else \
                err("xe pif-list gateway,DNS failed (%s)" % r.why())
        else:
            out["pifs_dns_gw"] = err("host uuid unknown")

        scan = spec.get("log_scan") or {}
        out["log_scan"] = guarded(collect_log_scan, scan.get("files") or [],
                                  scan.get("phrases") or [], scan.get("context") or 3,
                                  scan.get("ignore") or [])
        lun = spec.get("lun_scan") or {}
        out["lun_scan"] = guarded(collect_log_scan, lun.get("files") or [],
                                  lun.get("phrases") or [], lun.get("context") or 3)
        mps = spec.get("multipath_scan") or {}
        out["multipath_scan"] = guarded(collect_log_scan, mps.get("files") or [],
                                        mps.get("phrases") or [], mps.get("context") or 3)
        mstall = spec.get("mount_stall_scan") or {}
        out["mount_stall_scan"] = guarded(collect_log_scan, mstall.get("files") or [],
                                          mstall.get("phrases") or [],
                                          mstall.get("context") or 3)

        # The order matters and is the only thing left of the old gate: the process scan
        # runs FIRST, so a probe this run parks on a dead mount is not then reported by
        # this same run as a process that was already stuck. It shows up on the next run,
        # marked, and counted as what it is.
        out["stuck_procs"] = guarded(collect_stuck_processes, spec.get("stuck"))
        out["network_mounts"] = guarded(collect_network_mounts, spec.get("mount_probe"))
        if spec.get("smapi"):
            out["smapi"] = guarded(collect_smapi_hidden_leaves)

    # The pool questions before yum: they are local xapi reads that take seconds, while
    # yum check-update is network-bound and can spend up to 180s on a host whose egress is
    # dropped - after which every pool line would read "run budget exhausted"
    if "pool" in want:
        out["pool"] = guarded(collect_pool, spec, self_uuid)

    if "yumcheck" in want:
        out["yum_check"] = guarded(collect_missing_patches)

    # stamped at the END: the report compares this against its own clock when the document
    # arrives, so a stamp from the start would count the whole collection as clock drift
    out["now"] = fact(time.time())
    if spec.get("timings"):
        # slowest first: the question this answers is always "what took the time", and a
        # host runs enough commands that the whole list would bury the answer
        out["collector"]["timings"] = sorted(TIMINGS, reverse=True)[:15]
    return out


_EMITTED = [False]
_EMIT_LOCK = threading.Lock()


def emit(payload):
    """Write the document, once and whole. Answers whether this call was the one.

    The watchdog and the normal path race only in the instant the last command returns,
    but two documents on one stdout is not a document: _extract takes the first BEGIN and
    the last END, so a second one would be read as a truncated first.
    """
    # serialised BEFORE the flag is taken and BEGIN is written: a value json cannot encode
    # would otherwise leave half a document on stdout that nothing could replace
    try:
        text = json.dumps(payload)
    except (TypeError, ValueError) as exc:
        text = json.dumps({"__collector_error__": "the document could not be encoded: %s"
                                                  % exc})
    with _EMIT_LOCK:
        if _EMITTED[0]:
            return False
        _EMITTED[0] = True
    sys.stdout.write(BEGIN_MARKER + "\n")
    sys.stdout.write(text)
    sys.stdout.write("\n" + END_MARKER + "\n")
    sys.stdout.flush()
    return True


def watchdog(grace):
    """Answer anyway when a command cannot be killed.

    The whole-run budget works by SIGKILLing whatever is running when it expires. A
    process in uninterruptible sleep - D state, anything blocked on wedged storage - does
    NOT die on SIGKILL: the signal stays pending until it leaves D, which may be never.
    communicate() then never returns, collect() never finishes, and the collector writes
    nothing at all. The transport loses the whole host to its own timeout, and the report
    can only say "timed out after 300s", which names neither the host's problem nor the
    command that hit it.

    Measured on a pool with 18 XOSTOR volumes stuck in DELETING: three hosts, two
    answering in under 3s, the third producing no document at all across five runs and
    nothing whatsoever to say why.

    So this thread outlives the main one: at the deadline plus a grace period it emits
    what was gathered, names the command still running, and leaves. os._exit rather than
    sys.exit or a return, because the main thread is wedged in communicate() and any
    orderly shutdown would wait for it - which is the whole problem.
    """
    while True:
        left = budget_left()
        if left is None:
            return                      # no budget set: nothing to enforce
        if left <= -grace:
            break
        time.sleep(min(5.0, max(0.5, left + grace)))

    payload = dict(PARTIAL)
    payload["__collector_stuck__"] = CURRENT[0] or "(no command was running)"
    payload["now"] = fact(time.time())
    payload["collector"] = dict(payload.get("collector") or {})
    payload["collector"]["timings"] = sorted(TIMINGS, reverse=True)[:15]
    payload["collector"]["abandoned"] = list(ABANDONED)
    if emit(payload):
        os._exit(0)
    # the main thread got there first and is writing its own document: dying now would
    # cut that document off mid-write, so let it finish


def _on_signal(signum, _frame):
    """SIGTERM/SIGHUP: take every running child down too, then go. Each child is in its
    own session, so nothing else would - an xe left running with nobody reading its pipe
    gets EPIPE, which xapi logs as an exception this tool would later report."""
    kill_live_children()
    os._exit(128 + signum)


def main(argv):
    spec = {}
    if len(argv) > 1 and argv[1]:
        spec = json.loads(base64.b64decode(argv[1].encode("ascii")).decode("utf-8"))
    DEADLINE[0] = _mono() + float(spec.get("budget") or 240)

    # Every child gets the C locale. The ssh session brings the XOA user's LANG/LC_* along
    # (Debian's SendEnv LANG LC_*, dom0's AcceptEnv - measured: LC_ALL=en_US.UTF-8 arrives),
    # and yum translates the lines the parsers key on ('Obsoleting Packages'). Nothing here
    # depends on the inherited locale: output is decoded as UTF-8 by the collector itself.
    os.environ["LC_ALL"] = "C"
    os.environ.pop("LANGUAGE", None)

    for sig in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, sig):
            try:
                signal.signal(getattr(signal, sig), _on_signal)
            except ValueError:
                pass            # not the main thread (a test driving main()): no handler

    guard = threading.Thread(target=watchdog, args=(WATCHDOG_GRACE,))
    guard.daemon = True
    guard.start()

    try:
        payload = collect(spec)
    except Exception:  # noqa: BLE001 - deliberate: whatever escapes, the facts already
        # gathered still go back, with the reason beside them
        import traceback
        payload = dict(PARTIAL)
        payload["__collector_error__"] = traceback.format_exc()
        payload["now"] = fact(time.time())
    emit(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
