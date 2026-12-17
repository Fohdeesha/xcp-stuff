# -*- coding: utf-8 -*-
"""Pure parsing. No I/O, no subprocesses, no globals.

Everything in here takes text in and gives structured data out, which is why it is also
where every unit test lives: this is where the bash script's real bugs were - the manifest
diff that dropped duplicate package names, the util.inspect scan, the timedatectl label
generations, the record splitting that merged two SRs' VDIs into one.
"""

import base64
import binascii
import calendar
import fnmatch
import ipaddress
import json
import re
import time
from urllib.parse import urlsplit

# --------------------------------------------------------------------------------------
# xe labelled output
# --------------------------------------------------------------------------------------

# The access tag is two letters for a plain field ('( RO)', '( RW)') and three for a map or
# set ('(MRW)', '(MRO)', '(SRO)'); matching only two silently dropped every map field.
_PARAM_RE = re.compile(r"^\s*([A-Za-z0-9_.:-]+)\s*\(\s*[A-Z]{2,3}\s*\)\s*:\s?(.*)$")


def parse_xe_records(text, start_key="uuid"):
    """Split xe's labelled output into records.

    A record starts at its start_key line and ends at the next one - NOT at a blank line.
    Output that has been through a strip() or been glued together from two calls has only
    a single newline between records, and paragraph splitting then merges the last record
    of one block into the first of the next and silently drops an object.
    """
    records = []
    current = None
    for line in text.splitlines():
        m = _PARAM_RE.match(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip()
        if key == start_key:
            if current is not None:
                records.append(current)
            current = {}
        if current is None:
            continue
        current[key] = value
    if current is not None:
        records.append(current)
    return records


def split_host_port(text):
    """'10.0.0.5:3366' -> ('10.0.0.5', 3366); '[fd00::1]:3366' -> ('fd00::1', 3366);
    anything else -> (text, None).

    The one reading of 'address, maybe with a port' - a host argument's ssh port, the
    ':443' XO keeps on a server record, a linstor satellite's ':3366'. A bare IPv6 address
    has more than one colon and is left whole.
    """
    text = text.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, None
    if text.count(":") == 1:
        host, port = text.split(":")
        if host and port.isdigit():
            return host, int(port)
    return text, None


# xen-api's own reading of a server record's `host` (packages/xen-api/_parseUrl.mjs): an
# optional http(s) scheme, optional user[:password]@, a bracketed IPv6 address or a name
# or IPv4 address, an optional :port and an optional /path
_XO_URL_RE = re.compile(r"^(?:(https?:)/*)?(?:(([^:]*)(?::([^@]*))?)@)?"
                        r"(\[[^\]]+\]|[^:/]+)(?::([0-9]+))?(/[^?#]*)?$")
# what is left of anything that pattern refuses once a scheme (in any case: XO matches it
# in lower case only), credentials, and whatever follows the host - a path, a query, a
# fragment - are taken off
_LOOSE_URL_RE = re.compile(r"^(?:https?:)?/*(?:[^@/?#]*@)?([^/?#]*)", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^\s*https?:", re.IGNORECASE)


def has_url_scheme(text):
    """True for an address written as a URL - 'https://10.0.0.5', copied out of XO's own
    list of servers or a browser - rather than as address[:port]."""
    return bool(_SCHEME_RE.match(text or ""))


def xo_server_address(text):
    """A server record's `host` -> (address, port), read the way XO reads it.

    XO takes more than an address there - 'https://', credentials before an '@', a path -
    and a record written that way used to reach ssh whole, as 'root@http://...', failing
    the run before it began. The port is the XAPI port XO connects on, never an ssh port.

    What XO's pattern refuses ('HTTPS://', a query string, an IPv6 address with a scheme
    and no brackets) is a record XO cannot connect with either, which may be the very
    reason the pool is being checked: it is read for whatever address is left once the
    scheme, credentials and anything after the host are off.
    """
    text = (text or "").strip()
    m = _XO_URL_RE.match(text)
    if not m:
        loose = _LOOSE_URL_RE.match(text)      # every part is optional: it always matches
        return split_host_port(loose.group(1) if loose else "")
    host = m.group(5)
    if host.startswith("["):
        host = host[1:-1]
    return host, (int(m.group(6)) if m.group(6) else None)


def ip_literal(text):
    """The canonical spelling of an IP address, or None for anything that is not one.

    Canonical, so two spellings of one IPv6 address compare equal. A '%scope' suffix is
    dropped: ipaddress reads one only from 3.9, and the floor here is 3.6.
    """
    try:
        return ipaddress.ip_address(str(text or "").split("%")[0].strip()).compressed
    except ValueError:
        return None


def pool_member_addresses(value):
    """A server record's `poolMembersAddresses` -> list of addresses.

    xo-server (July 2026, xen-orchestra #10016) keeps every member's address there, plus
    the address it connects to, so it can fail over to a survivor when the master dies. It
    is stored as a JSON string inside the record; older XO has no such field, and anything
    that does not read as a list of strings is no list at all.

    An IPv6 address is stored in brackets (xen-api's formatHostname, so it can go straight
    into a URL), which no address comparison would ever match; they are taken off.
    """
    if not value or not isinstance(value, str):
        return []
    try:
        parsed = json.loads(value)
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    out = []
    for address in parsed:
        if not isinstance(address, str):
            continue
        if address.startswith("[") and address.endswith("]"):
            address = address[1:-1]
        if address:
            out.append(address)
    return out


def parse_host_list(text):
    """xe host-list params=uuid,name-label,hostname,address,enabled,multipathing.

    Parsed by label, never by position: xapi does not print the fields in the order they
    were asked for.
    """
    hosts = []
    for rec in parse_xe_records(text):
        if not rec.get("uuid"):
            continue
        hosts.append({
            "uuid": rec.get("uuid", ""),
            "name_label": rec.get("name-label", ""),
            "hostname": rec.get("hostname", ""),
            "address": rec.get("address", ""),
            "enabled": rec.get("enabled") or "Unknown",
            "multipathing": rec.get("multipathing") or "Unknown",
        })
    return hosts


SR_ATTACH_SKIP_TYPES = ("udev",)


def parse_sr_attachment(pbd_text, sr_text, host_text):
    """Where each SR is plugged, from xe's PBD, SR and host listings.

    Returns None when nothing can be judged: a listing that cannot be read as what xe
    prints (a record without a field it was asked for), no host at all, or no host xapi
    sees as live. Otherwise a dict:
      shared [(sr_name, sr_uuid, everywhere, [(host_name, why, pbd_uuid)])] - a shared SR
             that a live host cannot use; why is 'not plugged' (pbd_uuid names the PBD) or
             'no PBD' (pbd_uuid None); everywhere is True when that is every live host
      local  [(sr_name, sr_uuid, host_name, pbd_uuid)] - a local SR its own live host has
             not plugged (host_name and pbd_uuid None for a local SR with no PBD at all)
      down   [host_name] - hosts xapi does not see as live; their PBDs are not judged,
             a down host's own local SRs included
    sr_name is the name-label, or the uuid when the label is empty. udev SRs (DVD drives,
    removable storage) are left out: they come and go with media.
    """
    hosts = parse_xe_records(host_text)
    srs = parse_xe_records(sr_text)
    pbds = parse_xe_records(pbd_text)
    wants = ((hosts, {"uuid", "name-label", "host-metrics-live"}),
             (srs, {"uuid", "name-label", "type", "shared"}),
             (pbds, {"uuid", "host-uuid", "sr-uuid", "currently-attached"}))
    if not hosts or any(not want <= set(r) for recs, want in wants for r in recs):
        return None
    name = dict((h["uuid"], h["name-label"] or h["uuid"]) for h in hosts)
    live = [h["uuid"] for h in hosts if h["host-metrics-live"] == "true"]
    if not live:
        return None
    out = {"shared": [], "local": [],
           "down": sorted(name[h["uuid"]] for h in hosts if h["uuid"] not in live)}
    for sr in sorted(srs, key=lambda r: (r["name-label"], r["uuid"])):
        if sr["type"] in SR_ATTACH_SKIP_TYPES:
            continue
        label = sr["name-label"] or sr["uuid"]
        mine = [p for p in pbds if p["sr-uuid"] == sr["uuid"]]
        if sr["shared"] != "true":
            if not mine:
                out["local"].append((label, sr["uuid"], None, None))
            for p in mine:
                if p["host-uuid"] in live and p["currently-attached"] != "true":
                    out["local"].append((label, sr["uuid"], name[p["host-uuid"]], p["uuid"]))
            continue
        plugged = set(p["host-uuid"] for p in mine if p["currently-attached"] == "true")
        missing = []
        for h in live:
            here = [p for p in mine if p["host-uuid"] == h]
            if not here:
                missing.append((name[h], "no PBD", None))
            elif h not in plugged:
                missing.append((name[h], "not plugged", here[0]["uuid"]))
        if missing:
            out["shared"].append((label, sr["uuid"], len(missing) == len(live),
                                  sorted(missing, key=lambda m: (m[0], m[1]))))
    return out


def xapi_utc(text):
    """xapi's '20261106T19:39:59Z' (UTC) as an epoch, or None if it is not that."""
    try:
        return calendar.timegm(time.strptime(text, "%Y%m%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def parse_pending_tasks(text, now, max_age):
    """Pending xapi tasks older than max_age seconds, from xe task-list's labelled output.

    Returns None when the listing cannot be read as what xe prints - a record without a
    field it was asked for, or a pending task whose 'created' is not xapi's UTC stamp -
    else [(name_label, uuid, age_seconds, progress, resident_on, status)], oldest first.

    Every task xapi does not count as completed is judged - pending, and 'cancelling', a
    cancel that never finished and still holds its object. xapi's own partition is the same
    (xen-api v26.1.19 taskHelper.ml status_is_completed: success, failure, cancelled), so a
    finished task is xapi's to clean up and anything else is not finished.
    """
    old = []
    for rec in parse_xe_records(text):
        if not {"uuid", "name-label", "status", "created", "progress", "resident-on"} <= set(rec):
            return None
        if rec["status"] in TASK_COMPLETED:
            continue
        created = xapi_utc(rec["created"])
        if created is None:
            return None
        if now - created > max_age:
            old.append((rec["name-label"], rec["uuid"], now - created, rec["progress"],
                        rec["resident-on"], rec["status"]))
    return sorted(old, key=lambda t: -t[2])


TASK_COMPLETED = ("success", "failure", "cancelled")


def unit_display(name):
    """systemd's \\xHH escaping undone for display: 'SMGC@a112\\x2d8923' -> 'SMGC@a112-8923'."""
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), name)


def unit_ignored(name, patterns):
    """Does a unit match one of the fnmatch patterns? Matched on the unescaped name, which
    is the one the report prints, so a pattern reads the way the line it removes did."""
    shown = unit_display(name)
    return any(fnmatch.fnmatchcase(shown, p) for p in patterns)


def static_vdis_failure_moot(value, boot_epoch):
    """Was attach-static-vdis's last failure about nothing?

    True when no static-VDI entry existed when it failed: the directory empty or absent,
    or every entry created after the failure (HA enabled afterwards, as a rolling pool
    reboot does). False when an entry was already there - a VDI HA needs did not attach
    at boot. None when that is not established: no exit time, no boot time, or an entry
    whose creation time could not be read. value is the collector's static_vdis fact.
    """
    if not isinstance(value, dict) or not isinstance(boot_epoch, (int, float)):
        return None
    mono = value.get("exit_mono_us")
    entries = value.get("entries")
    if not isinstance(mono, int) or mono <= 0 or not isinstance(entries, list):
        return None
    failed_at = boot_epoch + mono / 1e6
    for entry in entries:
        created = entry.get("created") if isinstance(entry, dict) else None
        if not isinstance(created, (int, float)):
            return None
        if created <= failed_at:
            return False
    return True


def parse_failed_units(text):
    """[(unit, description)] from 'systemctl --failed --no-legend --plain', in its order.

    The columns are UNIT LOAD ACTIVE SUB DESCRIPTION; a systemd that ignores --plain puts
    a bullet in front, which is dropped. The unit name stays escaped, as systemctl takes it.
    """
    units = []
    for line in (text or "").splitlines():
        parts = line.replace("●", " ").split(None, 4)
        if not parts:
            continue
        units.append((parts[0], parts[4] if len(parts) > 4 else ""))
    return units


def parse_pvs(text):
    """[(pv name, vg name, attr, uuid)] from 'pvs --noheadings --separator | -o
    pv_name,vg_name,pv_attr,pv_uuid'. A line without the separators is a warning that
    landed on stdout, not a row; uuid is '' from an older collector that did not ask."""
    rows = []
    for line in (text or "").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3 or not parts[0]:
            continue
        rows.append((parts[0], parts[1], parts[2], parts[3] if len(parts) > 3 else ""))
    return rows


def parse_lvm_backup_pvs(text):
    """[(uuid, device hint)] out of the physical_volumes section of an LVM metadata
    backup, in file order. 'device' is LVM's 'Hint only' - where the PV was last seen,
    which a reboot can renumber - so the uuid is what identifies it."""
    pvs, cur = [], None
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r'^(\S+)\s*\{$', line)
        if m and m.group(1) != "physical_volumes":
            cur = {"id": "", "device": ""}
            pvs.append(cur)
            continue
        m = re.match(r'^(id|device)\s*=\s*"([^"]*)"', line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2)
    return [(p["id"], p["device"]) for p in pvs if p["id"]]


def pv_missing(name, attr):
    """The PV's device is gone: LVM names it '[unknown]' ('unknown device' before lvm2
    2.02.x) and sets the third attr character to 'm'. Either is enough."""
    return name in ("[unknown]", "unknown device") or (len(attr) > 2 and attr[2] == "m")


def host_records_from_state_db(rows):
    """The collector's state.db host rows, in parse_host_list's shape.

    enabled and multipathing are Unknown rather than read out of the file. The file is
    what xapi last saved, and when it is being read at all it is because xapi is not
    answering: 'enabled: true' from a toolstack that is down is a reading of the past,
    reported as the present.
    """
    hosts = []
    for row in rows or []:
        if not row.get("uuid"):
            continue
        hosts.append({
            "uuid": row.get("uuid", ""),
            "name_label": row.get("name_label", ""),
            "hostname": row.get("hostname", ""),
            "address": row.get("address", ""),
            "enabled": "Unknown",
            "multipathing": "Unknown",
        })
    return hosts


def parse_dns_gw_pifs(text):
    """True when any non-management PIF carries a gateway (IPv4 or IPv6) or a DNS server.
    An IPv6 default gateway on a storage or VM network is the same second-default-route
    problem as an IPv4 one."""
    for line in text.splitlines():
        if not re.match(r"^\s*(gateway|IPv6-gateway|DNS)\s*\([^)]*\)\s*:", line):
            continue
        value = line.split(":", 1)[1].strip() if ":" in line else ""
        if value:
            return True
    return False


BOND_MEMBER = 0
BOND_NOT_MEMBER = 1
BOND_NO_PIFS = 3


def parse_bond_slave_of(text):
    """Is the network a bond member?

    A network uuid that no longer exists is answered rc 0 with NO output at all (measured
    on 8.3.0, and quietly - no exception lands in xensource.log). Read as "no
    bond-slave-of line, therefore not a bond member", that printed a green 'Configured'
    for a pool whose xo:migrationNetwork points at a network somebody deleted. It gets its
    own state instead: nothing about the network was established.
    """
    if "bond-slave-of" not in text:
        return BOND_NO_PIFS
    for line in text.splitlines():
        if "bond-slave-of" not in line:
            continue
        value = line.split(":", 1)[1].strip() if ":" in line else ""
        if value and value != "<not in database>":
            return BOND_MEMBER
    return BOND_NOT_MEMBER


def parse_other_config(text):
    """The map prints as 'key: value; key: value'.

    Splitting records on ';' is safe for the keys looked up here, whose values are network
    UUIDs. Note keys themselves contain colons (xo:clientInfo:<uuid>), so the split is at
    the first ': ' - colon plus space - not at the first colon.
    """
    out = {}
    for entry in text.split(";"):
        entry = entry.strip()
        idx = entry.find(": ")
        if idx <= 0:
            continue
        out[entry[:idx].strip()] = entry[idx + 2:].strip()
    return out


# --------------------------------------------------------------------------------------
# /proc, timedatectl, df, ip
# --------------------------------------------------------------------------------------

_HEAP_FLAG_RE = re.compile(r"^--max[-_]old[-_]space[-_]size(?:=(\d+))?$")


def node_heap_flag(args):
    """The --max-old-space-size value (MB) in a list of node arguments, or None.

    V8 takes the flag with dashes or underscores, as `=N` or with N as the next argument,
    and the LAST occurrence wins - all three are honoured here, so a flag given twice is
    read the way node reads it."""
    value = None
    i = 0
    while i < len(args):
        m = _HEAP_FLAG_RE.match(args[i])
        if m:
            if m.group(1) is not None:
                value = int(m.group(1))
            elif i + 1 < len(args) and args[i + 1].isdigit():
                value = int(args[i + 1])
                i += 1
        i += 1
    return value


def parse_meminfo(text):
    """(total_mb, avail_mb), or None when the numbers are not there.

    None is the whole point: a percentage computed from a zero total is a green 0.0%,
    which reads exactly like a healthy host when it actually means we never looked.
    """
    total = avail = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "MemTotal:" and parts[1].isdigit():
            total = int(parts[1])
        elif len(parts) >= 2 and parts[0] == "MemAvailable:" and parts[1].isdigit():
            avail = int(parts[1])
    if not total:
        return None
    if avail is None:
        return None
    return (total // 1024, avail // 1024)


def parse_mem_total_mb(text):
    """MemTotal in MiB, or None when it is not there (never 0)."""
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "MemTotal:" and parts[1].isdigit():
            return int(parts[1]) // 1024 or None
    return None


def parse_timedatectl(text):
    """NTP enabled / synchronized, across both systemd label generations.

    Older systemd (xcp-ng 8.x dom0) says 'NTP enabled' / 'NTP synchronized'; newer says
    'NTP service' / 'System clock synchronized'. Both are accepted, and 'active' /
    'inactive' are normalised to yes / no.
    """
    ntp = sync = "Unknown"
    for line in text.splitlines():
        if ":" not in line:
            continue
        label, value = line.split(":", 1)
        label = label.strip()
        value = value.strip()
        if label in ("NTP enabled", "NTP service"):
            ntp = value
        elif label in ("NTP synchronized", "System clock synchronized"):
            sync = value
    if ntp == "active":
        ntp = "yes"
    elif ntp == "inactive":
        ntp = "no"
    # 'n/a' is systemd's word for "no NTP service known to me" - an established no
    if ntp == "n/a":
        ntp = "no"
    if sync == "n/a":
        sync = "no"
    return {"ntp": ntp or "Unknown", "sync": sync or "Unknown"}


def round_1dp(value):
    """The one-decimal value the report prints.

    Thresholds are applied to this, not to the full-precision figure, so the number on
    the line and the number that decided the colour can never disagree.
    """
    return float("%.1f" % value)


SKIP_FILESYSTEMS = ("tmpfs", "devtmpfs", "xenstore")


def parse_df(text, max_used):
    """Mount points over max_used%.

    tmpfs/devtmpfs/xenstore are not disks, and /run/sr-mount/* are SRs rather than dom0
    storage - a filling shared SR would otherwise flag every host in the pool for a
    problem that is neither dom0's nor per-host.
    """
    bad = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        fs, _size, _used, _avail, usep, mount = parts
        if fs == "Filesystem":
            continue
        if fs in SKIP_FILESYSTEMS:
            continue
        if mount.startswith("/run/sr-mount/"):
            continue
        if not usep.endswith("%"):
            continue
        digits = usep[:-1]
        if not digits.isdigit():
            continue
        if int(digits) > max_used:
            bad.append("%s is at %s%%" % (mount, digits))
    return bad


_MOUNT_FIELD_ESCAPES = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}


def mount_field(field):
    """Undo the octal escaping /proc/mounts and fstab both use: a space in a path is
    written as a backslash and 040."""
    if "\\" not in field:
        return field
    out = []
    i = 0
    while i < len(field):
        if field[i] == "\\" and field[i + 1:i + 4] in _MOUNT_FIELD_ESCAPES:
            out.append(_MOUNT_FIELD_ESCAPES[field[i + 1:i + 4]])
            i += 4
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def mount_table(text):
    """[(source, target, fstype, [options])] for each entry of /proc/mounts or fstab, in
    file order. A target loses a trailing slash, so fstab's '/var/log/' is /proc/mounts'
    '/var/log'; an entry with no options field reads as 'defaults', as mount reads it."""
    rows = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 3:
            continue
        target = mount_field(parts[1])
        if len(target) > 1:
            target = target.rstrip("/") or "/"
        opts = parts[3].split(",") if len(parts) > 3 else ["defaults"]
        rows.append((mount_field(parts[0]), target, parts[2], opts))
    return rows


def read_only_mounts(proc_text, fstab_text, sr_dirs, extra_targets, native_ro=()):
    """The filesystems that should be writable and are mounted read-only.

    Judged: the root filesystem, which the kernel mounts whatever fstab says; what fstab
    mounts at boot (not swap, not noauto, not asked to be ro); what is mounted from a block
    device under one of sr_dirs (SM's local SRs); and each of extra_targets when mounted
    from a block device. fstab_text None means fstab was not read, and then fstab's half is
    not judged. A type in native_ro (iso9660 and the like) is never judged: the kernel
    mounts it read-only whatever was asked.

    The LAST /proc/mounts entry for a mount point is the one in effect: a mount stacked on
    top of another hides it. Returns None when /proc/mounts has no root filesystem (it
    cannot be the table it claims to be), else [{target, source, type, options, fstab}] in
    /proc/mounts order; 'fstab' holds the options fstab asked for, or None.
    """
    current = {}
    order = []
    for source, target, fstype, opts in mount_table(proc_text):
        if target not in current:
            order.append(target)
        current[target] = (source, fstype, opts)
    if "/" not in current:
        return None
    asked = {}
    root_ro = False
    for _source, target, fstype, opts in mount_table(fstab_text):
        if target == "/" and "ro" in opts:
            root_ro = True
        if fstype == "swap" or not target.startswith("/") or "noauto" in opts or "ro" in opts:
            continue
        asked[target] = ",".join(opts)
    bad = []
    for target in order:
        source, fstype, opts = current[target]
        if fstype in native_ro:
            continue
        block = source.startswith("/dev/")
        judged = target in asked or (target == "/" and not root_ro) or (block and (
            any(target.startswith(d) for d in sr_dirs) or target in extra_targets))
        if judged and "ro" in opts:
            bad.append({"target": target, "source": source, "type": fstype,
                        "options": ",".join(opts), "fstab": asked.get(target)})
    return bad


_LINK_RE = re.compile(r"^\d+:\s+(\S+?):?\s")
_MTU_RE = re.compile(r"\smtu\s+(\d+)\s")


def parse_link_mtus(text):
    """[(ifname, mtu)] from 'ip -o link show', loopback excluded."""
    out = []
    for line in text.splitlines():
        m = _LINK_RE.match(line)
        if not m:
            continue
        name = m.group(1).rstrip(":")
        if name == "lo":
            continue
        mm = _MTU_RE.search(line)
        if not mm:
            continue
        out.append((name, mm.group(1)))
    return out


def parse_ipv4_addrs(text):
    """[(ifname, 'a.b.c.d/len')] from 'ip -o -4 addr show', loopback excluded."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[1]
        if name in ("lo", "lo0"):
            continue
        for i, token in enumerate(parts):
            if token == "inet" and i + 1 < len(parts):
                out.append((name, parts[i + 1]))
                break
    return out


def _cidr_range(cidr):
    if "/" not in cidr:
        return None
    ip, plen = cidr.split("/", 1)
    octets = ip.split(".")
    if len(octets) != 4:
        return None
    try:
        value = 0
        for o in octets:
            n = int(o)
            if n < 0 or n > 255:
                return None
            value = value * 256 + n
        bits = int(plen)
    except ValueError:
        return None
    if bits < 0 or bits > 32:
        return None
    size = 1 << (32 - bits)
    net = (value // size) * size
    return (net, net + size - 1)


def has_overlapping_subnets(entries):
    """True when two DIFFERENT interfaces carry overlapping IPv4 ranges.

    Several addresses on one interface are deliberate, not a fault, so same-interface
    pairs are skipped.
    """
    ranges = []
    for name, cidr in entries:
        r = _cidr_range(cidr)
        if r is not None:
            ranges.append((name, r[0], r[1]))
    if len(ranges) < 2:
        return False
    for i in range(len(ranges)):
        for j in range(i + 1, len(ranges)):
            if ranges[i][0] == ranges[j][0]:
                continue
            if not (ranges[i][2] < ranges[j][1] or ranges[j][2] < ranges[i][1]):
                return True
    return False


def parse_ip_addrs(text):
    """[(ifname, address)] from 'ip -o addr show', both families, for telling duplicates.

    Left out: loopback, and link-local in either family (169.254/16, fe80::/10). Those mean
    something only on their own link and dom0 repeats them legitimately: every bridge over
    one NIC carries that NIC's fe80 address, and the host-internal management network has
    the same 169.254/16 address on every host that has it. Addresses come back canonical,
    so two spellings of one IPv6 address are one address. A 'name@parent' interface is
    named without '@'.
    """
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[1].rstrip(":").split("@")[0]
        if name in ("lo", "lo0"):
            continue
        for i, token in enumerate(parts):
            if token not in ("inet", "inet6") or i + 1 >= len(parts):
                continue
            addr = ip_literal(parts[i + 1].split("/")[0])
            if addr is None:
                break
            ip = ipaddress.ip_address(addr)
            if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified):
                out.append((name, addr))
            break
    return out


def duplicate_addresses(entries):
    """[(address, [ifname, ...])] for every address on more than one interface, sorted.

    The same address twice on ONE interface (a /24 and a /32, say) is not counted: it is
    one place, and the question is two places answering for one address."""
    places = {}
    for name, addr in entries:
        names = places.setdefault(addr, [])
        if name not in names:
            names.append(name)
    return sorted((addr, names) for addr, names in places.items() if len(names) > 1)


# --------------------------------------------------------------------------------------
# VMs and VDIs (xe labelled records)
# --------------------------------------------------------------------------------------

def xe_ops(text):
    """The operation names in an xe current-operations field, lower case.

    Read as words, whatever the field prints around them (a set of names, or a map of task
    ref to name), so 'export' is found and 'metadata_export' is not taken for it."""
    return set(re.findall(r"[a-z_]+", (text or "").lower()))


def _xe_map(text):
    """An xe map field as a dict; '<not in database>' and an absent field are both {}."""
    if not text or text.strip() == "<not in database>":
        return {}
    return parse_other_config(text)


def leaf_coalesce_vdis(vdi_text, vbd_text, vm_text, busy_vm_ops, busy_vdi_ops):
    """(disks, busy) for the VDIs whose other-config says leaf-coalesce: false.

    vdi_text is 'xe vdi-list other-config:leaf-coalesce=false', and each record is checked
    again here, so a filter xe ever ignored would show up as disks that do not qualify
    rather than as every disk in the pool. vbd_text is every VBD (None when it was not read,
    which leaves each disk's VMs unnamed), vm_text the VM list with current-operations (None
    when not read: the disk's own operations are still judged, its VMs' are not).

    disks: [{"uuid", "name", "sr", "snapshot", "vms": [(uuid, name)]}], ordered by first VM
    name and then disk name; busy: how many were left out because their VM or the disk
    itself is in one of the busy operations, which is when the flag belongs there.
    """
    vm_ops = {}
    for rec in parse_xe_records(vm_text or ""):
        vm_ops[rec.get("uuid", "")] = xe_ops(rec.get("current-operations"))
    by_vdi = {}
    for rec in parse_xe_records(vbd_text or ""):
        vdi = rec.get("vdi-uuid", "")
        if vdi and vdi != "<not in database>":
            by_vdi.setdefault(vdi, []).append((rec.get("vm-uuid", ""),
                                               rec.get("vm-name-label", "")))
    disks, busy = [], 0
    for rec in parse_xe_records(vdi_text or ""):
        if _xe_map(rec.get("other-config")).get("leaf-coalesce", "").lower() != "false":
            continue
        vms = sorted(by_vdi.get(rec.get("uuid", ""), []), key=lambda v: (v[1].lower(), v[0]))
        if (xe_ops(rec.get("current-operations")) & set(busy_vdi_ops) or
                any(vm_ops.get(u, set()) & set(busy_vm_ops) for u, _n in vms)):
            busy += 1
            continue
        disks.append({"uuid": rec.get("uuid", ""), "name": rec.get("name-label", ""),
                      "sr": rec.get("sr-name-label", ""),
                      "snapshot": rec.get("is-a-snapshot", "") == "true", "vms": vms})
    disks.sort(key=lambda d: ((d["vms"][0][1].lower() if d["vms"] else "￿"),
                              d["name"].lower(), d["uuid"]))
    return disks, busy


# The SR other-config switches SM's GC obeys (SM 1680f106 drivers/cleanup.py): each one,
# set to "false", stops leaf-coalesce on the whole SR - gc stops the GC run outright,
# coalesce stops every coalesce, leaf-coalesce the leaf ones.
GC_SR_SWITCHES = ("gc", "coalesce", "leaf-coalesce")


def leaf_coalesce_srs(sr_text):
    """[(uuid, name, [switch, ...])] of the SRs where GC will leaf-coalesce nothing: their
    own other-config sets one of GC_SR_SWITCHES to false."""
    out = []
    for rec in parse_xe_records(sr_text or ""):
        other = _xe_map(rec.get("other-config"))
        off = [k for k in GC_SR_SWITCHES if other.get(k, "").lower() == "false"]
        if off:
            out.append((rec.get("uuid", ""), rec.get("name-label", ""), off))
    return sorted(out, key=lambda s: (s[1].lower(), s[0]))


def windows_vm_findings(vm_text, keys):
    """(windows, findings) over 'xe vm-list' labelled records.

    A VM is a Windows VM when its guest agent says so (os-version distro 'windows', or a
    name starting 'Microsoft Windows') or when it was made from a Windows template
    (reference-label 'windows-...', or other-config base_template_name 'Windows ...'). A
    VM with no agent made from a non-Windows template cannot be told apart, and is not seen.
    XO replicas (other-config xo:backup:vm) are left out: each carries its source's
    platform, so it would repeat the source's finding.

    findings: [(name, uuid, [problem, ...])] for the ones that fall short:
      - the guest is Windows but the VM was made from a template that is not ('Other
        install media'); a VM whose origin is not recorded is not judged on this
      - a platform key of `keys` not set to true
    """
    windows, findings = 0, []
    for rec in parse_xe_records(vm_text or ""):
        if rec.get("is-control-domain") == "true":
            continue
        other = _xe_map(rec.get("other-config"))
        if "xo:backup:vm" in other:
            continue
        guest = _xe_map(rec.get("os-version"))
        guest_win = (guest.get("distro", "").lower() == "windows" or
                     guest.get("name", "").lower().startswith("microsoft windows"))
        ref = (rec.get("reference-label") or "").strip()
        base = other.get("base_template_name", "").strip()
        template_win = ref.lower().startswith("windows") or base.lower().startswith("windows")
        if not (guest_win or template_win):
            continue
        windows += 1
        problems = []
        # wrong template only on positive evidence: a stock template's reference-label
        # (xapi copies it on clone) that is not a Windows one, or, without a label, the
        # stock 'Other install media' by name. A custom golden template ('WS2022-gold',
        # built from an imported VM) carries no label and its own name - not judged.
        if guest_win and not template_win and (
                ref or base.lower() == "other install media"):
            problems.append("made from the '%s' template, not a Windows one" % (base or ref))
        platform = _xe_map(rec.get("platform"))
        # xapi's own reading of a platform boolean: true or 1 (vm_platform.ml is_true)
        short = [k for k in keys if platform.get(k, "").strip().lower() not in ("true", "1")]
        if short:
            problems.append("platform %s not set to true" % ", ".join(short))
        if problems:
            findings.append((rec.get("name-label", ""), rec.get("uuid", ""), problems))
    findings.sort(key=lambda f: (f[0].lower(), f[1]))
    return windows, findings


# --------------------------------------------------------------------------------------
# multipath
# --------------------------------------------------------------------------------------

# multipathd answers a query it does not understand with rc 0 and its whole help text, so
# rc alone cannot tell a bad query from a good one. This is the tell.
MP_HELP_MARKER = "CLI commands reference"

# multipathd's own placeholders for "this path is in no map": '[orphan]' for a device that
# belongs to none, '[undef]'/'[unknown]' when it cannot say. Every local disk on every host
# comes back as one of these, permanently undef/unknown - judging them would flag every
# host with a boot disk.
def _mp_unmapped(name):
    return not name or name.startswith("[")


def parse_multipath_paths(text):
    """Rows of `multipathd show paths raw format '%m|%d|%D|%t|%T|%o|%p'`.

    Only paths that belong to a map are returned; see _mp_unmapped. A line whose field
    count is wrong is dropped rather than guessed at - which is also what discards the
    help text if some future multipathd rejects the query with rc 0.
    """
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        fields = [f.strip() for f in line.split("|")]
        if len(fields) != 7:
            continue
        if _mp_unmapped(fields[0]):
            continue
        rows.append({"map": fields[0], "dev": fields[1], "dev_t": fields[2],
                     "dm_st": fields[3], "chk_st": fields[4], "dev_st": fields[5],
                     "prio": fields[6]})
    return rows


def parse_multipath_maps(text):
    """Rows of `multipathd show maps raw format '%n|%N|%t|%Q|%x|%0|%f'`.

    `usable` (%N) is the count of paths device-mapper will actually send I/O down, not the
    number configured: failing one of a two-path map took it from 2 to 1 and reinstating
    the path took it back (measured on 8.3.0, 2026-08-27). `path_faults` (%0) is cumulative
    since the map was loaded and does NOT reset on recovery - it stayed 1 after the path
    came back - which is why it is evidence in the detail block and never a finding of its
    own.
    """
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        fields = [f.strip() for f in line.split("|")]
        if len(fields) != 7:
            continue
        rows.append({"name": fields[0], "usable": _int_or_none(fields[1]),
                     "dm_st": fields[2], "queueing": fields[3],
                     "map_failures": _int_or_none(fields[4]),
                     "path_faults": _int_or_none(fields[5]), "features": fields[6]})
    return rows


def parse_dm_multipath_maps(text):
    """Map names from `dmsetup ls --target multipath`.

    With no multipath maps this prints NOTHING AT ALL - empty stdout, empty stderr, rc 0
    (measured on 8.2.1 and 8.3.0). The 'No devices found' line belongs to plain
    `dmsetup ls`, and is dropped here in case a version prints it anyway.
    """
    names = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.lower().startswith("no devices found"):
            continue
        names.append(line.split("\t")[0].split()[0])
    return names


def multipathd_alive(text):
    """`multipathd show daemon` says 'pid 1305 running' - or 'idle', which is what newer
    multipath-tools print between checker passes (0.4.9-136 on both dom0s prints running,
    measured 20 of 20). startup/configure/shutdown, or anything else, is not an answer."""
    return bool(re.search(r"\bpid\s+\d+\s+(running|idle)\b", text or ""))


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def classify_multipath_path(row, ok_dm, ok_chk, ok_dev, standby_chk):
    """'ok' | 'standby' | 'bad' for one path row.

    Whitelists on all three states, so a state string this build does not print - a newer
    multipath-tools inventing one - lands in 'bad' and gets looked at, rather than passing
    because it was not on a list of known-bad words.
    """
    chk = row.get("chk_st", "")
    if row.get("dm_st", "") not in ok_dm or row.get("dev_st", "") not in ok_dev:
        return "bad"
    if chk in standby_chk:
        return "standby"
    if chk not in ok_chk:
        return "bad"
    return "ok"


def multipath_summary(path_rows, map_rows, ok_dm, ok_chk, ok_dev, standby_chk):
    """Per-map roll-up of paths and maps, keyed by map name.

    Both sides are used: a map multipathd lists with no path rows is still a map, and a
    path whose map multipathd did not list is still a path. Losing either would understate
    the topology, and the second is exactly what a half-loaded daemon looks like.
    """
    maps = {}

    def slot(name):
        if name not in maps:
            maps[name] = {"name": name, "paths": [], "ok": 0, "standby": 0, "bad": 0,
                          "usable": None, "dm_st": "", "queueing": "",
                          "path_faults": None, "map_failures": None, "listed": False}
        return maps[name]

    for row in map_rows:
        entry = slot(row["name"])
        entry["listed"] = True
        entry["usable"] = row["usable"]
        entry["dm_st"] = row["dm_st"]
        entry["queueing"] = row["queueing"]
        entry["path_faults"] = row["path_faults"]
        entry["map_failures"] = row["map_failures"]

    for row in path_rows:
        entry = slot(row["map"])
        state = classify_multipath_path(row, ok_dm, ok_chk, ok_dev, standby_chk)
        item = dict(row)
        item["state"] = state
        entry["paths"].append(item)
        entry[state] += 1

    order = sorted(maps.values(), key=lambda m: m["name"])
    return {
        "maps": order,
        "total_paths": sum(len(m["paths"]) for m in order),
        "ok_paths": sum(m["ok"] for m in order),
        "standby_paths": sum(m["standby"] for m in order),
        "bad_paths": sum(m["bad"] for m in order),
        # a map with nothing left to send I/O down: the failure this whole check exists
        # for, and worth saying in different words from "one path of four is down"
        "dead_maps": [m["name"] for m in order if (m["ok"] + m["standby"]) == 0],
        "suspended_maps": [m["name"] for m in order
                           if m["dm_st"] and m["dm_st"] != "active"],
    }


def parse_lacp(text):
    """True when any LACP port line is not 'current attached'.

    OVS <= 2.16 (XCP-ng 8.2) writes 'slave: eth0: current attached'; OVS 2.17 (XCP-ng 8.3)
    renamed it to 'member:'. Matching only 'slave:' made every 8.3 host a false green.
    """
    for line in text.splitlines():
        if not re.match(r"^\s*(slave|member):", line):
            continue
        if not line.rstrip().endswith(": current attached"):
            return True
    return False


def parse_pool_conf(text):
    """('master', None) | ('slave', address) | ('broken', None) | (None, None).

    Those three are every role xapi knows (Pool_role in xen-api's pool_role.ml). 'broken'
    is the one a failed master change leaves behind: the would-be master writes it before
    telling the others to commit, and keeps it if any of them fails to. xapi reads
    anything else - an empty file included - as broken too, but (None, None) is kept
    apart from it here, because a caller that could not read the file must not be told
    what the file says.
    """
    # read the way xapi reads it (xen-api v26.1.19 pool_role.ml read_pool_role): the WHOLE
    # file trimmed, split on ':', matched case-sensitively - so 'Master', or a role with a
    # second line under it, is a file xapi starts as broken, not a master
    whole = (text or "").replace("\r", "").strip()
    if not whole:
        return (None, None)
    parts = whole.split(":")
    if parts == ["master"]:
        return ("master", None)
    if parts == ["broken"]:
        return ("broken", None)
    if parts[0] == "slave" and len(parts) > 1:
        # xapi takes the rest verbatim, empty included (a slave of nothing). Whitespace is
        # dropped here as it always was - a pointer xapi might stumble on is still judged
        # by where it points
        return ("slave", re.sub(r"\s+", "", ":".join(parts[1:])))
    return (None, None)


# --------------------------------------------------------------------------------------
# dmesg scanning
# --------------------------------------------------------------------------------------

def _normalise(line):
    return re.sub(r"\s+", " ", line.lower())


def _word_re(word):
    """grep -iw: whole word, case-insensitive. Word characters are [A-Za-z0-9_], and a
    newline is not one, so this anchors at line starts as well as at the string's."""
    return re.compile(r"(^|[^A-Za-z0-9_])" + re.escape(word) + r"([^A-Za-z0-9_]|$)",
                      re.IGNORECASE)


def _ignore_rules(ignore_rules):
    """Each rule as its normalised substrings; an empty rule would match every line."""
    rules = []
    for rule in ignore_rules or ():
        subs = [_normalise(s).strip() for s in rule if s and s.strip()]
        if subs:
            rules.append(subs)
    return rules


def find_mtu_keywords(text, keywords, ignore_rules=()):
    """Whole-word, case-insensitive - and every match is collected, in keyword order.

    Returning on the first hit meant the line could not say WHICH keyword tripped it. A
    line containing ALL substrings of one ignore rule is skipped, as in dmesg_issue_lines:
    "invalid large VPD tag" is a NIC's EEPROM, not a large frame.
    """
    rules = _ignore_rules(ignore_rules)
    word_res = [(kw, _word_re(kw)) for kw in keywords]
    found = set()
    for line in (text or "").splitlines():
        if rules and any(all(sub in _normalise(line) for sub in rule) for rule in rules):
            continue
        for kw, r in word_res:
            if kw not in found and r.search(line):
                found.add(kw)
    return [kw for kw in keywords if kw in found]


def dmesg_issue_lines(text, words, phrases, ignore_rules):
    """1-based line numbers of dmesg lines that look like trouble.

    A line is exempted when it contains ALL substrings of any one ignore rule - the
    megaraid driver's "firmware crash dump : no" is the shipped example of a benign line
    that matches an issue word.
    """
    lowered_words = [w.lower() for w in words if w]
    lowered_phrases = [_normalise(p).strip() for p in phrases if p and p.strip()]
    rules = _ignore_rules(ignore_rules)
    word_res = [_word_re(w) for w in lowered_words]

    hits = []
    for idx, line in enumerate(text.splitlines(), 1):
        norm = _normalise(line)
        if any(all(sub in norm for sub in rule) for rule in rules):
            continue
        if any(p in norm for p in lowered_phrases):
            hits.append(idx)
            continue
        if any(r.search(norm) for r in word_res):
            hits.append(idx)
    return hits


def find_phrase_lines(text, phrase):
    """1-based numbers of the lines containing phrase - case and runs of whitespace
    ignored on both sides, the way every other dmesg match here is made."""
    want = _normalise(phrase).strip()
    return [i for i, line in enumerate(text.splitlines(), 1)
            if want and want in _normalise(line)]


def context_block(text, line_numbers, ctx=3, rollup=False, max_lines=None, rollup_min=3):
    """+/- ctx lines around each hit, overlapping ranges merged, each line indented by 2.

    Merged ranges are separated by a blank line, which is what makes a block with several
    distant hits readable.

    With rollup=True, each merged range is passed through rollup_repeats() first, so a
    range covering thousands of copies of one message prints as that message and a count
    (runs of rollup_min or more). The ranges themselves are unchanged: the rollup is a
    rendering of the same lines, so nothing a hit pointed at is dropped.

    With max_lines set, a rendered block longer than that keeps only its newest max_lines,
    under a line saying how much was cut - see truncate_block for why the rollup alone is
    not enough.
    """
    if not line_numbers:
        return ""
    lines = text.splitlines()
    total = len(lines)
    ranges = sorted((max(1, n - ctx), n + ctx) for n in line_numbers)
    merged = []
    start, end = ranges[0]
    for s, e in ranges[1:]:
        if s <= end + 1:
            end = max(end, e)
        else:
            merged.append((start, end))
            start, end = s, e
    merged.append((start, end))

    out = []
    for i, (s, e) in enumerate(merged):
        e = min(e, total)
        block = ["  " + lines[k - 1] for k in range(s, e + 1)]
        out.extend(rollup_repeats(block, rollup_min) if rollup else block)
        if i != len(merged) - 1:
            out.append("")
    return "\n".join(truncate_block(out, max_lines))


def truncate_block(lines, max_lines):
    """The newest max_lines of a rendered block, under a line saying what was cut.

    The rollup folds a ring full of ONE message. It does nothing for a ring full of
    thousands of DIFFERENT lines: a DRBD volume renegotiating its role every few minutes
    prints a fresh state-change id each time, and one host's block ran to thousands of
    lines and pushed the report itself out of the terminal's scrollback. So the block is
    bounded after rendering, and the newest lines are the ones kept - dmesg is
    chronological, and the current state of the storm is at the bottom. The note carries
    the whole block's size, so the scale of what was cut is still on the page.

    A cut can land inside a range: on its blank separator, or on a '... repeated N times'
    line whose first line was just cut away. Both belong to what came before, so the cut
    moves forward past them rather than leaving an orphan at the top.
    """
    if not max_lines or len(lines) <= max_lines:
        return list(lines)
    kept = lines[-max_lines:]
    while kept and (not kept[0].strip() or kept[0].lstrip().startswith("... repeated ")):
        kept = kept[1:]
    omitted = len(lines) - len(kept)
    note = "  ... %d earlier %s of this block not shown (%d in total; the newest %d follow)" % (
        omitted, "line" if omitted == 1 else "lines", len(lines), len(kept))
    return [note] + kept


# The dmesg ring is a ring: one stuck NFS server or one flapping path writes the SAME line
# thousands of times, and context_block then faithfully prints all of them. A real R630
# pool produced 24,689 dmesg lines across seven hosts that were 22 distinct messages - one
# of them repeated 24,668 times. The repetition is not the finding; the message, how many
# times, and over what window are. How many copies it takes is config.DMESG_ROLLUP_MIN,
# passed in by the checks; the default below mirrors it the way ctx mirrors
# LOG_ERROR_CONTEXT.

_TS_RE = re.compile(r"^(\s*)(\[[^]]*\])\s?(.*)$")


def split_timestamp(line):
    """('  ', '[Mon Jun  1 17:55:16 2026]', 'nfs: server ... timed out') for a dmesg -T
    line; ('', '', line) for anything else.

    Only the leading `dmesg -T` bracket counts. A kernel line may carry brackets of its
    own ("[<ffffffff81234567>]"), but never in front, so anchoring here is enough.
    """
    m = _TS_RE.match(line)
    if not m:
        return ("", "", line)
    return (m.group(1), m.group(2), m.group(3))


def rollup_repeats(lines, threshold=3):
    """Collapse each run of consecutive lines with the same message into one summary.

    Identity is the message with its `dmesg -T` timestamp removed, so lines that differ
    only in when they were printed are one run. Runs are consecutive only: an interleaved
    log keeps its order, and a message that returns after something else is a second run,
    which is what makes "it started again at 18:00" visible.

    A run of `threshold` or more prints its first line, then a count and the span:

        [Mon Jun  1 17:55:16 2026] nfs: server 192.0.2.251 not responding, timed out
        ... repeated 24668 times, through [Mon Jun  1 22:41:03 2026]

    Shorter runs print verbatim - a summary of two lines is longer than the two lines.
    """
    out = []
    i = 0
    n = len(lines)
    while i < n:
        indent, _ts, msg = split_timestamp(lines[i])
        j = i + 1
        while j < n and split_timestamp(lines[j])[2] == msg:
            j += 1
        run = j - i
        out.append(lines[i])
        if run >= threshold:
            first_ts = split_timestamp(lines[i])[1]
            last_ts = split_timestamp(lines[j - 1])[1]
            # a whole run inside one second spans nothing worth printing
            tail = ", through %s" % last_ts if last_ts and last_ts != first_ts else ""
            out.append("%s... repeated %d times%s" % (indent, run, tail))
        else:
            out.extend(lines[i + 1:j])
        i = j
    return out


# --------------------------------------------------------------------------------------
# rpm manifests
# --------------------------------------------------------------------------------------

def manifest_versions(text):
    """{name: 'v1, v2'} - a package NAME is NOT unique in an rpm manifest.

    gpg-pubkey is installed twice on every dom0 here, and a host carries two kernels
    between an update and the reboot that activates it. Keeping one entry per name
    silently dropped all but the last, so a difference confined to a duplicated name
    printed 'Mismatch, See Below' over a block that never mentioned it. Both manifests are
    sorted, so joining each name's versions compares them as an ordered multiset.
    """
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or " " not in line:
            continue
        name, version = line.split(" ", 1)
        if name in out:
            out[name] = out[name] + ", " + version
        else:
            out[name] = version
    return out


def manifest_packages(text):
    """{name: [version, ...]} with each version as a person reads it: the 0: epoch and
    the .arch suffix dropped, so 'kmod-drbd 0:9.2.11-1.xcpng8.3.x86_64' gives
    '9.2.11-1.xcpng8.3'. A list per name because kmod packages can be installed twice."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or " " not in line:
            continue
        name, version = line.split(" ", 1)
        if version.startswith("0:"):
            version = version[2:]
        version = re.sub(r"\.(x86_64|noarch|i686)$", "", version)
        out.setdefault(name, []).append(version)
    return out


def leading_version(text):
    """'9.2.11' out of '9.2.11-1.xcpng8.3', '9.2.11_4.19.0+1' or '9.2.11 (api:2)' -
    the part the module and its rpm both carry, so the two can be compared. An rpm epoch
    ('1:9.2.11-1') is skipped: the module has none, and '1' is not its version."""
    m = re.match(r"\s*(?:\d+:)?(\d+(?:\.\d+)*)", text or "")
    return m.group(1) if m else ""


def manifest_diff(master_text, slave_text):
    """The difference lines, sorted, exactly as the report prints them."""
    master = manifest_versions(master_text)
    slave = manifest_versions(slave_text)
    lines = []
    for name in slave:
        if name not in master:
            lines.append("Extra Package: %s %s" % (name, slave[name]))
        elif slave[name] != master[name]:
            lines.append("Does Not Match Master: %s %s (Master: %s %s)"
                         % (name, slave[name], name, master[name]))
    for name in master:
        if name not in slave:
            lines.append("Missing Package: %s %s" % (name, master[name]))
    lines.sort()
    return lines


_DIFF_KINDS = (
    ("Does Not Match Master:", "version differs", "versions differ"),
    ("Extra Package:", "extra", "extra"),
    ("Missing Package:", "missing", "missing"),
)


def manifest_diff_summary(lines):
    """'2 versions differ, 1 extra, 3 missing' - counted from the full diff before any
    cap, so the status line still gives the true totals when the list below is cut."""
    parts = []
    for prefix, one, many in _DIFF_KINDS:
        n = sum(1 for ln in lines if ln.startswith(prefix))
        if n:
            parts.append("%d %s" % (n, one if n == 1 else many))
    return ", ".join(parts)


def cap_lines(lines, limit, noun):
    """First `limit` lines plus a count of what was left out.

    A silent cut reads as 'these are all of them' when it is not - the same reasoning
    behind the coredump and package-difference caps.
    """
    if limit and len(lines) > limit:
        shown = list(lines[:limit])
        shown.append("(plus %d %s not listed)" % (len(lines) - limit, noun))
        return shown
    return list(lines)


def format_age(seconds):
    """A duration a person can compare at a glance: 3d 4h, 1h 3m, 19m, 45s."""
    seconds = int(seconds)
    if seconds < 0:
        seconds = 0
    if seconds >= 86400:
        return "%dd %dh" % (seconds // 86400, (seconds % 86400) // 3600)
    if seconds >= 3600:
        return "%dh %dm" % (seconds // 3600, (seconds % 3600) // 60)
    if seconds >= 60:
        return "%dm" % (seconds // 60)
    return "%ds" % seconds


# --------------------------------------------------------------------------------------
# XOA plugins
# --------------------------------------------------------------------------------------

# The manifest is node's util.inspect, so its npm map reads
#     'xo-server-audit-premium': '0.15.1',
# The prefix is spelled out here rather than built from config.XO_PLUGIN_PREFIX because a
# module body in the stitched health.py runs before the sibling aliases exist.
_MANIFEST_PKG_RE = re.compile(r"'(xo-server-[A-Za-z0-9._-]+)'\s*:")
_PREMIUM_SUFFIX = "-premium"


def manifest_plugin_names(text):
    """Plugin names out of `xoa-updater raw-api-call getLocalManifest`.

    This is what makes the check self-updating: the manifest is the appliance's own record
    of what Vates offers it on its channel and plan, so a plugin added to XOA after this
    script was written is recognised as Vates' without a code change.

    The registry package name is not the installed directory name - most carry a
    `-premium` suffix that `npm install -g` strips off (`xo-server-audit-premium` lands in
    `/usr/local/lib/node_modules/xo-server-audit`), so the suffix is stripped here and the
    two sides are compared by the plugin name xo-server itself uses.

    A set, possibly empty: the updater being down is not an error here, it just means the
    built-in list is all there is.
    """
    names = set()
    for package in _MANIFEST_PKG_RE.findall(text or ""):
        name = package[len("xo-server-"):]
        if name.endswith(_PREMIUM_SUFFIX):
            name = name[:-len(_PREMIUM_SUFFIX)]
        if name:
            names.add(name)
    return names


def classify_xo_plugins(found, vates_names):
    """Split the plugins found on disk into (vates, third_party), order preserved.

    `found` is scan_plugins()' list of dicts; `vates_names` the union of the manifest and
    the built-in list. Deliberately a whitelist and not a blacklist: an unrecognised name
    is reported, so the failure mode of a stale list is a plugin named for review rather
    than a plugin waved through.
    """
    vates, third_party = [], []
    for plugin in found:
        (vates if plugin["name"] in vates_names else third_party).append(plugin)
    return vates, third_party


def plugin_block(third_party, autoload, autoload_known):
    """The detail block under a `XOA Plugins` finding.

    `autoload` maps plugin name -> bool from xo's own metadata records. It is an
    annotation and nothing more: when it could not be read every plugin says `unknown`
    rather than the block quietly implying they are all inert.
    """
    out = []
    for plugin in third_party:
        version = plugin["version"] or "version unknown"
        if not autoload_known:
            state = "autoload unknown"
        elif plugin["name"] in autoload:
            state = "autoload on" if autoload[plugin["name"]] else "autoload off"
        else:
            state = "never loaded by XO"
        out.append("%s  (%s, %s)" % (plugin["name"], version, state))
        out.append("    %s" % plugin["path"])
        if plugin["link"]:
            out.append("    -> %s" % plugin["link"])
        if plugin.get("why"):
            out.append("    (%s)" % plugin["why"])
    return "\n".join(out)


# --------------------------------------------------------------------------------------
# which of XO's backup jobs move a pool's data, and from where
# --------------------------------------------------------------------------------------
# XO picks the machine that moves a pool's backup traffic per job: a job with a `proxy`
# runs on that XO Proxy, which reaches the hosts itself (xo-server backups-ng/index.mjs
# hands it the pool's credentials and the master's backup-network URL, and deliberately
# not the server's HTTP proxy), and every other job runs on the XOA. So whether the XOA
# needs to reach a pool's backup network is a question about the jobs that touch it.

def xo_pattern_match(pattern, value):
    """value-matcher's match() (xen-orchestra packages/value-matcher) for one plain value.

    That is all a job ever matches a pool id against: a string, or __and / __or / __not
    over strings. An array, or any other object, only ever matches an object, so it is
    False against a plain value - which is how XO evaluates it too. An __and or __or over
    something that is not a list makes XO's own evaluation throw; that raises ValueError
    here, for the caller to read as "cannot tell".
    """
    if isinstance(pattern, list):
        return False
    if isinstance(pattern, dict):
        if len(pattern) == 1:
            key = list(pattern)[0]
            sub = pattern[key]
            if key in ("__and", "__or"):
                if not isinstance(sub, list):
                    raise ValueError("%s is not a list" % key)
                hits = [xo_pattern_match(p, value) for p in sub]
                return all(hits) if key == "__and" else any(hits)
            if key == "__not":
                return not xo_pattern_match(sub, value)
        return False
    return pattern == value


def xo_simple_ids(pattern):
    """The ids of an explicit {id: ...} pattern, or None when it is not one.

    XO's extractIdsFromSimplePattern: {'id': 'x'} or {'id': {'__or': ['x', ...]}}. This is
    how a job lists VMs picked by hand, target SRs, and the pools of a metadata backup.
    """
    if not isinstance(pattern, dict) or list(pattern) != ["id"]:
        return None
    ids = pattern["id"]
    if isinstance(ids, str):
        return [ids]
    if (isinstance(ids, dict) and list(ids) == ["__or"] and isinstance(ids["__or"], list)
            and all(isinstance(i, str) for i in ids["__or"])):
        return list(ids["__or"])
    return None


def job_field(job, key):
    """One field of an XO job record, decoded the way XO decodes it.

    Jobs are stored with every non-string value JSON-encoded (JobsDb._serialize), and read
    back with a JSON.parse that keeps the raw string when it does not parse - which is
    what a plain string such as a proxy id is.
    """
    value = job.get(key)
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def _ids_among(ids, known):
    """True/False against a set of uuids read off the pool; None when that set could not
    be read - unless there was nothing to look for in the first place."""
    if not ids:
        return False
    if known is None:
        return None
    return any(i in known for i in ids)


def job_touches_pool(job, pool_uuid, vm_uuids, sr_uuids, schedule_ids=None):
    """Does this XO job move data to or from this pool? True, False, or None when that
    cannot be told from here.

    A VM backup picks its VMs by uuid, or in smart mode by a pattern over their pool
    ($pool) and their tags; a replication writes into target SRs; a health check restores
    into an SR; a pool metadata backup names pools. Nothing on the XOA says which pool a
    VM or SR uuid lives in, so those are looked up in the pool's own uuids, read by the
    collector - and when those could not be read the answer is None, not a guess. A smart
    job that names no pool covers every pool's VMs: its tags may still leave this pool
    with nothing to back up, which cannot be told without the VMs, so it counts.
    """
    kind = job.get("type")
    if kind == "metadataBackup":
        pools = job_field(job, "pools")
        if pools is None:
            return False            # XO's own metadata only: no pool is read
        ids = xo_simple_ids(pools)
        if ids is None or not pool_uuid:
            return None
        return pool_uuid in ids
    if kind != "backup":
        return False                # a mirror backup copies between remotes

    answers = []
    vms = job_field(job, "vms")
    ids = xo_simple_ids(vms)
    if ids is not None:
        answers.append(_ids_among(ids, vm_uuids))
    elif isinstance(vms, dict):
        # smart mode: VMs matched by a pattern. Definitely this pool only when nothing but
        # the pool (if anything) narrows it; with tags or any other filter, this pool's
        # VMs may all fall outside it - "may touch", which can keep the XOA in the answer
        # but must never take it out (a proxied tag-only job used to read green)
        narrowed = [k for k in vms if k not in ("type", "$pool")]
        if "$pool" in vms:
            if not pool_uuid:
                answers.append(None)
            else:
                try:
                    hit = xo_pattern_match(vms["$pool"], pool_uuid)
                except ValueError:
                    hit = None
                answers.append(None if (hit and narrowed) else hit)
        else:
            answers.append(None if narrowed else True)
    else:
        answers.append(None)

    srs = job_field(job, "srs")
    if srs is not None:
        targets = xo_simple_ids(srs)
        answers.append(None if targets is None else _ids_among(targets, sr_uuids))

    settings = job_field(job, "settings")
    if isinstance(settings, dict):
        # XO restores into job.settings[schedule.id].healthCheckSr, falling back to the
        # job-wide '' entry: a match there is definite only for '' or a schedule that runs;
        # any other entry's is "may"
        for key, entry in settings.items():
            if not (isinstance(entry, dict) and isinstance(entry.get("healthCheckSr"), str)):
                continue
            hit = _ids_among([entry["healthCheckSr"]], sr_uuids)
            definite = key == "" or (schedule_ids is not None and key in schedule_ids)
            answers.append(hit if (hit is not True or definite) else None)

    if True in answers:
        return True
    if None in answers:
        return None
    return False


def backup_runners(jobs, schedules, pool_uuid, vm_uuids, sr_uuids):
    """(does the XOA itself move data for this pool, [ids of the XO Proxies that do]).

    A job counts when one of its schedules is enabled - a job whose every schedule is off
    moves nothing - and every job counts when the schedules could not be read
    (schedules=None). The XOA is the default: with no job touching the pool, what moves
    its data is whatever somebody starts from XOA - an export, a restore - so it is the
    XOA that needs the network.

    Three-valued, and asymmetric on purpose. An XOA-run job that touches the pool, or MAY
    (its reach cannot be told), keeps the XOA in the answer. Only a proxied job KNOWN to
    touch the pool takes it out: an unreadable or may-touch proxied job used to, so a pool
    whose VM list could not be read, or whose only job was a proxied tag-filtered one,
    read green off facts that were never established.
    """
    active = None
    if schedules is not None:
        active = set(s.get("jobId") for s in schedules
                     if s.get("enabled") is True or s.get("enabled") == "true")
        schedule_ids = set(s.get("id") for s in schedules
                           if s.get("enabled") is True or s.get("enabled") == "true")
    else:
        schedule_ids = None
    xoa, proxies = False, []
    for job in jobs:
        if active is not None and job.get("id") not in active:
            continue
        reach = job_touches_pool(job, pool_uuid, vm_uuids, sr_uuids, schedule_ids)
        if reach is False:
            continue
        proxy = job_field(job, "proxy")
        if isinstance(proxy, str) and proxy:
            if reach is True and proxy not in proxies:
                proxies.append(proxy)
        else:
            xoa = True
    return (xoa or not proxies), proxies


# --------------------------------------------------------------------------------------
# XO backup jobs that read XOSTOR disks over NBD
# --------------------------------------------------------------------------------------
# NBD on XOSTOR is not supported yet: it has left LINSTOR resources stuck deleting or
# inconsistent, tapdisks open or paused, datapaths left activated. XO only reads over NBD
# in a delta job (IncrementalXapi; FullXapi never does) whose effective settings have
# preferNbd - job-wide settings[''], then settings[<schedule id>], then settings[<vm uuid>]
# (@xen-orchestra/backups VmsXapi.mjs, _Abstract.mjs) - and only when the pool has a
# network with NBD on; with none, it falls back to a plain export.

_POWER_STATES = {"running": "Running", "halted": "Halted", "paused": "Paused",
                 "suspended": "Suspended"}


def xo_value_match(pattern, value):
    """xen-orchestra packages/value-matcher match(), whole: what a smart-mode job's VM
    pattern is evaluated with, against XO's VM object. An array pattern matches an array
    value when each subpattern matches some element; an object pattern needs every key
    present and matching. Raises ValueError where XO's own evaluation would throw."""
    if isinstance(pattern, list):
        return isinstance(value, list) and all(
            any(xo_value_match(sub, v) for v in value) for sub in pattern)
    if isinstance(pattern, dict):
        if len(pattern) == 1:
            key = list(pattern)[0]
            if key in ("__and", "__or"):
                if not isinstance(pattern[key], list):
                    raise ValueError("%s is not a list" % key)
                hits = [xo_value_match(p, value) for p in pattern[key]]
                return all(hits) if key == "__and" else any(hits)
            if key == "__not":
                return not xo_value_match(pattern["__not"], value)
        if not isinstance(value, dict):
            return False
        for key, sub in pattern.items():
            if key not in value or not xo_value_match(sub, value[key]):
                return False
        return True
    if isinstance(value, (dict, list)):
        return False
    return pattern == value


def xostor_vms(raw, pool_uuid):
    """The pool's VMs with a disk on an XOSTOR SR, as the part of XO's VM object a smart
    pattern can be matched against - from the collector's xostor_nbd fact."""
    on_xostor = set(raw.get("vdis") or [])
    wanted = set()
    for rec in parse_xe_records(raw.get("vbds") or "", start_key="vm-uuid"):
        if rec.get("vdi-uuid") in on_xostor and rec.get("vm-uuid"):
            wanted.add(rec["vm-uuid"])
    vms = []
    for rec in parse_xe_records(raw.get("vms") or ""):
        if rec.get("uuid") not in wanted:
            continue
        tags = [t.strip() for t in (rec.get("tags") or "").split(";") if t.strip()]
        state = rec.get("power-state") or ""
        vms.append({"type": "VM", "id": rec["uuid"], "uuid": rec["uuid"],
                    "$pool": pool_uuid, "name_label": rec.get("name-label") or "",
                    "tags": tags, "power_state": _POWER_STATES.get(state, state)})
    return sorted(vms, key=lambda v: (v["name_label"].lower(), v["uuid"]))


def nbd_networks(text):
    """Names of the networks with NBD on (purpose nbd or insecure_nbd)."""
    names = []
    for rec in parse_xe_records(text or ""):
        purposes = [p.strip() for p in (rec.get("purpose") or "").split(";")]
        if "nbd" in purposes or "insecure_nbd" in purposes:
            names.append(rec.get("name-label") or rec.get("uuid") or "?")
    return names


# the VM fields xo-web and XO 6 build smart patterns from; a pattern over anything else
# could still be matched, but not against what this run read
_SMART_KEYS = ("type", "$pool", "tags", "power_state")


def _job_has_vm(vms, vm):
    """True/False/None: does a job's `vms` select this VM? XO's own selection for smart
    mode, xo:no-bak tag included (xo-server backups-ng/index.mjs)."""
    ids = xo_simple_ids(vms)
    if ids is not None:
        return vm["uuid"] in ids
    if not isinstance(vms, dict) or any(k not in _SMART_KEYS for k in vms):
        return None     # a complex-matcher expression, or a filter this run cannot match
    if any(t.split("=", 1)[0] == "xo:no-bak" for t in vm["tags"]):
        return False
    pattern = dict(vms)
    pattern["type"] = "VM"
    # pool uuid not read: the rest of the pattern can still rule the VM out, but not in
    pool_unread = "$pool" in pattern and not vm["$pool"]
    if pool_unread:
        del pattern["$pool"]
    try:
        hit = xo_value_match(pattern, vm)
    except ValueError:
        return None
    return None if hit and pool_unread else hit


def _prefer_nbd(settings, schedule_ids, vm_uuid):
    """Is preferNbd on for this VM in one of the job's running schedules? schedule_ids
    None (schedules unreadable): any schedule entry that turns it on counts."""
    def entry(key):
        e = settings.get(key) if isinstance(settings, dict) else None
        return e if isinstance(e, dict) else {}
    base = entry("").get("preferNbd")
    vm_value = entry(vm_uuid).get("preferNbd")
    if schedule_ids is None:
        keys = [k for k in (settings or {}) if k not in ("", vm_uuid)]
        candidates = [base] + [entry(k).get("preferNbd") for k in keys
                               if "preferNbd" in entry(k)]
    else:
        candidates = [entry(s).get("preferNbd", base) for s in schedule_ids] or [base]
    if vm_value is not None:
        return bool(vm_value)
    return any(bool(c) for c in candidates)


def xostor_nbd_jobs(jobs, schedules, vms):
    """The delta backup jobs that read some of these XOSTOR VMs with preferNbd on.

    Each: {name, id, vms: [names it surely backs up with NBD], maybe: bool - a pattern
    that could not be matched here, with NBD on}. Only jobs with an enabled schedule;
    every job when the schedules could not be read."""
    by_job = None
    if schedules is not None:
        by_job = {}
        for s in schedules:
            if s.get("enabled") is True or s.get("enabled") == "true":
                by_job.setdefault(s.get("jobId"), []).append(s.get("id"))
    found = []
    for job in jobs:
        if job.get("type") != "backup" or job_field(job, "mode") != "delta":
            continue
        schedule_ids = None
        if by_job is not None:
            schedule_ids = by_job.get(job.get("id"))
            if not schedule_ids:
                continue
        settings = job_field(job, "settings")
        settings = settings if isinstance(settings, dict) else {}
        pattern = job_field(job, "vms")
        names, maybe = [], False
        for vm in vms:
            if not _prefer_nbd(settings, schedule_ids, vm["uuid"]):
                continue
            hit = _job_has_vm(pattern, vm)
            if hit:
                names.append(vm["name_label"] or vm["uuid"])
            elif hit is None:
                maybe = True
        if names or maybe:
            found.append({"name": job.get("name") or job.get("id") or "?",
                          "id": job.get("id") or "", "vms": names, "maybe": maybe and not names})
    return sorted(found, key=lambda j: j["name"].lower())


def http_proxy_address(url):
    """host[:port] of a server record's httpProxy URL - never the credentials it may
    carry - or '' when there is none. A URL that will not parse is shown as set rather
    than dropped, since it is still what XO routes the pool's traffic through."""
    if not url or not isinstance(url, str):
        return ""
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return "(set, address unreadable)"
    if not host:
        return "(set, address unreadable)"
    if ":" in host:
        host = "[%s]" % host
    return "%s:%d" % (host, port) if port else host


# --------------------------------------------------------------------------------------
# X.509 certificates
# --------------------------------------------------------------------------------------

# 2.5.4.3, commonName, as DER encodes the OID's body
_OID_CN = b"\x55\x04\x03"


def _der_element(data, pos):
    """(tag, start, end) of the DER element at pos: its value is data[start:end]. Raises
    ValueError when it runs off the end, so a truncated certificate cannot read as one."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7f
        if not 1 <= count <= 4 or pos + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise ValueError("truncated")
    return tag, pos, pos + length


def _der_children(data, start, end):
    """The (tag, start, end) of every element directly inside data[start:end]."""
    out = []
    while start < end:
        tag, vstart, vend = _der_element(data, start)
        out.append((tag, vstart, vend))
        start = vend
    return out


def _der_time(tag, raw):
    """UTCTime (0x17) or GeneralizedTime (0x18), as RFC 5280 has them - always in UTC,
    always with seconds - as an epoch."""
    text = raw.decode("ascii")
    if not text.endswith("Z"):
        raise ValueError("time not in UTC: %r" % text)
    if tag == 0x17:
        if len(text) != 13:
            raise ValueError("bad UTCTime %r" % text)
        year = int(text[:2])
        year += 1900 if year >= 50 else 2000      # RFC 5280 4.1.2.5.1
        rest = text[2:12]
    elif tag == 0x18:
        if len(text) != 15:
            raise ValueError("bad GeneralizedTime %r" % text)
        year = int(text[:4])
        rest = text[4:14]
    else:
        raise ValueError("not a time")
    month, day, hour, minute, second = [int(rest[i:i + 2]) for i in range(0, 10, 2)]
    return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))


def _der_common_name(data, start, end):
    """The last commonName of a Name, or "" - the last, because it is the most specific."""
    found = ""
    for _set_tag, s_start, s_end in _der_children(data, start, end):
        for _tag, a_start, a_end in _der_children(data, s_start, s_end):
            parts = _der_children(data, a_start, a_end)
            if len(parts) != 2 or parts[0][0] != 0x06:
                continue
            if data[parts[0][1]:parts[0][2]] != _OID_CN:
                continue
            vtag, v_start, v_end = parts[1]
            raw = data[v_start:v_end]
            found = raw.decode("utf-16-be", "replace") if vtag == 0x1e else \
                raw.decode("utf-8", "replace")
    return found


def parse_x509(der):
    """What the report needs of one DER certificate: {"subject", "not_before",
    "not_after", "self_signed"}, the times as epochs - or None when it is not one.

    By hand, because the collector runs on dom0's 2.7 with nothing but the standard
    library, and the ssl module only decodes a certificate it has verified."""
    try:
        _tag, c_start, c_end = _der_element(der, 0)
        tbs_tag, t_start, t_end = _der_children(der, c_start, c_end)[0]
        if _tag != 0x30 or tbs_tag != 0x30:
            return None
        fields = _der_children(der, t_start, t_end)
        if fields and fields[0][0] == 0xa0:          # [0] version, absent on a v1 cert
            fields = fields[1:]
        # serialNumber, signature, issuer, validity, subject
        if len(fields) < 5 or any(f[0] != t for f, t in
                                  zip(fields, (0x02, 0x30, 0x30, 0x30, 0x30))):
            return None
        issuer, validity, subject = fields[2], fields[3], fields[4]
        times = _der_children(der, validity[1], validity[2])
        if len(times) != 2:
            return None
        return {
            "subject": _der_common_name(der, subject[1], subject[2]),
            "not_before": _der_time(times[0][0], der[times[0][1]:times[0][2]]),
            "not_after": _der_time(times[1][0], der[times[1][1]:times[1][2]]),
            "self_signed": der[issuer[1]:issuer[2]] == der[subject[1]:subject[2]],
        }
    except (ValueError, IndexError, UnicodeDecodeError, OverflowError):
        return None


def parse_pem_body(b64):
    """parse_x509 of one PEM block's base64 body, or None."""
    try:
        der = base64.b64decode(b64.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError):
        return None
    return parse_x509(der)


def proc_net_listeners(text, inodes):
    """[(address, port)] of the LISTEN rows of /proc/net/tcp or tcp6 whose socket inode is
    one of `inodes`. The kernel writes an address as 32-bit words in host byte order - on
    x86, each word's bytes reversed."""
    out = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 10 or cols[3] != "0A" or cols[9] not in inodes:
            continue
        hexaddr, _, hexport = cols[1].partition(":")
        try:
            raw = bytes.fromhex(hexaddr)
            if len(raw) not in (4, 16):
                continue
            packed = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
            addr = ipaddress.ip_address(packed)
            port = int(hexport, 16)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        out.append((str(addr), port))
    return out


def loopback_for(address):
    """Where to reach a listener from this machine: a wildcard bind through loopback, a
    specific address as itself."""
    addr = ipaddress.ip_address(address)
    if addr.is_unspecified:
        return "::1" if addr.version == 6 else "127.0.0.1"
    return address
