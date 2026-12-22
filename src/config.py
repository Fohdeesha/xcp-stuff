# -*- coding: utf-8 -*-
"""Every threshold, list and toggle, in one place. Same names and values as health.sh."""

SCRIPT_VERSION = "3.35"

SSH_TIMEOUT = 45                 # ssh connect timeout, seconds
REMOTE_CMD_TIMEOUT = 300         # max seconds one collector run may take on a host
MAX_PARALLEL_HOSTS = 8           # hosts collected at once (HEALTH_MAX_PARALLEL overrides)
POOL_ASK_STUCK_MAX = 2           # other hosts that may get stuck on the pool questions too:
                                 # each can take REMOTE_CMD_TIMEOUT, on storage they may share
PROGRESS_INTERVAL = 15           # seconds between 'still waiting on ...' lines, tty only
LOCAL_CMD_TIMEOUT = 10           # max seconds a local command may run (hung xoa-updater etc)
XO_REDIS_TIMEOUT = 2             # reading xo's server records straight from redis: 0.002s
                                 # measured, so this is only here to bound a wedged socket
XO_DNS_TIMEOUT = 5               # resolving xo-db host names to match an address against a
                                 # pool stored by name: all at once, this long for the lot
XOA_CHECK_TIMEOUT = 60           # 'xoa check' does real network probes, so it gets longer
XO_PROXY_TIMEOUT = 15            # one appliance.updater.getState call to one XO Proxy
XO_PROXY_XAPI_TIMEOUT = 10       # per XAPI call, finding an address-less proxy's VM IP
# appliance.updater.getState states xo-web shows as 'up to date' (xo-app/proxies); every
# other state is a finding - '*-upgrade-needed' (measured: '-upgrade-needed') and any
# state not in this list, which is shown with the updater's own message
XO_PROXY_UP_TO_DATE_STATES = ("xoa-up-to-date", "xoa-upgraded", "updater-upgraded",
                              "installer-upgraded")
RUN_CMD_TIMEOUT = 120            # -c: max seconds one arbitrary command may take on a host.
                                 # Separate from REMOTE_CMD_TIMEOUT because the two answer
                                 # different questions - that one bounds a whole collector
                                 # run (~20 operations), this one bounds a single command -
                                 # and sharing it would mean retuning a health sweep to
                                 # give -c longer, or the reverse. The bash script did
                                 # share it, having no other primitive to reuse.

DOM0_MAX_USED = 75               # dom0 disk use % allowed before flagging
DOM0_MEM_USED_MAX_PCT = 65       # dom0 memory use % allowed before flagging
XOSTOR_MIN_RAM_GB = 15           # minimum dom0 RAM (GB) when XOSTOR is in use
TIME_SYNC_ALLOWANCE_SECS = 300   # max clock difference between a host and this machine
RAM_MATCH_TOLERANCE_MB = 256     # dom0 MemTotal this close counts as the same allocation

# Read-Only Filesystems judges the root filesystem, what fstab mounts without asking for ro,
# and two kinds of mount that are only ever made writable: what SM mounts from a block device
# for a local SR, and the LINSTOR controller's database. Everything else is left alone, since a
# dom0 has read-only mounts on purpose (systemd's cgroup tmpfs, an ISO on a loop). It catches
# what the kernel remounts read-only (ext3/ext4 with errors=remount-ro, vfat); an XFS that hits
# an I/O error shuts down instead and stays rw in /proc/mounts, so that is not seen here.
RO_FS_SR_DIRS = ["/run/sr-mount/", "/var/run/sr-mount/"]
RO_FS_EXTRA = ["/var/lib/linstor"]
RO_FS_NATIVE_RO = ["iso9660", "udf", "squashfs", "cramfs", "erofs"]  # read-only by nature

# Long-Running Tasks: a xapi task not finished after this many hours. xapi destroys a task
# older than pending_task_timeout (86400 s by default) only when its progress has not moved
# since its previous GC pass (xen-api v26.1.19 db_gc_util.ml timeout_tasks) - a hung task
# goes at about 24 h, one that keeps creeping can live on and is seen here at any age. A
# pending_task_timeout override under this threshold destroys a hung task before it can be.
TASK_PENDING_MAX_HOURS = 16

# Leaf-Coalesce Disabled: a VDI with other-config:leaf-coalesce=false is not leaf-coalesced
# by SM's GC ("Leaf-coalesce disabled for <vdi>"). SM itself writes it (VDI.py
# disable_leaf_on_secondary) when a storage migration starts mirroring the disk, and again
# when the mirror is stopped; a migration that completes takes the source disk away with
# it, one that fails or is cancelled leaves the flag behind - until the disk's next
# snapshot, whose path removes the key before deciding whether to set it again (SM
# 1680f106 VDI.py:895-904), or until someone removes it. Nothing in xapi or XO sets it
# (xen-api and xen-orchestra master, 2026-11). A disk whose VM or VDI is in one of these
# operations right now is in the middle of that, and is not counted.
LEAF_COALESCE_BUSY_VM_OPS = ["migrate_send", "pool_migrate", "export", "import"]
LEAF_COALESCE_BUSY_VDI_OPS = ["mirror", "copy"]
LEAF_COALESCE_MAX_LINES = 40

# Windows VMs Not Optimized: the platform keys every 8.3 Windows template sets (read off the
# 8.3 templates on the lab, 2026-11-24) and "Other install media" sets none of. xapi passes
# them through to xenguest as they are; a VM made from an older Windows template carries
# viridian alone.
WINDOWS_PLATFORM_KEYS = ["viridian", "viridian_time_ref_count", "viridian_reference_tsc",
                         "viridian_apic_assist", "viridian_crash_ctl", "viridian_stimer"]
WINDOWS_MAX_LINES = 40

# Failed Systemd Units: units left out, as fnmatch patterns on the unescaped name (the one
# the report prints, 'SMGC@a112-...' rather than 'SMGC@a112\x2d...').
#   SMGC@*   one GC run of an SR; a failed one stays 'failed' until that SR's next GC run,
#            and GC health is judged from SMlog by storage-state-fixer (C19), not from a unit
#   *xcp-persistent-database.service   the units drbd-utils and drbd-reactor's promoter run
#            for XOSTOR's LINSTOR-database resource (drbd@..., drbd-promote@...), expected to
#            sit failed on the hosts that do not hold it; the controller's own health is
#            the XOSTOR lines' business
#   mcelog.service   fails at every boot on an AMD host by design: "mcelog: ERROR: AMD
#            Processor family 25: mcelog does not support this processor.  Please use the
#            edac_mce_amd module instead." (seen in the field, 2026-11). Left out on every
#            CPU, the maintainer's call - on Intel that hides a dead machine-check logger.
FAILED_UNITS_IGNORE = ["SMGC@*", "*xcp-persistent-database.service", "mcelog.service"]
# attach-static-vdis is left out only when no static-VDI entry existed when it failed: its
# script, before xen-api ae4d3ec4, fails on an empty directory (a host booted with HA off)
STATIC_VDIS_UNIT = "attach-static-vdis.service"
# dmesg lines quoted as evidence under a finding, case-insensitive; never part of the verdict.
# Not a bare "read-only": every boot prints "Write protecting the kernel read-only data".
RO_FS_DMESG = ["remounting filesystem read-only", "has been set read-only", "aborting journal"]

MTU_DMESG_KEYWORDS = ["mtu", "large", "fragment"]      # whole-word, case-insensitive
DMESG_ISSUE_WORDS = ["panic", "crash", "rip", "kill"]  # whole-word, case-insensitive
DMESG_ISSUE_PHRASES = ["call trace", "timed out"]      # substring, case-insensitive
OOM_PHRASE = "out of memory"

# A dmesg line is dropped from Dmesg Content AND from MTU Issues if it contains ALL of a
# rule's substrings (case-insensitive, whitespace collapsed). One list entry = one rule.
DMESG_IGNORE_RULES = [
    ["megaraid", "firmware crash dump"],   # megaraid driver load prints "... : no"
    # the PCI core reading a NIC's Vital Product Data at probe time, e.g.
    # "ixgbe 0000:82:00.0: invalid large VPD tag 7f at offset 25091" - a firmware quirk
    # of the card's EEPROM, nothing to do with MTUs or large frames
    ["invalid large vpd tag"],
]

# --- "Log Errors" check ---------------------------------------------------------------
# Plain case-insensitive substrings (grep -F), so nothing needs escaping. Each phrase is
# reported separately, so a noisy phrase can never hide a rare one.
LOG_ERROR_PHRASES = [
    "except",                    # python tracebacks / SMAPI exceptions
    "Input/output error",
    "XENAPI_PLUGIN_FAILURE",
    "TapdiskNotRunning",         # tapdisk died under it - pairs with a core.tapdisk.* dump
]
# Each is scanned together with its rotated ".1": these rotate daily around 04:00, so
# right after a rotation the live file is nearly empty and this morning's errors are in .1.
LOG_ERROR_FILES = [
    "/var/log/SMlog",
    "/var/log/xensource.log",
]
LOG_ERROR_CONTEXT = 3            # lines of context shown either side of a match
# A matched line is not a hit if it contains ALL of a rule's substrings (case-insensitive).
# Applied in the collector, while the last hit per phrase is picked: dropping the line
# afterwards would leave an earlier, real hit of the same phrase unreported.
LOG_ERROR_IGNORE_RULES = [
    # every xapi start: check_network_reset reads /var/tmp/network-reset, which exists only
    # after xe-reset-networking, and logs the ENOENT at error level (xen-api xapi.ml,
    # "Raises exception if the file is not there and no reset is required")
    ["check_network_reset", "/var/tmp/network-reset", "enoent"],
]

# --- multipath checks -----------------------------------------------------------------
# `Multipathing` reports the xapi SETTING. These describe the paths themselves, which is a
# different question: a host printed a green "Multipathing: true" while its dmesg said
# "device-mapper: multipath: Failing path 8:48".
#
# All three state whitelists, deliberately. multipath-tools 0.4.9 (both 8.2.1 and 8.3.0,
# same build, verified in the binary's own string table 2026-08-27) prints:
#   dm_st  (%t) undef | active | failed
#   chk_st (%T) undef | ready | faulty | shaky | ghost | delayed
#   dev_st (%o) unknown | running | offline | blocked | quiesce | dead | deleting | live
# A state that is not listed here is NOT healthy - a newer multipath-tools inventing a
# state name must read as "not established", never as a pass.
MULTIPATH_OK_DM_STATES = ["active"]
MULTIPATH_OK_CHK_STATES = ["ready", "ghost"]
MULTIPATH_OK_DEV_STATES = ["running", "live"]
# 'ghost' is the standby path of an active/passive (ALUA) array: healthy by design, and
# counted separately so the line can say how many there are. Move it out of OK_CHK_STATES
# to flag ghost paths instead - correct for an active/active array, wrong for the rest.
MULTIPATH_STANDBY_CHK_STATES = ["ghost"]
# 'undef' on a path that belongs to a map means the checker has not finished its first
# probe, not that the path is bad - likeliest right after a boot or an SR plug, i.e.
# exactly when someone runs a health check. Seeing one, the collector waits and asks once
# more; if it is still undef, that is reported as found.
MULTIPATH_TRANSIENT_CHK_STATES = ["undef"]
MULTIPATH_RECHECK_DELAY = 2.0    # seconds before that single re-query
MULTIPATH_MAX_LINES = 60         # path rows listed in a detail block

# Kernel-side, timestamped path events. Deliberately NOT the per-map path_faults counter,
# which never resets until the map reloads and would leave a permanent finding behind a
# switch reboot last month; both windows below close by themselves.
#
# Scanned in the FILES below (plus their .1) *and* in the dmesg ring, which is already
# collected for `Dmesg Content` and so costs nothing extra. Neither contains the other:
# kern.log survives a reboot but spans about two rotations, while the ring covers the
# whole uptime on a quiet dom0 and wraps on a busy one. Measured on 8.3.0: path failures
# sat in the ring that were in neither kern.log file.
MULTIPATH_EVENT_PHRASES = [
    "device-mapper: multipath: Failing path",
]
MULTIPATH_EVENT_FILES = [
    "/var/log/kern.log",
]

# --- stuck mounts and the processes they take down -------------------------------------
# A mount whose server stops answering parks anything that stats it in uninterruptible
# sleep (D state), where no signal can reach it - SIGKILL included. It is not a niche
# failure: it took a pool master out of every report for days, and the script said nothing,
# because nothing it ran ever came back to say anything.
#
# The kernel has its own detector for this and it is NOT enough on its own, which is why
# the D-state scan leads rather than a dmesg phrase. Measured twice over:
#
#   * It is enabled on 8.3.0 - hung_task_timeout_secs=120, CONFIG_DETECT_HUNG_TASK=y - but
#     kernel.hung_task_warnings defaults to 10 and COUNTS DOWN, so it stops logging for
#     the rest of the uptime after ten.
#   * On the host this was built for it never fired AT ALL. 589 processes had been in D
#     state for nearly four days, and there was not one "blocked for more than" line in
#     the dmesg ring, the live kern.log, or any of its 30 rotated archives. Inference, not
#     measurement, for the why: khungtaskd counts only a task that has not been scheduled
#     since its last sweep, and a CIFS reconnect loop wakes its waiters periodically - so
#     the failure this check exists for is one the kernel is structurally quiet about.
NETWORK_FS_TYPES = [             # the ones that can hang forever waiting on a server
    "nfs", "nfs4", "cifs", "smb3", "smbfs", "ceph", "glusterfs", "fuse.glusterfs",
    "afs", "9p", "ncpfs", "lustre", "beegfs",
]
# D state on its own is NOT a fault, and reading it as one was a false positive in the
# field (issue #70, v3.11): a `vhd-util coalesce` a minute into its run was reported as
# stuck, because it was in D at two samples 5s apart - which is exactly what a process
# copying data between VHDs looks like. Every disk read is in D for some of its life.
#
# So a finding needs a second, positive fact: that the process got NOWHERE while it was
# watched. Its CPU ticks and its I/O counters must not move at all across the whole
# window - a process parked in D executes no instructions and completes no I/O, while
# anything doing real work is being woken constantly to hand off the next buffer.
#
# Age is not that fact and never was. It is how long the process has EXISTED, an upper
# bound on how long it has been wedged, so raising the floor would only have moved the
# same false positive to longer-running commands - and a backup can coalesce for an hour.
# The floor stays where it is, as a noise filter, and the report says what age means.
#
# Excluding vhd-util (or tapdisk, or dd) by name was considered and declined: a coalesce
# wedged on a dead SR is precisely the thing worth reporting, and a name list would hide
# it. The progress test keeps that case - a wedged coalesce burns no CPU.
STUCK_RECHECK_DELAY = 5          # seconds between D-state samples
STUCK_SAMPLES = 3                # samples that must ALL show it wedged, so a 10s window.
                                 # Only the first wait is paid by a host that is merely
                                 # busy: one look at its CPU counter drops it
STUCK_MIN_AGE = 60               # a process must also have existed this long to count
STUCK_MAX_LINES = 25             # stuck processes listed in the detail block, oldest first
MOUNT_PROBE_TIMEOUT = 10         # seconds a stat() of one mount point may take
MOUNT_PROBE_RESERVE = 60         # run-budget seconds kept back for everything that comes
                                 # after the probes. Every mount is probed now, dead ones
                                 # included, and each dead one costs the full timeout
                                 # above - so a host with several would leave yum and the
                                 # pool questions to time out behind it. Past this line
                                 # the rest read "not probed", which claims nothing

# Both halves of the same event, from the two sources that keep it - see the multipath
# event phrases above for why neither contains the other.
#
# These name the SERVER, which the process scan cannot. They also age out, and on the host
# above they already had: the only copies left were in kern.log.4.gz and .5.gz, four days
# back, with the ring wrapped clean past them (`dmesg | grep -i cifs` returned nothing at
# all). Reading the .gz archives was considered for exactly that case and declined - it is
# a zgrep of ~30 files on every host of every run to recover a server name that Network
# Mounts already prints from /proc/mounts, for a condition Stuck Processes already reports.
MOUNT_STALL_PHRASES = [
    # verbatim from a live 8.3.0 dom0 whose SMB server had stopped answering:
    # "CIFS VFS: Server 192.0.2.11 has not responded in 120 seconds. Reconnecting..."
    "has not responded in",
    "not responding",            # nfs: "server X not responding, still trying"
    "blocked for more than",     # the kernel's hung-task detector - see the note above on
                                 # why this one cannot be relied on, and is kept anyway
]
MOUNT_STALL_FILES = [
    "/var/log/kern.log",
]

# --- "LUN Assignments" check ----------------------------------------------------------
LUN_CHANGE_PHRASES = [
    "Warning! Received an indication that the LUN assignments on this target have changed",
]
LUN_CHANGE_FILES = [
    "/var/log/kern.log",
]

# --- "XO-Server Memory Limit" check ------------------------------------------------------
# Vates' sizing rule since XO 6.8 (docs, getting-started/troubleshooting.md): the heap limit
# is 70% of the VM's RAM, 1 GiB minimum. The docs say xo-server sets it itself; on the
# test XOA (6.9.2, xo-server 5.211.4, 2026-11-25) nothing did - no flag in the unit, its
# drop-in, the process' argv or NODE_OPTIONS, and no code in xo-server - so the process
# ran on node's own default (~50% of RAM, at most ~4 GB). The line therefore judges the
# limit the running process actually has, wherever it came from, against this rule.
XO_HEAP_TARGET_PCT = 70
XO_HEAP_MIN_MB = 1024

# --- "XOA Plugins" check ---------------------------------------------------------------
# Where xo-server looks for plugins, and what it accepts as one. Mirrors
# packages/xo-server/config.toml's `plugins.lookupPaths` and registerPlugins() in
# index.mjs: for every lookup path it takes each entry of `<path>/@xen-orchestra` starting
# `server-` and each entry of `<path>` starting `xo-server-`, and the remainder of the
# entry name IS the plugin's name. First path that has a name wins.
#
# In XO's OWN order - xo-server keeps the first path that has a name, so the scan must walk
# them as it does: config.toml's lookupPaths is ['./node_modules', '../',
# '/usr/local/lib/node_modules'] (checked on the test XOA), and two of those are relative
# to the process' cwd, which for a systemd unit with no WorkingDirectory - and
# xo-server.service sets none - is "/". Hence /node_modules and / first: neither holds a
# plugin on a stock appliance, and a copy there under a stock name is the one XO loads.
XO_PLUGIN_LOOKUP_PATHS = ["/node_modules", "/", "/usr/local/lib/node_modules"]
# where xoa-updater installs Vates' own plugins: a stock name anywhere else is not theirs
XO_PLUGIN_STOCK_DIR = "/usr/local/lib/node_modules"
XO_PLUGIN_PREFIX = "xo-server-"
XO_PLUGIN_SCOPE_DIR = "@xen-orchestra"
XO_PLUGIN_SCOPE_PREFIX = "server-"

# The plugin names Vates ships, as a FALLBACK and not as the answer. A run reads
# xoa-updater's own `getLocalManifest` first and unions those names in, so a plugin Vates
# adds after this list was written is not reported as somebody else's; this list is what
# is left when the updater is down, unregistered or timing out.
#
# Read off a stock appliance (XOA 6.7.1, xo-server 5.207.2, 2026-09-11) and cross-checked
# against packages/xo-server-* in vatesfr/xen-orchestra. `cloud` is a retired Vates plugin
# that is no longer installed but still leaves an `xo:plugin-metadata:cloud` record
# behind. `test-plugin` is deliberately absent: it is a development fixture in Vates' repo
# that XOA does not ship, so an appliance carrying it has had something done to it.
XOA_STOCK_PLUGINS = [
    "audit",
    "auth-github",
    "auth-google",
    "auth-ldap",
    "auth-oidc",
    "auth-saml",
    "backup-reports",
    "cloud",
    "ipmi-sensors",
    "load-balancer",
    "netbox",
    "netdata",
    "openmetrics",
    "perf-alert",
    "sdn-controller",
    "telemetry",
    "transport-email",
    "transport-icinga2",
    "transport-nagios",
    "transport-slack",
    "transport-xmpp",
    "usage-report",
    "web-hooks",
    "xoa",
]

CRASH_IGNORE_FILE = ".sacrificial-space-for-logs"   # file in /var/crash that is not a crash
COREDUMP_DIR = "/var/lib/systemd/coredump"          # anything here means a dom0 process died
COREDUMP_MAX_LINES = 50          # coredumps listed in the detail block (newest first)
PKG_DIFF_MAX_LINES = 100         # mismatched yum packages listed
XOSTOR_QCOW2_MAX_LINES = 50      # qcow2 VDIs on XOSTOR listed
# packages whose installed versions 'XOSTOR Packages' lists on every host, in print order
XOSTOR_PACKAGES = (
    "kmod-drbd", "drbd", "drbd-utils", "drbd-reactor", "linstor-satellite",
    "linstor-controller", "linstor-client", "python-linstor", "xcp-ng-linstor",
)
UPDATE_MIRROR_REDIRECTOR = "mirrors.xcp-ng.org"   # the mirrorbits host the XCP-ng repos use
UPDATE_MIRROR_TIMEOUT = 10       # seconds per request to the redirector or one mirror
UPDATE_MIRROR_BUDGET = 60        # seconds for the whole mirror probe on one host
UPDATE_MIRROR_MAX_PROBES = 6     # mirrors fetched from, of those the redirector hands out
XS_UPDATE_SYNC_MAX_DAYS = 14     # a XenServer pool's 'no missing patches' is only believed
                                 # this long after its last sync with the update channel
XS_UPDATES_MAX_LINES = 50        # missing XenServer updates listed
CERT_EXPIRY_WARN_DAYS = 30       # a certificate this close to its expiry date is flagged
CERT_FILES = [                   # (path on every host, what it is), read by TLS Certificates
    ("/etc/xensource/xapi-ssl.pem", "host"),        # what XO and API clients connect to
    ("/etc/xensource/xapi-pool-tls.pem", "pool"),   # pool-internal, 8.2 and later
]
CERT_CA_DIR = "/etc/stunnel/certs"   # CA certificates installed with pool-install-ca-certificate
XOA_CERT_TIMEOUT = 5             # seconds for the TLS handshake with one of xo-server's ports
XOSTOR_VG = "linstor_group"      # the LVM volume group XOSTOR builds its storage pool on
# XOSTOR Node Free Space: one node's share of a LINSTOR storage pool ('linstor sp l') is
# what a new replica placed there, or a thin volume growing there, draws on - the SR's
# overall physical-utilisation can look fine while one node is full and its volumes stall
XOSTOR_SP_MIN_FREE_PCT = 10      # a node with less than this % of its pool free is flagged
XOSTOR_SP_MAX_SPREAD_PCT = 20    # used % of the fullest node minus that of the emptiest,
                                 # in points, past which the pool reads as unbalanced...
XOSTOR_SP_SPREAD_MIN_USED_PCT = 50   # ...once the fullest node is at least this % used
DMESG_MAX_LINES = 80             # lines of a dmesg detail block (Dmesg Content, OOM Events);
                                 # the newest are kept, and the rollup runs first
DMESG_ROLLUP_MIN = 3             # consecutive copies of one dmesg message folded into a
                                 # 'repeated N times' line from this many; fewer print in full

# Which per-host checks run on SLAVES in pool mode. The master always runs everything, and
# so does single mode / a solo host run; these toggles exist only to keep a sweep short.
POOL_RUN = {
    "dom0_disk_usage": True,
    "read_only_filesystems": True,
    "dom0_memory": True,
    "mtu_issues": True,
    "dmesg_content": True,
    "oom_events": True,
    "crash_logs_present": True,
    "coredumps_present": True,
    "failed_units": True,
    "tap_ctl_list": True,
    "task_timeout_override": True,
    "lacp_negotiation": True,
    "multipath_health": True,
    "multipath_events": True,
    "stuck_processes": True,
    "mount_stalls": True,
    "network_mounts": True,
    "silly_mtus": True,
    "dns_gw_non_mgmt_pifs": True,
    "overlapping_subnets": True,
    "duplicate_ips": True,
    "log_errors": True,
    "lun_assignments": True,
    "smapi_hidden_leaves": False,
    "rebooted_after_updates": True,
    "yum_patch_level": True,
    "xostor_versions": True,
    "xostor_missing_devices": True,
    "update_mirror_access": True,
    "tls_certificates": True,
}
