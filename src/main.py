# -*- coding: utf-8 -*-
"""Argument handling and the shape of a run.

Collection and rendering are two phases: every host is gathered first, then the whole
report is written. That is what lets the Pool Status section state reachability before
the per-host blocks appear, and it is why one broken host cannot leave a half-printed
section behind it.

It is also what lets the gathering run several hosts at a time without moving a line of
output: the report is written afterwards, from run.hosts in order, so the concurrency is
a wall-clock change and nothing else.

The '== XOA Status ==' section is the same idea taken one step further. It asks the
appliance about itself and shares nothing with the pool, so it runs on its own thread from
the moment the target is known and is printed LAST, after the hosts. It used to run at
render time and print first: ~2.9s spent after every host had already answered, in front
of results that had been ready the whole time.
"""

import atexit
import getopt
import os
import signal
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, wait as futures_wait
from typing import Any

import checks
import colors
import config
import model
import parsers
import report
import result
import runcmd
import transport
import xoa
import xodb

# Laid out the way every other command-line tool on these boxes lays it out: the flag
# first and the sentence after it, so the switches can be read down the left edge in one
# glance. The prose that used to carry them ('Use -f to ...') read as a paragraph and had
# to be searched.
USAGE_XOA = """Usage: %(prog)s [OPTION]... [pool_master_or_host[:ssh_port] [root_password]]
Health-check every host of an XCP-ng pool, from a Xen Orchestra appliance.

All arguments are optional. With no host, the enabled pools in xo-server-db
are listed to pick from - a single enabled pool, or a non-interactive run,
takes the first. With no password, it is looked up in xo-server-db. Every host
in the pool is checked unless -s says otherwise. A host may also be given the
way XO shows it, https:// and all; the port in such an address is the one XO
reaches xapi on, so ssh still goes to port 22.

  -f, --filter          only print checks that flagged; passing and
                        informational lines are hidden, sections included
  -s, --single          check only the given host, not the other pool members
  -n, --name=NAME       pick the pool from xo-server-db by name instead of
                        being prompted: the first pool whose name contains
                        NAME, matched anywhere and ignoring case, so
                        '-n sec' matches 'XEN-SECONDARY'
  -c, --command=CMD     run CMD on every reachable pool host and print what
                        each one said, instead of the health report: no
                        checks are run and no verdict is reached, so the
                        exit status is always 0. Cannot be used with --json
      --json            print the run as one JSON document instead of a
                        report, for cron and monitoring: same checks, same
                        exit code, -f narrows it the same way, and anything
                        that is not the document goes to stderr
  -h, --help            print this help and exit

Exit status: 0 if every check passed, 1 if any flagged, 2 on a usage error.

Examples:
  %(prog)s 192.168.1.5
  %(prog)s 192.168.1.6 'mypass'
  %(prog)s -s 192.168.1.7 'mypass'
  %(prog)s -n sec
  %(prog)s -f -n 'xen-main'
  %(prog)s -c 'cat /etc/resolv.conf'
  %(prog)s --json -n sec
"""

USAGE_HOST = """Usage: %(prog)s [OPTION]... [root_password]
Health-check this XCP-ng host, and the rest of its pool given a root password.

This host is always checked, using local commands - no ssh and no password
needed. The other pool members are checked too if a root password is given:
they are reached over ssh, which needs nothing installed to be handed a
password. Pool members share the master's root password, so one
password covers the pool. With no password and a terminal you are asked for
one; blank, or no terminal (cron, pipe), just checks this host and says so in
the Pool Status section. Prefer the prompt over the argument - an argument is
visible in 'ps' and lands in your shell history. Pool-level results are
reported either way, since xapi answers those from any pool member.

  -f, --filter          only print checks that flagged; passing and
                        informational lines are hidden, sections included
  -s, --single          skip the pool-level section, report on this host alone
      --json            print the run as one JSON document instead of a
                        report, for cron and monitoring: same checks, same
                        exit code, -f narrows it the same way, and anything
                        that is not the document goes to stderr
  -h, --help            print this help and exit

Exit status: 0 if every check passed, 1 if any flagged, 2 on a usage error.

Examples:
  %(prog)s
  %(prog)s -f
  %(prog)s 'mypass'
  %(prog)s --json
"""


def usage(run_env, code=2):
    """-h goes to stdout and exits 0; usage ERRORS go to stderr and exit 2.

    2 rather than 1 matters: 1 is what a perfectly valid run returns when a check flags,
    so a wrapper or cron job could not otherwise tell a typo from a sick pool.
    """
    # Run as `python3 <(curl ...)` - the documented one-liner - argv[0] is /dev/fd/63, and
    # a usage block that calls itself '63' helps nobody
    prog = os.path.basename(sys.argv[0] or "")
    if not prog.endswith(".py"):
        prog = "health.py"
    text = (USAGE_HOST if run_env == "host" else USAGE_XOA) % {"prog": prog}
    (sys.stdout if code == 0 else sys.stderr).write(text)
    sys.exit(code)


def detect_run_env():
    """XCP-ng and XenServer dom0 both set ID=xenenterprise in /etc/os-release, which
    nothing else does. Deliberately not keyed on 'does xe exist': an XOA with the CLI
    installed would then be misread as a host, and a real host with a broken xe deserves
    a clear error rather than a silent fall-back into the XOA path."""
    try:
        with open("/etc/os-release", "r") as fh:
            text = fh.read()
    except (IOError, OSError):
        return "xoa"
    values = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    name = values.get("NAME", "")
    if (values.get("ID") == "xenenterprise"
            or name.startswith("XCP-ng") or name.startswith("XenServer")):
        return "host"
    return "xoa"


def _host_spec(with_smapi):
    return {
        "want": ["host"],
        "crash_ignore_file": config.CRASH_IGNORE_FILE,
        "coredump_dir": config.COREDUMP_DIR,
        "xostor_vg": config.XOSTOR_VG,
        "tls_certs": {"files": config.CERT_FILES, "ca_dir": config.CERT_CA_DIR},
        "update_mirror": {"redirector": config.UPDATE_MIRROR_REDIRECTOR,
                          "timeout": config.UPDATE_MIRROR_TIMEOUT,
                          "budget": config.UPDATE_MIRROR_BUDGET,
                          "max_mirrors": config.UPDATE_MIRROR_MAX_PROBES},
        "smapi": bool(with_smapi),
        "log_scan": {"files": config.LOG_ERROR_FILES,
                     "phrases": config.LOG_ERROR_PHRASES,
                     "context": config.LOG_ERROR_CONTEXT,
                     "ignore": config.LOG_ERROR_IGNORE_RULES},
        "lun_scan": {"files": config.LUN_CHANGE_FILES,
                     "phrases": config.LUN_CHANGE_PHRASES,
                     "context": config.LOG_ERROR_CONTEXT},
        "multipath_scan": {"files": config.MULTIPATH_EVENT_FILES,
                           "phrases": config.MULTIPATH_EVENT_PHRASES,
                           "context": config.LOG_ERROR_CONTEXT},
        "multipath": {"transient": config.MULTIPATH_TRANSIENT_CHK_STATES,
                      "recheck_delay": config.MULTIPATH_RECHECK_DELAY},
        "mount_stall_scan": {"files": config.MOUNT_STALL_FILES,
                             "phrases": config.MOUNT_STALL_PHRASES,
                             "context": config.LOG_ERROR_CONTEXT},
        "stuck": {"recheck_delay": config.STUCK_RECHECK_DELAY,
                  "samples": config.STUCK_SAMPLES,
                  "min_age": config.STUCK_MIN_AGE,
                  "max_lines": config.STUCK_MAX_LINES},
        "mount_probe": {"types": config.NETWORK_FS_TYPES,
                        "probe_timeout": config.MOUNT_PROBE_TIMEOUT,
                        "probe_reserve": config.MOUNT_PROBE_RESERVE},
    }


def _pool_spec(controllers, backup_scope=False):
    return {
        "want": ["pool", "yumcheck"],
        "controllers": controllers,
        "qcow2_max": config.XOSTOR_QCOW2_MAX_LINES,
        # the pool's VM and SR uuids, for telling which XO backup jobs touch it - asked
        # only from XOA, the one place that has the jobs to compare them with
        "backup_scope": backup_scope,
        # the VMs on XOSTOR and the pool's NBD networks, for XOSTOR NBD Backups - same
        # reason, the jobs are on the XOA
        "xostor_nbd": backup_scope,
    }


def _merge(a, b):
    merged = dict(a)
    for key, value in b.items():
        if key != "want":
            merged[key] = value
    merged["want"] = list(a.get("want", [])) + list(b.get("want", []))
    return merged


class Run(object):
    def __init__(self):
        self.run_env = detect_run_env()
        self.filter_output = False
        self.pool_mode = True
        self.name_filter = ""
        self.run_cmd = ""         # -c: a command to run on every host INSTEAD of the report
        self.json_output = False
        self.seed = ""
        self.seed_uuid = ""       # the seed's own INSTALLATION_UUID, from discovery
        self.server = None        # the pool's xo-db record, when there is one
        self.password = ""
        self.password_after_name = False   # the password was the argument after -n
        self.pw_has_backslash = False
        self.host_sweep = False
        self.transport = None  # type: Any     # a transport.Transport once discovered
        self.hosts = []
        self.pool = model.Pool()
        self.master_address = ""
        self.master_name = ""
        self.pool_name = ""
        self.pool_cmd_host = ""
        self.pool_size = 0
        self.all_addresses = []
        self.host_names = {}      # address -> xapi hostname, for EVERY pool member
        self.state_db = None      # set when the host list came from a state.db, not xapi

    def host_solo(self):
        """On a hypervisor with nothing else reachable. This, not the run environment, is
        what the checks ask: a host WITH a password behaves exactly like an XOA run."""
        return self.run_env == "host" and not self.host_sweep

    def host_by_address(self, address):
        for host in self.hosts:
            if host.address == address:
                return host
        return None

    def master_manifest(self):
        master = self.host_by_address(self.master_address)
        if master is None:
            return ""
        f = master.fact("rpm_manifest")
        return f.value if f.ok else ""

    def parse_args(self, argv):
        try:
            opts, args = getopt.gnu_getopt(
                argv, "fhsn:c:",
                ["filter", "help", "single", "name=", "command=", "json"])
        except getopt.GetoptError as exc:
            sys.stderr.write("%s\n" % exc)
            usage(self.run_env)
            return []          # not reached: usage() exits
        for opt, value in opts:
            if opt in ("-f", "--filter"):
                self.filter_output = True
            elif opt in ("-h", "--help"):
                usage(self.run_env, 0)
            elif opt in ("-s", "--single"):
                self.pool_mode = False
            elif opt in ("-n", "--name"):
                if not value.strip():
                    # every later test of -n is "if run.name_filter", so an empty one would
                    # read as no -n at all - and the password after it as the host, printed
                    # in the banner and handed to DNS
                    sys.stderr.write("ERROR: -n/--name needs a pool name.\n")
                    usage(self.run_env)
                self.name_filter = value
            elif opt in ("-c", "--command"):
                if not value.strip():
                    # an empty -c would read as no -c and run the whole health report
                    sys.stderr.write("ERROR: -c/--command needs a command to run.\n")
                    usage(self.run_env)
                self.run_cmd = value
            elif opt == "--json":
                self.json_output = True
        if len(args) > 2:
            usage(self.run_env)
        if self.run_cmd and self.json_output:
            # The document is a health check's shape: every entry is a Line with a status
            # and an explicit 'flags', and doc['flagged']/'exit_code' are summed from them.
            # -c reports no verdict by design, so it has nothing to put there - and a
            # consumer reading 'flagged': false off a document that judged nothing would
            # conclude the pool was healthy. Refuse rather than emit that.
            sys.stderr.write(
                "ERROR: --json describes a health check, and -c/--command runs a command "
                "and reaches\n       no verdict, so there is nothing for the document to "
                "report. Use -c on its own.\n")
            usage(self.run_env)
        return args


def notice(run, text):
    """A message the rendered report puts on stdout.

    Under --json stdout carries the document and nothing else, so these go to stderr
    instead: a consumer's stdout is then either a whole valid document or empty, never a
    mixture that fails to parse for a reason it cannot see.
    """
    (sys.stderr if run.json_output else sys.stdout).write(text)


_PROGRESS_LOCK = threading.Lock()


def progress_enabled():
    """Live progress is for a person watching a terminal, and for nobody else.

    stderr only, and only when it is a tty: stdout carries the report (or the --json
    document) and does not change, and a captured, piped or cron run gets exactly the bytes
    it got before - which is also what keeps the old-vs-new regression diffs honest.
    """
    try:
        return bool(sys.stderr.isatty())
    except (AttributeError, ValueError):
        return False


def progress(text):
    """One whole line at a time - every host worker writes here.

    Between the banner and the first line of the report the run makes one ssh call to
    discover the pool and then one per host, each of which may take REMOTE_CMD_TIMEOUT,
    and the report cannot start until the last one is in. Printing nothing in the
    meantime makes a slow host indistinguishable from a wedged script: it was read as one
    and killed twice before the collectors had run out of their own budget.
    """
    if not progress_enabled():
        return
    with _PROGRESS_LOCK:
        sys.stderr.write(text)
        sys.stderr.flush()


def print_banner(run, host, name):
    """Every run names what it is about to check, before any of the slow work.

    The paths that pick silently - the sole enabled pool, and cron/pipe runs - are exactly
    the ones where this line is the only record of which pool was taken.
    """
    if name:
        notice(run, "Checking pool: %s\n" % colors.green("%s (%s)" % (name, host)))
    else:
        notice(run, "Checking host: %s\n" % colors.green(host))
    # -f is asked for when the answer is wanted in as few lines as possible, and the very
    # next thing it prints is a heading; a full report keeps the separator
    if not run.filter_output:
        notice(run, "\n")


def require_root(run_env):
    """Both environments need root, for different reasons - and say which.

    On a hypervisor, xe / dmesg / the logs would otherwise fail one at a time and the run
    would blame the toolstack for what is really a missing sudo.

    On XOA the appliance's own login user is 'xoa', not root, so this is the FIRST thing a
    new user hits. Measured on the appliance (Debian 12): xo-server-db cannot stat
    /etc/xo-server/config.toml (EACCES - the directory has no execute bit for others), so
    every lookup answers nothing and the run used to conclude 'no enabled hosts found in
    xo-db' on an XOA with five pools; a bare host argument read as 'not in xo-db'; and
    with a host AND a password the pool was checked but the XOA section printed sudo's
    own 'a terminal is required' as an 'XOA Check' finding and could not read dmesg
    (kernel.dmesg_restrict), so no non-root run could ever be clean. Nothing here can be
    established without root, so nothing is attempted.

    'sudo python3 <(curl ...)' is not the fix, and the message says so: sudo closes the
    descriptor the process substitution opens, and python3 reports /dev/fd/63 as missing.
    """
    if xoa.running_as_root():
        return True
    if run_env == "host":
        sys.stderr.write("ERROR: this must run as root on an XCP-ng host (it reads dom0 "
                         "logs and talks to xapi).\n")
    else:
        sys.stderr.write(
            "ERROR: this must run as root on XOA: the pool list and root passwords come out of\n"
            "       xo-server-db, and 'xoa check' and dmesg need root too. Become root first\n"
            "       (sudo -i) and run it again - note that 'sudo python3 <(curl ...)' does not\n"
            "       work, because sudo closes the descriptor the <( ) opens.\n")
    return False


def _xodb_unreadable(consequence):
    """xo-server-db answered nothing and said why: report THAT - never 'no pools' or 'not
    in xo-db', which are claims about a db nobody read. Exits 1."""
    sys.stderr.write("ERROR: could not read xo-server-db (%s), so %s\n"
                     % (xodb.read_error(), consequence))
    sys.exit(1)


def _known_as(server, how):
    """How xo-db knows an address, for the message that refuses it as a password."""
    if how == "member":
        return "the address of a member of pool '%s' in xo-server-db" % server.name
    if how == "dns":
        return ("an address of pool '%s' (xo-server-db has it as %s, which resolves to it)"
                % (server.name, xodb.db_address(server.record)))
    return "the address of pool '%s' in xo-server-db" % server.name


def _server_record(run):
    """The pool's xo-db record, looked up the first time something needs it: a run given
    a host and its password never had to, and most runs never ask."""
    if run.server is None:
        run.server = xodb.server_for_host(run.seed)[0] or {}
    return run.server


def resolve_target_xoa(run, args):
    """Pick a pool / take the host argument, then find a password for it.

    False if there is no way to give ssh a password at all, which is not fatal: the
    appliance's own section is still worth printing, and is still the truth.
    """
    if run.name_filter and len(args) > 1:
        sys.stderr.write("ERROR: -n/--name looks the host up in xo-server-db, so it takes "
                         "at most a password after it.\n")
        usage(run.run_env)

    # With one trailing argument the two readings are indistinguishable by shape and it is
    # read as a password - so '-n sec 192.168.1.5' used to try to log into the -n-matched
    # pool using an address as the password, surfacing as an authentication failure a long
    # way from the cause. Only xo-db can tell them apart: nobody's root password is one of
    # their own pool addresses. Those include the addresses of a pool stored by name, and
    # its slaves': '-n a01 192.0.2.60' against a record holding xcp-a01... was
    # taken for a password. The argument itself is never looked up in DNS - it may be one.
    if run.name_filter and len(args) == 1:
        clash, how = xodb.enabled_server_for(args[0], resolve_want=False)
        if clash is not None:
            sys.stderr.write(
                "ERROR: '%s' is %s, but the value after\n"
                "       -n/--name is read as a password, not a host - -n already selects the pool.\n"
                "       Use either '-n %s' or the host '%s', not both.\n"
                % (args[0], _known_as(clash, how), run.name_filter, args[0]))
            usage(run.run_env)
        run.password_after_name = True

    selected = None
    if run.name_filter or not args:
        code, selected = xodb.select_pool(run.name_filter)
        if code == xodb.SELECT_QUIT:
            sys.stderr.write("Aborted.\n")
            sys.exit(0)
        if code == xodb.SELECT_NO_MATCH:
            sys.exit(1)
        if code == xodb.SELECT_UNREADABLE:
            _xodb_unreadable("there is no pool list to pick from.\n       Provide the pool "
                             "master's IP and root password as arguments instead.")
        if code == xodb.SELECT_NONE or selected is None:
            sys.stderr.write("No host IP provided and no enabled hosts found in xo-db, "
                             "please provide a host IP as an argument\n")
            sys.exit(1)
        args = [selected.host] + list(args)

    if selected is not None:
        # a picker-chosen host is a server record's `host`, read the way XO reads it: it
        # may carry a scheme, and a ':port' that is the XAPI HTTPS port XO connects on -
        # not an ssh port, so it is stripped for ssh and we stay on 22
        host = parsers.xo_server_address(selected.host)[0]
        run.transport.ssh_port = 22
        run.server = selected.record
        if not host:
            # 'https://' with nothing after it: ssh handed an empty host prints its own
            # usage text, which says nothing about where the address came from
            sys.stderr.write("ERROR: the address xo-server-db holds for pool '%s' names no "
                             "host.\n       Fix it in XO, or give the master's IP as an "
                             "argument instead.\n" % selected.name)
            sys.exit(1)
    elif parsers.has_url_scheme(args[0]):
        # given the way XO shows a pool's address - 'https://10.0.0.5', copied out of its
        # list of servers - and read the way XO reads one. The port of such an address is
        # the one xapi answers on, not sshd's, so ssh stays on 22 here too
        host = parsers.xo_server_address(args[0])[0]
        run.transport.ssh_port = 22
        if not host:
            sys.stderr.write("ERROR: '%s' names no host.\n" % args[0])
            usage(run.run_env)
    else:
        host, port = parsers.split_host_port(args[0])
        run.transport.ssh_port = port or 22
    run.seed = host

    run.pool_name = selected.name if selected else xodb.pool_name_for_host(host)
    print_banner(run, host, run.pool_name)

    if not run.transport.enable_password_auth(run.run_env):
        # not an exit: the appliance's own section needs no pool access, and on the
        # offline XOA this fires on it is the half of the report that can still be
        # produced. main() takes it from here - see xoa_only_report().
        return False

    if len(args) == 2:
        run.password = args[1]
    else:
        # the picked record's own password, or the record this address belongs to - by
        # its host field, by XO's list of the pool's members, or by DNS for a pool stored
        # by name. A member's address finds the pool's password: every member shares it.
        if run.server is None:
            run.server = xodb.server_for_host(host)[0]
        user = xodb.record_user(run.server)
        if user and user != "root":
            # XO logs in to xapi as this user; its password is not root's, and sending it
            # to sshd as root's would read as a wrong root password (and hand that
            # account's password to a root login attempt)
            sys.stderr.write("ERROR: xo-db holds the credentials of xapi user '%s' for %s, "
                             "not root's.\n       Give the root password as an argument "
                             "instead.\n" % (user, host))
            sys.exit(1)
        password, has_backslash = xodb.record_password(run.server)
        run.pw_has_backslash = has_backslash
        if not password:
            if xodb.read_error():
                # the same distinction as the picker's: 'not found' is a statement about
                # the db's contents, which were never seen
                _xodb_unreadable("no password could be looked up for %s.\n       Provide "
                                 "the root password as a second argument instead." % host)
            notice(run, "Host IP not found in xo-db, please manually provide a "
                        "password, or check that the IP is the master host and not "
                        "a slave\n")
            sys.exit(1)
        run.password = password
    run.transport.password = run.password
    return True


def resolve_target_host_mode(run, args):
    """On a hypervisor the target is this machine, so the only positional that makes sense
    is the root password for the OTHER pool members. A second one would have been a host,
    which is not selectable - saying so beats failing later with an auth error."""
    if run.name_filter:
        sys.stderr.write("ERROR: -n/--name picks a pool out of xo-server-db, which only "
                         "exists on XOA.\n")
        usage(run.run_env)
    if run.run_cmd:
        # XOA-only, like -n. There it earns its place by carrying the pool selection and
        # the root password out of xo-server-db, so a sweep needs no inventory and no
        # credentials. On a hypervisor neither exists: the command would run on this one
        # host, or on the others only if a password were typed at the prompt - which is
        # an ssh loop with extra steps, from a machine that already has a root shell.
        sys.stderr.write("ERROR: -c/--command is an XOA feature: it runs a command across "
                         "a pool using the\n       host list and root password from "
                         "xo-server-db, neither of which exists here.\n"
                         "       You already have a root shell on this host.\n")
        usage(run.run_env)
    if len(args) > 1:
        sys.stderr.write("ERROR: running on an XCP-ng host, so the host to check is this "
                         "one and cannot be chosen.\n"
                         "       The only argument accepted here is the root password of "
                         "the other pool members.\n")
        usage(run.run_env)
    return args[0] if args else ""


def prepare_host_sweep(run, argument_password):
    """Decide whether this run can also check the other pool members, and with what.

    A hypervisor has no xo-server-db to look a password up in, so it comes from the
    command line or from asking - and asking only makes sense with a terminal, so cron and
    piped runs quietly check this host alone instead of hanging on a prompt. No password
    is not an error: it is the documented single-host behaviour, and Pool Status says so.
    """
    if not run.pool_mode or run.pool_size <= 1:
        return
    password = argument_password
    if not password:
        try:
            interactive = sys.stdin.isatty()
        except (AttributeError, ValueError):
            interactive = False
        if interactive:
            import getpass
            # to stderr, like the pool picker's prompt, so it never lands in redirected
            # output; getpass does not echo, so the newline the user typed is swallowed
            sys.stderr.write("This pool has %d hosts. Root password to check the others "
                             "(blank = this host only): " % run.pool_size)
            sys.stderr.flush()
            try:
                password = getpass.getpass("")
            except EOFError:
                # end of input is the blank answer; a ctrl-C is a stop, and goes on up to
                # entry() like one anywhere else
                password = ""
            sys.stderr.write("\n")
    if not password:
        return
    if not run.transport.enable_password_auth(run.run_env):
        sys.stderr.write("ERROR: %s.\n" % run.transport.auth_error)
        sys.stderr.write("Continuing with this host only.\n")
        return
    run.password = password
    run.transport.password = password
    run.host_sweep = True


def discovery_spec():
    """What the discovery call asks for.

    HEALTH_HOST_LIST=statedb takes the host list from the seed's state.db even when xapi
    would have answered. That path is otherwise only reached on a pool whose toolstack is
    down, so this is how it is diffed against xapi's answer on a healthy one - and the
    only way to exercise it on a multi-host pool without stopping anybody's xapi.
    """
    spec = {"want": ["pool_hosts"]}  # type: dict
    pinned = os.environ.get("HEALTH_HOST_LIST", "")
    if pinned not in ("", "xapi", "statedb"):
        sys.stderr.write("Warning: ignoring HEALTH_HOST_LIST=%s (expected xapi or statedb).\n"
                         % pinned)
    elif pinned == "statedb":
        spec["host_list"] = "statedb"
    return spec


def _host_records(run, payload, forced):
    """The pool's members: xapi's answer, or failing that the seed's saved database.

    xapi not answering used to end the run here, before a single host was looked at -
    on exactly the pools that most need looking at, since a master change that fails
    part way leaves xapi down or refusing on every member. The database xapi would have
    answered from is a file that every member keeps, so the run carries on from that,
    checks whatever it can on each host without xapi, and says where the list came from.
    """
    listed = result.wrap(payload, "pool_hosts")
    if listed.ok and not forced:
        return parsers.parse_host_list(listed.value)
    saved = result.wrap(payload, "pool_hosts_db")
    stopped = payload.get("__incomplete__")
    if stopped and "pool_hosts_db" not in payload and not listed.ok:
        # it got stuck before it could answer: what it was stuck on is the fault to look
        # at, where "not collected" names nothing
        sys.stderr.write("ERROR: Could not retrieve pool host addresses from '%s': %s\n"
                         % (run.seed or "this host", stopped))
        if "pool_hosts" in payload and not forced:
            sys.stderr.write("       xapi had not answered either: %s\n" % listed.error)
        sys.exit(1)
    if not saved.ok:
        sys.stderr.write("ERROR: Could not retrieve pool host addresses from '%s': %s\n"
                         "       and its saved copy of the pool database could not be read "
                         "either: %s\n"
                         % (run.seed or "this host", listed.error, saved.error))
        sys.exit(1)
    run.state_db = {"forced": forced, "reason": listed.error,
                    "path": saved.value.get("path"), "saved": saved.value.get("saved")}
    records = parsers.host_records_from_state_db(saved.value.get("hosts"))
    if not forced:
        progress("  xapi did not answer (%s)\n  read %d host(s) from its %s instead\n"
                 % (listed.error, len(records), saved.value.get("path")))
    return records


def _own_address(payload, records):
    """This host's address in host mode: xapi's answer, else its own row in the saved
    database - found by the INSTALLATION_UUID the collector read off disk, so it cannot
    be some other member's. None if neither says."""
    address = result.wrap(payload, "self_address")
    if address.ok and address.value:
        return address.value, None
    uuid = result.wrap(payload, "self_uuid")
    if uuid.ok:
        for rec in records:
            if rec["uuid"] == uuid.value and rec["address"]:
                return rec["address"], None
    return None, address.error


def discover(run):
    """Phase A: one call to the seed for the pool's host list and our own identity."""
    spec = discovery_spec()
    progress("Asking %s for the pool's host list...\n" % (run.seed or "this host"))
    try:
        if run.run_env == "host":
            payload = run.transport.collect_local(spec)
        else:
            payload = run.transport.collect(run.seed, spec)
    except transport.CollectError as exc:
        sys.stderr.write("ERROR: Could not retrieve pool host addresses from '%s': %s\n"
                         % (run.seed or "this host", exc))
        if run.password_after_name and "Permission denied" in str(exc):
            # the one reading xo-db could not settle: an address it does not know - a
            # slave of a pool stored by name, on an XO too old to list members - went in
            # as the password. Said without echoing it, since it may really be one.
            sys.stderr.write("       With -n/--name the one argument after it is the root "
                             "password, not a host.\n")
        sys.exit(1)

    records = _host_records(run, payload, spec.get("host_list") == "statedb")
    self_uuid = result.wrap(payload, "self_uuid")
    if self_uuid.ok and self_uuid.value:
        run.seed_uuid = self_uuid.value

    if run.run_env == "host":
        address, why = _own_address(payload, records)
        if not address:
            sys.stderr.write("ERROR: could not get this host's address from xapi "
                             "(is the toolstack running?): %s\n"
                             "       and this host is not in its own saved copy of the pool "
                             "database either\n" % why)
            sys.exit(1)
        run.seed = address
        run.transport.local_address = address
        name = result.wrap(payload, "hostname")
        shown = ("%s (%s)" % (name.value, address)
                 if name.ok and name.value else address)
        print_banner(run, shown, "")

    hosts = []
    for rec in records:
        if not rec["address"]:
            sys.stderr.write("Warning: pool host %s has no address in the host list; "
                             "skipping it\n" % rec["uuid"])
            continue
        hosts.append(model.Host(rec["address"], rec["uuid"], rec["hostname"],
                                rec["enabled"], rec["multipathing"]))
    if not hosts:
        sys.stderr.write("ERROR: Could not retrieve pool host addresses from '%s'.\n"
                         % run.seed)
        sys.exit(1)

    run.pool_size = len(hosts)
    run.all_addresses = [h.address for h in hosts]
    # every member's name while the whole pool is in hand: a solo run narrows the list
    # to this machine, and the XOSTOR controller may be a host it never looks at
    run.host_names = dict((h.address, h.hostname) for h in hosts if h.hostname)

    # the seed's own pool.conf names the master outright, whether we are it or not - and
    # it stays truthful when the toolstack is wedged, which is why it is read rather than
    # xapi being asked
    conf = result.wrap(payload, "pool_conf")
    role, master = parsers.parse_pool_conf(conf.value if conf.ok else "")
    if role == "master":
        # pool.conf says only "master" - it carries no address - so the seed stands in for
        # one. That address is whatever was dialled, which on a master with a secondary
        # network need not be the address xapi publishes in host-list; every later
        # comparison is against that published address, so resolve the seed to its own
        # host record and prefer what xapi calls it.
        run.master_address = run.seed
        if run.seed_uuid:
            for host in hosts:
                if host.uuid == run.seed_uuid:
                    run.master_address = host.address
                    break
    elif role == "slave":
        run.master_address = master

    # Name the master from xapi's host record here, while the WHOLE pool is still in hand:
    # a solo run narrows the list to this machine, and the master it names may be a host
    # this run never looks at - or cannot reach at all.
    for host in hosts:
        if host.address == run.master_address:
            run.master_name = host.hostname
    return hosts


def _collect_one(run, host, pool_spec):
    """Gather one host. Anything it wants said is RETURNED, not printed.

    A worker thread writing straight to stderr would interleave the messages in whatever
    order the hosts happened to finish, which is not reproducible between runs; the caller
    writes them out in host order instead.
    """
    # is_master is already settled (see main): it decides which checks run for this
    # host, and therefore what has to be collected for them
    spec = _host_spec(with_smapi=(not run.pool_mode or host.is_master
                                  or config.POOL_RUN["smapi_hidden_leaves"]))
    if run.pool_mode and host.address == run.pool_cmd_host:
        spec = _merge(spec, pool_spec)
    note = ""
    started = _now()
    try:
        host.payload = run.transport.collect(host.address, spec)
    except transport.CollectError as exc:
        host.error = str(exc)
        note = "Failed when trying to check %s: %s\n" % (host.address, exc)
    host.local_now = _now()
    incomplete = (host.payload or {}).get("__incomplete__")
    if incomplete:
        note = "Only part of %s was checked: %s\n" % (host.address, incomplete)
    # whichever way it went, say so now: the note is held back until every host is in, and
    # by then the thing worth knowing - which host the run was waiting on - has passed
    progress("  %s %s (%.1fs)\n" % (host.address,
                                    "failed" if host.error else
                                    "answered in part" if incomplete else "answered",
                                    host.local_now - started))
    return note


def parallel_workers(host_count):
    """How many hosts to gather at once.

    Capped because the win is had by the time a handful are in flight, while the cost of
    lifting the cap is real: every host in flight is an ssh process, a ControlMaster
    socket and a collector holding a whole host's document in memory. HEALTH_MAX_PARALLEL
    overrides it, and =1 restores the strictly sequential order - which is how the two are
    diffed against each other.
    """
    limit = config.MAX_PARALLEL_HOSTS
    override = os.environ.get("HEALTH_MAX_PARALLEL", "")
    if override.isdigit() and int(override) > 0:
        limit = int(override)
    elif override:
        # =1 is how the concurrent path is diffed against the sequential one: a typo must
        # not quietly run the concurrent path while claiming the sequential one
        sys.stderr.write("Warning: ignoring HEALTH_MAX_PARALLEL=%r (expected a whole "
                         "number of 1 or more).\n" % override)
    return max(1, min(limit, host_count))


def _wait_with_progress(futures, addresses):
    """Wait for the collectors, naming every so often the hosts that have not answered.

    A host that is merely slow - a wedged 'yum check-update' against an unreachable
    mirror is the usual one - holds the whole phase for up to REMOTE_CMD_TIMEOUT, and
    'answered' lines only appear as each host finishes. This is what fills the gap in
    between, so the run says what it is waiting for instead of appearing to hang.
    """
    if not progress_enabled():
        return
    started = _now()
    while True:
        _, not_done = futures_wait(futures, timeout=config.PROGRESS_INTERVAL)
        if not not_done:
            return
        waiting = [addresses[i] for i, f in enumerate(futures) if f in not_done]
        progress("  still waiting on %s (%ds)\n"
                 % (", ".join(waiting), _now() - started))


def _collect_in_parallel(run, pool_spec, workers):
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = [pool.submit(_collect_one, run, host, pool_spec) for host in run.hosts]
        try:
            _wait_with_progress(futures, [h.address for h in run.hosts])
            return [f.result() for f in futures]
        except BaseException:
            # named and immediately re-raised, so this is not a swallowed error: the
            # workers are blocked in communicate() and cannot see a ctrl-C, so without
            # this the shutdown below would wait out every collector still running.
            # The hosts still QUEUED have to be dropped as well - shutdown(wait=True) does
            # not discard pending work, so with more hosts than workers a ctrl-C would
            # start a brand new ssh for every host it had not reached yet and then wait
            # out all of them. (shutdown(cancel_futures=True) is 3.9; the floor here is
            # 3.6.) Cancel before killing, so nothing is launched into the gap.
            for future in futures:
                future.cancel()
            transport.kill_all_children()
            raise
    finally:
        pool.shutdown(wait=True)


def collect_hosts(run):
    """Phase B: one call per host, several hosts at a time.

    The pool-level questions ride along on the host they are asked of, so the usual case
    is exactly one round trip per host. Hosts are wholly independent of each other - each
    is its own ssh connection, its own collector process and its own slice of the
    document - so gathering them concurrently changes nothing but the wall clock.
    """
    controllers = run.all_addresses if run.host_solo() else [h.address for h in run.hosts]
    pool_spec = _pool_spec(controllers, backup_scope=(run.run_env != "host"))

    workers = parallel_workers(len(run.hosts))
    transport.debug("collecting %d host(s), %d at a time" % (len(run.hosts), workers))
    progress("Collecting from %d host(s), %d at a time, up to %ds each: %s\n"
             % (len(run.hosts), workers, config.REMOTE_CMD_TIMEOUT,
                ", ".join(h.address for h in run.hosts)))
    if workers > 1:
        notes = _collect_in_parallel(run, pool_spec, workers)
    else:
        notes = [_collect_one(run, host, pool_spec) for host in run.hosts]
    for note in notes:
        if note:
            sys.stderr.write(note)

    if run.pool_mode:
        cmd_host = run.host_by_address(run.pool_cmd_host)
        if cmd_host is None or not cmd_host.reachable:
            # the host we meant to ask is unreachable - xapi answers pool-wide questions
            # from any member, so ask one we can reach rather than losing the section
            if not _collect_pool_elsewhere(run, pool_spec):
                run.pool.error = "no reachable pool member to ask"
        elif _stopped_before_pool(cmd_host.payload):
            # it answered, but got stuck before the pool questions: the same remedy. Set
            # first, so that if nobody else can say, every pool line gives this reason
            _take_pool_answer(run, cmd_host.address, cmd_host.payload)
            _collect_pool_elsewhere(run, pool_spec)
        else:
            _take_pool_answer(run, cmd_host.address, cmd_host.payload)


def _stopped_before_pool(payload):
    """Did this host's collector give up before it reached the pool questions?"""
    return payload.get("pool") is None and bool(payload.get("__incomplete__"))


def _take_pool_answer(run, address, payload):
    """Make this host's answer the pool's - or, for what it never got to, its reason."""
    stopped = payload.get("__incomplete__")
    missing = {"ok": False, "error": "not asked - %s %s" % (address, stopped)
                                     if stopped else "not collected"}
    pool_doc = payload.get("pool")
    if pool_doc is None and stopped:
        pool_doc = dict(missing)
    run.pool.payload = pool_doc or {}
    run.pool.payload["yum_check"] = payload.get("yum_check") or missing


def _collect_pool_elsewhere(run, pool_spec):
    """Ask the pool questions of another member, until one answers them. True if one did.

    Those that answered in full go before any that got stuck themselves. A host that gets
    stuck costs up to the whole run budget, and storage that wedged one member may well be
    shared, so it stops after POOL_ASK_STUCK_MAX of those. Only the slow ones count: a
    connection refused on the spot costs nothing, and the next host may be fine."""
    others = sorted((h for h in run.hosts if h.reachable and h.address != run.pool_cmd_host),
                    key=lambda h: bool((h.payload or {}).get("__incomplete__")))
    slow = 0
    for host in others:
        if slow >= config.POOL_ASK_STUCK_MAX:
            break
        progress("Asking %s for the pool's state...\n" % host.address)
        started = _now()
        try:
            payload = run.transport.collect(host.address, pool_spec)
        except transport.CollectError as exc:
            sys.stderr.write("Failed when trying to read pool state from %s: %s\n"
                             % (host.address, exc))
            if _now() - started > config.SSH_TIMEOUT:
                slow += 1                # it timed out rather than being refused
            continue
        if _stopped_before_pool(payload):
            sys.stderr.write("Could not read pool state from %s: %s\n"
                             % (host.address, payload["__incomplete__"]))
            if not run.pool.payload:
                _take_pool_answer(run, host.address, payload)
            slow += 1
            continue
        _take_pool_answer(run, host.address, payload)
        run.pool_cmd_host = host.address
        return True
    return False


def _now():
    import time
    return time.time()


def pool_status_section(run, rep):
    rep.heading("== Pool Status ==")
    rep.begin_section("pool")

    if run.master_address:
        name = run.master_name or run.master_address
        rep.add(result.info("Pool Master", "%s (%s)" % (name, run.master_address)))
    else:
        rep.add(result.info("Pool Master", "(unknown)", "yellow"))

    if run.state_db is not None:
        rep.check("Pool Host List", checks.pool_host_list, run.state_db, run.seed,
                  run.pool_size)

    if run.host_solo():
        # nothing else was probed, so there is no reachability result to report and
        # nothing to compare across hosts - the RAM and time-sync lines would be claims
        # about hosts we never looked at. Say how much of the pool this run covers instead.
        if run.pool_size > 1:
            rep.add(result.info("Hosts in Pool",
                                "%d (only this host checked - give the root password to "
                                "include the others)" % run.pool_size))
        else:
            rep.add(result.info("Hosts in Pool", str(run.pool_size)))
    else:
        unreachable = [h.address for h in run.hosts if not h.reachable]
        if unreachable:
            rep.add(result.flag("Unreachable Hosts", " ".join(unreachable)))
        else:
            rep.add(result.ok("Unreachable Hosts", "None"))
        # who each host thinks the master is, read off disk - so it still answers when
        # xapi is down everywhere, which is when a failed master change needs it most
        rep.check("Pool Roles", checks.pool_roles, run.hosts)

        reachable = [h for h in run.hosts if h.reachable]
        rep.check("Dom0 RAM Allocations", checks.dom0_ram_allocations, reachable)
        rep.check("Pool Time Synchronization", checks.pool_time_sync, reachable)
        # like the two above, a comparison ACROSS hosts, so it belongs to the pool rather
        # than to any one host and has nothing to say when only one host was looked at
        rep.check("Multipath Path Counts", checks.multipath_path_counts, reachable)
        # the XOA counts as one of the machines: an appliance holding a host's address
        # is the same fault as two hosts holding one
        rep.check("Duplicate IPs Across Hosts", checks.duplicate_ips_across_hosts, run.hosts,
                  xoa.ip_addrs() if run.run_env == "xoa" else None)

    rep.check("HA Enabled", checks.ha_enabled, run.pool)
    rep.check("SR Attachment", checks.sr_attachment, run.pool)
    rep.check("Long-Running Tasks", checks.long_running_tasks, run.pool)
    rep.check("Leaf-Coalesce Disabled", checks.leaf_coalesce_disabled, run.pool)
    rep.check("Windows VMs Not Optimized", checks.windows_vms_not_optimized, run.pool)
    rep.check("Migration Compression", checks.migration_compression, run.pool)
    rep.check("Missing Patches", checks.missing_patches, run.pool)
    if not run.host_solo():
        # roll-ups of per-host lines, next to the patch line they explain
        reachable = [h for h in run.hosts if h.reachable]
        rep.check("Hosts Pending Reboot", checks.pending_reboot_pool, reachable,
                  config.POOL_RUN.get("rebooted_after_updates", True))
        rep.check("Update Mirror Access", checks.update_mirror_access_pool, reachable,
                  config.POOL_RUN.get("update_mirror_access", True))

    if run.pw_has_backslash:
        rep.add(result.info("Root Password", "Contains Backslash", "yellow"))

    rep.check("XOSTOR In Use", checks.xostor_in_use, run.pool)
    if run.pool.xostor_in_use():
        # every node this run looked at: each one runs DRBD and a LINSTOR satellite
        rep.check("XOSTOR RAM", checks.xostor_ram, [h for h in run.hosts if h.reachable])
        if not run.host_solo():
            # the master always prints its own XOSTOR lines, but a slave's discrepancy
            # is only spelled out if slaves run them too
            rep.check("XOSTOR Version Consistency", checks.xostor_version_consistency,
                      [h for h in run.hosts if h.reachable],
                      config.POOL_RUN.get("xostor_versions", True))
            rep.check("XOSTOR Missing Devices", checks.xostor_missing_devices_pool,
                      [h for h in run.hosts if h.reachable],
                      config.POOL_RUN.get("xostor_missing_devices", True))
        rep.check("XOSTOR Faulty Resources", checks.xostor_faulty_resources, run.pool)
        rep.check("XOSTOR Faulty Nodes", checks.xostor_nodes, run.pool)
        rep.check("XOSTOR Node Free Space", checks.xostor_node_free_space, run.pool)
        rep.check("XOSTOR Controller IP", checks.xostor_controller, run.pool, run.host_names)
        rep.check("XOSTOR PrefNic", checks.xostor_pref_nic, run.pool)
        rep.check("XOSTOR QCOW2 VDIs", checks.xostor_qcow2, run.pool)
        if run.run_env != "host":
            # the backup jobs are on the XOA, so this is only asked from there
            rep.check("XOSTOR NBD Backups", checks.xostor_nbd_backups, run.pool,
                      lambda: (xodb.collection("job"), xodb.collection("schedule")))

    rep.check("VLAN 0 Check", checks.vlan0, run.pool)
    rep.check("Migration Network", checks.migration_network, run.pool)
    rep.check("Backup Network", checks.backup_network, run.pool, run.run_env,
              xoa.ping_silent,
              lambda pool_uuid, vm_uuids, sr_uuids: xodb.backup_routes(
                  _server_record(run), pool_uuid, vm_uuids, sr_uuids))
    # inside the section, so that under -f a pool with nothing to report takes its own
    # separator with it instead of leaving a blank line where the section was
    rep.blank()
    rep.end_section()


_NO_POOL_ACCESS_HELP = """\
%(reason)s.

Every check except the XOA section logs into the pool hosts over ssh as root, and ssh
takes a password only from a terminal or from a helper program - so this run could report
on the appliance and on nothing else.

The helper is written into the run's temporary directory, so the fix that needs nothing
installed and no internet access is to point the run at one it may execute from:

    TMPDIR=/root python3 health.py %(args)s

Failing that, sshpass is used when it is already installed (nothing is installed for it).
An XCP-ng 8.3 host can also be checked by running health.py on the host itself, which
needs no credentials at all for the machine it is running on."""


def _target_hint(run):
    """How this run named its target, for the suggested command line.

    Rebuilt rather than taken from sys.argv, because the argv of a run given its password
    on the command line contains that password, and this text is printed.
    """
    if run.name_filter:
        name = run.name_filter
        return "-n %s" % (("'%s'" % name) if " " in name else name)
    return run.seed or ""


def xoa_only_report(run, rep_meta, xoa_worker):
    """Everything still establishable when the pool cannot be logged into at all.

    The appliance's own section shares nothing with the pool - version, updates, services,
    disk, plugins, backup networks - so it is a whole answer to half the question, and
    printing it beats the single line about sshpass that an appliance with no internet
    access used to get in place of a report.

    The pool is reported Unknown rather than left out: a run that could not look at the
    pool it was asked about must not exit 0, and a section that is simply absent reads as
    one that passed.
    """
    rep = report.Report(run.filter_output, json_mode=run.json_output, meta=rep_meta)
    rep.heading("== Pool Status ==")
    rep.begin_section("pool")
    reason = run.transport.auth_error or "the pool could not be reached over ssh"
    shown = run.pool_name or run.seed or "the pool"
    rep.add(result.unknown("Pool Access", "Unknown - %s was not checked: %s"
                           % (shown, reason))
            .with_detail("Pool Access",
                         _NO_POOL_ACCESS_HELP % {"reason": reason,
                                                 "args": _target_hint(run)}))
    rep.blank()
    rep.end_section()

    if xoa_worker is not None:          # none under -c, which reports no verdict
        rep.begin_section("xoa")
        rep.heading("== XOA Status ==")
        rep.add_all(xoa_worker.result(), "XOA")
        rep.end_section()
    return rep.finish()


def run_meta(run):
    """What the run itself was, for the head of a --json document.

    Three host counts, because they routinely differ and collapsing them would overclaim:
    the pool has N members, -s or a solo run may put fewer than N in scope, and of those
    some may not have answered. A consumer told only 'checked: 2' would read a run that
    reached one host of two as a clean pool. It is the same distinction the Pool Status
    section is careful to make in words.
    """
    return {"run": {
        "environment": run.run_env,
        "pool_mode": run.pool_mode,
        "filtered": run.filter_output,
        "target": run.seed,
        "pool_name": run.pool_name or None,
        "hosts_in_pool": run.pool_size,
        "hosts_attempted": len(run.hosts),
        "hosts_checked": len([h for h in run.hosts if h.reachable]),
    }}


def per_host_checks():
    """(POOL_RUN toggle, line key, check) for every gated per-host line, in print order.

    A function rather than a constant because in the stitched artifact every module body
    runs before the module aliases exist, so a top-level list mentioning `checks.x` would
    fail at import. It is also the table the tests enumerate, so a check added here cannot
    quietly skip the rule that a missing fact answers Unknown.
    """
    return [
        ("dom0_disk_usage", "Dom0 Disk Usage", checks.dom0_disk_usage),
        ("read_only_filesystems", "Read-Only Filesystems", checks.read_only_filesystems),
        ("dom0_memory", ("Dom0 Memory", "Dom0 Memory Usage"), checks.dom0_memory),
        ("mtu_issues", "MTU Issues", checks.mtu_issues),
        ("dmesg_content", "Dmesg Content", checks.dmesg_content),
        ("oom_events", "OOM Events", checks.oom_events),
        ("crash_logs_present", "Crash Logs Present", checks.crash_logs),
        ("coredumps_present", "Coredumps Present", checks.coredumps),
        ("failed_units", "Failed Systemd Units", checks.failed_units),
        ("tls_certificates", "TLS Certificates", checks.tls_certificates),
        ("tap_ctl_list", "Tapdisk Status", checks.tap_status),
        ("task_timeout_override", "XAPI Task Timeout Override", checks.task_timeout_override),
        ("lacp_negotiation", "LACP Negotiation Issues", checks.lacp),
        ("multipath_health", "Multipath Path Health", checks.multipath_health),
        ("multipath_events", "Multipath Path Events", checks.multipath_events),
        ("stuck_processes", "Stuck Processes", checks.stuck_processes),
        ("mount_stalls", "Mount Stalls", checks.mount_stalls),
        ("network_mounts", "Network Mounts", checks.network_mounts),
        ("silly_mtus", "Silly MTUs", checks.silly_mtus),
        ("dns_gw_non_mgmt_pifs", "DNS/GW on Non-Mgmt PIFs", checks.dns_gw_non_mgmt_pifs),
        ("overlapping_subnets", "Overlapping Subnets", checks.overlapping_subnets),
        ("duplicate_ips", "Duplicate IPs", checks.duplicate_ips),
        ("log_errors", "Log Errors", checks.log_errors),
        ("lun_assignments", "LUN Assignments", checks.lun_assignments),
        ("smapi_hidden_leaves", "SMAPI Hidden Leaves", checks.smapi_hidden_leaves),
        ("update_mirror_access", "Update Mirror Access", checks.update_mirror_access),
    ]


def gated(run, host, name):
    """Single mode and the master always run everything; a slave in a pool sweep runs only
    what its toggle turns on, which is the entire purpose of those toggles."""
    if not run.pool_mode or host.is_master:
        return True
    return config.POOL_RUN.get(name, True)


def host_section(run, rep, host):
    """One host's block.

    The list headings only make sense when there IS a list: a solo host run has one host,
    which may well be a slave, so it gets the single-host heading rather than one that
    would announce a lone '(Master)'.
    """
    if run.pool_mode and not run.host_solo():
        if host.is_master:
            rep.heading("== Individual Hosts ==")
            rep.heading("%s (Master) Results:" % host.label)
        else:
            rep.blank()
            rep.heading("%s Results:" % host.label)
    else:
        rep.heading("== Health check on: %s ==" % host.name)

    rep.begin_section("host", host)

    # pool mode prints this in the pool status section; single mode has nowhere else to
    if not run.pool_mode and run.pw_has_backslash:
        rep.add(result.info("Root Password", "Contains Backslash", "yellow"))

    rep.check("Hypervisor Version", checks.hypervisor_version, host)
    # a collector that stopped part way: what it gathered follows, everything it did not
    # reads Unknown, and this says why
    rep.check("Host Collection", checks.host_collection, host)
    rep.check("Last Booted", checks.last_booted, host)
    rep.check("Last Patched", checks.last_patched, host)
    # the conclusion drawn from the two dates above, so it prints beside them
    if gated(run, host, "rebooted_after_updates"):
        rep.check("Rebooted After Updates", checks.rebooted_after_updates, host)
    # ahead of the xe-sourced lines it explains
    rep.check("XAPI Status", checks.xapi_status, host)
    rep.check("Host Enabled", checks.host_enabled, host)
    rep.check("Multipathing", checks.multipathing, host)
    rep.check("NTP", checks.ntp, host)

    if run.pool_mode:
        rep.add_poolconf(host.label, host.pool_conf_text())

    for toggle, key, fn in per_host_checks():
        if gated(run, host, toggle):
            rep.check(key, fn, host)

    # needs a second host to compare against, so single mode and a solo run skip it
    if run.pool_mode and not run.host_solo() and gated(run, host, "yum_patch_level"):
        rep.check("Yum Patch Level", checks.yum_patch_level, host, host.is_master,
                  run.master_manifest())
    if gated(run, host, "xostor_versions"):
        rep.check(("XOSTOR Packages", "XOSTOR DRBD Module"), checks.xostor_versions, host,
                  run.pool.xostor_in_use())
    if run.pool.xostor_in_use() and gated(run, host, "xostor_missing_devices"):
        rep.check("XOSTOR Missing Devices", checks.xostor_missing_devices, host)
    rep.end_section()


class _Background(object):
    """Run one function on a thread now, collect what it returned later.

    Used for the '== XOA Status ==' section, which asks the appliance about itself and so
    shares nothing at all with the pool: not a command, not a file, not a connection. It
    used to run at render time, in front of everything it had no bearing on, and its ~2.9s
    of xoa-updater and 'xoa check' calls were 2.9s in which nothing else happened.

    Daemon, so an early sys.exit - an unreadable xo-db, a seed that would not answer -
    is not held up by a 'xoa check' with XOA_CHECK_TIMEOUT still to run. The exception is
    carried across the thread boundary and re-raised in result() rather than swallowed:
    the section blew the run up when it ran inline, and it still does - only now the host
    results are already on screen instead of being lost with it.
    """

    def __init__(self, fn):
        self._value = None
        self._error = None
        self._thread = threading.Thread(target=self._run, args=(fn,))
        self._thread.daemon = True
        self._thread.start()

    def _run(self, fn):
        try:
            self._value = fn()
        except Exception as exc:
            # not a swallowed error and not a decision: it is held so that result() can
            # raise it in the main thread, exactly as an inline call would have
            self._error = exc

    def result(self):
        """Wait for it and answer, or raise what it raised.

        Bounded by the timeouts on the individual commands - LOCAL_CMD_TIMEOUT each and
        XOA_CHECK_TIMEOUT for 'xoa check' - which are the section's designed defence
        against a wedged updater. A second deadline here would only be able to report an
        Unknown the section can already report for itself, and could cut off a slow but
        perfectly healthy answer.
        """
        self._thread.join()
        if self._error is not None:
            raise self._error
        return self._value


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    colors.init()
    run = Run()

    # PATH first, in both environments: under cron it is /usr/bin:/bin, and on the XOA
    # xo-server-db, xoa-updater and xoa live in /usr/local/bin (measured - a cron run could
    # not even read xo-db), while dom0 keeps several tools in sbin. Over ssh the remote
    # login shell does this for the hosts.
    path = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    for extra in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/sbin"):
        if extra not in path:
            path.append(extra)
    os.environ["PATH"] = os.pathsep.join(path)

    # arguments before any gate, so -h and a usage error answer on any machine, for anyone
    args = run.parse_args(argv)
    if run.json_output:
        colors.init(force_off=True)

    if run.run_env != "host":
        ok_version, detected = xoa.debian_version_ok()
        if not ok_version:
            sys.stderr.write("This script requires Debian 11 or later (or an XCP-ng host). "
                             "Detected version: %s\n" % detected)
            return 1

    # before the work dir, the db read and the XOA thread: a refused run attempts nothing
    if not require_root(run.run_env):
        return 1

    work_dir = transport.make_work_dir()
    # atexit runs LAST-registered FIRST, so these are registered in the reverse of the
    # order they must run in: kill every child (they hold the ControlPath sockets that
    # live in the work dir), then ask the ssh masters - which no kill reaches - to exit,
    # then remove the dir. On a run that finishes the kill is a no-op. It is for the exits
    # that do not: sys.exit on an unreadable xo-db or a seed that will not answer, with the
    # XOA section's daemon thread still part way through a 'xoa check'.
    atexit.register(transport.cleanup_work_dir, work_dir)
    atexit.register(transport.close_masters, work_dir)
    atexit.register(transport.kill_all_children)
    run.transport = transport.Transport(run.run_env, work_dir)

    argument_password = ""
    pool_reachable = True
    if run.run_env == "host":
        argument_password = resolve_target_host_mode(run, args)
    else:
        pool_reachable = resolve_target_xoa(run, args)

    # The appliance's own section starts here and is not looked at again until the report
    # has nothing left to say about the pool. Here, and not at the top of main(), on
    # measurement rather than taste - 5 runs of each, on the 2-core appliance an XOA
    # actually is:
    #
    #   -n sec (2 hosts)   6.33s from the top | 6.23s here      -n east (remote)  7.04 | 6.49
    #   -n primary (1 host)     5.52          | 6.19            -s slave + pw     6.29 | 6.15
    #   -n nomatch (error)      3.95          | 3.39  (old script: 3.40)
    #
    # A wash on average, and better here in four cases of five. Started at the top it
    # spends its first 3.3s fighting xo-server-db - both are node, and there are two
    # cores - whereas from here it runs against the host collection, which is waiting on
    # ssh and leaves the CPU idle. It also leaves every exit above untouched: a pool name
    # that matched nothing, an unreadable xo-db, the interactive picker, the sshpass
    # fallback. Those cost the run nothing, exactly as before.
    #
    # The one case it loses is a single fast host, where there is under 2s of collection
    # to hide 2.9s of appliance behind. Do not move it back without re-measuring all five.
    #
    # It is also started BEFORE the no-password-mechanism exit below, which is the one
    # case where this section is the entire report: there is nothing else left to overlap.
    #
    # Not under -c: its result is never read, and it would spend the appliance's two cores
    # on a 'xoa check' and five node start-ups while the command fans out, only to be
    # killed at exit.
    xoa_worker = (_Background(xoa.lines) if run.run_env != "host" and not run.run_cmd
                  else None)

    if not pool_reachable:
        return xoa_only_report(run, rep_meta=run_meta(run), xoa_worker=xoa_worker)

    hosts = discover(run)

    if run.run_env == "host":
        # now that the pool size is known, decide whether the other members can be checked
        prepare_host_sweep(run, argument_password)

    if not run.pool_mode or run.host_solo():
        hosts = _narrow_to_seed(run, hosts)
    run.hosts = hosts

    for host in hosts:
        host.is_master = bool(run.master_address and host.address == run.master_address)
    if not run.pool_mode or run.host_solo():
        # the one host we can look at gets every check, the way single mode runs them all:
        # the pool_run_* toggles exist to keep a pool SWEEP short, and there is no sweep
        # here. It may well be a slave, which is why this is not master detection.
        hosts[0].is_master = True

    # -c/--command: run the given command on every host and stop there. This is a raw
    # diagnostic dump, not the health report, so nothing below it runs - no collection,
    # no checks, and not the XOA section either: xoa_worker is a daemon thread with its
    # cleanup already registered with atexit, so it is simply never read.
    #
    # Here, and not earlier, so -c inherits the whole target-selection path exactly as the
    # report has it: the pool picked by -n or the picker, the password from xo-db, the
    # host list from discovery, and -s / a password-less host run narrowing that list.
    if run.run_cmd:
        return runcmd.execute(run, parallel_workers(len(run.hosts)))

    run.pool_cmd_host = run.seed if run.run_env == "host" else run.master_address
    if run.pool_cmd_host not in [h.address for h in run.hosts]:
        run.pool_cmd_host = run.hosts[0].address if run.hosts else ""

    collect_hosts(run)

    master = run.host_by_address(run.master_address)
    if master is not None:
        # what it calls itself, once we have actually spoken to it
        run.master_name = master.name

    rep = report.Report(run.filter_output, json_mode=run.json_output,
                        meta=run_meta(run))

    if run.pool_mode:
        pool_status_section(run, rep)
        if run.host_solo():
            host_section(run, rep, run.hosts[0])
        else:
            # A host we could not reach is named in 'Unreachable Hosts' and gets no block
            # of its own - there is nothing to report about it, and an empty block would
            # read as a host that passed everything.
            reachable = [h for h in run.hosts if h.reachable]
            ordered = ([master] if master in reachable else []) + \
                      [h for h in reachable if h is not master]
            if master not in reachable:
                # a host run names the master from the local pool.conf, so unlike the XOA
                # path it may be one we cannot reach - the heading the master carries on
                # its way past still has to appear
                rep.heading("== Individual Hosts ==")
            for host in ordered:
                host_section(run, rep, host)
            # named in 'Unreachable Hosts' and given no block of their own; the
            # document records them so a consumer walking hosts[] cannot simply not
            # see a host that was meant to be checked
            for host in run.hosts:
                if not host.reachable:
                    rep.unreachable_host(host)
        rep.print_poolconf_section()
    else:
        host_section(run, rep, run.hosts[0])

    # Last, and only now waited for. It is about the appliance rather than about the pool
    # that was asked about, so it has no business standing in front of the host results -
    # and by here it has almost always finished on its thread, making it free.
    if xoa_worker is not None:
        if not run.pool_mode or run.filter_output:
            # every section is preceded by exactly one blank line; in pool mode the
            # pool.conf block already ends in one - except under -f, which drops it
            rep.blank()
        rep.begin_section("xoa")
        rep.heading("== XOA Status ==")
        rep.add_all(xoa_worker.result(), "XOA")
        rep.end_section()

    return rep.finish()


def _narrow_to_seed(run, hosts):
    """Single mode, and a solo host run, check the seed alone - for different reasons.

    -s was asked to; a solo host run has no password for the others, and those members are
    not unreachable, they are simply not being checked. Probing them would report them as
    failures.
    """
    for host in hosts:
        if host.address == run.seed:
            return [host]
    # dialled in a form xapi does not publish - a pool stored by name in xo-db, or an
    # address on a second network. The seed's own uuid still says which member it is, so
    # its xapi values are kept; it is still reached the way it was dialled, the one way
    # it is known to answer.
    for host in hosts:
        if run.seed_uuid and host.uuid == run.seed_uuid:
            return [model.Host(run.seed, host.uuid, host.hostname, host.enabled,
                               host.multipathing)]
    return [model.Host(run.seed)]


def entry():
    """The process's exit code, with a ctrl-C answered as one rather than as a crash.

    Run the documented way - `python3 <(curl ...)` - the traceback an interrupt used to
    print could not even show its own source lines: the file is a descriptor that is
    already gone, so it was twenty lines of threading internals against a path called
    /dev/fd/63. 130 is the shell's own convention for a SIGINT death, and the atexit
    handlers still take the children and the work dir with them.
    """
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            try:
                signal.signal(getattr(signal, name), _stop_signal)
            except ValueError:
                pass            # not the main thread: a test driving entry()
    try:
        return main()
    except KeyboardInterrupt as exc:
        signum = getattr(exc, "signum", 2)
        try:
            sys.stderr.write("\n%s.\n" % ("Interrupted" if signum == 2 else "Stopped"))
        except (IOError, OSError, ValueError):
            pass                # SIGHUP: the terminal it would be written to is gone
        return 128 + signum


class Stopped(KeyboardInterrupt):
    """SIGTERM or SIGHUP, raised in the main thread so it takes the same path as a ctrl-C:
    queued work cancelled, every child killed, the work dir removed. Python's default for
    both is to die on the spot, running no atexit handler - which left the work dir, the
    askpass helper and every child behind (measured: a SIGTERM mid-run left the dir and two
    ssh clients). The dropped ssh session to an XOA is the common SIGHUP."""

    def __init__(self, signum):
        KeyboardInterrupt.__init__(self)
        self.signum = signum


def _stop_signal(signum, _frame):
    raise Stopped(signum)


if __name__ == "__main__":
    sys.exit(entry())
