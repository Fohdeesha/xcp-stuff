# -*- coding: utf-8 -*-
"""The 'XO Proxies' line: every XO Proxy this XOA has registered, and whether its own
updater says it is up to date.

Asked the way XO asks (xo-server xo-mixins/proxies.mjs, callProxyMethod): JSON-RPC over
https to <address>/api/v1, the proxy's authenticationToken from XO's record as a cookie,
certificate not verified. One method, appliance.updater.getState, which answers the
status and the installed package versions at once. Measured on a real proxy (0.35.2,
2026-12-05), with the XOA on 'latest' and then on 'stable':

  {"level":"info","message":"All up to date","state":"xoa-up-to-date",
   "packages":{"xen-orchestra-proxy":"0.35.2","xoa-cli":"0.41.0"},"source":"manifest-..."}
  {"level":"info","message":"xoa-updater may be run again to upgrade packages",
   "state":"-upgrade-needed", ...}

Read only. XO itself calls appliance.updater.configure {channel} first, to keep the
proxy on the XOA's channel; this does not, because that is a write - the proxy's channel
follows the XOA's anyway, which is how the second answer above came about. Neither call
measured sent a new token back (no set-cookie), which matters: XO saves a token the proxy
rotates, and a check that dropped one could leave XO holding a dead token. One that does
arrive is reported rather than ignored.

A proxy XO deployed itself has no address in its record, only the VM: XO finds the guest
IP in that VM's guest metrics every time it calls. So does this, through XAPI, with XO's
own credentials for the pools XO connects to.

Called from the XOA section's worker thread: nothing here prints, and every command goes
through transport.run_local_cmd.
"""

import http.client
import json
import re
import ssl
import xml.parsers.expat
import xmlrpc.client

import colors
import config
import parsers
import transport
import xodb
from result import FLAG, OK, UNKNOWN, Line, ok, unknown


KEY = "XO Proxies"

_HTTP_MARK = "<<<HEALTH-HTTP-CODE>>>"

# what xmlrpc.client lets through when the far end is not XAPI - a web page on a 200, a
# port that does not speak HTTP. Neither is an OSError, a ValueError or an xmlrpc Error.
_NOT_XAPI = (xml.parsers.expat.ExpatError, http.client.HTTPException)


# --------------------------------------------------------------------------------------
# what the proxy's updater answered
# --------------------------------------------------------------------------------------

def updater_verdict(answer):
    """(status, text) for one appliance.updater.getState result, judged as xo-web judges
    it (xo-app/proxies): four states are up to date, any state ending '-upgrade-needed'
    has upgrades waiting - the measured one is exactly '-upgrade-needed', prefix empty -
    and anything else is shown with the updater's own message. Never green off a state
    that is not one of the four."""
    if not isinstance(answer, dict) or not isinstance(answer.get("state"), str):
        return UNKNOWN, "Unknown (its updater's answer has no state)"
    state = answer["state"]
    message = answer.get("message") if isinstance(answer.get("message"), str) else ""
    if state in config.XO_PROXY_UP_TO_DATE_STATES:
        return OK, "up to date"
    if state.endswith("-upgrade-needed"):
        return FLAG, "upgrade available" + (" (%s)" % message if message else "")
    return FLAG, "updater state '%s'%s" % (state, (": " + message) if message else "")


def proxy_version(answer):
    """The xen-orchestra-proxy version the updater lists as installed, or ''."""
    packages = answer.get("packages") if isinstance(answer, dict) else None
    version = packages.get("xen-orchestra-proxy") if isinstance(packages, dict) else None
    return version if isinstance(version, str) else ""


# --------------------------------------------------------------------------------------
# where the proxy is
# --------------------------------------------------------------------------------------

_IPV4_KEY = re.compile(r"^\d+/ip(?:v4/\d+)?$")
_IPV6_KEY = re.compile(r"^\d+/ipv6/\d+$")


def vm_ip_from_networks(networks):
    """The address XO calls a proxy VM on, out of its guest metrics' `networks`.

    xo-server's _extractIpFromVmNetworks.mjs, step for step: keys in plain string order
    (so '10/ip' before '2/ip', as there), the first IPv4 key wins outright, else the first
    IPv6 one. No filtering of its own - a link-local address is what XO would use too."""
    if not isinstance(networks, dict):
        return ""
    first_v6 = ""
    for key in sorted(networks):
        value = networks[key]
        if _IPV4_KEY.match(key):
            return value if isinstance(value, str) else ""
        if not first_v6 and _IPV6_KEY.match(key) and isinstance(value, str):
            first_v6 = value
    return first_v6


def url_host(address, from_vm):
    """The host part of the proxy URL. A stored address goes in as XO puts it (url.host =
    address, so 'name:port' works); an IP read off the VM gets brackets if it is IPv6."""
    if from_vm and ":" in address:
        return "[%s]" % address
    return address


class XapiError(Exception):
    """A pool whose XAPI could not be asked. Its message says why, credentials-free."""


class _Transport(xmlrpc.client.SafeTransport):
    """xmlrpc over https with a timeout and no certificate check, the way XO reaches a
    pool it was told to allow unauthorized - and these are XO's own pools and logins."""

    def __init__(self, timeout, secure):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        xmlrpc.client.SafeTransport.__init__(self, context=context)
        self._timeout = timeout
        self._secure = secure

    # plain http when not secure: the base class only ever uses the connection as an
    # HTTPConnection, whatever its declared return type says
    def make_connection(self, host):  # pyright: ignore[reportIncompatibleMethodOverride]
        if self._secure:
            conn = xmlrpc.client.SafeTransport.make_connection(self, host)
        else:
            conn = xmlrpc.client.Transport.make_connection(self, host)
        conn.timeout = self._timeout
        return conn


def _value(answer):
    if isinstance(answer, dict) and answer.get("Status") == "Success":
        return answer.get("Value")
    desc = answer.get("ErrorDescription") if isinstance(answer, dict) else None
    raise _Failure(desc if isinstance(desc, list) else [str(answer)[:120]])


class _Failure(Exception):
    def __init__(self, desc):
        Exception.__init__(self, " ".join(str(d) for d in desc[:3]))
        self.code = str(desc[0]) if desc else ""
        self.desc = desc


def _endpoint(record, address=None):
    """(url, secure) for a server record, or for the master a slave pointed at."""
    text = (record.get("host") or "").strip()
    host, port = parsers.xo_server_address(text)
    if address:
        host = address
    secure = not text.lower().startswith("http://")
    shown = "[%s]" % host if ":" in host else host
    return "%s://%s%s/" % ("https" if secure else "http", shown,
                           ":%d" % port if port else ""), secure


def _xapi_lookup(record, vm_uuids, timeout=None):
    """{vm uuid: {"power_state", "networks"}} for the VMs this pool has.

    One login, read-only calls, logout. A host that is no longer master answers
    HOST_IS_SLAVE with the master's address, which is followed once."""
    if timeout is None:
        timeout = config.XO_PROXY_XAPI_TIMEOUT
    user = xodb.record_user(record)
    password = xodb.record_password(record)[0]
    if not user or not password:
        raise XapiError("XO's record has no %s" % ("user" if not user else "password"))
    master = None
    for _attempt in range(2):
        url, secure = _endpoint(record, master)
        server = xmlrpc.client.ServerProxy(url, transport=_Transport(timeout, secure),
                                           allow_none=True)
        try:
            try:
                session = _value(server.session.login_with_password(
                    user, password, "1.0", "health.py"))
            except _Failure as exc:
                if exc.code == "HOST_IS_SLAVE" and len(exc.desc) > 1 and master is None:
                    master = str(exc.desc[1])
                    continue
                if exc.code == "SESSION_AUTHENTICATION_FAILED":
                    raise XapiError("XAPI refused XO's login for it")
                raise XapiError("XAPI login failed: %s" % exc)
            try:
                return _read_vms(server, session, vm_uuids)
            finally:
                try:
                    server.session.logout(session)
                except (OSError, xmlrpc.client.Error, ValueError) + _NOT_XAPI:
                    pass
        except _Failure as exc:
            raise XapiError("XAPI answered %s" % exc)
        except (OSError, xmlrpc.client.Error, ValueError) as exc:
            # before _NOT_XAPI: a dropped connection (RemoteDisconnected) is both
            raise XapiError(_short(exc))
        except _NOT_XAPI as exc:
            raise XapiError("no usable XAPI answer (%s)" % _short(exc))
    raise XapiError("its host and the master it named both answered HOST_IS_SLAVE")


def _read_vms(server, session, vm_uuids):
    found = {}
    for uuid in vm_uuids:
        try:
            ref = _value(server.VM.get_by_uuid(session, uuid))
        except _Failure as exc:
            if exc.code == "UUID_INVALID":
                continue             # not this pool's VM
            raise
        state = _value(server.VM.get_power_state(session, ref))
        metrics = _value(server.VM.get_guest_metrics(session, ref))
        networks = None
        if metrics and metrics != "OpaqueRef:NULL":
            try:
                networks = _value(server.VM_guest_metrics.get_networks(session, metrics))
            except _Failure as exc:
                if exc.code != "HANDLE_INVALID":   # gone between the two calls
                    raise
        found[uuid] = {"power_state": state, "networks": networks}
    return found


def _short(exc):
    text = str(exc) or exc.__class__.__name__
    return text.splitlines()[0][:160] if text else exc.__class__.__name__


def find_vms(vm_uuids):
    """({vm uuid: {"power_state", "networks", "pool"}}, [pools that could not be read]).

    Every enabled pool in XO's db is asked until each VM is found: XO itself can only
    reach a proxy VM in a pool it is connected to (getXapi(vmUuid))."""
    found, errors = {}, []
    if not vm_uuids:
        return found, errors
    for row in xodb.enabled_servers():
        pending = [u for u in vm_uuids if u not in found]
        if not pending:
            break
        try:
            for uuid, vm in _xapi_lookup(row.record, pending).items():
                vm["pool"] = row.name
                found[uuid] = vm
        except XapiError as exc:
            errors.append("%s: %s" % (row.name, exc))
    return found, errors


# --------------------------------------------------------------------------------------
# asking the proxy
# --------------------------------------------------------------------------------------

def _curl_quoted(text):
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def call_proxy(host, token, method, timeout=None):
    """(result, error, rotated) for one JSON-RPC call.

    curl reads its whole request from stdin (-K -), so the token is never in an argv a
    `ps` could show. `rotated` is True when the proxy sent a new authenticationToken
    back, which XO would have saved and this does not.

    Always direct, whatever https_proxy says: XO calls its proxies with an agent that
    never reads those variables. Going through one could also fail where XO does not, and
    puts its own CONNECT reply ahead of the headers `-D -` prints."""
    if timeout is None:
        timeout = config.XO_PROXY_TIMEOUT
    body = json.dumps({"jsonrpc": "2.0", "id": 0, "method": method})
    request = "\n".join([
        "url = " + _curl_quoted("https://%s/api/v1" % host),
        "header = " + _curl_quoted("Content-Type: application/json"),
        "header = " + _curl_quoted("Cookie: authenticationToken=" + token),
        "data = " + _curl_quoted(body),
    ]) + "\n"
    rc, out, err = transport.run_local_cmd(
        ["curl", "-sS", "-k", "--noproxy", "*", "-X", "POST", "--connect-timeout", "5",
         "--max-time", str(timeout), "-D", "-", "-w", "\n" + _HTTP_MARK + "%{http_code}",
         "-K", "-"],
        timeout=timeout + 5, stdin_text=request)
    if rc == 127:
        return None, "curl not found", False
    if rc in (28, 124):
        return None, "no answer within %ds" % timeout, False
    if rc != 0:
        first = next((ln.strip() for ln in err.splitlines() if ln.strip()), "")
        first = re.sub(r"^curl: (\(\d+\) )?", "", first)[:160]
        return None, (first or "curl exited %d" % rc), False
    text, _sep, code = out.rpartition("\n" + _HTTP_MARK)
    head, _sep, payload = text.replace("\r\n", "\n").partition("\n\n")
    rotated = bool(re.search(r"^set-cookie:\s*authenticationToken=", head, re.I | re.M))
    code = code.strip()
    if code == "401":
        return None, "it refused the token in XO's record (HTTP 401)", rotated
    if code != "200":
        return None, "it answered HTTP %s" % (code or "nothing"), rotated
    try:
        reply = json.loads(payload)
    except ValueError:
        return None, "its answer is not JSON", rotated
    if not isinstance(reply, dict):
        return None, "its answer is not a JSON-RPC reply", rotated
    if "error" in reply:
        error = reply["error"]
        message = error.get("message") if isinstance(error, dict) else str(error)
        return None, "%s failed: %s" % (method, str(message)[:160]), rotated
    return reply.get("result"), "", rotated


# --------------------------------------------------------------------------------------
# the line
# --------------------------------------------------------------------------------------

def check_proxies(records):
    """One dict per proxy record: name, where, version, status, text."""
    rows = []
    vm_only = [r.get("vmUuid") for r in records
               if not r.get("address") and isinstance(r.get("vmUuid"), str)]
    vms, vm_errors = find_vms(vm_only) if vm_only else ({}, [])
    for rec in records:
        row = {"name": rec.get("name") or rec.get("id") or "(unnamed)",
               "where": "", "version": "", "status": UNKNOWN, "text": ""}
        rows.append(row)
        token = rec.get("authenticationToken")
        address = rec.get("address") if isinstance(rec.get("address"), str) else ""
        host = url_host(address, False) if address else ""
        if address:
            row["where"] = address
        else:
            uuid = rec.get("vmUuid")
            if not isinstance(uuid, str) or not uuid:
                row["text"] = "Unknown (XO's record has neither an address nor a VM)"
                continue
            vm = vms.get(uuid)
            if vm is None:
                if vm_errors:
                    row["text"] = ("Unknown (VM %s not found in the pools that could be "
                                   "read; could not read %s)" % (uuid, "; ".join(vm_errors)))
                else:
                    row["status"] = FLAG
                    row["text"] = ("its VM %s is in none of the pools XO connects to, so "
                                   "XO cannot reach it" % uuid)
                continue
            row["where"] = "VM in %s" % vm["pool"]
            if vm["power_state"] != "Running":
                row["status"] = FLAG
                row["text"] = "its VM is %s" % vm["power_state"]
                continue
            ip = vm_ip_from_networks(vm["networks"])
            if not ip:
                row["text"] = ("Unknown (its VM reports no IP address, which XO needs to "
                               "reach it too)")
                continue
            row["where"] = "%s, VM in %s" % (ip, vm["pool"])
            host = url_host(ip, True)
        if not isinstance(token, str) or not token:
            row["text"] = "Unknown (XO's record holds no token for it)"
            continue
        answer, error, rotated = call_proxy(host, token, "appliance.updater.getState")
        if error:
            row["text"] = "Unknown (%s)" % error
        else:
            row["status"], row["text"] = updater_verdict(answer)
            row["version"] = proxy_version(answer)
        if rotated:
            row["status"] = FLAG
            row["text"] += ("; it sent a new token, which only XO can save - check XO "
                            "still reaches it")
    return rows


def _describe(row):
    return "%s%s%s - %s" % (row["name"],
                            " %s" % row["version"] if row["version"] else "",
                            " (%s)" % row["where"] if row["where"] else "",
                            row["text"])


def line(read=None):
    """The 'XO Proxies' line. `read` is xodb.collection by default."""
    records, why = (read or xodb.collection)("proxy")
    if why:
        return unknown(KEY, "Unknown (could not read XO's proxy records: %s)" % why)
    if not records:
        return ok(KEY, "None registered")
    rows = check_proxies(sorted(records, key=lambda r: str(r.get("name") or "")))
    bad = [r for r in rows if r["status"] != OK]
    if not bad:
        if len(rows) == 1:
            return ok(KEY, _describe(rows[0]))
        return ok(KEY, "%d registered, all up to date" % len(rows))
    status = FLAG if any(r["status"] == FLAG for r in bad) else UNKNOWN
    if len(rows) == 1:
        return Line(KEY, colors.yellow(_describe(rows[0])), status)
    return Line(KEY, colors.yellow("%d of %d Need Attention, See Below"
                                   % (len(bad), len(rows))), status).with_detail(
        "XO Proxies", "\n".join(_describe(r) for r in rows))
