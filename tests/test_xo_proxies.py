# -*- coding: utf-8 -*-
"""The 'XO Proxies' line: XO's proxy records, and each proxy's own updater state.

The two getState answers below are byte for byte what a real proxy (0.35.2) returned on
2026-12-05, with the XOA on 'latest' and then on 'stable'. The second one's state is
'-upgrade-needed' - empty prefix - which a check matching 'xoa-upgrade-needed' would
have missed. Everything else here (errors, an address-less proxy found through XAPI) is
built from xo-server's code, not measured.
"""

import http.client
import json
import shutil
import socket
import threading
import xml.parsers.expat

import pytest

import colors
import result
import transport
import xoa
import xodb
import xoproxy

OK, FLAG, UNKNOWN = result.OK, result.FLAG, result.UNKNOWN

UP_TO_DATE_BODY = ('{"id":0,"jsonrpc":"2.0","result":{"level":"info","message":"All up to '
                   'date","state":"xoa-up-to-date","packages":{"xen-orchestra-proxy":'
                   '"0.35.2","xoa-cli":"0.41.0"},"source":"manifest-premium-2026-11-30T16_'
                   '16_46.316Z.json"}}')
UPGRADE_BODY = ('{"id":0,"jsonrpc":"2.0","result":{"level":"info","message":"xoa-updater '
                'may be run again to upgrade packages","state":"-upgrade-needed","packages":'
                '{"xen-orchestra-proxy":"0.35.2","xoa-cli":"0.41.0"},"source":"manifest-'
                'premium-2026-11-30T16_16_46.316Z.json"}}')

HEADERS = ("HTTP/2 200 \r\n"
           "x-frame-options: SAMEORIGIN\r\n"
           "vary: Accept-Encoding\r\n"
           "content-type: application/json\r\n"
           "content-length: 223\r\n"
           "date: Sat, 05 Dec 2026 03:25:04 GMT\r\n"
           "\r\n")

TOKEN = "tok-SECRET_abc123"


@pytest.fixture(autouse=True)
def plain():
    colors.init(force_off=True)       # no escape codes in the texts compared below
    xodb.reset_cache()
    yield
    xodb.reset_cache()


def curl_out(body, code="200", headers=HEADERS):
    return headers + body + "\n" + xoproxy._HTTP_MARK + code


class FakeCurl(object):
    """Stands in for transport.run_local_cmd; answers per host from `answers`."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, argv, timeout, env=None, stdin_text=None):
        assert argv[0] == "curl"
        self.calls.append((argv, stdin_text))
        url = [ln for ln in stdin_text.splitlines() if ln.startswith("url = ")][0]
        for host, answer in self.answers.items():
            if "https://%s/api/v1" % host in url:
                return answer
        raise AssertionError("unexpected proxy url %s" % url)


def no_xapi(monkeypatch):
    def refuse(uuids):
        raise AssertionError("XAPI asked for %r" % (uuids,))
    monkeypatch.setattr(xoproxy, "find_vms", refuse)


# --------------------------------------------------------------------------------------
# the updater's answer
# --------------------------------------------------------------------------------------

def test_the_measured_up_to_date_answer_is_green():
    answer = json.loads(UP_TO_DATE_BODY)["result"]
    assert xoproxy.updater_verdict(answer) == (OK, "up to date")
    assert xoproxy.proxy_version(answer) == "0.35.2"


def test_the_measured_upgrade_answer_with_its_empty_prefix_is_a_finding():
    answer = json.loads(UPGRADE_BODY)["result"]
    status, text = xoproxy.updater_verdict(answer)
    assert status == FLAG
    assert text == ("upgrade available (xoa-updater may be run again to upgrade "
                    "packages)")


@pytest.mark.parametrize("state", ["xoa-upgraded", "updater-upgraded",
                                   "installer-upgraded"])
def test_every_state_xo_web_calls_up_to_date_is_green(state):
    assert xoproxy.updater_verdict({"state": state})[0] == OK


def test_a_state_nobody_listed_is_never_green():
    """xo-web shows anything outside its lists in red with the message: so does this."""
    status, text = xoproxy.updater_verdict({"state": "error", "message": "no network"})
    assert status == FLAG and "'error'" in text and "no network" in text


@pytest.mark.parametrize("answer", [None, "xoa-up-to-date", {}, {"state": 3}])
def test_an_answer_without_a_state_is_unknown(answer):
    assert xoproxy.updater_verdict(answer)[0] == UNKNOWN


# --------------------------------------------------------------------------------------
# the VM's address, picked as XO picks it
# --------------------------------------------------------------------------------------

def test_ipv4_wins_over_an_earlier_ipv6():
    assert xoproxy.vm_ip_from_networks(
        {"0/ipv6/0": "fe80::1", "1/ip": "10.0.0.9"}) == "10.0.0.9"


def test_keys_sort_as_strings_like_xo_sorts_them():
    """Object.keys(...).sort() in XO: '10/ip' comes before '2/ip'."""
    assert xoproxy.vm_ip_from_networks({"2/ip": "10.0.0.2", "10/ip": "10.0.0.10"}) \
        == "10.0.0.10"


def test_ipv4_list_form_and_ipv6_fallback():
    assert xoproxy.vm_ip_from_networks({"0/ipv4/0": "192.0.2.4"}) == "192.0.2.4"
    assert xoproxy.vm_ip_from_networks({"0/ipv6/1": "2001:db8::2",
                                        "0/ipv6/0": "2001:db8::1"}) == "2001:db8::1"
    assert xoproxy.vm_ip_from_networks({}) == ""
    assert xoproxy.vm_ip_from_networks(None) == ""


def test_url_host_brackets_only_a_vm_ipv6():
    assert xoproxy.url_host("2001:db8::1", True) == "[2001:db8::1]"
    assert xoproxy.url_host("proxy.lan:8443", False) == "proxy.lan:8443"
    assert xoproxy.url_host("10.0.0.1", True) == "10.0.0.1"


# --------------------------------------------------------------------------------------
# the call
# --------------------------------------------------------------------------------------

def test_the_token_goes_on_stdin_never_in_argv(monkeypatch):
    fake = FakeCurl({"192.168.1.74": (0, curl_out(UP_TO_DATE_BODY), "")})
    monkeypatch.setattr(transport, "run_local_cmd", fake)
    answer, error, rotated = xoproxy.call_proxy("192.168.1.74", TOKEN,
                                                "appliance.updater.getState")
    assert error == "" and rotated is False
    assert answer["state"] == "xoa-up-to-date"
    argv, stdin = fake.calls[0]
    assert not any(TOKEN in a for a in argv)
    assert 'header = "Cookie: authenticationToken=%s"' % TOKEN in stdin
    # the JSON body's own quotes are escaped for curl's config syntax
    assert '"method\\": \\"appliance.updater.getState\\"' in stdin


def test_call_ignores_an_https_proxy_in_the_environment(monkeypatch, tmp_path):
    """Through real curl: XO reaches its proxies directly, so an https_proxy exported in
    root's shell must not be used. Here one listens, and must never be connected to."""
    if shutil.which("curl") is None:
        pytest.skip("no curl here")
    monkeypatch.setenv("HOME", str(tmp_path))       # no ~/.curlrc
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    listener = socket.socket()
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.setblocking(False)
        for name in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, "http://127.0.0.1:%d" % listener.getsockname()[1])
        answer, error, _rotated = xoproxy.call_proxy("127.0.0.1:1", TOKEN, "x", timeout=2)
        assert answer is None and error
        with pytest.raises(BlockingIOError):        # nobody is waiting to be accepted
            listener.accept()
    finally:
        listener.close()


@pytest.mark.parametrize("rc, out, err, want", [
    (0, curl_out("401", code="401", headers="HTTP/2 401 \r\n\r\n"), "", "HTTP 401"),
    (0, curl_out("x", code="502", headers="HTTP/2 502 \r\n\r\n"), "", "HTTP 502"),
    (28, "", "curl: (28) Operation timed out", "no answer within"),
    (124, "", "", "no answer within"),
    (127, "", "", "curl not found"),
    (7, "", "curl: (7) Failed to connect to 192.168.1.74 port 443", "Failed to connect"),
    (0, curl_out("not json"), "", "not JSON"),
    (0, curl_out('{"id":0,"jsonrpc":"2.0","error":{"code":-32601,"message":"method '
                 'not found"}}'), "", "method not found"),
])
def test_a_call_that_did_not_answer_says_why(monkeypatch, rc, out, err, want):
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl({"p": (rc, out, err)}))
    answer, error, _rotated = xoproxy.call_proxy("p", TOKEN, "appliance.updater.getState")
    assert answer is None and want in error and TOKEN not in error


def test_a_rotated_token_is_noticed(monkeypatch):
    headers = HEADERS.replace("vary:", "set-cookie: authenticationToken=new; Path=/\r\n"
                                       "vary:")
    monkeypatch.setattr(transport, "run_local_cmd",
                        FakeCurl({"p": (0, curl_out(UP_TO_DATE_BODY, headers=headers),
                                        "")}))
    _answer, _error, rotated = xoproxy.call_proxy("p", TOKEN, "x")
    assert rotated is True


# --------------------------------------------------------------------------------------
# the line
# --------------------------------------------------------------------------------------

def records(*recs):
    return lambda namespace: (list(recs), "")


def test_no_proxy_is_green_and_asks_nothing(monkeypatch):
    no_xapi(monkeypatch)
    line = xoproxy.line(records())
    assert line.status == OK and line.text == "None registered"


def test_unreadable_records_are_unknown():
    line = xoproxy.line(lambda ns: ([], "exit code 1: EACCES"))
    assert line.status == UNKNOWN and "EACCES" in line.text


def test_one_proxy_up_to_date(monkeypatch):
    no_xapi(monkeypatch)
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl(
        {"192.168.1.74": (0, curl_out(UP_TO_DATE_BODY), "")}))
    line = xoproxy.line(records({"id": "p1", "name": "proxy-a", "address": "192.168.1.74",
                                 "authenticationToken": TOKEN}))
    assert line.status == OK
    assert line.text == "proxy-a 0.35.2 (192.168.1.74) - up to date"


def test_one_proxy_with_an_upgrade_waiting(monkeypatch):
    no_xapi(monkeypatch)
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl(
        {"192.168.1.74": (0, curl_out(UPGRADE_BODY), "")}))
    line = xoproxy.line(records({"id": "p1", "name": "proxy-a", "address": "192.168.1.74",
                                 "authenticationToken": TOKEN}))
    assert line.status == FLAG and line.flags
    assert "proxy-a 0.35.2 (192.168.1.74) - upgrade available" in line.text


def test_several_proxies_list_each_one_below(monkeypatch):
    no_xapi(monkeypatch)
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl({
        "10.0.0.1": (0, curl_out(UP_TO_DATE_BODY), ""),
        "10.0.0.2": (0, curl_out(UPGRADE_BODY), ""),
        "10.0.0.3": (7, "", "curl: (7) Failed to connect"),
    }))
    line = xoproxy.line(records(
        {"id": "a", "name": "b-proxy", "address": "10.0.0.2", "authenticationToken": TOKEN},
        {"id": "b", "name": "a-proxy", "address": "10.0.0.1", "authenticationToken": TOKEN},
        {"id": "c", "name": "c-proxy", "address": "10.0.0.3", "authenticationToken": TOKEN},
    ))
    assert line.status == FLAG
    assert line.text == "2 of 3 Need Attention, See Below"
    rows = line.detail_text.splitlines()
    assert rows[0].startswith("a-proxy 0.35.2 (10.0.0.1) - up to date")
    assert rows[1].startswith("b-proxy 0.35.2 (10.0.0.2) - upgrade available")
    assert rows[2].startswith("c-proxy (10.0.0.3) - Unknown (Failed to connect")


def test_unreachable_alone_is_unknown_not_a_finding(monkeypatch):
    no_xapi(monkeypatch)
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl(
        {"10.0.0.3": (28, "", "")}))
    line = xoproxy.line(records({"id": "c", "name": "c", "address": "10.0.0.3",
                                 "authenticationToken": TOKEN}))
    assert line.status == UNKNOWN


def test_a_record_with_no_token_is_unknown_and_never_called(monkeypatch):
    no_xapi(monkeypatch)
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl({}))
    line = xoproxy.line(records({"id": "c", "name": "c", "address": "10.0.0.3"}))
    assert line.status == UNKNOWN and "no token" in line.text


def test_a_rotated_token_turns_the_proxy_into_a_finding(monkeypatch):
    no_xapi(monkeypatch)
    headers = HEADERS.replace("vary:", "Set-Cookie: authenticationToken=n\r\nvary:")
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl(
        {"10.0.0.1": (0, curl_out(UP_TO_DATE_BODY, headers=headers), "")}))
    line = xoproxy.line(records({"id": "a", "name": "a", "address": "10.0.0.1",
                                 "authenticationToken": TOKEN}))
    assert line.status == FLAG and "new token" in line.text


# --------------------------------------------------------------------------------------
# a proxy XO deployed: no address, only its VM
# --------------------------------------------------------------------------------------

VM = "0f5c0d2e-1111-2222-3333-444455556666"


def vm_record(**extra):
    rec = {"id": "d", "name": "deployed", "vmUuid": VM, "authenticationToken": TOKEN}
    rec.update(extra)
    return rec


def test_a_deployed_proxy_is_called_on_its_vm_ip(monkeypatch):
    monkeypatch.setattr(xoproxy, "find_vms", lambda uuids: ({VM: {
        "power_state": "Running", "pool": "Lab",
        "networks": {"0/ipv6/0": "fe80::5", "0/ip": "10.1.1.5"}}}, []))
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl(
        {"10.1.1.5": (0, curl_out(UP_TO_DATE_BODY), "")}))
    line = xoproxy.line(records(vm_record()))
    assert line.status == OK
    assert line.text == "deployed 0.35.2 (10.1.1.5, VM in Lab) - up to date"


def test_a_deployed_proxy_on_ipv6_only_gets_brackets(monkeypatch):
    monkeypatch.setattr(xoproxy, "find_vms", lambda uuids: ({VM: {
        "power_state": "Running", "pool": "Lab", "networks": {"0/ipv6/0": "2001:db8::5"}}},
        []))
    fake = FakeCurl({"[2001:db8::5]": (0, curl_out(UP_TO_DATE_BODY), "")})
    monkeypatch.setattr(transport, "run_local_cmd", fake)
    assert xoproxy.line(records(vm_record())).status == OK


def test_a_halted_proxy_vm_is_a_finding_and_never_called(monkeypatch):
    monkeypatch.setattr(xoproxy, "find_vms", lambda uuids: ({VM: {
        "power_state": "Halted", "pool": "Lab", "networks": None}}, []))
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl({}))
    line = xoproxy.line(records(vm_record()))
    assert line.status == FLAG and "its VM is Halted" in line.text


def test_a_running_vm_with_no_ip_is_unknown(monkeypatch):
    monkeypatch.setattr(xoproxy, "find_vms", lambda uuids: ({VM: {
        "power_state": "Running", "pool": "Lab", "networks": None}}, []))
    line = xoproxy.line(records(vm_record()))
    assert line.status == UNKNOWN and "no IP address" in line.text


def test_a_vm_in_no_pool_is_a_finding_when_every_pool_was_read(monkeypatch):
    monkeypatch.setattr(xoproxy, "find_vms", lambda uuids: ({}, []))
    line = xoproxy.line(records(vm_record()))
    assert line.status == FLAG and "none of the pools" in line.text


def test_a_vm_not_found_with_a_pool_unread_is_only_unknown(monkeypatch):
    monkeypatch.setattr(xoproxy, "find_vms",
                        lambda uuids: ({}, ["Lab: XAPI refused XO's login for it"]))
    line = xoproxy.line(records(vm_record()))
    assert line.status == UNKNOWN and "XAPI refused" in line.text


# --------------------------------------------------------------------------------------
# XAPI, faked at the xmlrpc boundary
# --------------------------------------------------------------------------------------

def ok_(value):
    return {"Status": "Success", "Value": value}


def fail(*desc):
    return {"Status": "Failure", "ErrorDescription": list(desc)}


class FakeXapi(object):
    """One ServerProxy per URL; `pools` maps the URL to the behaviour of that host."""

    def __init__(self, pools):
        self.pools = pools
        self.urls = []
        self.logouts = []

    def __call__(self, url, transport=None, allow_none=False):
        self.urls.append(url)
        spec = self.pools[url]
        fake = self

        class Ns(object):
            def __init__(self, name):
                self.name = name

            def __getattr__(self, method):
                return lambda *args: fake.answer(spec, self.name + "." + method, args)

        class Proxy(object):
            def __getattr__(self, name):
                return Ns(name)
        return Proxy()

    def answer(self, spec, method, args):
        if method == "session.login_with_password":
            return spec.get("login", ok_("OpaqueRef:sess"))
        if method == "session.logout":
            self.logouts.append(args[0])
            return ok_("")
        if method == "VM.get_by_uuid":
            return ok_("OpaqueRef:vm") if args[1] in spec["vms"] else fail("UUID_INVALID",
                                                                           "VM", args[1])
        if method == "VM.get_power_state":
            return ok_("Running")
        if method == "VM.get_guest_metrics":
            return ok_("OpaqueRef:gm")
        if method == "VM_guest_metrics.get_networks":
            return ok_({"0/ip": "10.1.1.5"})
        raise AssertionError(method)


def server_row(name, host):
    return xodb.Server(host, name, name.lower(), {"host": host, "username": "root",
                                                  "password": "pw", "enabled": "true"})


def test_find_vms_asks_each_pool_until_found_and_logs_out(monkeypatch):
    fake = FakeXapi({"https://10.0.0.1/": {"vms": []},
                     "https://10.0.0.2/": {"vms": [VM]}})
    monkeypatch.setattr(xoproxy.xmlrpc.client, "ServerProxy", fake)
    monkeypatch.setattr(xodb, "enabled_servers",
                        lambda: [server_row("A", "10.0.0.1"), server_row("B", "10.0.0.2"),
                                 server_row("C", "10.0.0.3")])
    found, errors = xoproxy.find_vms([VM])
    assert errors == []
    assert found[VM] == {"power_state": "Running", "networks": {"0/ip": "10.1.1.5"},
                         "pool": "B"}
    assert fake.urls == ["https://10.0.0.1/", "https://10.0.0.2/"]   # C never asked
    assert len(fake.logouts) == 2


def test_a_slave_points_at_its_master_once(monkeypatch):
    fake = FakeXapi({"https://10.0.0.1:8443/": {"login": fail("HOST_IS_SLAVE", "10.0.0.9"),
                                                "vms": []},
                     "https://10.0.0.9:8443/": {"vms": [VM]}})
    monkeypatch.setattr(xoproxy.xmlrpc.client, "ServerProxy", fake)
    monkeypatch.setattr(xodb, "enabled_servers",
                        lambda: [server_row("A", "https://10.0.0.1:8443")])
    found, errors = xoproxy.find_vms([VM])
    assert VM in found and errors == []


def test_a_refused_login_is_a_named_pool_error_without_the_password(monkeypatch):
    fake = FakeXapi({"https://10.0.0.1/": {
        "login": fail("SESSION_AUTHENTICATION_FAILED", "root", "pw"), "vms": [VM]}})
    monkeypatch.setattr(xoproxy.xmlrpc.client, "ServerProxy", fake)
    monkeypatch.setattr(xodb, "enabled_servers", lambda: [server_row("A", "10.0.0.1")])
    found, errors = xoproxy.find_vms([VM])
    assert found == {}
    assert errors == ["A: XAPI refused XO's login for it"]


@pytest.fixture
def not_xapi():
    """serve(reply) -> 'http://127.0.0.1:port', answering every request with those bytes."""
    listeners = []

    def serve(reply):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        listeners.append(listener)

        def loop():
            while True:
                try:
                    conn, _addr = listener.accept()
                except OSError:
                    return
                with conn:
                    handle = conn.makefile("rb")
                    length = 0
                    for line in iter(handle.readline, b"\r\n"):
                        if not line:
                            break
                        if line.lower().startswith(b"content-length:"):
                            length = int(line.split(b":")[1])
                    handle.read(length)
                    handle.close()
                    conn.sendall(reply)
        threading.Thread(target=loop, daemon=True).start()
        return "http://127.0.0.1:%d" % listener.getsockname()[1]
    yield serve
    for listener in listeners:
        listener.shutdown(socket.SHUT_RDWR)
        listener.close()


WEB_PAGE = b"<html><head><meta></head><body>Sign in</body></html>"
NOT_XAPI = [
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s"
    % (len(WEB_PAGE), WEB_PAGE),                                    # ExpatError
    b"SSH-2.0-OpenSSH_9.2\r\n",                                     # BadStatusLine
]


@pytest.mark.parametrize("reply", NOT_XAPI)
def test_a_pool_that_is_not_xapi_is_a_named_error(monkeypatch, not_xapi, reply):
    row = server_row("Odd", not_xapi(reply))
    monkeypatch.setattr(xodb, "enabled_servers", lambda: [row])
    found, errors = xoproxy.find_vms([VM])
    assert found == {} and len(errors) == 1
    assert errors[0].startswith("Odd: no usable XAPI answer (") and "pw" not in errors[0]


def test_a_pool_that_is_not_xapi_does_not_cost_the_other_proxies(monkeypatch, not_xapi):
    row = server_row("Odd", not_xapi(NOT_XAPI[0]))
    monkeypatch.setattr(xodb, "enabled_servers", lambda: [row])
    monkeypatch.setattr(transport, "run_local_cmd", FakeCurl(
        {"10.0.0.1": (0, curl_out(UP_TO_DATE_BODY), "")}))
    rows = xoproxy.check_proxies([
        {"id": "a", "name": "a", "address": "10.0.0.1", "authenticationToken": TOKEN},
        vm_record()])
    assert [r["status"] for r in rows] == [OK, UNKNOWN]
    assert "could not read Odd" in rows[1]["text"]


@pytest.mark.parametrize("exc", [
    xml.parsers.expat.ExpatError("mismatched tag"), http.client.BadStatusLine("junk")])
def test_a_logout_that_goes_wrong_keeps_what_was_read(monkeypatch, exc):
    class BadLogout(FakeXapi):
        def answer(self, spec, method, args):
            if method == "session.logout":
                raise exc
            return FakeXapi.answer(self, spec, method, args)
    monkeypatch.setattr(xoproxy.xmlrpc.client, "ServerProxy",
                        BadLogout({"https://10.0.0.1/": {"vms": [VM]}}))
    monkeypatch.setattr(xodb, "enabled_servers", lambda: [server_row("Lab", "10.0.0.1")])
    found, errors = xoproxy.find_vms([VM])
    assert list(found) == [VM] and errors == []


def test_a_pool_that_does_not_answer_is_a_named_error(monkeypatch):
    def refuse(url, transport=None, allow_none=False):
        class P(object):
            def __getattr__(self, name):
                class N(object):
                    def __getattr__(self, m):
                        def call(*a):
                            raise ConnectionRefusedError(111, "Connection refused")
                        return call
                return N()
        return P()
    monkeypatch.setattr(xoproxy.xmlrpc.client, "ServerProxy", refuse)
    monkeypatch.setattr(xodb, "enabled_servers", lambda: [server_row("A", "10.0.0.1")])
    found, errors = xoproxy.find_vms([VM])
    assert found == {} and errors[0].startswith("A: ") and "refused" in errors[0]


def test_http_records_use_http():
    assert xoproxy._endpoint({"host": "http://10.0.0.1"}) == ("http://10.0.0.1/", False)
    assert xoproxy._endpoint({"host": "10.0.0.1:444"}) == ("https://10.0.0.1:444/", True)
    assert xoproxy._endpoint({"host": "[2001:db8::1]"}) == ("https://[2001:db8::1]/", True)


# --------------------------------------------------------------------------------------
# in the section
# --------------------------------------------------------------------------------------

def test_the_line_is_in_the_section_even_with_the_updater_down(monkeypatch):
    """It asks each proxy's own updater, so this appliance's being down is no reason to
    drop it."""
    monkeypatch.setattr(xoa, "collect_xoa", lambda: {"updater_service_state": "inactive"})
    monkeypatch.setattr(xoa, "_os_version", lambda: "Debian 12")
    monkeypatch.setattr(xoa, "_meminfo", lambda: None)
    monkeypatch.setattr(xoa, "_dmesg", lambda: None)
    monkeypatch.setattr(xoproxy, "line", lambda: result.ok(xoproxy.KEY, "None registered"))
    keys = [ln.key for ln in xoa.lines()]
    assert "XO Proxies" in keys


def test_an_internal_error_is_that_line_unknown(monkeypatch):
    monkeypatch.setattr(xoa, "collect_xoa", lambda: {"updater_service_state": "inactive"})
    monkeypatch.setattr(xoa, "_os_version", lambda: "Debian 12")
    monkeypatch.setattr(xoa, "_meminfo", lambda: None)
    monkeypatch.setattr(xoa, "_dmesg", lambda: None)

    def boom():
        raise RuntimeError("bad")
    monkeypatch.setattr(xoproxy, "line", boom)
    monkeypatch.setattr("sys.stderr", __import__("io").StringIO())
    line = [ln for ln in xoa.lines() if ln.key == "XO Proxies"][0]
    assert line.status == UNKNOWN and "bad" in line.text
