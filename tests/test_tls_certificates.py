# -*- coding: utf-8 -*-
"""TLS Certificates (per host) and XOA TLS Certificate: the DER reader, the collector's
PEM handling, the verdict, and the /proc/net/tcp reading the XOA line finds its ports by."""

import base64
import calendar

import checks
import collector
import config
import model
import parsers
import result

OK, FLAG, UNKNOWN, INFO = result.OK, result.FLAG, result.UNKNOWN, result.INFO

# openssl req -x509, EC P-256: CN=xcp-host-1, valid 2026-01-01 to 2027-01-01 (UTCTime)
HOST_CERT = (
    "MIIBnDCCAUOgAwIBAgIUPPfVnJOikTAnkFY7ToV/stxT+S0wCgYIKoZIzj0EAwIwJDENMAsGA1UECgwEVGVz"
    "dDETMBEGA1UEAwwKeGNwLWhvc3QtMTAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMCQxDTALBgNV"
    "BAoMBFRlc3QxEzARBgNVBAMMCnhjcC1ob3N0LTEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATypm67thuy"
    "giF2SoVu2Ecgs06c1R0GPYqpY9Tf5SIx0Z7eNr5LjPwYar7P1TeRCqspMYHPAWLqwiEtZPLLzL0Co1MwUTAd"
    "BgNVHQ4EFgQUvYW7u8VbvLPd57qoqRMq2CUbvQMwHwYDVR0jBBgwFoAUvYW7u8VbvLPd57qoqRMq2CUbvQMw"
    "DwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiApZDmCSnvKoMct4iCoDI+wGHggimZ1xaw9E6S1"
    "kn952AIgG18C447NuucXD1D2kSWc67vbD+yzIwzqKCrJPUqckgk=")

# CN=long.example, valid 2026-01-01 to 2060-01-01 - past 2049, so GeneralizedTime
LONG_CERT = (
    "MIIBhDCCASugAwIBAgIUa7HlqSsjbnJUCbKw+dr+I2/fh/EwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMbG9u"
    "Zy5leGFtcGxlMCAXDTI2MDEwMTAwMDAwMFoYDzIwNjAwMTAxMDAwMDAwWjAXMRUwEwYDVQQDDAxsb25nLmV4"
    "YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATypm67thuygiF2SoVu2Ecgs06c1R0GPYqpY9Tf5SIx"
    "0Z7eNr5LjPwYar7P1TeRCqspMYHPAWLqwiEtZPLLzL0Co1MwUTAdBgNVHQ4EFgQUvYW7u8VbvLPd57qoqRMq"
    "2CUbvQMwHwYDVR0jBBgwFoAUvYW7u8VbvLPd57qoqRMq2CUbvQMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO"
    "PQQDAgNHADBEAiAQKdSS+uKLZbtQHowEwi0M3vkfcNvQDZhHhdn7iDX6IgIgLIRxFYh6Ui/Fz8TVmUaIBMd6"
    "WthyLd3DLryoxZU0N5I=")

JAN_2026 = calendar.timegm((2026, 1, 1, 0, 0, 0))
JAN_2027 = calendar.timegm((2027, 1, 1, 0, 0, 0))
JAN_2060 = calendar.timegm((2060, 1, 1, 0, 0, 0))
DAY = 86400


def pem(body):
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(lines)


def host(**facts):
    h = model.Host("10.0.0.1", "uuid-1", "hostx", "true", "false")
    h.payload = dict(facts)
    return h


def certs_fact(now, files):
    return {"ok": True, "value": {"now": now, "files": files}}


def host_file(*bodies):
    return {"path": "/etc/xensource/xapi-ssl.pem", "role": "host", "certs": list(bodies)}


# --------------------------------------------------------------------------------------
# the DER reader
# --------------------------------------------------------------------------------------

def test_parse_reads_utctime_and_the_common_name():
    cert = parsers.parse_pem_body(HOST_CERT)
    assert cert == {"subject": "xcp-host-1", "not_before": JAN_2026,
                    "not_after": JAN_2027, "self_signed": True}


def test_parse_reads_generalizedtime_past_2049():
    cert = parsers.parse_pem_body(LONG_CERT)
    assert cert["not_after"] == JAN_2060 and cert["subject"] == "long.example"


def _tlv(tag, body):
    n = len(body)
    if n < 0x80:
        head = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + head + body


def test_parse_reads_a_v1_certificate_with_no_version_field():
    der = base64.b64decode(HOST_CERT)
    _t, c_start, c_end = parsers._der_element(der, 0)
    parts = parsers._der_children(der, c_start, c_end)
    _t, t_start, t_end = parts[0]
    fields = parsers._der_children(der, t_start, t_end)
    assert fields[0][0] == 0xa0
    tbs = b"".join(_tlv(t, der[s:e]) for t, s, e in fields[1:])
    rest = b"".join(_tlv(t, der[s:e]) for t, s, e in parts[1:])
    v1 = _tlv(0x30, _tlv(0x30, tbs) + rest)
    assert parsers.parse_x509(v1)["not_after"] == JAN_2027


def test_parse_refuses_what_is_not_a_certificate():
    der = base64.b64decode(HOST_CERT)
    assert parsers.parse_x509(der[:60]) is None             # truncated
    assert parsers.parse_x509(b"") is None
    assert parsers.parse_pem_body("not base64!") is None
    assert parsers.parse_pem_body("AAAA") is None


# --------------------------------------------------------------------------------------
# the collector
# --------------------------------------------------------------------------------------

def test_collector_sends_the_certificates_and_never_the_key():
    text = ("-----BEGIN PRIVATE KEY-----\nSECRETKEYMATERIAL\n-----END PRIVATE KEY-----\n"
            + pem(HOST_CERT) + pem(LONG_CERT))
    bodies = collector.pem_certificate_bodies(text)
    assert bodies == [HOST_CERT, LONG_CERT]
    assert "SECRET" not in "".join(bodies)


def test_collector_reads_files_and_only_pem_files_in_the_ca_dir(tmp_path):
    host_pem = tmp_path / "xapi-ssl.pem"
    host_pem.write_text("-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n"
                        + pem(HOST_CERT))
    ca_dir = tmp_path / "certs"
    ca_dir.mkdir()
    (ca_dir / "corp-ca.pem").write_text(pem(LONG_CERT))
    (ca_dir / "README").write_text("not a certificate")
    out = collector.collect_tls_certificates({
        "files": [[str(host_pem), "host"], [str(tmp_path / "absent.pem"), "pool"]],
        "ca_dir": str(ca_dir)})
    assert out["ok"]
    files = out["value"]["files"]
    assert files[0] == {"path": str(host_pem), "role": "host", "certs": [HOST_CERT]}
    assert files[1]["missing"] is True
    assert [f["path"] for f in files[2:]] == [str(ca_dir / "corp-ca.pem")]
    assert files[2]["role"] == "ca"


# --------------------------------------------------------------------------------------
# the host line
# --------------------------------------------------------------------------------------

def test_ok_names_the_soonest_expiry():
    line = checks.tls_certificates(host(tls_certs=certs_fact(
        JAN_2026 + 10 * DAY, [host_file(HOST_CERT)])))
    assert line.status == OK
    assert "2027-01-01" in line.text and "1 certificate" in line.text


def test_expiring_within_the_window_is_flagged():
    now = JAN_2027 - (config.CERT_EXPIRY_WARN_DAYS - 5) * DAY
    line = checks.tls_certificates(host(tls_certs=certs_fact(now, [host_file(HOST_CERT)])))
    assert line.status == FLAG
    assert "1 expiring" in line.text
    assert "host certificate /etc/xensource/xapi-ssl.pem, CN=xcp-host-1: expires " \
           "2027-01-01, in 25 days" in line.detail_text


def test_expired_is_flagged_and_counted_apart_from_expiring():
    ca = {"path": "/etc/stunnel/certs/corp.pem", "role": "ca", "certs": [LONG_CERT]}
    line = checks.tls_certificates(host(tls_certs=certs_fact(
        JAN_2027 + 3 * DAY, [host_file(HOST_CERT), ca])))
    assert line.status == FLAG
    assert "1 expired" in line.text and "expiring" not in line.text
    assert "EXPIRED 2027-01-01, 3 days ago" in line.detail_text
    assert "trusted CA" not in line.detail_text      # the CA is fine and not listed


def test_not_valid_yet_is_flagged():
    line = checks.tls_certificates(host(tls_certs=certs_fact(
        JAN_2026 - 2 * DAY, [host_file(HOST_CERT)])))
    assert line.status == FLAG and "not valid yet" in line.text


def test_a_missing_pool_certificate_is_not_a_finding_but_a_missing_host_one_is_unknown():
    pool_missing = {"path": "/etc/xensource/xapi-pool-tls.pem", "role": "pool",
                    "missing": True}
    line = checks.tls_certificates(host(tls_certs=certs_fact(
        JAN_2026 + DAY, [host_file(HOST_CERT), pool_missing])))
    assert line.status == OK

    host_missing = {"path": "/etc/xensource/xapi-ssl.pem", "role": "host", "missing": True}
    line = checks.tls_certificates(host(tls_certs=certs_fact(JAN_2026 + DAY, [host_missing])))
    assert line.status == UNKNOWN and "not there" in line.text


def test_never_green_off_an_unreadable_certificate():
    for files in ([host_file("bm90IGEgY2VydA==")],          # base64, but not a certificate
                  [host_file()],                            # no certificate in the file
                  [{"path": "/etc/xensource/xapi-ssl.pem", "role": "host",
                    "error": "could not read it"}],
                  []):
        line = checks.tls_certificates(host(tls_certs=certs_fact(JAN_2026 + DAY, files)))
        assert line.status == UNKNOWN, files


def test_an_unreadable_one_is_listed_beside_a_finding():
    line = checks.tls_certificates(host(tls_certs=certs_fact(
        JAN_2027 + DAY, [host_file(HOST_CERT, "bm90IGEgY2VydA==")])))
    assert line.status == FLAG
    assert "#2: could not be checked (could not be decoded)" in line.detail_text


def test_unknown_when_not_collected():
    assert checks.tls_certificates(host()).status == UNKNOWN
    assert checks.tls_certificates(host(tls_certs={"ok": False, "error": "x"})).status \
        == UNKNOWN


# --------------------------------------------------------------------------------------
# the XOA line's port discovery
# --------------------------------------------------------------------------------------

PROC_NET_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1
   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1
   2: 0501A8C0:01BB 0A01A8C0:D431 01 00000000:00000000 00:00000000 00000000     0        0 111 1
   3: 0501A8C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 333 1
"""

PROC_NET_TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 444 1
   1: 0000000000000000FFFF00000501A8C0:2000 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1
"""


def test_proc_net_listeners_keeps_only_the_process_listening_sockets():
    assert parsers.proc_net_listeners(PROC_NET_TCP, {"111", "333"}) == [
        ("0.0.0.0", 443), ("192.168.1.5", 8080)]
    assert parsers.proc_net_listeners(PROC_NET_TCP6, {"444", "555"}) == [
        ("::", 80), ("192.168.1.5", 8192)]


def test_loopback_for_a_wildcard_bind():
    assert parsers.loopback_for("0.0.0.0") == "127.0.0.1"
    assert parsers.loopback_for("::") == "::1"
    assert parsers.loopback_for("192.168.1.5") == "192.168.1.5"


def test_xoa_line_says_none_when_xo_server_serves_only_http(monkeypatch):
    import ssl
    import xoa
    monkeypatch.setattr(xoa, "_xo_server_pid", lambda: ("42", None))
    monkeypatch.setattr(xoa, "_xo_server_listeners", lambda pid: [("::", 80)])

    def plain(_address, _port):
        raise ssl.SSLError("wrong version number")
    monkeypatch.setattr(xoa, "_peer_certificate", plain)
    line = xoa.certificate_line()
    assert line.status == INFO and "port 80" in line.text


def test_xoa_line_judges_the_served_certificate(monkeypatch):
    import ssl
    import time
    import xoa
    monkeypatch.setattr(xoa, "_xo_server_pid", lambda: ("42", None))
    monkeypatch.setattr(xoa, "_xo_server_listeners", lambda pid: [("::", 80), ("::", 443)])

    def served(_address, port):
        if port == 80:
            raise ssl.SSLError("wrong version number")
        return base64.b64decode(HOST_CERT)
    monkeypatch.setattr(xoa, "_peer_certificate", served)
    monkeypatch.setattr(time, "time", lambda: JAN_2027 + DAY)
    line = xoa.certificate_line()
    assert line.status == FLAG and "port 443, CN=xcp-host-1: EXPIRED" in line.detail_text


def test_xoa_line_unknown_when_xo_server_is_down(monkeypatch):
    import xoa
    monkeypatch.setattr(xoa, "_xo_server_pid", lambda: (None, "xo-server is not running"))
    assert xoa.certificate_line().status == UNKNOWN
