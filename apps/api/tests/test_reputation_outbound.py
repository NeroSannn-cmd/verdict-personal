"""What is allowed to leave the machine for a reputation service.

Every lookup is stubbed. Public addresses here are the well-known resolver
addresses the other tests use: a documentation range would rightly be refused.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from verdict_api.enrichment import reputation
from verdict_api.enrichment.ioc_extract import _bundle_from_blob
from verdict_api.enrichment.outbound import outbound_value
from verdict_api.main import app
from verdict_api.schemas.analysis import IocBundle, IocReputation

from .test_reputation import _install, _Resp

TOKEN = "ab" * 16


@pytest.fixture(autouse=True)
def _keys_and_flag(monkeypatch):
    monkeypatch.setattr(reputation.settings, "analyze_reputation_enabled", True)
    for name in ("abuseipdb_api_key", "otx_api_key", "abuse_ch_api_key"):
        monkeypatch.setattr(reputation.settings, name, "stub")


@pytest.mark.parametrize("url,sent", [
    ("http://example.com/a/b", "http://example.com/a/b"),
    ("http://user:pw@example.com/a?k=v#frag", "http://example.com/a"),
    ("https://user@example.com:8443/", "https://example.com:8443/"),
    ("HTTPS://Example.COM./A", "https://example.com/A"),
    ("http://a@b@example.com/x", "http://example.com/x"),
    ("http://example.com?k=v", "http://example.com"),
    ("http://example.com#frag", "http://example.com"),
    ("http://1.1.1.1/x?y", "http://1.1.1.1/x"),
    ("http://[2606:4700:4700::1111]:80/x", "http://[2606:4700:4700::1111]:80/x"),
    ("http://xn--bcher-kva.example.com/", "http://xn--bcher-kva.example.com/"),
])
def test_urls_are_stripped(url: str, sent: str):
    assert outbound_value("url", url) == sent


@pytest.mark.parametrize("host", [
    # private, loopback, link-local, reserved, shared, multicast, documentation
    "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1",
    "127.255.255.254", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
    "240.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "203.0.113.5",
    # the same addresses written other ways
    "2130706433", "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "127.1", "127.0.1",
    "010.0.0.1", "127.000.000.001", "127.0.0.1.", "%31%32%37.0.0.1",
    "\uff11\uff12\uff17.0.0.1", "127\u30020\u30020\u30021", "0", "3232235777",
    "[::1]", "[::]", "[fe80::1]", "[fe80::1%25eth0]", "[fc00::1]", "[fd12:3456::1]",
    "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::ffff:1.1.1.1]", "[::127.0.0.1]",
    "[64:ff9b::a00:1]", "[2002:a00:1::1]", "[2001:db8::1]", "[ff02::1]",
    # names that only mean something inside a network
    "localhost", "LOCALHOST.", "intranet", "printer.local", "db.internal",
    "nas.lan", "router.home.arpa", "1.0.168.192.in-addr.arpa", "wiki.corp",
    "a.localhost", "x.intranet", "box.localdomain", "tv.home", "vault.private",
    "c2.test", "c2.invalid", "host.example", "a..example.com", "-",
    # public names that spell out an internal address
    "10.0.0.5.nip.io", "app-192-168-1-10.sslip.io",
])
def test_hosts_that_are_never_sent(host: str):
    assert outbound_value("url", f"http://user:pw@{host}/x") is None
    assert outbound_value("domain", host.strip("[]")) is None


@pytest.mark.parametrize("url", [
    "http://example.com\\@10.0.0.1/",  # parsers disagree about the backslash
    "http://10.0.0.1\\@example.com/",
    "http://user:pa?ss@10.0.0.1/",
    "http://admin:se/cret@example.com/",
    "http://exa mple.com/",
    "http://example.com:99999/",
    "http://[::1/",
    "http:///path",
    "ftp://example.com/",
    "http://::1/",
    "http://example.com:\uff18\uff10/",  # full-width digits as a port
])
def test_unreadable_urls_are_not_sent(url: str):
    assert outbound_value("url", url) is None


@pytest.mark.parametrize("ioc_type,value,sent", [
    ("ipv4", "8.8.8.8", "8.8.8.8"),
    ("ipv4", "172.32.0.1", "172.32.0.1"),  # just outside 172.16/12
    ("ipv4", "100.128.0.1", "100.128.0.1"),  # just outside 100.64/10
    ("ipv4", "10.1.1.1", None),
    ("ipv6", "2606:4700:4700::1111", "2606:4700:4700::1111"),
    ("ipv6", "::ffff:10.0.0.1", None),
    ("ipv6", "fec0::1", None),
    ("ipv6", "not:an:address", None),
    ("domain", "Example.COM", "example.com"),
    ("domain", "sub.example.com", "sub.example.com"),
    ("hash", "a" * 64, "a" * 64),
    ("hash", "not-a-hash", None),
    ("email", "a@example.com", None),
])
def test_other_indicator_types(ioc_type: str, value: str, sent: str | None):
    assert outbound_value(ioc_type, value) == sent


def test_a_token_in_a_url_is_not_sent_as_a_hash():
    bundle = IocBundle(
        hashes=[TOKEN, "b" * 64],
        urls=[f"http://example.com/a?token={TOKEN.upper()}"],
    )
    values = reputation.reputation_candidate_values(bundle)
    assert TOKEN not in values
    assert "b" * 64 in values


@pytest.mark.parametrize("url", [
    f"http://{TOKEN}@example.com/", f"http://example.com/#{TOKEN}",
])
def test_a_token_in_userinfo_or_fragment_is_not_sent_as_a_hash(url: str):
    assert TOKEN not in reputation.reputation_candidate_values(
        IocBundle(hashes=[TOKEN], urls=[url])
    )


def test_private_values_do_not_use_up_the_budget():
    bundle = IocBundle(ipv4=[f"10.0.0.{i}" for i in range(1, 9)] + ["8.8.8.8"])
    assert reputation.reputation_candidate_values(bundle) == ["8.8.8.8"]


def test_urls_differing_only_in_what_is_stripped_are_asked_once():
    bundle = IocBundle(urls=["http://example.com/a?x=1", "http://example.com/a?x=2"])
    assert reputation.reputation_candidate_values(bundle) == ["http://example.com/a?x=1"]


@pytest.mark.asyncio
async def test_nothing_private_reaches_any_service(monkeypatch):
    seen: list[str] = []

    def _handler(method, url, kw):
        seen.append(json.dumps([url, kw.get("params"), kw.get("json"), kw.get("data")]))
        if "urlhaus" in url:
            return _Resp(body={"query_status": "ok", "threat": "malware_download"})
        return _Resp(body={"pulse_info": {"count": 1, "pulses": []}})

    _install(monkeypatch, _handler)
    original = "http://bob:hunter2@example.com/a?session=s3cret#frag"
    bundle = IocBundle(
        ipv4=["10.9.8.7"],
        ipv6=["fe80::1"],
        domains=["db.internal"],
        urls=[original, "http://2130706433/x", "http://intranet/y"],
    )
    found = await reputation.enrich_reputation(bundle)

    everything = " ".join(seen)
    for secret in (
        "bob", "hunter2", "session", "s3cret", "frag", "10.9.8.7", "fe80",
        "db.internal", "2130706433", "intranet",
    ):
        assert secret not in everything
    assert "http://example.com/a" in everything

    # The report still ties each finding to the indicator as extracted, and no
    # link in it carries the stripped parts.
    assert {r.value for r in found} == {original}
    assert reputation.reputation_candidate_values(bundle) == [original]
    links = " ".join(link for r in found for link in r.references)
    assert "s3cret" not in links and "hunter2" not in links


# -- the file's own digests, and a selection that does not change ------------- #

OWN = ("f" * 64, "e" * 40, "d" * 32)  # sha256, sha1, md5: they sort last


def _hex(i: int) -> str:
    return f"{i:064x}"


@pytest.mark.parametrize("extracted", [0, 2, 3, 4, 64])
def test_own_digests_are_always_looked_up(extracted: int):
    bundle = IocBundle(hashes=[_hex(i) for i in range(extracted)])
    values = reputation.reputation_candidate_values(bundle, own_hashes=OWN)
    assert values[:3] == list(OWN)
    assert values[3:] == [_hex(i) for i in range(min(extracted, 3))]


def test_own_digests_are_not_held_back_as_tokens():
    bundle = IocBundle(hashes=[OWN[0]], urls=[f"http://example.com/?v={OWN[0]}"])
    values = reputation.reputation_candidate_values(bundle, own_hashes=OWN)
    assert values[:3] == list(OWN)


def test_an_own_digest_also_extracted_is_asked_once():
    bundle = IocBundle(hashes=[OWN[2], _hex(1)])
    values = reputation.reputation_candidate_values(bundle, own_hashes=OWN)
    assert values == [*OWN, _hex(1)]


@pytest.mark.parametrize("field,values", [
    ("hashes", [_hex(i) for i in range(20)]),
    ("ipv4", [f"8.8.4.{i}" for i in range(20)]),
    ("ipv6", [f"2606:4700:4700::{i:x}" for i in range(20)]),
    ("domains", [f"d{i}.example.com" for i in range(20)]),
    ("urls", [f"http://example.com/{i}" for i in range(20)]),
    ("urls", [f"http://example.com/a?n={i}" for i in range(20)]),
])
def test_selection_does_not_depend_on_the_order_given(field, values):
    forward = reputation.reputation_candidate_values(IocBundle(**{field: values}))
    backward = reputation.reputation_candidate_values(IocBundle(**{field: values[::-1]}))
    assert forward == backward
    assert forward and forward[0] == min(values)


def test_route_always_looks_up_the_upload_itself(monkeypatch):
    seen: list[str] = []

    def _handler(method, url, kw):
        seen.append(url)
        return _Resp(body={"pulse_info": {"count": 1, "pulses": []}})

    _install(monkeypatch, _handler)
    with TestClient(app) as client:
        # Each file is full of hashes; chance alone would rarely pick its own.
        for n in range(5):
            data = "\n".join(_hex(i + n * 100) for i in range(60)).encode()
            body = client.post("/v1/analyze", files={"file": ("a.txt", data)}).json()
            own = [body["sha256"], body["file_sha1"], body["file_md5"]]
            assert body["reputation_checked"][:3] == own
            assert body["reputation_checked"][3:] == [_hex(i + n * 100) for i in range(3)]
            for digest in own:
                assert any(digest in url for url in seen)


# -- a name whose last label is no public TLD is only a name inside a network - #


@pytest.mark.parametrize("host", [
    "wiki.intra", "db.svc", "vault.service.consul", "nas.localnet", "jira.acme.intern",
    "grafana.monitoring.svc", "build.prod.k8s", "a.b.notatld",
])
def test_names_without_a_public_tld_are_never_sent(host: str):
    assert outbound_value("url", f"http://{host}/x?t=1") is None
    assert outbound_value("domain", host) is None
    bundle = IocBundle(urls=[f"http://{host}/x"], domains=[host])
    assert reputation.reputation_candidate_values(bundle) == []


@pytest.mark.parametrize("host", [
    "example.com", "example.museum", "xn--e1afmkfd.xn--p1ai", "intra.example.com",
])
def test_names_under_a_public_tld_are_still_sent(host: str):
    assert outbound_value("url", f"http://{host}/x") == f"http://{host}/x"
    assert outbound_value("domain", host) == host


# -- tokens in addresses that the URL list does not carry --------------------- #


def _selected(text: str) -> list[tuple[str, str]]:
    return [(c.ioc_type, c.value) for c in reputation._select_candidates(_bundle_from_blob(text))]


@pytest.mark.parametrize("text", [
    f"postgres://admin:{TOKEN}@db.example.com/x",
    f"ftp://admin:{TOKEN}@example.com/x",
    f"redis://:{TOKEN}@example.com:6379",
    f"wss://example.com/s?key={TOKEN}",
    f"ftp://example.com/{TOKEN}",
    f"//example.com/a?token={TOKEN}",
    f"//user:{TOKEN.upper()}@example.com/",
    f"http://wiki.intra/a?token={TOKEN}",
    "http://example.com/" + "a" * 2100 + f"?token={TOKEN}",
    "http://example.com/" + "a" * 9000 + f"?token={TOKEN}",
    "x " * 200_000 + f"ftp://u:{TOKEN}@example.com/",
    f'<a href="ftp://u:{TOKEN}@example.com/">',
    f"token {TOKEN} and then ftp://u:{TOKEN}@example.com/",
    f"file:///srv/app?token={TOKEN}",
], ids=[
    "postgres", "ftp-userinfo", "redis", "wss-query", "ftp-path", "scheme-relative",
    "scheme-relative-userinfo", "internal-host", "past-the-cut", "very-long", "late",
    "quoted", "also-bare", "no-host",
])
def test_a_token_in_any_address_is_not_sent_as_a_hash(text: str):
    bundle = _bundle_from_blob(text)
    assert TOKEN in bundle.hashes  # the report still lists it
    assert ("hash", TOKEN) not in _selected(text)


@pytest.mark.parametrize("text", [
    f"the sample hash is {TOKEN}",
    f"// {TOKEN}",
    f"see http://example.com/{TOKEN}",  # a path that is sent anyway
    f"////////{TOKEN}",  # a row of slashes is not an address
    f"http://example.com/a?x=1 {TOKEN}",
    f"ftp://example.com/x\n{TOKEN}",
])
def test_a_hash_outside_the_stripped_parts_is_still_looked_up(text: str):
    assert ("hash", TOKEN) in _selected(text)


def test_the_held_back_list_is_not_part_of_the_report():
    bundle = _bundle_from_blob(f"ftp://u:{TOKEN}@example.com/")
    assert set(bundle.model_dump()) == {
        "ipv4", "ipv6", "domains", "urls", "hashes", "emails",
    }


def test_route_does_not_send_a_database_password(monkeypatch):
    seen: list[str] = []

    def _handler(method, url, kw):
        seen.append(json.dumps([url, kw.get("params"), kw.get("json"), kw.get("data")]))
        return _Resp(body={"pulse_info": {"count": 1, "pulses": []}})

    _install(monkeypatch, _handler)
    with TestClient(app) as client:
        data = f"DATABASE_URL=postgres://admin:{TOKEN}@db.example.com/x\n".encode()
        body = client.post("/v1/analyze", files={"file": ("a.txt", data)}).json()
    assert TOKEN in body["iocs"]["hashes"]
    assert TOKEN not in body["reputation_checked"]
    assert body["sha256"] in body["reputation_checked"]
    assert seen and TOKEN not in " ".join(seen)


# -- a password with an unencoded '/', '?' or '#' moves the end of the host --- #


@pytest.mark.parametrize("url", [
    "http://john.doe:1234/Secr3t@example.com/",
    "http://alice.smith:12?pw@example.com",
    "http://alice.smith:12#pw@example.com",
    "http://alice.smith:/Secr3t@example.com/",
    "http://alice.smith:?Secr3t@example.com/",
])
def test_a_password_read_as_port_and_path_is_not_sent(url: str):
    assert outbound_value("url", url) is None
    assert reputation.reputation_candidate_values(IocBundle(urls=[url])) == []


@pytest.mark.parametrize("url,sent", [
    ("http://example.com/@types/node", "http://example.com/@types/node"),
    ("http://example.com:8080/a/b", "http://example.com:8080/a/b"),
    ("http://example.com:8080/a?b=c", "http://example.com:8080/a"),
    ("http://u:p@example.com:8080/@x", "http://example.com:8080/@x"),
    ("http://example.com/a?mail=x@example.com", "http://example.com/a"),
])
def test_an_at_sign_elsewhere_does_not_stop_a_url(url: str, sent: str):
    assert outbound_value("url", url) == sent


# -- a long URL keeps its hit and leaves the report readable ------------------ #


def _urlhaus_hit(monkeypatch) -> None:
    def _handler(method, url, kw):
        if "urlhaus" in url and "url" in (kw.get("data") or {}):
            return _Resp(body={"query_status": "ok", "threat": "malware_download"})
        return _Resp(body={"query_status": "no_result"})

    _install(monkeypatch, _handler)


def _long_url(length: int) -> str:
    return "http://example.com/".ljust(length, "a")


@pytest.mark.parametrize("length", [100, 512, 513, 2048])
def test_a_long_url_keeps_its_hit_in_a_report_that_reads_back(monkeypatch, length):
    _urlhaus_hit(monkeypatch)
    url = _long_url(length)
    with TestClient(app) as client:
        body = client.post("/v1/analyze", files={"file": ("a.txt", url.encode())}).json()
        stored = client.get(f"/v1/reports/{body['analysis_id']}")
    assert stored.status_code == 200
    report = stored.json()
    assert url in report["reputation_checked"]
    assert url in [r["value"] for r in report["ioc_reputation"]]


@pytest.mark.parametrize("extra", [513, 2048])
async def test_a_long_sent_form_does_not_lose_its_hit(monkeypatch, extra):
    _urlhaus_hit(monkeypatch)
    url = _long_url(extra) + "?q=1"  # sent without the query, still long
    found = await reputation.enrich_reputation(IocBundle(urls=[url]))
    assert [r.value for r in found] == [url]


@pytest.mark.parametrize("length,ok", [(4096, True), (4097, False)], ids=["at", "over"])
def test_the_indicator_length_is_still_bounded(length, ok):
    make = lambda: IocReputation(  # noqa: E731
        value="a" * length, ioc_type="url", source="urlhaus", found=True
    )
    if ok:
        assert make().value
    else:
        with pytest.raises(ValidationError):
            make()
