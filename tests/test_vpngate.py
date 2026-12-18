import base64

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
        subscription_key='a' * 64,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
            "_source_ids": ["S1", "S4"],
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"
    assert nodes[0].source_ids == ("S1", "S4")


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1, source_ids=("S1",)),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5, source_ids=("S2",)),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1, source_ids=("S3",)),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3, source_ids=("S4",)),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    assert unique[0].source_ids == ("S1", "S3")
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_filter_allowed_countries_excludes_other_regions_before_worker():
    nodes = [
        Node("jp.opengw.net", 443, "1.1.1.1", "Japan", "JP"),
        Node("sg.opengw.net", 443, "1.1.1.2", "Singapore", "SG"),
        Node("fr.opengw.net", 443, "1.1.1.3", "France", "FR"),
        Node("hk.opengw.net", 443, "1.1.1.4", "Hong Kong", ""),
    ]
    allowed, excluded = vpngate.filter_allowed_countries(nodes)
    assert [node.country_code for node in allowed] == ["JP", "SG", "HK"]
    assert excluded == 1


def test_dedupe_uses_ip_and_port_as_secondary_key():
    nodes = [
        Node("alias-a.opengw.net", 443, "203.0.113.8", "Japan", "JP", source_ids=("S1",)),
        Node("alias-b.opengw.net", 443, "203.0.113.8", "Japan", "JP", source_ids=("S2",)),
        Node("alias-b.opengw.net", 8443, "203.0.113.8", "Japan", "JP"),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert [(n.host, n.port) for n in unique] == [
        ("alias-a.opengw.net", 443),
        ("alias-b.opengw.net", 8443),
    ]
    assert unique[0].source_ids == ("S1", "S2")


def test_check_one_retries_transient_failure(monkeypatch):
    node = Node("vpn.example.net", 443, "203.0.113.8", "Japan", "JP")
    attempts = {"count": 0}

    def fake_check_once(*args):
        attempts["count"] += 1
        return {
            "success": attempts["count"] == 2,
            "error": None if attempts["count"] == 2 else "Timeout",
            "worker_error": attempts["count"] != 2,
            "rate_limited": False,
        }

    monkeypatch.setattr(vpngate, "_check_once", fake_check_once)
    result = vpngate.check_one(node, None, "https://worker.example/check?", 1, retries=1, retry_delay=0)
    assert result["success"] is True
    assert result["attempts"] == 2


def test_build_nodes_text_restores_backup_entries_and_source_tag():
    cfg = make_config(edge_per_node=2, fast_latency_ms=0)
    edges = ["edge-a.example.com:443", "edge-b.example.com:8443"]
    text = vpngate.build_nodes_text(sample_data(), edges, cfg)
    residential = [line for line in text.splitlines() if "sstp://vpn:vpn@a.opengw.net:443" in line]
    assert len(residential) == 2
    assert "edge-a.example.com:443" in residential[0]
    assert "edge-b.example.com:8443" in residential[1]
    assert "JP-家宽-S1+S3-备1" in residential[0]
    assert "JP-家宽-S1+S3-备2" in residential[1]



def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30, "source_ids": ["S1", "S3"]},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50, "source_ids": ["S2"]},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10, "source_ids": ["S4"]},
                ],
            }
        }
    }


def test_build_nodes_text_excludes_datacenter_successes():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    links = {line.split("$", 1)[1] for line in lines}
    assert links == {
        "sstp://vpn:vpn@a.opengw.net:443",
        "sstp://vpn:vpn@b.opengw.net:443",
    }
    assert not any("机房" in line for line in lines)


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"JP": {"code": "JP", "name": "Bad#Name$X", "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
    ]}}}
    cfg = make_config()
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_skips_countries_outside_the_allowlist():
    data = {"countries": {"FR": {"code": "FR", "name": "法国", "nodes": [
        {"host": "fr.opengw.net", "port": 443, "residential": "residential", "latency_ms": 20, "source_ids": ["S1"]},
    ]}}}
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], make_config())
    assert "fr.opengw.net" not in text


def test_build_nodes_text_keeps_successes_above_3000ms_and_unknown_latency():
    data = {"countries": {"JP": {"code": "JP", "name": "日本", "nodes": [
        {"host": "slow.opengw.net", "port": 443, "residential": "residential", "latency_ms": 3001, "source_ids": ["S1"]},
        {"host": "unknown-latency.opengw.net", "port": 443, "residential": "unknown", "latency_ms": None, "source_ids": ["S2"]},
    ]}}}
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], make_config())
    assert "slow.opengw.net" in text
    assert "unknown-latency.opengw.net" in text
    assert "JP-家宽-S1" in text
    assert "JP-未知-S2" in text


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        worker_host="worker.example.com",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_build_outputs_prefers_worker_exit_country_over_source():
    results = [
        {
            "host": "exit-korea.opengw.net",
            "port": 443,
            "success": True,
            "country": "Japan",
            "country_code": "JP",
            "exit": {"ip": "203.0.113.10", "country": "Korea Republic of", "country_code": "KR"},
            "residential": "residential",
            "latency_ms": 35,
            "worker_error": False,
        }
    ]
    data = vpngate.build_outputs(results, 1, 1, "", 1.0, 0)
    assert "KR" in data["countries"]
    assert "JP" not in data["countries"]
    node = data["countries"]["KR"]["nodes"][0]
    assert node["country"] == "韩国"
    assert node["country_code"] == "KR"
    assert node["country_source"] == "worker_exit"


def test_build_outputs_falls_back_to_vpngate_country_when_worker_country_missing():
    results = [
        {
            "host": "source-japan.opengw.net",
            "port": 443,
            "success": True,
            "country": "Japan",
            "country_code": "JP",
            "exit": {"ip": "203.0.113.11", "country": "", "country_code": "??"},
            "residential": "residential",
            "latency_ms": 35,
            "worker_error": False,
        }
    ]
    data = vpngate.build_outputs(results, 1, 1, "", 1.0, 0)
    node = data["countries"]["JP"]["nodes"][0]
    assert node["country"] == "日本"
    assert node["country_code"] == "JP"
    assert node["country_source"] == "vpngate_source"


def test_build_outputs_keeps_unknown_when_both_country_codes_missing():
    results = [
        {
            "host": "unknown-country.opengw.net",
            "port": 443,
            "success": True,
            "country": "",
            "country_code": "",
            "exit": {"country": "", "country_code": ""},
            "residential": "unknown",
            "latency_ms": None,
            "worker_error": False,
        }
    ]
    data = vpngate.build_outputs(results, 1, 1, "", 1.0, 0)
    assert "??" in data["countries"]
    assert data["countries"]["??"]["name"] == "??"
    assert vpngate.country_flag(data["countries"]["??"]["code"]) == "🌐"


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []

def test_build_edge_probe_request_uses_real_http_crlf():
    request = vpngate._build_edge_probe_request("cloudflare.com")
    assert request.startswith(b"GET /cdn-cgi/trace HTTP/1.1\r\n")
    assert b"Host: cloudflare.com\r\n" in request
    assert request.endswith(b"\r\n\r\n")
    assert b"\\r\\n" not in request


def test_probe_edge_hosts_preserves_configured_order(monkeypatch):
    endpoint_latencies = {
        "first.example.com:443": 900,
        "second.example.com:443": 5,
        "third.example.com:8443": 30,
    }

    def fake_probe(endpoint, timeout):
        _host, port = vpngate.split_host_port(endpoint)
        return endpoint, port, True, endpoint_latencies[endpoint]

    monkeypatch.setattr(vpngate, "probe_one_edge", fake_probe)
    endpoints = list(endpoint_latencies)
    assert vpngate.probe_edge_hosts(endpoints, 1.0) == endpoints

