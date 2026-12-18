#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测流水线（模板仓库）。

流程:
  1. 从私密配置读取四个数据源，任一来源失败不影响其他来源；
     合并后统一去重
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口；
     部分输入可能直接给 host:port）
  3. 去重 → 按 Ping 预排序 →（可选）截断
  4. 并发调用检测 Worker（输入记录中的 score/kind/alive 字段不参与过滤，
     最终可用性由 Worker 复检决定）
  5. 合并静态优选域名与优选 API 端点
  6. 仅生成带随机密钥路径的住宅节点订阅文件

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import io
import os
import re
import shutil
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from html import unescape
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1

ALLOWED_COUNTRY_CODES = frozenset({"JP", "SG", "US", "CA", "HK", "TW", "KR"})
COUNTRY_NAME_TO_CODE = {
    "JAPAN": "JP",
    "SINGAPORE": "SG",
    "UNITED STATES": "US",
    "UNITED STATES OF AMERICA": "US",
    "USA": "US",
    "CANADA": "CA",
    "HONG KONG": "HK",
    "TAIWAN": "TW",
    "SOUTH KOREA": "KR",
    "KOREA": "KR",
    "KOREA REPUBLIC OF": "KR",
    "REPUBLIC OF KOREA": "KR",
}
SOURCE_IDS = tuple(f"S{i}" for i in range(1, 7))

DEFAULT_VPNGATE_EXTRA_MIRRORS = (
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
)
NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}
NON_RETRYABLE_ERROR_MARKERS = (
    "http 400", "http 401", "http 403", "http 404", "http 429",
    "too many requests", "quota", "refused", "econnrefused",
    "nxdomain", "enotfound", "no such host", "invalid", "unauthorized", "auth failed",
)

# 数据源地址仅从 GitHub Secrets 注入，不在仓库代码中保存。
# 网页表格解析：提取主机名与 TCP 端口
# 备用结构化数据解析

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 静态优选域名池（可用 EDGE_HOSTS 整体覆盖）
# 小何教程第六步提供的 7 个优选入口，保留配置顺序。
DEFAULT_EDGE_HOSTS = [
    "saas.sin.fan:443",
    "cf.090227.xyz:443",
    "cloudflare.182682.xyz:443",
    "icook.tw:443",
    "www.visa.com.sg:443",
    "saas.sin.fan:8443",
    "cf.090227.xyz:8443",
]

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    if not parts.netloc:
        raise ConfigError("检测 Worker 地址格式无效")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    query = parts.query
    if "sstp=" not in query:
        query = (query + "&" if query else "") + "sstp=vpn:vpn@"
    else:
        params = [item for item in query.split("&") if item]
        for i, item in enumerate(params):
            if item.startswith("sstp="):
                target = item[len("sstp="):]
                if "@" not in target:
                    params[i] = "sstp=" + (target or "vpn:vpn") + "@"
        query = "&".join(params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
        if colons <= 1 and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def split_host_port(endpoint: str, default_port: int = 443) -> tuple[str, int]:
    """拆分 host:port 或 [IPv6]:port。"""
    text = endpoint.strip()
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text)
        if match:
            return match.group(1), int(match.group(2) or default_port)
    if ":" in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return text, default_port


def _is_ip_literal(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def derive_nodes_url() -> str:
    """仅接受显式提供的订阅地址；不再推导或暴露 github.io 根目录订阅地址。"""
    return os.environ.get("NODES_URL", "").strip()


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    max_residential_per_country: int
    max_datacenter_per_country: int
    # 新增来源：放在末尾并给默认值，兼容旧测试/旧调用方不传这两个字段
    vpngate_web: str = ""
    sstp_api: str = ""
    subscription_key: str = ""
    vpngate_extra_mirrors: tuple[str, ...] = DEFAULT_VPNGATE_EXTRA_MIRRORS
    check_retries: int = 1
    edge_per_node: int = 2
    fast_latency_ms: int = 1500
    edge_probe_timeout: float = 3.5
    probe_edges: bool = True
    merge_mirror: bool = True
    max_subscription_latency_ms: int = 3000

    @classmethod
    def load(cls) -> "Config":
        raw_worker = os.environ.get("CHECK_WORKER", "").strip()
        if not raw_worker:
            domain = os.environ.get("DOMAIN", "").strip()
            if domain:
                raw_worker = f"https://{domain}/check?sstp=vpn:vpn@"
        worker_base = normalize_worker_base(raw_worker)

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", "").strip(),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", "").strip(),
            worker_base=worker_base,
            # 默认并发 5（正式运行仍由 CHECK_CONCURRENCY 覆盖）
            concurrency=_env_int("CHECK_CONCURRENCY", 5, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 0),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", "").strip(),
            nodes_url=derive_nodes_url(),
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.0, minimum=0.0),
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 20),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 10),
            vpngate_web=os.environ.get("VPNGATE_WEB", "").strip(),
            sstp_api=os.environ.get("SSTP_API", "").strip(),
            subscription_key=os.environ.get("SUBSCRIPTION_KEY", "").strip(),
            vpngate_extra_mirrors=(
                tuple(u.strip() for u in os.environ["VPNGATE_EXTRA_MIRRORS"].split(",") if u.strip())
                if "VPNGATE_EXTRA_MIRRORS" in os.environ
                else DEFAULT_VPNGATE_EXTRA_MIRRORS
            ),
            check_retries=_env_int("CHECK_RETRIES", 1, minimum=0),
            edge_per_node=_env_int("EDGE_PER_NODE", 1, minimum=1),
            fast_latency_ms=_env_int("FAST_LATENCY_MS", 1500, minimum=0),
            max_subscription_latency_ms=_env_int("MAX_SUBSCRIPTION_LATENCY_MS", 3000, minimum=0),
            edge_probe_timeout=_env_float("EDGE_PROBE_TIMEOUT", 3.5, minimum=0.5),
            probe_edges=os.environ.get("PROBE_EDGES", "1").strip().lower() not in {"0", "false", "no", "off"},
            merge_mirror=os.environ.get("MERGE_MIRROR", "1").strip().lower() not in {"0", "false", "no", "off"},
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        connect=retries,
        read=retries,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析
# ---------------------------------------------------------------------------
def _parse_mirror_response(response: requests.Response) -> list[dict[str, Any]]:
    text = response.text or ""
    head = "\n".join(text.splitlines()[:10])
    if "HostName" in head:
        return parse_csv(text)
    if "<table" in text.lower():
        return parse_web_table(text)
    return parse_mirror_json(response.json())


def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    """合并四个私密来源与两个默认镜像，并为每条原始记录附加稳定来源编号。"""
    sources = (
        ("S1", cfg.vpngate_api, parse_csv, "text"),
        ("S2", cfg.vpngate_web, parse_web_table, "text"),
        ("S3", cfg.vpngate_mirror, parse_mirror_json, "json"),
        ("S4", cfg.sstp_api, parse_host_port_payload, "json"),
    )
    merged: list[dict[str, Any]] = []
    source_counts: dict[str, int] = {source_id: 0 for source_id in SOURCE_IDS}

    def append_source_rows(source_id: str, rows: list[dict[str, Any]]) -> None:
        for row in rows:
            if not isinstance(row, dict):
                continue
            row["_source_ids"] = list(
                _normalize_source_ids((*row.get("_source_ids", ()), source_id))
            )
            merged.append(row)
            source_counts[source_id] += 1

    for source_id, url, parser, response_type in sources:
        if not url:
            continue
        try:
            response = session.get(url, timeout=cfg.http_timeout)
            response.raise_for_status()
            payload = response.json() if response_type == "json" else response.text
            append_source_rows(source_id, parser(payload))
        except Exception:  # noqa: BLE001 - 单个来源失败不暴露地址或异常细节
            continue

    if cfg.merge_mirror or not merged:
        mirrors = list(enumerate(cfg.vpngate_extra_mirrors, start=5))
        if _is_loopback_url(cfg.vpngate_api):
            mirrors = [(index, url) for index, url in mirrors if _is_loopback_url(url)]
        for index, url in mirrors:
            source_id = f"S{index}"
            try:
                response = session.get(url, timeout=min(cfg.http_timeout, 25.0))
                response.raise_for_status()
                rows = _parse_mirror_response(response)
                if rows:
                    append_source_rows(source_id, rows)
            except Exception:  # noqa: BLE001 - 镜像失败不影响其他来源
                continue

    if not merged:
        die("VPN GATE", "数据采集失败，未获取到可用节点")

    active_count = sum(1 for count in source_counts.values() if count)
    detail = " / ".join(f"{source_id}:{source_counts[source_id]}" for source_id in SOURCE_IDS)
    log("VPN GATE", f"来源采集完成（{detail}），合并后共 {len(merged)} 个原始节点")
    return merged, f"{active_count}个数据源"



def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            return int(raw) if raw.isdigit() else None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": as_int("ping"),
                "score": as_int("score"),
            }
        )
    return rows


class VPNGateHTMLParser(HTMLParser):
    """提取 VPN Gate 官方服务器列表中的表格行（<tr>/<td> 结构）。"""

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[list[str]] = []
        self.current_row: list[str] | None = None
        self.current_cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "tr":
            self.current_row = []
        elif tag == "td" and self.current_row is not None:
            self.current_cell = []
        elif tag == "br" and self.current_cell is not None:
            self.current_cell.append(" ")

    def handle_data(self, data: str) -> None:
        if self.current_cell is not None:
            self.current_cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "td" and self.current_cell is not None and self.current_row is not None:
            value = " ".join("".join(self.current_cell).split())
            self.current_row.append(value)
            self.current_cell = None
        elif tag == "tr" and self.current_row is not None:
            if self.current_row:
                self.rows.append(self.current_row)
            self.current_row = None


def parse_web_table(html_text: str) -> list[dict[str, Any]]:
    """从 HTML 表格中提取主机名与 TCP 端口。

    匹配格式：
      - "SSTP Hostname : public-vpn-153.opengw.net:995"
      - "SSTP Hostname : public-vpn-153.opengw.net"（端口另在 "SSTP Port : NNNN"）
    """
    parser = VPNGateHTMLParser()
    parser.feed(html_text)

    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for cells in parser.rows:
        text = unescape(" | ".join(cells))
        match = re.search(
            r"SSTP\s+Hostname\s*:\s*"
            r"([A-Za-z0-9.\-]+(?::\d{1,5})?)",
            text,
            re.I,
        )
        if not match:
            continue

        raw_host = match.group(1).strip()
        endpoint = normalize_endpoint(raw_host)
        if not endpoint:
            continue
        host, port_text = endpoint.rsplit(":", 1)
        port = int(port_text)

        # 主机名本身没带端口时，从单独的 "SSTP Port : NNNN" 提取
        if ":" not in raw_host:
            port_match = re.search(r"SSTP\s+Port\s*:\s*(\d{1,5})", text, re.I)
            if port_match:
                try:
                    p = int(port_match.group(1))
                    if 1 <= p <= 65535:
                        port = p
                except ValueError:
                    pass

        host = host.strip("[]").lower()
        if not host:
            continue

        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        ip = ip_match.group(0) if ip_match else host

        country_long = ""
        if len(cells) >= 2:
            candidate = cells[1].strip()
            if candidate and not candidate.isdigit():
                country_long = candidate
        code_match = re.search(r"\[([A-Z]{2})\]", text)
        country_short = code_match.group(1) if code_match else ""

        key = (host, port)
        if key in seen:
            continue
        seen.add(key)

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": country_long,
                "country_short": country_short,
                "config_b64": "",
                "ping": None,
                "score": None,
                "direct_port": port,
            }
        )
    return rows


def _extract_host_port(item: dict[str, Any]) -> tuple[str, int] | None:
    """从一条结构化记录里解析 (host, port)，失败返回 None。

    不依赖 score/kind/alive 字段——它们只是元信息，不参与过滤。
    """
    raw_host = ""
    for key in ("host", "hostname", "server", "address", "domain", "endpoint"):
        value = item.get(key)
        if value:
            raw_host = str(value).strip()
            break
    if not raw_host:
        return None

    raw_port: int | None = None
    for key in ("port", "sstp_port", "tcp_port", "server_port"):
        value = item.get(key)
        if value is None:
            continue
        try:
            p = int(str(value).strip())
        except (TypeError, ValueError):
            continue
        if 1 <= p <= 65535:
            raw_port = p
            break

    host_part = raw_host
    if raw_host.startswith("[") and "]:" in raw_host:
        ep = normalize_endpoint(raw_host)
        if ep:
            h, p = ep.rsplit(":", 1)
            host_part = h.strip("[]")
            if raw_port is None:
                raw_port = int(p)
    elif not raw_host.startswith("[") and raw_host.count(":") == 1:
        h, p = raw_host.rsplit(":", 1)
        if p.isdigit():
            try:
                port_int = int(p)
            except ValueError:
                port_int = 0
            if 1 <= port_int <= 65535:
                host_part = h
                if raw_port is None:
                    raw_port = port_int

    if raw_port is None:
        return None
    host_part = host_part.strip("[]")
    if not host_part:
        return None
    return host_part, raw_port


def parse_host_port_payload(data: Any) -> list[dict[str, Any]]:
    """解析结构化节点数据。

    兼容顶层 list 以及 {"nodes"/"data"/"servers"/"items"/"list"/"result"/"results": [...]}。
    只按 host/port 有效性过滤；score/kind/alive 原样忽略，不做使用条件。
    """
    items: list[Any] = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in ("nodes", "data", "servers", "items", "list", "result", "results"):
            value = data.get(key)
            if isinstance(value, list):
                items = value
                break
        if not items and any(
            k in data for k in ("host", "hostname", "server", "address", "domain", "endpoint")
        ):
            items = [data]

    rows: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        parsed = _extract_host_port(item)
        if not parsed:
            continue
        host, port = parsed

        ip = ""
        for key in ("ip", "ipv4", "address_ip", "public_ip"):
            value = item.get(key)
            if value:
                ip = str(value).strip()
                break

        country_long = ""
        for key in ("country", "country_long", "country_name", "countryLong"):
            value = item.get(key)
            if value:
                country_long = str(value).strip()
                break

        country_short = ""
        for key in ("country_code", "country_short", "countryShort", "cc", "iso_code"):
            value = item.get(key)
            if value:
                country_short = str(value).strip().upper()
                break

        def as_int(*keys: str) -> int | None:
            for key in keys:
                value = item.get(key)
                if value is None:
                    continue
                try:
                    return int(str(value).strip())
                except (TypeError, ValueError):
                    continue
            return None

        rows.append(
            {
                "host": host,
                "ip": ip or host,
                "country_long": country_long,
                "country_short": country_short,
                "config_b64": "",
                "ping": as_int("ping", "latency", "response_time"),
                "score": as_int("score"),
                "direct_port": port,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None
    source_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
            "source_ids": list(self.source_ids),
        }


def _normalize_source_ids(values: Any) -> tuple[str, ...]:
    """Normalize source markers to a stable S1..S6 order."""
    if values is None:
        return ()
    if isinstance(values, str):
        values = re.split(r"[,+\s]+", values)
    normalized = {
        str(value).strip().upper()
        for value in values
        if re.fullmatch(r"S[1-6]", str(value).strip().upper())
    }
    return tuple(sorted(normalized, key=lambda value: int(value[1:])))


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    """把原始行统一转成 SSTP Node。

    优先使用直接给出的 host:port，否则回退到配置文本
    中 proto tcp 的 remote 入口。
    """
    nodes: list[Node] = []
    for row in rows:
        host = (row.get("host") or "").strip().lower()
        if not host:
            continue

        direct_port = row.get("direct_port")
        port: int | None = None
        if direct_port:
            try:
                port = int(direct_port)
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue
        else:
            config_b64 = row.get("config_b64") or ""
            if not config_b64:
                continue
            try:
                config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                continue
            if not _PROTO_TCP_RE.search(config):
                continue
            match = _REMOTE_RE.search(config)
            if not match:
                continue
            port = int(match.group(2))
            if not 1 <= port <= 65535:
                continue

        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名；
        # IPv6 字面量（含冒号）不补后缀。
        if "." not in host and ":" not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
                source_ids=_normalize_source_ids(row.get("_source_ids") or row.get("source_ids")),
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    """按主机名+端口及 IP+端口去重，同时合并重复记录的全部来源编号。"""
    host_indexes: dict[tuple[str, int], int] = {}
    ip_indexes: dict[tuple[str, int], int] = {}
    unique: list[Node] = []

    for node in nodes:
        host_key = (node.host.lower(), node.port)
        ip_key = (node.ip, node.port) if node.ip else None
        existing_index = host_indexes.get(host_key)
        if existing_index is None and ip_key is not None:
            existing_index = ip_indexes.get(ip_key)

        if existing_index is not None:
            existing = unique[existing_index]
            existing.source_ids = _normalize_source_ids((*existing.source_ids, *node.source_ids))
            if not existing.ip and node.ip:
                existing.ip = node.ip
            if not existing.country and node.country:
                existing.country = node.country
            if not existing.country_code and node.country_code:
                existing.country_code = node.country_code
            if existing.ping is None and node.ping is not None:
                existing.ping = node.ping
            if existing.score is None and node.score is not None:
                existing.score = node.score
            host_indexes[host_key] = existing_index
            if ip_key is not None:
                ip_indexes[ip_key] = existing_index
            continue

        index = len(unique)
        unique.append(node)
        host_indexes[host_key] = index
        if ip_key is not None:
            ip_indexes[ip_key] = index

    return unique


def filter_allowed_countries(nodes: Iterable[Node]) -> tuple[list[Node], int]:
    """仅保留指定地区。此过滤在调用 Worker 前执行，未知地区也不送测。"""
    allowed: list[Node] = []
    excluded = 0
    for node in nodes:
        code = (node.country_code or "").strip().upper()
        if code not in ALLOWED_COUNTRY_CODES:
            country_name = re.sub(r"\s+", " ", (node.country or "").strip()).upper()
            code = COUNTRY_NAME_TO_CODE.get(country_name, "")
        if code in ALLOWED_COUNTRY_CODES:
            node.country_code = code
            allowed.append(node)
        else:
            excluded += 1
    return allowed, excluded



def prioritize(nodes: list[Node]) -> list[Node]:
    """按 Ping 升序、Score 降序预排序，让抽样先测质量更好的节点。"""
    return sorted(
        nodes,
        key=lambda n: (n.ping is None, n.ping or 0, -(n.score or 0), n.host),
    )


# ---------------------------------------------------------------------------
# 分类（以 Worker 的出口信息为准，缺失时才看 Operator 关键字）
# ---------------------------------------------------------------------------
def classify_network(org: str | None, is_datacenter: bool | None) -> str:
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"
    upper = (org or "").upper()
    if upper:
        if any(keyword in upper for keyword in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(keyword in upper for keyword in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测
# ---------------------------------------------------------------------------
def _check_once(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": None,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
        }
    )
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    try:
        response = session.get(url, timeout=timeout)
        if response.status_code != 200:
            result["error"] = f"HTTP {response.status_code}"
            result["worker_error"] = True
            result["rate_limited"] = response.status_code == 429
            return result

        payload = response.json()
        success = bool(payload.get("success"))
        result["success"] = success
        result["status"] = "success" if success else "failed"
        result["latency_ms"] = payload.get("responseTime")
        result["colo"] = payload.get("colo")
        result["error"] = None if success else (
            payload.get("error") or payload.get("message") or "check failed"
        )

        exit_info = payload.get("exit") or {}
        if success and exit_info:
            asn = exit_info.get("asn") or {}
            org = str(asn.get("org") or asn.get("name") or "")
            result["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_info.get("country_code"),
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "is_datacenter": exit_info.get("is_datacenter"),
            }
            result["residential"] = classify_network(org, exit_info.get("is_datacenter"))
        elif success:
            result["residential"] = "unknown"
        return result
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        result["error"] = type(exc).__name__
        result["worker_error"] = True
        return result


def _is_retryable_failure(result: dict[str, Any]) -> bool:
    if result.get("success") or result.get("rate_limited"):
        return False
    error = str(result.get("error") or "").lower()
    return not any(marker in error for marker in NON_RETRYABLE_ERROR_MARKERS)


def check_one(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
    retries: int = 1,
    retry_delay: float = 1.5,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if stop_event is not None and stop_event.is_set():
        result = node.to_dict()
        result.update({
            "protocol": "sstp", "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed", "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None, "latency_ms": None, "colo": None,
            "error": "Worker 限流保护，已跳过剩余检测",
            "worker_error": True, "rate_limited": True,
            "residential": "unknown", "attempts": 0,
        })
        return result

    attempts = 1
    result = _check_once(node, session, worker_base, timeout)
    if result.get("rate_limited") and stop_event is not None:
        stop_event.set()
        result["attempts"] = attempts
        return result
    for _ in range(max(0, retries)):
        if result.get("success") or not _is_retryable_failure(result):
            break
        if stop_event is not None and stop_event.is_set():
            break
        if retry_delay > 0:
            time.sleep(retry_delay)
        attempts += 1
        result = _check_once(node, session, worker_base, timeout)
        if result.get("rate_limited") and stop_event is not None:
            stop_event.set()
            break
    result["attempts"] = attempts
    return result


def probe_tcp(node: dict[str, Any], timeout: float = 4.0) -> dict[str, Any]:
    """从 GitHub Actions Runner 直接探测 SSTP 目标 TCP 端口；仅作诊断，不参与节点筛选。"""
    host = str(node.get("host") or "").strip()
    try:
        port = int(node.get("port") or 0)
        if not host or not 1 <= port <= 65535:
            raise ValueError("invalid endpoint")
        started = time.monotonic()
        with socket.create_connection((host, port), timeout=timeout):
            return {
                "tcp_probe": "reachable",
                "tcp_probe_ms": round((time.monotonic() - started) * 1000, 1),
                "tcp_probe_error": None,
            }
    except Exception as exc:  # noqa: BLE001 - 诊断失败不影响订阅生成
        return {
            "tcp_probe": "failed",
            "tcp_probe_ms": None,
            "tcp_probe_error": type(exc).__name__,
        }


def probe_successful_nodes(results: list[dict[str, Any]], concurrency: int = 20) -> None:
    """给 Worker 检测成功的节点增加 TCP 可达性诊断，不据此删除节点。"""
    targets = [item for item in results if item.get("success")]
    if not targets:
        return
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(probe_tcp, item): item for item in targets}
        for future in as_completed(futures):
            futures[future].update(future.result())


def check_all(
    nodes: list[Node],
    session: requests.Session,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """并发检测；返回 (结果列表, 因整体超时未完成的数量)。"""
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + cfg.deadline_s
    retries = 0 if _is_loopback_url(cfg.worker_base) else cfg.check_retries
    stop_event = threading.Event()
    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = {
            pool.submit(
                check_one, node, session, cfg.worker_base, cfg.check_timeout,
                retries, 1.5, stop_event
            ): node
            for node in nodes
        }
        pending = set(futures)
        try:
            for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
                pending.discard(future)
                results.append(future.result())
        except TimeoutError:
            log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")

    timed_out = 0
    for future in pending:
        node = futures[future]
        if future.done() and not future.cancelled():
            # 截止瞬间刚好完成的请求，结果依然有效，不要丢掉
            try:
                results.append(future.result())
                continue
            except Exception:  # noqa: BLE001
                pass
        future.cancel()
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "整体检测超时，未完成",
                "worker_error": False,
                "residential": "unknown",
                "attempts": 0,
            }
        )
        results.append(stub)
        timed_out += 1
    if stop_event.is_set():
        log("CLOUDFLARE WORKER", "检测到 HTTP 429 限流，已停止后续重试以保护 Worker 额度")
    return results, timed_out


# ---------------------------------------------------------------------------
# 优选入口
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", "正在获取优选入口")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception:  # noqa: BLE001
            log("OPTIMAL API", "优选入口获取失败")
    return endpoints


def _build_edge_probe_request(request_host: str) -> bytes:
    """Build a standards-compliant HTTP/1.1 request for Cloudflare trace."""
    return (
        "GET /cdn-cgi/trace HTTP/1.1\r\n"
        f"Host: {request_host}\r\n"
        "User-Agent: Mozilla/5.0\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii", errors="ignore")


def probe_one_edge(endpoint: str, timeout: float) -> tuple[str, int, bool, int | None]:
    """探测入口 TCP/TLS 与 Cloudflare trace；不调用 Worker，不消耗检测额度。"""
    host, port = split_host_port(endpoint, 443)
    is_ip = _is_ip_literal(host)
    sni = None if is_ip else host
    request_host = "cloudflare.com" if is_ip else host
    request = _build_edge_probe_request(request_host)
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port not in NON_TLS_PORTS:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with context.wrap_socket(sock, server_hostname=sni) as tls_sock:
                    tls_sock.sendall(request)
                    raw = _recv_http_sample(tls_sock)
            else:
                sock.sendall(request)
                raw = _recv_http_sample(sock)
        first = raw.splitlines()[0].lower() if raw else ""
        lower = raw.lower()
        is_cloudflare = "colo=" in lower or (
            "200 ok" in first and ("cf-ray:" in lower or "server: cloudflare" in lower)
        )
        if not is_cloudflare:
            return endpoint, port, False, None
        return endpoint, port, True, int((time.monotonic() - started) * 1000)
    except Exception:  # noqa: BLE001
        return endpoint, port, False, None


def _recv_http_sample(sock: socket.socket, limit: int = 4096) -> str:
    chunks: list[bytes] = []
    received = 0
    while received < limit:
        try:
            data = sock.recv(min(2048, limit - received))
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        received += len(data)
        if b"colo=" in data.lower():
            break
    return b"".join(chunks).decode("utf-8", errors="ignore")


def probe_edge_hosts(endpoints: list[str], timeout: float) -> list[str]:
    """并发验证入口是否可用，但保留配置顺序，不用 Runner 延迟替用户宽带排序。"""
    if not endpoints:
        return []
    alive: set[str] = set()
    with ThreadPoolExecutor(max_workers=min(16, len(endpoints))) as pool:
        futures = [pool.submit(probe_one_edge, endpoint, timeout) for endpoint in endpoints]
        for future in as_completed(futures):
            endpoint, _port, ok, _latency = future.result()
            if ok:
                alive.add(endpoint)
    ordered = [endpoint for endpoint in endpoints if endpoint in alive]
    log("EDGE POOL", f"Cloudflare 入口探活：候选 {len(endpoints)}，可用 {len(ordered)}")
    return ordered



def get_combined_edge_hosts(cfg: Config, session: requests.Session) -> list[str]:
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    for endpoint in list(cfg.edge_hosts) + api_endpoints:
        normalized = normalize_endpoint(endpoint)
        if normalized and normalized not in seen:
            seen.add(normalized)
            combined.append(normalized)
    if not combined:
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    log("EDGE POOL", f"入口池合并完成，共 {len(combined)} 个候选端点")
    if cfg.probe_edges and not _is_loopback_url(cfg.worker_base):
        probed = probe_edge_hosts(combined, cfg.edge_probe_timeout)
        if not probed:
            log("EDGE POOL", "本轮没有可确认的 CF 入口，不回退未验证域名")
        return probed
    return combined


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$\r\n]", "", text).strip() or "节点"


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    worker_host: str,
    duration_s: float,
    timed_out: int,
) -> dict[str, Any]:
    available = [r for r in results if r.get("success")]
    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        # Worker 的 exit 信息是检测时观察到的出口地理信息，优先于 VPN Gate
        # 源数据；Worker 没有返回有效国家码时，再回退到源数据。
        exit_info = node.get("exit") if isinstance(node.get("exit"), dict) else {}
        exit_code = str(exit_info.get("country_code") or "").strip().upper()
        source_code = str(node.get("country_code") or "").strip().upper()
        if exit_code in ALLOWED_COUNTRY_CODES:
            code = exit_code
            country_source = "worker_exit"
        elif source_code in ALLOWED_COUNTRY_CODES:
            code = source_code
            country_source = "vpngate_source"
        elif re.fullmatch(r"[A-Z]{2}", exit_code):
            code = exit_code
            country_source = "worker_exit"
        elif re.fullmatch(r"[A-Z]{2}", source_code):
            code = source_code
            country_source = "vpngate_source"
        else:
            code = "??"
            country_source = "unknown"

        exit_country = str(exit_info.get("country") or "").strip()
        source_country = str(node.get("country") or "").strip()
        name = COUNTRY_ZH.get(code) or exit_country or source_country or code

        # 复制节点后再写入最终采用的国家信息，避免改动原始检测结果。
        normalized_node = dict(node)
        normalized_node["country"] = name
        normalized_node["country_code"] = code
        normalized_node["country_source"] = country_source
        normalized_node["source_country_code"] = source_code

        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(normalized_node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(
            key=lambda n: (n.get("residential") != "residential", n.get("latency_ms") is None, n.get("latency_ms") or 0)
        )

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
        "tcp_reachable": sum(1 for n in available if n.get("tcp_probe") == "reachable"),
        "tcp_failed": sum(1 for n in available if n.get("tcp_probe") == "failed"),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "worker_host": worker_host,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "countries": countries,
    }


def country_flag(code: str) -> str:
    """将 ISO 两位国家/地区代码转换为旗帜 Emoji。"""
    normalized = str(code or "").upper()
    if normalized == "UK":
        normalized = "GB"
    if len(normalized) != 2 or not normalized.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in normalized)


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    """只输出白名单地区的家宽/未知节点；机房和超阈值节点不进入日常订阅。"""
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成订阅")
    lines: list[str] = []
    seen_links: set[str] = set()
    index = 0
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    type_order = {"residential": 0, "unknown": 1, "datacenter": 2}
    type_labels = {"residential": "家宽", "datacenter": "机房", "unknown": "未知"}

    for code, group in ordered:
        if code not in ALLOWED_COUNTRY_CODES:
            continue
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        flag = country_flag(code)
        nodes = sorted(
            group["nodes"],
            key=lambda n: (
                type_order.get(n.get("residential"), 1),
                n.get("latency_ms") is None,
                n.get("latency_ms") or 0,
            ),
        )
        for node in nodes:
            node_type = node.get("residential")
            if node_type not in type_labels:
                node_type = "unknown"
            if node_type == "datacenter":
                continue

            latency = node.get("latency_ms")
            try:
                if latency is not None and float(latency) > cfg.max_subscription_latency_ms:
                    continue
            except (TypeError, ValueError):
                pass

            link = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            if link in seen_links:
                continue
            seen_links.add(link)

            entry = edge_hosts[index % len(edge_hosts)]
            index += 1
            source_labels = _normalize_source_ids(node.get("source_ids") or node.get("_source_ids"))
            source_suffix = f"-{'+'.join(source_labels)}" if source_labels else ""
            remark = sanitize_remark(f"{flag}{name} {code}-{type_labels[node_type]}{source_suffix}")
            lines.append(f"{entry}#{remark}$" + link)

    return "\n".join(lines) + ("\n" if lines else "")



def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp_path, path)


def write_outputs(
    data: dict[str, Any], cfg: Config, edge_hosts: list[str]
) -> tuple[str, str, str, str]:
    key = cfg.subscription_key
    if not re.fullmatch(r"[a-f0-9]{64}", key):
        raise ConfigError("订阅密钥未配置或格式不正确")
    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    if not nodes_text.strip():
        raise ConfigError("本次没有检测成功的节点，保留上一次订阅")
    if os.path.isdir(cfg.public_dir):
        shutil.rmtree(cfg.public_dir)
    os.makedirs(cfg.public_dir, exist_ok=True)
    nodes_path = os.path.join(cfg.public_dir, key, "nodes.txt")
    atomic_write_text(nodes_path, nodes_text)
    return "", "", nodes_path, nodes_text


def build_source_summary(
    rows: list[dict[str, Any]],
    sstp_nodes: list[Node],
    deduped_nodes: list[Node],
    country_nodes: list[Node],
    results: list[dict[str, Any]],
) -> list[str]:
    """按 S1..S6 汇总来源贡献；跨源重复节点会分别计入其所属来源。"""
    def ids_for(item: Any) -> tuple[str, ...]:
        if isinstance(item, Node):
            return item.source_ids
        return _normalize_source_ids(item.get("_source_ids") or item.get("source_ids"))

    lines: list[str] = []
    for source_id in SOURCE_IDS:
        raw_count = sum(source_id in ids_for(item) for item in rows)
        parsed_count = sum(source_id in ids_for(item) for item in sstp_nodes)
        deduped_count = sum(source_id in ids_for(item) for item in deduped_nodes)
        allowed_count = sum(source_id in ids_for(item) for item in country_nodes)
        checked = [item for item in results if source_id in ids_for(item)]
        success = sum(bool(item.get("success")) for item in checked)
        lines.append(
            f"- {source_id}：原始 {raw_count} / SSTP {parsed_count} / 去重 {deduped_count} "
            f"/ 白名单 {allowed_count} / 实际送测 {len(checked)} / 成功 {success}"
        )
    return lines


def subscription_exclusion_counts(data: dict[str, Any], cfg: Config) -> tuple[int, int]:
    """返回订阅阶段排除的机房数与高延迟非机房数。"""
    nodes = [
        node
        for group in data.get("countries", {}).values()
        for node in group.get("nodes", [])
    ]
    datacenter_count = sum(1 for node in nodes if node.get("residential") == "datacenter")
    high_latency_count = 0
    for node in nodes:
        if node.get("residential") == "datacenter":
            continue
        latency = node.get("latency_ms")
        try:
            if latency is not None and float(latency) > cfg.max_subscription_latency_ms:
                high_latency_count += 1
        except (TypeError, ValueError):
            continue
    return datacenter_count, high_latency_count


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    """Write a useful Actions summary and machine-readable Telegram notification data."""
    stats = data.get("stats", {})
    generated_at = str(data.get("generated_at") or "")
    duration_s = float(data.get("duration_s") or 0)

    ordered_countries = sorted(
        data.get("countries", {}).values(),
        key=lambda item: (-int(item.get("count") or 0), str(item.get("name") or "")),
    )
    country_lines = [
        f"- {item.get('name') or item.get('code') or '未知'}：{int(item.get('count') or 0)} 个"
        for item in ordered_countries
    ] or ["- 暂无国家/地区统计"]

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        with open(summary_path, "w", encoding="utf-8") as handle:
            handle.write("# VPN Gate 节点更新结果\n\n")
            handle.write(f"- 更新时间：{generated_at}\n")
            handle.write(f"- 原始节点：{int(stats.get('raw_nodes') or 0)}\n")
            handle.write(f"- SSTP 节点：{int(stats.get('sstp_nodes') or 0)}\n")
            handle.write(f"- 实际检测：{int(stats.get('checked') or 0)}\n")
            handle.write(f"- 检测成功：{int(stats.get('success') or 0)}\n")
            handle.write(f"- 检测失败：{int(stats.get('failed') or 0)}\n")
            handle.write(f"- 可用国家/地区：{int(stats.get('countries') or 0)}\n")
            handle.write(f"- 国家白名单过滤排除：{int(stats.get('country_filtered') or 0)} 个（Worker 检测前）\n")
            handle.write(f"- 机房节点未写入订阅：{int(stats.get('datacenter_excluded') or 0)} 个\n")
            handle.write(f"- 超过 {cfg.max_subscription_latency_ms}ms 未写入订阅：{int(stats.get('latency_excluded') or 0)} 个\n")
            handle.write(f"- 最终订阅节点：{nodes_count}\n")
            handle.write(f"- TCP 端口可连接：{int(stats.get('tcp_reachable') or 0)}\n")
            handle.write(f"- TCP 端口不可连接：{int(stats.get('tcp_failed') or 0)}\n\n")
            handle.write("注：TCP 探测仅作诊断，不会据此剔除节点；端口可连接不等于 SSTP/V2RayN 代理可用。\n\n")
            handle.write("## 国家/地区分布\n\n")
            handle.write("\n".join(country_lines) + "\n\n")
            handle.write("## 数据源表现（跨源重复节点会分别计入对应来源）\n\n")
            handle.write("\n".join(stats.get("source_summary") or []) + "\n")

    output_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output_path:
        values = {
            "generated_at": generated_at,
            "duration_s": f"{duration_s:.1f}",
            "raw_nodes": int(stats.get("raw_nodes") or 0),
            "sstp_nodes": int(stats.get("sstp_nodes") or 0),
            "checked": int(stats.get("checked") or 0),
            "success": int(stats.get("success") or 0),
            "failed": int(stats.get("failed") or 0),
            "countries": int(stats.get("countries") or 0),
            "residential": int(stats.get("residential_est") or 0),
            "datacenter": int(stats.get("datacenter_est") or 0),
            "unknown": int(stats.get("unknown_est") or 0),
            "worker_errors": int(stats.get("worker_errors") or 0),
            "timed_out": int(stats.get("timed_out") or 0),
            "nodes_count": nodes_count,
            "tcp_reachable": int(stats.get("tcp_reachable") or 0),
            "tcp_failed": int(stats.get("tcp_failed") or 0),
            "country_filtered": int(stats.get("country_filtered") or 0),
            "datacenter_excluded": int(stats.get("datacenter_excluded") or 0),
            "latency_excluded": int(stats.get("latency_excluded") or 0),
        }
        with open(output_path, "a", encoding="utf-8") as handle:
            for key, value in values.items():
                handle.write(f"{key}={value}\n")
            delimiter = "COUNTRY_SUMMARY_EOF"
            handle.write(f"country_summary<<{delimiter}\n")
            handle.write("\n".join(country_lines) + "\n")
            handle.write(f"{delimiter}\n")
            source_delimiter = "SOURCE_SUMMARY_EOF"
            handle.write(f"source_summary<<{source_delimiter}\n")
            handle.write("\n".join(stats.get("source_summary") or []) + "\n")
            handle.write(f"{source_delimiter}\n")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    session = make_session(pool_size=cfg.concurrency)
    log("CONFIG", "检测参数已加载")

    rows, _ = fetch_vpngate(cfg, session)
    raw_count = len(rows)
    if raw_count == 0:
        die("VPN GATE", "VPN Gate 返回 0 个原始节点，拒绝生成空结果")

    sstp_nodes = to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")

    deduped_nodes = dedupe_nodes(sstp_nodes)
    country_nodes, country_filtered = filter_allowed_countries(deduped_nodes)
    if not country_nodes:
        die("VPN GATE", "七个允许地区内没有 SSTP 候选节点，保留上一次订阅")

    unique_nodes = prioritize(country_nodes)
    if cfg.max_check_nodes > 0:
        unique_nodes = unique_nodes[: cfg.max_check_nodes]

    log(
        "VPN GATE",
        f"去重后 {len(deduped_nodes)} 个；七个允许地区保留 {len(country_nodes)} 个，"
        f"Worker 检测前排除其他地区 {country_filtered} 个；本轮送测 {len(unique_nodes)} 个",
    )

    results, timed_out = check_all(unique_nodes, session, cfg)
    probe_successful_nodes(results)

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]

    log("CLOUDFLARE WORKER", "节点检测完成")

    if unique_nodes and not success and len(worker_errors) == len(unique_nodes):
        die("CLOUDFLARE WORKER", "检测 Worker 全部请求异常，本次不发布（保留上一次产物）")

    if unique_nodes and not success:
        die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

    ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
    if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
        die(
            "RESULT",
            f"成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
            "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
        )

    worker_host = ""
    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        worker_host=worker_host,
        duration_s=time.time() - started,
        timed_out=timed_out,
    )
    data["stats"]["country_filtered"] = country_filtered
    data["stats"]["source_summary"] = build_source_summary(
        rows, sstp_nodes, deduped_nodes, country_nodes, results
    )
    datacenter_excluded, latency_excluded = subscription_exclusion_counts(data, cfg)
    data["stats"]["datacenter_excluded"] = datacenter_excluded
    data["stats"]["latency_excluded"] = latency_excluded

    edge_hosts = get_combined_edge_hosts(cfg, session)
    data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts)
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    log(
        "RESULT",
        f"最终订阅 {nodes_count} 个：保留家宽/未知，排除机房 {datacenter_excluded} 个、"
        f"高延迟 {latency_excluded} 个；每个节点仅使用一条优选入口",
    )
    write_step_summary(data, nodes_count, cfg)
    log("RESULT", "处理完成")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception:  # noqa: BLE001
        die("FATAL", "程序执行失败，请检查受控错误信息。")
