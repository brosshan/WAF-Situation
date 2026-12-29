"""安全外連下載器（SSRF 網域白名單、HTTPS 強制、DNS Rebinding 防護、大小上限）。"""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from typing import Final
from urllib.parse import urljoin, urlparse

import httpx

ALLOWED_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "download.db-ip.com",
        "cdn.jsdelivr.net",
        "www.spamhaus.org",
        "cinsscore.com",
        "lists.blocklist.de",
        "feodotracker.abuse.ch",
        "www.cisa.gov",
        "www.twcert.org.tw",
        "www.twisa.org",
    }
)

DEFAULT_USER_AGENT: Final[str] = "WAF-SOC-Dashboard/0.2 (+https://github.com/local/waf-soc)"
MAX_REDIRECTS: Final[int] = 3


class SsrfBlockedError(ValueError):
    """目標網址不符合 HTTPS、白名單網域或公網 IP 安全要求。"""


class ResponseTooLargeError(ValueError):
    """外部回應超過允許體積上限。"""


def _is_forbidden_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_outbound_url(url: str, *, resolve_dns: bool = True) -> str:
    """驗證外部 URL：強制 HTTPS、主機白名單、阻擋私有／保留 IP（防 DNS Rebinding）。"""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise SsrfBlockedError(f"僅允許 HTTPS 連線：{parsed.scheme or '(empty)'}")
    hostname = (parsed.hostname or "").lower()
    if not hostname or hostname not in ALLOWED_HOSTS:
        raise SsrfBlockedError(f"目標網域不在官方白名單中：{hostname or '(empty)'}")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("禁止於 URL 內嵌帳號密碼")
    if parsed.port is not None and parsed.port != 443:
        raise SsrfBlockedError(f"僅允許標準 HTTPS 443 埠：{parsed.port}")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SsrfBlockedError(f"無法解析網域 {hostname}：{exc}") from exc
        if not infos:
            raise SsrfBlockedError(f"網域無有效 IP 位址：{hostname}")
        for info in infos:
            resolved_ip = info[4][0]
            if _is_forbidden_ip(resolved_ip):
                raise SsrfBlockedError(f"阻擋指向非公網 IP 之連線：{hostname} -> {resolved_ip}")
    return url


def fetch_bytes_safe(
    url: str,
    *,
    max_bytes: int = 15_000_000,
    timeout_sec: float = 20.0,
) -> bytes:
    """以串流方式安全下載外部資料至記憶體（含重新導向白名單檢查與大小上限）。"""
    current_url = url
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    timeout = httpx.Timeout(timeout_sec, connect=10.0)

    with httpx.Client(timeout=timeout, verify=True, follow_redirects=False, headers=headers) as client:
        for _ in range(MAX_REDIRECTS + 1):
            validate_outbound_url(current_url, resolve_dns=True)
            with client.stream("GET", current_url) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location")
                    if not location:
                        raise SsrfBlockedError("重新導向缺少 Location 標頭")
                    current_url = urljoin(current_url, location)
                    continue
                resp.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes(chunk_size=65536):
                    total += len(chunk)
                    if total > max_bytes:
                        raise ResponseTooLargeError(f"回應超過上限 {max_bytes} bytes")
                    chunks.append(chunk)
                return b"".join(chunks)

    raise SsrfBlockedError(f"超過最大重新導向次數（{MAX_REDIRECTS}）")


def download_to_file_safe(
    url: str,
    dest_path: Path,
    *,
    max_bytes: int = 120_000_000,
    timeout_sec: float = 90.0,
) -> int:
    """以串流方式安全下載大檔（例如 DB-IP .mmdb.gz）至指定檔案。"""
    current_url = url
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    timeout = httpx.Timeout(timeout_sec, connect=15.0)
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    with httpx.Client(timeout=timeout, verify=True, follow_redirects=False, headers=headers) as client:
        for _ in range(MAX_REDIRECTS + 1):
            validate_outbound_url(current_url, resolve_dns=True)
            with client.stream("GET", current_url) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location")
                    if not location:
                        raise SsrfBlockedError("重新導向缺少 Location 標頭")
                    current_url = urljoin(current_url, location)
                    continue
                resp.raise_for_status()
                total = 0
                with dest_path.open("wb") as fh:
                    for chunk in resp.iter_bytes(chunk_size=131072):
                        total += len(chunk)
                        if total > max_bytes:
                            raise ResponseTooLargeError(f"檔案超過上限 {max_bytes} bytes")
                        fh.write(chunk)
                return total

    raise SsrfBlockedError(f"超過最大重新導向次數（{MAX_REDIRECTS}）")
