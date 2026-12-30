"""ARGUS J.A.R.V.I.S. Voice Synthesis, Real-Time SSE Broadcast Hub & Secure Mobile Pairing.

Provides:
- Natural Mandarin Chinese neural TTS via `edge-tts` with SHA-256 disk caching + LRU eviction.
- Graceful offline fallback flagging (`audio_ready=False`) so clients seamlessly use Web Speech API.
- Bounded asyncio SSE pub/sub hub (`VoiceEventHub`) pushing real-time voice alerts to paired phones.
- Strict 0600 mobile voice token generation/rotation (`data/secrets/mobile_voice.token`).
- Self-hosted SVG QR code generation (`qrcode`) + automatic Tailscale HTTPS / LAN URL discovery.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import ipaddress
import json
import logging
import re
import secrets
import socket
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .i18n import (
    VOICE_CATALOG,
    default_voice_for_lang,
    normalize_language,
    resolve_address_title,
    resolve_item_summary,
    resolve_item_title,
    resolve_voice_for_lang,
)
from .models import Item
from .security import read_secret_file, redact_secrets, sanitize_untrusted_text, write_secret_file_0600

logger = logging.getLogger(__name__)

ALLOWED_VOICES_META: dict[str, dict[str, str]] = VOICE_CATALOG
ALLOWED_VOICES: dict[str, str] = {vid: meta["label_zh"] for vid, meta in VOICE_CATALOG.items()}
_VOICE_RATE_RE = re.compile(r"^[+-]?(?:[0-4]?\d|50)%$")
_MARKDOWN_CLEAN_RE = re.compile(r"[#*`>\[\]()_~|]+")
_URL_CLEAN_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_VOICE_CACHE_MAX_FILES = 60
_TTS_CONCURRENCY = asyncio.Semaphore(2)
_ALLOWED_ENGINES = frozenset({"edge_tts", "browser_only"})


def normalize_voice_engine(engine: str | None) -> str:
    e = (engine or "").strip().lower()
    return e if e in _ALLOWED_ENGINES else "edge_tts"


def normalize_voice_name(name: str | None) -> str:
    v = (name or "").strip()
    return v if v in ALLOWED_VOICES else "zh-CN-YunxiNeural"


def normalize_voice_rate(rate: str | None) -> str:
    r = (rate or "").strip()
    if not r:
        return "+6%"
    if _VOICE_RATE_RE.fullmatch(r):
        return r if r[0] in {"+", "-"} else f"+{r}"
    return "+6%"


def _clean_for_speech(text: str, limit: int = 360) -> str:
    s = sanitize_untrusted_text(text or "", limit * 2)
    s = _URL_CLEAN_RE.sub("", s)
    s = _MARKDOWN_CLEAN_RE.sub(" ", s)
    s = re.sub(r"\[[SMW]\d+\]", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def build_items_broadcast_script(
    items: list[Item],
    *,
    address_title: str = "指挥官",
    heading: str = "",
    max_items: int = 5,
    lang: str = "zh-CN",
) -> tuple[str, str, int]:
    """Compose a natural Mandarin or English J.A.R.V.I.S.-style spoken script from real stored items.

    Returns (title, script_text, estimated_duration_seconds).
    """
    eff_lang = normalize_language(lang)
    who = _clean_for_speech(resolve_address_title(address_title, eff_lang), 24) or (
        "Commander" if eff_lang == "en" else "指挥官"
    )
    picked = list(items)[:max(1, min(max_items, 8))]
    if not picked:
        if eff_lang == "en":
            script = f"Hello {who}. There are no new intelligence items matching the current filter. ARGUS radar remains online."
            return heading or "ARGUS Voice Briefing (No New Items)", script, max(5, len(script.split()) // 2)
        script = f"{who}你好，当前筛选条件下暂无需要播报的新增情报。ARGUS 雷达仍在持续监测中。"
        return heading or "ARGUS 语音播报（无新增）", script, max(5, len(script) // 5)

    p0_n = sum(1 for it in picked if it.priority_tier == "P0")
    if eff_lang == "en":
        if heading:
            title = heading[:140]
        elif len(picked) == 1:
            disp = resolve_item_title(picked[0], "en")
            title = f"[{picked[0].priority_tier}] {_clean_for_speech(disp, 96)}"
        else:
            p0_part = f", including {p0_n} P0 critical" if p0_n else ""
            title = f"ARGUS Live Intelligence Briefing ({len(picked)} items{p0_part})"

        intro = (
            f"{who}, ARGUS live voice briefing. Selected {len(picked)} priority "
            f"{'signal' if len(picked) == 1 else 'signals'}"
            + (f", including {p0_n} P0 critical alert{'s' if p0_n != 1 else ''}." if p0_n else ".")
        )
        segments = [intro]
        ord_en = ["First item", "Second item", "Third item", "Fourth item", "Fifth item", "Sixth item", "Seventh item", "Eighth item"]
        for idx, it in enumerate(picked):
            an = it.analysis if isinstance(it.analysis, dict) else {}
            disp_title = _clean_for_speech(resolve_item_title(it, "en"), 120)
            disp_sum = _clean_for_speech(resolve_item_summary(it, "en", max_len=240), 220)
            actions = an.get("action_items") if isinstance(an.get("action_items"), list) else []
            action_line = _clean_for_speech(str(actions[0]), 110) if actions else ""
            tier_spoken = {"P0": "P0 critical alert", "P1": "P1 priority signal", "P2": "regular signal"}.get(it.priority_tier, "signal")
            prefix = ord_en[idx] if len(picked) > 1 else "Priority report"
            src = _clean_for_speech(it.source, 48)
            piece = f"{prefix}, {tier_spoken}, score {float(it.score or 0.0):.1f}, from {src}. {disp_title}. {disp_sum}"
            if action_line and not any("\u4e00" <= ch <= "\u9fff" for ch in action_line):
                piece += f" Recommended action: {action_line}."
            segments.append(piece)

        segments.append("End of ARGUS briefing. All primary evidence links are synced to your console.")
        script = " ".join(segments)[:3800]
        est_sec = max(6, int(len(script.split()) / 2.5))
        return title, script, est_sec

    if heading:
        title = heading[:140]
    elif len(picked) == 1:
        zh = (picked[0].analysis or {}).get("chinese_title") or picked[0].title
        title = f"[{picked[0].priority_tier}] {_clean_for_speech(zh, 90)}"
    else:
        title = f"ARGUS 实时情报播报（{len(picked)} 条" + (f"，含 {p0_n} 条 P0" if p0_n else "") + "）"

    intro = (
        f"{who}，ARGUS 实时语音简报。本次为您筛选出 {len(picked)} 条重点情报"
        + (f"，其中包含 {p0_n} 条 P0 级紧急动态。" if p0_n else "。")
    )
    segments = [intro]
    ord_cn = ["第一条", "第二条", "第三条", "第四条", "第五条", "第六条", "第七条", "第八条"]
    for idx, it in enumerate(picked):
        an = it.analysis if isinstance(it.analysis, dict) else {}
        zh_title = _clean_for_speech(str(an.get("chinese_title") or it.title), 100)
        summary_zh = _clean_for_speech(str(an.get("summary_zh") or an.get("why_it_matters") or it.summary), 180)
        actions = an.get("action_items") if isinstance(an.get("action_items"), list) else []
        action_line = _clean_for_speech(str(actions[0]), 90) if actions else ""
        tier_spoken = {"P0": "P0 级紧急情报", "P1": "P1 级重要情报", "P2": "常规情报"}.get(it.priority_tier, "情报")
        prefix = ord_cn[idx] if len(picked) > 1 else "重点播报"
        src = _clean_for_speech(it.source, 40)
        piece = f"{prefix}，{tier_spoken}，评分 {float(it.score or 0.0):.1f} 分，来自 {src}。{zh_title}。{summary_zh}"
        if action_line:
            piece += f" 建议行动：{action_line}。"
        segments.append(piece)

    segments.append("以上是本次 ARGUS 情报播报，全部原始证据已同步至控制台。")
    script = " ".join(segments)[:3800]
    est_sec = max(6, int(len(script) / 4.6))
    return title, script, est_sec


def build_briefing_broadcast_script(
    brief: dict[str, Any],
    *,
    address_title: str = "指挥官",
    lang: str = "zh-CN",
) -> tuple[str, str, int]:
    """Compose a spoken Mandarin or English radio script from a structured daily/weekly/monthly briefing."""
    eff_lang = normalize_language(lang)
    who = _clean_for_speech(resolve_address_title(address_title, eff_lang), 24) or (
        "Commander" if eff_lang == "en" else "指挥官"
    )
    sections = brief.get("sections") if isinstance(brief.get("sections"), list) else []
    total = len(brief.get("item_ids") or [])

    if eff_lang == "en":
        title = _clean_for_speech(str(brief.get("title") or "ARGUS Core Briefing"), 120)
        parts = [f"Hello {who}. Now reading {title}, covering {total} deduplicated events."]
        spoken_count = 0
        for sec in sections:
            sec_title = _clean_for_speech(str(sec.get("title") or ""), 60)
            sec_items = sec.get("items") if isinstance(sec.get("items"), list) else []
            if not sec_items:
                continue
            parts.append(f"First, {sec_title}." if spoken_count == 0 else f"Next, {sec_title}.")
            for entry in sec_items[:2]:
                et = _clean_for_speech(str(entry.get("english_title") or entry.get("title") or ""), 110)
                es = _clean_for_speech(str(entry.get("summary_en") or entry.get("summary") or entry.get("why_it_matters") or ""), 160)
                parts.append(f"{et}. {es}")
                spoken_count += 1
                if spoken_count >= 7:
                    break
            if spoken_count >= 7:
                break
        if spoken_count == 0:
            parts.append("No new high-value updates were detected in this window. Monitoring radar remains active.")
        else:
            parts.append("End of core briefing. Open the console or mobile companion for full evidence.")
        script = " ".join(parts)[:3800]
        return title, script, max(8, int(len(script.split()) / 2.5))

    title = _clean_for_speech(str(brief.get("title") or "ARGUS 今日核心简报"), 120)
    parts = [f"{who}你好，现在播报 {title}，共精选 {total} 条独立事件。"]
    spoken_count = 0
    for sec in sections:
        sec_title = _clean_for_speech(str(sec.get("title") or ""), 50)
        sec_items = sec.get("items") if isinstance(sec.get("items"), list) else []
        if not sec_items:
            continue
        parts.append(f"首先关注 {sec_title} 板块。" if spoken_count == 0 else f"接下来是 {sec_title} 板块。")
        for entry in sec_items[:2]:
            et = _clean_for_speech(str(entry.get("chinese_title") or entry.get("title") or ""), 90)
            es = _clean_for_speech(str(entry.get("summary_zh") or entry.get("why_it_matters") or ""), 130)
            parts.append(f"{et}。{es}")
            spoken_count += 1
            if spoken_count >= 7:
                break
        if spoken_count >= 7:
            break
    if spoken_count == 0:
        parts.append("当前统计窗口内暂无新增高价值动态，监控雷达持续待命。")
    else:
        parts.append("核心简报播报完毕，详情请在控制台或手机端展开查看。")
    script = " ".join(parts)[:3800]
    return title, script, max(8, int(len(script) / 4.6))


async def synthesize_speech_mp3_async(
    script_text: str,
    *,
    cache_dir: str | Path,
    voice: str = "zh-CN-YunxiNeural",
    rate: str = "+6%",
    engine: str = "edge_tts",
    timeout_seconds: float = 20.0,
) -> tuple[str, bool, str]:
    """Synthesize Mandarin speech MP3 with SHA-256 disk caching, bounded concurrency, and LRU eviction.

    When engine == 'browser_only', NEVER sends text to external TTS servers (local browser Web Speech API only).
    Returns (filename, audio_ready, error_detail).
    """
    if normalize_voice_engine(engine) == "browser_only":
        return "", False, "browser_only"
    eff_voice = normalize_voice_name(voice)
    eff_rate = normalize_voice_rate(rate)
    clean_script = _clean_for_speech(script_text, 3800)
    if not clean_script:
        return "", False, "empty script"

    cdir = Path(cache_dir)
    cdir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(f"{eff_voice}|{eff_rate}|{clean_script}".encode("utf-8")).hexdigest()[:20]
    fname = f"voice-{digest}.mp3"
    target = cdir / fname
    if target.is_file() and target.stat().st_size > 256:
        try:
            target.touch()
        except OSError:
            pass
        return fname, True, ""

    tmp_path = cdir / f".{fname}.{secrets.token_hex(4)}.tmp"
    try:
        import edge_tts

        async with _TTS_CONCURRENCY:
            comm = edge_tts.Communicate(clean_script, voice=eff_voice, rate=eff_rate)
            await asyncio.wait_for(comm.save(str(tmp_path)), timeout=timeout_seconds)
        if not tmp_path.is_file() or tmp_path.stat().st_size < 256:
            raise RuntimeError("synthesized audio file is empty")
        tmp_path.replace(target)
        # LRU eviction to keep cache directory bounded
        mp3s = sorted(cdir.glob("voice-*.mp3"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in mp3s[_VOICE_CACHE_MAX_FILES:]:
            try:
                old.unlink()
            except OSError:
                pass
        return fname, True, ""
    except Exception as exc:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        err = redact_secrets(f"{type(exc).__name__}: {exc}")[:180]
        logger.warning("edge-tts synthesis unavailable, falling back to browser speechSynthesis: %s", err)
        return "", False, err


class VoiceEventHub:
    """In-process asyncio SSE pub/sub hub broadcasting new voice alerts to connected phones & desktops."""

    def __init__(self, max_subscribers: int = 32) -> None:
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._max_subscribers = max_subscribers

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        if len(self._subscribers) >= self._max_subscribers:
            # Evict oldest subscriber reference gracefully if saturated
            stale = next(iter(self._subscribers))
            self._subscribers.discard(stale)
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=24)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def publish(self, event: dict[str, Any]) -> int:
        delivered = 0
        for q in list(self._subscribers):
            try:
                if q.full():
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                q.put_nowait(event)
                delivered += 1
            except Exception:
                self._subscribers.discard(q)
        return delivered

    @property
    def active_clients(self) -> int:
        return len(self._subscribers)


def ensure_mobile_voice_token(token_path: str | Path) -> str:
    """Ensure a high-entropy 0600 mobile pairing token exists and return it."""
    p = Path(token_path)
    existing = read_secret_file(p, require_strict_mode=True).strip()
    if len(existing) >= 24:
        return existing
    tok = secrets.token_urlsafe(32)
    write_secret_file_0600(p, tok + "\n")
    return tok


def rotate_mobile_voice_token(token_path: str | Path) -> str:
    """Rotate mobile pairing token (immediately revoking previous QR codes and cookies)."""
    tok = secrets.token_urlsafe(32)
    write_secret_file_0600(Path(token_path), tok + "\n")
    return tok


def generate_qr_svg_data_uri(payload_url: str) -> str:
    """Render a crisp ISO-compliant self-hosted SVG QR code as a data:image/svg+xml;base64 URI (100% CSP safe)."""
    import qrcode
    import qrcode.image.svg

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=4,
    )
    qr.add_data(payload_url)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    raw_svg = buf.getvalue().decode("utf-8", errors="replace")
    # Inject solid white quiet-zone canvas behind QR paths so phone cameras lock on instantly in any theme
    raw_svg = re.sub(
        r"(<svg\b[^>]*>)",
        r'\1<rect width="100%" height="100%" fill="#ffffff"/>',
        raw_svg,
        count=1,
    )
    b64 = base64.b64encode(raw_svg.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


_SKIP_IFACE_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "veth",
    "tailscale",
    "mihomo",
    "tun",
    "tap",
    "wg",
    "virbr",
    "macvtap",
    "cni",
    "flannel",
    "kube",
    "podman",
    "linux1-",
)


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_rfc1918_lan_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    return any(ip in net for net in _RFC1918_NETS)


def _is_physical_linux_netdev(ifname: str) -> bool:
    """Confirm physical PCI/USB/SDIO network interface via Linux sysfs (/sys/class/net/<dev>/device)."""
    sys_net = Path("/sys/class/net")
    if not sys_net.is_dir():
        return not any(ifname.lower().startswith(pref) for pref in _SKIP_IFACE_PREFIXES)
    dev_dir = sys_net / ifname
    return (dev_dir / "device").exists()


def detect_physical_lan_interfaces() -> list[dict[str, str]]:
    """Discover active verified physical RFC1918 LAN IPv4 interfaces (Wi-Fi sorted first, fail-closed)."""
    found: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    try:
        proc = subprocess.run(
            ["ip", "-j", "-4", "addr", "show", "up"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            for iface in data:
                ifname = str(iface.get("ifname") or "").strip()
                iflow = ifname.lower()
                if not ifname or any(iflow.startswith(pref) for pref in _SKIP_IFACE_PREFIXES):
                    continue
                if not _is_physical_linux_netdev(ifname):
                    continue
                if str(iface.get("operstate") or "").upper() == "DOWN":
                    continue
                for info in iface.get("addr_info") or []:
                    if info.get("family") != "inet":
                        continue
                    ip_str = str(info.get("local") or "").strip()
                    if not ip_str or ip_str in seen_ips or not _is_rfc1918_lan_ip(ip_str):
                        continue
                    seen_ips.add(ip_str)
                    is_wifi = iflow.startswith(("wl", "wifi", "ath")) or (Path("/sys/class/net") / ifname / "wireless").exists()
                    found.append(
                        {
                            "ip": ip_str,
                            "iface": ifname,
                            "kind": "wifi" if is_wifi else "ethernet",
                        }
                    )
    except Exception:
        pass

    # Prioritize Wi-Fi interfaces first so home phones on Wi-Fi connect immediately on first scan
    found.sort(key=lambda item: (0 if item["kind"] == "wifi" else 1, item["ip"]))
    return found


def _proxy_targets_local_port(proxy_dst: str, port: int) -> bool:
    try:
        p = urlsplit(proxy_dst.strip())
    except ValueError:
        return False
    if p.scheme.lower() not in {"http", "https"}:
        return False
    host = (p.hostname or "").lower()
    eff_port = p.port or (443 if p.scheme.lower() == "https" else 80)
    return host in {"127.0.0.1", "localhost", "::1"} and eff_port == port


def detect_host_endpoints(
    port: int = 18520,
    *,
    mobile_lan_port: int = 0,
    active_lan_hosts: list[str] | None = None,
    configured_base_url: str = "",
    lang: str = "zh-CN",
) -> dict[str, Any]:
    """Detect reachable Tailscale HTTPS (tailnet-only), owner login, and dedicated LAN Mobile endpoints."""
    eff_lang = normalize_language(lang)
    tailscale_dns = ""
    tailscale_owner_login = ""
    tailscale_serve_url = ""
    tailscale_mobile_online = False

    # 1. Inspect Tailscale DNS name, owner login, mobile peer online status, & active `tailscale serve` HTTPS proxy
    try:
        st_proc = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if st_proc.returncode == 0 and st_proc.stdout.strip():
            st_data = json.loads(st_proc.stdout)
            self_node = st_data.get("Self") or {}
            dns_name = str(self_node.get("DNSName") or "").rstrip(".")
            if dns_name:
                tailscale_dns = dns_name
            uid = str(self_node.get("UserID") or "")
            users_map = st_data.get("User") or {}
            if uid and uid in users_map:
                tailscale_owner_login = str((users_map[uid] or {}).get("LoginName") or "").strip()
            peers_map = st_data.get("Peer") or {}
            for peer in peers_map.values():
                if not isinstance(peer, dict):
                    continue
                peer_os = str(peer.get("OS") or "").strip().lower()
                if peer_os in {"ios", "android"} and bool(peer.get("Online")):
                    tailscale_mobile_online = True
                    break
        srv_proc = subprocess.run(
            ["tailscale", "serve", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if srv_proc.returncode == 0 and srv_proc.stdout.strip():
            srv_data = json.loads(srv_proc.stdout)
            web_map = srv_data.get("Web") or {}
            for host_port, cfg in web_map.items():
                handlers = (cfg or {}).get("Handlers") or {}
                for _path_key, h in handlers.items():
                    proxy_dst = str((h or {}).get("Proxy") or "")
                    if _proxy_targets_local_port(proxy_dst, port):
                        hp = host_port[:-4] if host_port.endswith(":443") else host_port
                        tailscale_serve_url = f"https://{hp}"
                        break
                if tailscale_serve_url:
                    break
    except Exception:
        pass

    # 2. Discover active physical LAN IPv4 interfaces (Wi-Fi first, then Ethernet)
    lan_ifaces = detect_physical_lan_interfaces()
    # Strictly distinguish active_lan_hosts=None (no filter) vs [] (all LAN binds failed -> expose ZERO LAN options!)
    active_set = None if active_lan_hosts is None else {str(h).strip() for h in active_lan_hosts if str(h).strip()}
    lan_ips = [entry["ip"] for entry in lan_ifaces]

    options: list[dict[str, Any]] = []
    custom_clean = (configured_base_url or "").strip().rstrip("/")
    if custom_clean:
        options.append(
            {
                "id": "custom",
                "mode": "custom",
                "label": "Custom Mobile URL" if eff_lang == "en" else "自定义手机地址",
                "base_url": custom_clean,
                "iface": "custom",
                "https": custom_clean.startswith("https://"),
                "note": "Configured in Memory & Ops settings" if eff_lang == "en" else "来自「记忆与运维」自定义配置",
            }
        )

    if mobile_lan_port > 0:
        for entry in lan_ifaces:
            ip_s = entry["ip"]
            if active_set is not None and ip_s not in active_set:
                continue
            is_wifi = entry["kind"] == "wifi"
            lan_lbl = (
                f"{'Home Wi-Fi' if is_wifi else 'Wired LAN'} ({ip_s})"
                if eff_lang == "en"
                else f"{'家庭 Wi-Fi' if is_wifi else '有线局域网'} ({ip_s})"
            )
            lan_note = (
                "Trusted home LAN direct access without VPN (plaintext HTTP, 24h session; switch to Tailscale outside)"
                if eff_lang == "en"
                else "仅限可信家庭局域网免 VPN 直开（HTTP 明文，会话 24h 有效；外出请切 Tailscale）"
            )
            options.append(
                {
                    "id": f"lan:{ip_s}",
                    "mode": "lan_wifi" if is_wifi else "lan_eth",
                    "label": lan_lbl,
                    "base_url": f"http://{ip_s}:{mobile_lan_port}",
                    "iface": entry["iface"],
                    "https": False,
                    "note": lan_note,
                }
            )

    if tailscale_serve_url:
        ts_note = (
            (
                "Active mobile Tailscale peer detected — encrypted playback over 5G ready"
                if tailscale_mobile_online
                else "End-to-end HTTPS encryption for 5G / remote access (requires Tailscale on phone)"
            )
            if eff_lang == "en"
            else (
                "检测到在线移动设备，出门 5G 也能加密播报"
                if tailscale_mobile_online
                else "端到端 HTTPS 加密，出门 5G 可用（需手机开启 Tailscale 或小火箭内置 Tailscale）"
            )
        )
        options.append(
            {
                "id": "tailscale",
                "mode": "tailscale_https",
                "label": "Tailscale Remote HTTPS" if eff_lang == "en" else "Tailscale 远程加密",
                "base_url": tailscale_serve_url,
                "iface": "tailscale0",
                "https": True,
                "note": ts_note,
            }
        )

    # Smart default selection:
    # 1) Explicit configured custom URL
    # 2) Tailscale HTTPS if a mobile Tailscale peer is actively online
    # 3) Dedicated Wi-Fi / LAN mobile listener if running (works immediately on home Wi-Fi!)
    # 4) Tailscale HTTPS if ready
    # 5) Loopback preview fallback
    recommended_opt: dict[str, Any] | None = None
    if custom_clean:
        recommended_opt = next((o for o in options if o["id"] == "custom"), None)
    elif tailscale_serve_url and tailscale_mobile_online:
        recommended_opt = next((o for o in options if o["id"] == "tailscale"), None)
    elif mobile_lan_port > 0:
        recommended_opt = next((o for o in options if o["mode"] in {"lan_wifi", "lan_eth"}), None)
    if recommended_opt is None and tailscale_serve_url:
        recommended_opt = next((o for o in options if o["id"] == "tailscale"), None)

    if recommended_opt is not None:
        recommended = recommended_opt["base_url"]
        transport_mode = recommended_opt["mode"]
        recommended_option_id = recommended_opt["id"]
    elif lan_ips:
        recommended = f"http://{lan_ips[0]}:{port}"
        transport_mode = "lan_http"
        recommended_option_id = ""
    else:
        recommended = f"http://127.0.0.1:{port}"
        transport_mode = "loopback_only"
        recommended_option_id = ""

    return {
        "recommended_base_url": recommended,
        "recommended_option_id": recommended_option_id,
        "transport_mode": transport_mode,
        "tailscale_dns": tailscale_dns,
        "tailscale_owner_login": tailscale_owner_login,
        "tailscale_serve_url": tailscale_serve_url,
        "tailscale_https_ready": bool(tailscale_serve_url),
        "tailscale_mobile_online": tailscale_mobile_online,
        "mobile_lan_port": mobile_lan_port,
        "lan_mobile_ready": bool(mobile_lan_port > 0 and any(o["mode"] in {"lan_wifi", "lan_eth"} for o in options)),
        "lan_ips": lan_ips,
        "options": options,
        "port": port,
    }
