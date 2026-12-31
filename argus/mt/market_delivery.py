"""Phase 2C-1 Multi-Tenant Delivery Engine (Email + Optional WxPusher Ready-Alert)
and XSS-Safe Mobile H5 Report Renderer.

Security & Reliability Invariants:
1. Context-bound AES-256-GCM encryption: delivery targets (email / WxPusher UID) are encrypted
   via `TenantKeyCipher` with AEAD AAD bound to `(tenant_id, target_id, channel)` so ciphertext
   cannot be transplanted across tenants, targets, or channels.
2. Keyed-hash 6-digit email verification codes with strict anti-abuse caps:
   - TTL: 10 minutes (`600s`)
   - Resend cooldown: 60 seconds
   - Max wrong attempts per code: 5
   - Max verification emails per email/day: 5
   - Max test pushes per tenant/day: 5
3. Strict channel egress pinning:
   - Resend Email API pinned strictly to `https://api.resend.com:443/emails` (`follow_redirects=False`)
   - SMTP uses an independent TLS-verified sender with server-env host/port ONLY (never user URLs)
   - WxPusher pinned strictly to `https://wxpusher.zjiecode.com:443/api/send/message` (`follow_redirects=False`)
     and sends ONLY minimal ready-notification + protected link (zero raw quotes/watchlist leaked!).
4. Timeout or post-dispatch transport error returns `outcome="unknown_outcome"` so Outbox NEVER
   blindly resends duplicate emails/alerts.
5. All dynamic strings rendered into HTML are strictly escaped via `html.escape(..., quote=True)`.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import smtplib
import ssl
import time
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Literal
from urllib.parse import quote, unquote, urlencode, urlsplit

import httpx

from ..security import create_safe_async_client, redact_secrets, safe_async_request
from .llm_gateway import KeyEncryptionError, TenantKeyCipher

logger = logging.getLogger(__name__)

# Anti-abuse defaults (per Codex Phase 2C P1-5 audit)
VERIFY_CODE_TTL_SECONDS = 600
VERIFY_RESEND_COOLDOWN_SECONDS = 60
VERIFY_MAX_WRONG_ATTEMPTS = 5
VERIFY_MAX_DAILY_PER_EMAIL = 5
TEST_PUSH_MAX_DAILY_PER_TENANT = 5

# Strictly pinned official HTTPS endpoints (zero user-supplied URLs, zero redirects)
_RESEND_API_URL = "https://api.resend.com:443/emails"
_WXPUSHER_API_URL = "https://wxpusher.zjiecode.com:443/api/send/message"
_FEISHU_WEBHOOK_PREFIX = "https://open.feishu.cn:443/open-apis/bot/v2/hook/"
_DEFAULT_OFFICIAL_ORIGIN = "https://aurelisapi.com"
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,80}$")

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_WXPUSHER_UID_RE = re.compile(r"^UID_[A-Za-z0-9_-]{8,64}$")
_FEISHU_TOKEN_RE = re.compile(r"^[A-Za-z0-9-]{16,80}$")

DeliveryOutcomeKind = Literal["accepted", "retryable_failed", "terminal_failed", "unknown_outcome"]


def _configured_official_origins(override_origins: tuple[str, ...] | None = None) -> tuple[str, ...]:
    if override_origins is not None:
        raw_list = list(override_origins)
    else:
        env_raw = os.getenv("ARGUS_MT_OFFICIAL_ORIGINS", "").strip()
        raw_list = [x.strip() for x in env_raw.split(",") if x.strip()] if env_raw else [_DEFAULT_OFFICIAL_ORIGIN]
    normalized: list[str] = []
    for item in raw_list:
        sp = urlsplit(item)
        if sp.scheme not in {"https", "http"} or not sp.netloc or sp.username or sp.password:
            continue
        if sp.scheme == "http" and (sp.hostname or "").lower() not in {"127.0.0.1", "localhost"}:
            continue
        normalized.append(f"{sp.scheme.lower()}://{sp.netloc.lower()}")
    return tuple(dict.fromkeys(normalized)) or (_DEFAULT_OFFICIAL_ORIGIN,)


def validate_official_app_url(
    url: str,
    *,
    allowed_origins: tuple[str, ...] | None = None,
    allowed_path_prefixes: tuple[str, ...] = ("/intel",),
) -> str:
    """Strictly verify a report/unsubscribe URL matches an official pinned ARGUS origin and path prefix."""
    cleaned = (url or "").strip()
    if not cleaned or len(cleaned) > 600 or any(c in cleaned for c in ("\r", "\n", "\x00", " ", "\t")):
        raise ValueError("Invalid official URL format")
    sp = urlsplit(cleaned)
    if sp.scheme not in {"https", "http"} or not sp.netloc or sp.username or sp.password:
        raise ValueError("URL must be an absolute http(s) URL without userinfo")
    origin = f"{sp.scheme.lower()}://{sp.netloc.lower()}"
    origins = _configured_official_origins(allowed_origins)
    if origin not in origins:
        raise ValueError(f"URL origin {origin!r} is not in official allowed origins")
    path = sp.path or "/"
    decoded_path = unquote(path)
    if any(c in decoded_path for c in ("\r", "\n", "\x00", "\\")):
        raise ValueError("URL path contains forbidden characters")
    for candidate in (path, decoded_path):
        segments = candidate.split("/")
        if ".." in segments or "." in segments:
            raise ValueError("URL path contains forbidden traversal segments")
    if not any(
        (path == pfx or path.startswith(pfx.rstrip("/") + "/"))
        and (decoded_path == pfx or decoded_path.startswith(pfx.rstrip("/") + "/"))
        for pfx in allowed_path_prefixes
    ):
        raise ValueError(f"URL path {path!r} is outside allowed official prefixes")
    return cleaned


def build_official_report_url(
    *,
    report_id: str,
    radar_id: str,
    token: str = "",
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
) -> str:
    """Construct a pinned official `/intel/market-reports/<report_id>` URL (rejects arbitrary external hosts)."""
    if not _SAFE_ID_RE.match(report_id or "") or not _SAFE_ID_RE.match(radar_id or ""):
        raise ValueError("Invalid report_id or radar_id for official URL")
    origins = _configured_official_origins(allowed_origins)
    base = (official_origin or origins[0]).rstrip("/")
    qs_params: list[tuple[str, str]] = [("radar_id", radar_id)]
    if token:
        qs_params.append(("token", token))
    url = f"{base}/intel/market-reports/{quote(report_id, safe='')}?{urlencode(qs_params)}"
    return validate_official_app_url(url, allowed_origins=origins, allowed_path_prefixes=("/intel/market-reports",))


def build_official_intel_url(
    *,
    path: str = "/intel",
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
) -> str:
    origins = _configured_official_origins(allowed_origins)
    base = (official_origin or origins[0]).rstrip("/")
    url = f"{base}{path if path.startswith('/') else '/' + path}"
    return validate_official_app_url(url, allowed_origins=origins, allowed_path_prefixes=("/intel",))


@dataclass(frozen=True, slots=True)
class DeliverySendResult:
    outcome: DeliveryOutcomeKind
    provider_msg_id: str = ""
    error_code: str = ""


# ---------------------------------------------------------------------------
# 1. Validation, Masking, Keyed Hashing & Context-Bound Encryption
# ---------------------------------------------------------------------------

def normalize_and_validate_email(raw_email: str) -> str:
    cleaned = (raw_email or "").strip().lower()
    if not cleaned or len(cleaned) > 254 or any(c in cleaned for c in ("\r", "\n", "\x00", " ")):
        raise ValueError("Invalid email address")
    if not _EMAIL_RE.match(cleaned):
        raise ValueError("Invalid email address format")
    return cleaned


def mask_email(email: str) -> str:
    parts = (email or "").split("@", 1)
    if len(parts) != 2:
        return "***"
    local, domain = parts
    head = local[:2] if len(local) > 2 else local[:1]
    return f"{head}***@{domain}"


def normalize_and_validate_wxpusher_uid(raw_uid: str) -> str:
    cleaned = (raw_uid or "").strip()
    if not _WXPUSHER_UID_RE.match(cleaned):
        raise ValueError("WxPusher UID must match UID_<alphanumeric/underscore/hyphen> (12..68 chars)")
    return cleaned


def mask_wxpusher_uid(uid: str) -> str:
    cleaned = (uid or "").strip()
    if len(cleaned) <= 8:
        return "UID_***"
    return f"{cleaned[:6]}***{cleaned[-3:]}"


def normalize_and_validate_feishu_hook_token(raw_input: str) -> str:
    """Accept ONLY a raw Feishu bot hook token OR an exact official `https://open.feishu.cn/open-apis/bot/v2/hook/<token>` URL.

    Rejects all other domains, ports, queries, fragments, userinfo, and path traversals (zero SSRF).
    """
    cleaned = (raw_input or "").strip()
    if not cleaned or len(cleaned) > 254 or any(c in cleaned for c in ("\r", "\n", "\x00", " ", "\t")):
        raise ValueError("Invalid Feishu bot hook token")
    if "://" in cleaned:
        try:
            sp = urlsplit(cleaned)
        except ValueError as exc:
            raise ValueError("Invalid Feishu webhook URL") from exc
        if (
            sp.scheme != "https"
            or (sp.hostname or "").lower() != "open.feishu.cn"
            or sp.port not in (None, 443)
            or sp.username
            or sp.password
            or sp.query
            or sp.fragment
        ):
            raise ValueError("Only official https://open.feishu.cn/open-apis/bot/v2/hook/<token> URLs are permitted")
        prefix = "/open-apis/bot/v2/hook/"
        if not sp.path.startswith(prefix):
            raise ValueError("Feishu webhook path must start with /open-apis/bot/v2/hook/")
        token = sp.path[len(prefix) :]
    else:
        token = cleaned
    if not _FEISHU_TOKEN_RE.match(token):
        raise ValueError("Feishu bot hook token must be 16..80 alphanumeric/hyphen characters")
    return token


def normalize_and_validate_feishu_signing_secret(raw_secret: str) -> str:
    cleaned = (raw_secret or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) > 128 or any(c in cleaned for c in ("\r", "\n", "\x00", " ", "\t")):
        raise ValueError("Invalid Feishu signing secret")
    return cleaned


def mask_feishu_token(token: str) -> str:
    cleaned = (token or "").strip()
    if len(cleaned) <= 8:
        return "feishu:***"
    return f"feishu:{cleaned[:4]}***{cleaned[-4:]}"


def encode_feishu_credential_payload(hook_token: str, signing_secret: str = "") -> str:
    return json.dumps(
        {
            "hook_token": normalize_and_validate_feishu_hook_token(hook_token),
            "signing_secret": normalize_and_validate_feishu_signing_secret(signing_secret),
        },
        separators=(",", ":"),
    )


def decode_feishu_credential_payload(plaintext: str) -> tuple[str, str]:
    raw = (plaintext or "").strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                tok = normalize_and_validate_feishu_hook_token(str(obj.get("hook_token") or ""))
                sec = normalize_and_validate_feishu_signing_secret(str(obj.get("signing_secret") or ""))
                return tok, sec
        except Exception as exc:
            raise ValueError("Corrupted Feishu credential payload") from exc
    return normalize_and_validate_feishu_hook_token(raw), ""


def compute_feishu_webhook_sign(timestamp: int, signing_secret: str) -> str:
    """Official Feishu custom-bot HMAC-SHA256 signature: Base64(HMAC_SHA256(key=f'{ts}\\n{secret}', msg=b''))."""
    string_to_sign = f"{int(timestamp)}\n{signing_secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, msg=b"", digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def _derive_hmac_key(purpose: str, server_secret: str | None = None) -> bytes:
    raw = (
        server_secret
        if server_secret is not None
        else os.getenv("ARGUS_MT_KEY_ENC_SECRET", "").strip()
    )
    if len(raw) < 16:
        raise KeyEncryptionError("ARGUS_MT_KEY_ENC_SECRET (>=16 chars) is required for delivery security")
    return hashlib.sha256(f"argus-mt-delivery:{purpose}:{raw}".encode("utf-8")).digest()


def hash_destination(channel: str, normalized_dest: str, *, server_secret: str | None = None) -> str:
    """Keyed HMAC-SHA256 digest for PII-safe suppression & uniqueness lookups."""
    key = _derive_hmac_key("dest-hash", server_secret)
    msg = f"{channel.strip().lower()}|{normalized_dest.strip()}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def generate_email_verify_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_verify_code(
    tenant_id: str,
    target_id: str,
    destination_hash: str,
    code: str,
    *,
    server_secret: str | None = None,
) -> str:
    key = _derive_hmac_key("verify-code", server_secret)
    msg = f"{tenant_id}|{target_id}|{destination_hash}|{code.strip()}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_code_digest(
    expected_hash: str,
    tenant_id: str,
    target_id: str,
    destination_hash: str,
    candidate_code: str,
    *,
    server_secret: str | None = None,
) -> bool:
    if not expected_hash or not candidate_code:
        return False
    actual = hash_verify_code(
        tenant_id, target_id, destination_hash, candidate_code, server_secret=server_secret
    )
    return hmac.compare_digest(expected_hash, actual)


def _delivery_aad(tenant_id: str, target_id: str, channel: str) -> str:
    return f"{tenant_id.strip()}|delivery|{target_id.strip()}|{channel.strip().lower()}"


def encrypt_delivery_destination(
    cipher: TenantKeyCipher,
    tenant_id: str,
    target_id: str,
    channel: str,
    plaintext_dest: str,
) -> str:
    return cipher.encrypt(_delivery_aad(tenant_id, target_id, channel), plaintext_dest)


def decrypt_delivery_destination(
    cipher: TenantKeyCipher,
    tenant_id: str,
    target_id: str,
    channel: str,
    ciphertext: str,
) -> str:
    return cipher.decrypt(_delivery_aad(tenant_id, target_id, channel), ciphertext)


# ---------------------------------------------------------------------------
# 2. Short-Lived, Report-Scoped, Revocable H5 Report Access Tokens
# ---------------------------------------------------------------------------

def issue_report_access_token(
    tenant_id: str,
    report_id: str,
    *,
    ttl_seconds: int = 86400,
    now_ts: int | None = None,
    server_secret: str | None = None,
) -> str:
    """Issue short-lived HMAC-signed token bound to (tenant_id, report_id).

    Server MUST still verify report existence, license validity, and retention on every access.
    """
    key = _derive_hmac_key("h5-report-token", server_secret)
    exp = int(now_ts if now_ts is not None else time.time()) + max(60, min(int(ttl_seconds), 7 * 86400))
    nonce = secrets.token_hex(8)
    payload = f"{tenant_id}|{report_id}|{exp}|{nonce}".encode("utf-8")
    sig = hmac.new(key, payload, hashlib.sha256).hexdigest()[:32]
    return f"{exp}.{nonce}.{sig}"


def verify_report_access_token(
    tenant_id: str,
    report_id: str,
    token: str,
    *,
    now_ts: int | None = None,
    server_secret: str | None = None,
) -> bool:
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        return False
    exp_s, nonce, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    ref_now = int(now_ts if now_ts is not None else time.time())
    if ref_now > exp:
        return False
    try:
        key = _derive_hmac_key("h5-report-token", server_secret)
    except KeyEncryptionError:
        return False
    payload = f"{tenant_id}|{report_id}|{exp}|{nonce}".encode("utf-8")
    expected = hmac.new(key, payload, hashlib.sha256).hexdigest()[:32]
    return hmac.compare_digest(expected, sig)


# ---------------------------------------------------------------------------
# 3. XSS-Safe Mobile H5 & Email HTML Renderer
# ---------------------------------------------------------------------------

def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def render_safe_market_report_html(
    *,
    trade_date: str,
    radar_name: str,
    strength_ranked: dict[str, Any] | None = None,
    brief_ranked: dict[str, Any] | None = None,
    unsubscribe_url: str = "",
    allowed_origins: tuple[str, ...] | None = None,
) -> str:
    """Render an XSS-safe mobile-friendly HTML report strictly escaping every dynamic value."""
    sec_bull = (strength_ranked or {}).get("sector_bull_ranking") or []
    sec_bear = (strength_ranked or {}).get("sector_bear_ranking") or []
    v_bull = (strength_ranked or {}).get("variety_bull_ranking") or []
    v_bear = (strength_ranked or {}).get("variety_bear_ranking") or []
    top_brief = (brief_ranked or {}).get("top_picks") or []
    counts = (strength_ranked or {}).get("summary_counts") or {}

    def _sec_rows(rows: list[dict[str, Any]], is_bull: bool) -> str:
        if not rows:
            return "<tr><td colspan='5' style='color:#64748b;padding:8px;'>今日无达标板块</td></tr>"
        out: list[str] = []
        color = "#0f766e" if is_bull else "#b91c1c"
        ldr_key = "leader_bull" if is_bull else "leader_bear"
        for s in rows:
            ldr = s.get(ldr_key)
            ldr_txt = f"{ldr['name_zh']} ({ldr['strength_score']:+.1f})" if isinstance(ldr, dict) else "—"
            l_str = f"{s['long_strength']:+.1f}" if s.get("long_strength") is not None else "—"
            comp_txt = f"{float(s.get('composite_strength', 0)):+.1f}"
            sml_txt = f"{float(s.get('short_strength', 0)):+.1f} / {float(s.get('medium_strength', 0)):+.1f} / {l_str}"
            brd_txt = f"{float(s.get('breadth_pct', 0)):+.0f}%"
            out.append(
                "<tr>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-weight:600;'>#{_esc(s.get('direction_rank'))} {_esc(s.get('sector_zh'))}</td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;color:{color};font-weight:700;'>{_esc(comp_txt)}</td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;'>{_esc(sml_txt)}</td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;'>{_esc(brd_txt)}</td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;'>{_esc(ldr_txt)}</td>"
                "</tr>"
            )
        return "".join(out)

    def _var_rows(rows: list[dict[str, Any]], is_bull: bool) -> str:
        if not rows:
            return "<tr><td colspan='5' style='color:#64748b;padding:8px;'>今日无达标品种</td></tr>"
        out: list[str] = []
        color = "#0f766e" if is_bull else "#b91c1c"
        for v in rows[:10]:
            l_str = f"{v['long_strength']:+.1f}" if v.get("long_strength") is not None else "—"
            sc_txt = f"{float(v.get('strength_score', 0)):+.1f}"
            sml_txt = f"{float(v.get('short_strength', 0)):+.1f} / {float(v.get('medium_strength', 0)):+.1f} / {l_str}"
            ma_txt = f"{float(v.get('dist_ma20_pct', 0)):+.2f}%"
            out.append(
                "<tr>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;'><strong>#{_esc(v.get('direction_rank'))} {_esc(v.get('name_zh'))}</strong> <span style='color:#64748b;font-size:12px;'>{_esc(v.get('symbol'))}/{_esc(v.get('sector_zh'))}</span></td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;color:{color};font-weight:700;'>{_esc(sc_txt)}</td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;'>{_esc(sml_txt)}</td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;'>{_esc(v.get('resonance_zh'))}</td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;'>{_esc(ma_txt)}</td>"
                "</tr>"
            )
        return "".join(out)

    brief_section = ""
    if top_brief:
        items_html = []
        for idx, b in enumerate(top_brief[:5], start=1):
            dist_txt = f"{float(b.get('dist_ma_pct', 0)):+.2f}%"
            items_html.append(
                "<li style='margin:6px 0;'>"
                f"<strong>{idx}. {_esc(b.get('direction_zh'))} · {_esc(b.get('name_zh'))}({_esc(b.get('symbol'))})</strong> "
                f"热度 {_esc(b.get('composite_score'))}/100 ｜ 偏MA{_esc(b.get('ma_window', 20))} {_esc(dist_txt)} ｜ {_esc(b.get('flow_label'))}"
                "</li>"
            )
        brief_section = (
            "<h3 style='margin:18px 0 8px;font-size:15px;color:#0f172a;'>关注池 MA 趋势热度 Top 5</h3>"
            f"<ul style='padding-left:18px;margin:0;color:#1e293b;font-size:13px;'>{''.join(items_html)}</ul>"
        )

    unsub_html = ""
    if unsubscribe_url:
        validated_unsub = validate_official_app_url(
            unsubscribe_url,
            allowed_origins=allowed_origins,
            allowed_path_prefixes=("/intel", "/api/intel/delivery-targets/unsubscribe"),
        )
        unsub_html = f" ｜ <a href='{_esc(validated_unsub)}' style='color:#64748b;'>管理或退订通知</a>"

    return (
        "<div style='font-family:-apple-system,BlinkMacSystemFont,Segoe UI,PingFang SC,sans-serif;"
        "max-width:720px;margin:0 auto;padding:16px;background:#ffffff;color:#0f172a;'>"
        f"<h2 style='margin:0 0 6px;font-size:18px;'>ARGUS 内盘期货每日强弱与板块统计 · {_esc(trade_date)}</h2>"
        f"<p style='margin:0 0 14px;font-size:13px;color:#475569;'>雷达：{_esc(radar_name)} ｜ "
        f"多头强势 {_esc(counts.get('bull', 0))} ｜ 空头强势 {_esc(counts.get('bear', 0))} ｜ 震荡 {_esc(counts.get('neutral', 0))}</p>"
        "<h3 style='margin:16px 0 8px;font-size:15px;color:#0f766e;'>一、板块多头强势榜 ↑</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:13px;'>"
        "<thead><tr style='background:#f8fafc;text-align:left;'>"
        "<th style='padding:6px 8px;'>板块</th><th style='padding:6px 8px;'>综合</th>"
        "<th style='padding:6px 8px;'>短/中/长</th><th style='padding:6px 8px;'>广度</th><th style='padding:6px 8px;'>龙头</th>"
        f"</tr></thead><tbody>{_sec_rows(sec_bull, True)}</tbody></table>"
        "<h3 style='margin:16px 0 8px;font-size:15px;color:#b91c1c;'>二、板块空头强势榜 ↓</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:13px;'>"
        "<thead><tr style='background:#f8fafc;text-align:left;'>"
        "<th style='padding:6px 8px;'>板块</th><th style='padding:6px 8px;'>综合</th>"
        "<th style='padding:6px 8px;'>短/中/长</th><th style='padding:6px 8px;'>广度</th><th style='padding:6px 8px;'>领跌</th>"
        f"</tr></thead><tbody>{_sec_rows(sec_bear, False)}</tbody></table>"
        "<h3 style='margin:16px 0 8px;font-size:15px;color:#0f766e;'>三、品种多头强势榜 Top 10 ↑</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:13px;'>"
        "<thead><tr style='background:#f8fafc;text-align:left;'>"
        "<th style='padding:6px 8px;'>品种</th><th style='padding:6px 8px;'>综合</th>"
        "<th style='padding:6px 8px;'>短/中/长</th><th style='padding:6px 8px;'>周期共振</th><th style='padding:6px 8px;'>偏MA20</th>"
        f"</tr></thead><tbody>{_var_rows(v_bull, True)}</tbody></table>"
        "<h3 style='margin:16px 0 8px;font-size:15px;color:#b91c1c;'>四、品种空头强势榜 Top 10 ↓</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:13px;'>"
        "<thead><tr style='background:#f8fafc;text-align:left;'>"
        "<th style='padding:6px 8px;'>品种</th><th style='padding:6px 8px;'>综合</th>"
        "<th style='padding:6px 8px;'>短/中/长</th><th style='padding:6px 8px;'>周期共振</th><th style='padding:6px 8px;'>偏MA20</th>"
        f"</tr></thead><tbody>{_var_rows(v_bear, False)}</tbody></table>"
        f"{brief_section}"
        "<p style='margin:18px 0 0;padding-top:10px;border-top:1px solid #e2e8f0;font-size:12px;color:#64748b;'>"
        "注：全部指标基于历史日K确定性计算并经 20 日 ATR 标准化，仅作客观行情统计与信息整理参考，不构成买卖、点位或仓位建议。"
        f"{unsub_html}</p></div>"
    )


# ---------------------------------------------------------------------------
# 4. Controlled Egress Adapters (Email via Resend/SMTP + WxPusher Ready-Alert)
# ---------------------------------------------------------------------------

class EmailDeliveryAdapter:
    """Controlled Email sender: Resend HTTPS API (pinned URL, no redirects) OR server-env TLS SMTP."""

    def __init__(
        self,
        *,
        resend_api_key: str | None = None,
        from_address: str | None = None,
        smtp_host: str | None = None,
        smtp_port: int | None = None,
        smtp_user: str | None = None,
        smtp_password: str | None = None,
        smtp_use_ssl: bool | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 12.0,
    ) -> None:
        self._resend_key = (
            resend_api_key if resend_api_key is not None else os.getenv("ARGUS_RESEND_API_KEY", "")
        ).strip()
        self._from_addr = (
            from_address
            if from_address is not None
            else os.getenv("ARGUS_EMAIL_FROM", "ARGUS Intel <noreply@aurelisapi.com>")
        ).strip()
        self._smtp_host = (
            smtp_host if smtp_host is not None else os.getenv("ARGUS_SMTP_HOST", "")
        ).strip()
        self._smtp_port = int(smtp_port if smtp_port is not None else (os.getenv("ARGUS_SMTP_PORT", "465") or "465"))
        self._smtp_user = (smtp_user if smtp_user is not None else os.getenv("ARGUS_SMTP_USER", "")).strip()
        self._smtp_password = (
            smtp_password if smtp_password is not None else os.getenv("ARGUS_SMTP_PASSWORD", "")
        ).strip()
        self._smtp_use_ssl = (self._smtp_port == 465) if smtp_use_ssl is None else bool(smtp_use_ssl)
        self._http_transport = http_transport
        self._timeout = max(3.0, float(timeout_seconds))

    @property
    def configured(self) -> bool:
        return bool(self._resend_key or self._smtp_host)

    async def send_email_async(
        self,
        *,
        to_email: str,
        subject: str,
        text_body: str,
        html_body: str = "",
        idempotency_key: str = "",
    ) -> DeliverySendResult:
        recipient = normalize_and_validate_email(to_email)
        clean_subject = re.sub(r"[\r\n\x00]+", " ", subject or "").strip()[:200]
        if not self.configured:
            return DeliverySendResult(outcome="terminal_failed", error_code="EMAIL_PROVIDER_NOT_CONFIGURED")

        if self._resend_key:
            return await self._send_via_resend(
                recipient=recipient,
                subject=clean_subject,
                text_body=text_body,
                html_body=html_body,
                idempotency_key=idempotency_key,
            )
        return await self._send_via_smtp(
            recipient=recipient,
            subject=clean_subject,
            text_body=text_body,
            html_body=html_body,
        )

    async def _send_via_resend(
        self,
        *,
        recipient: str,
        subject: str,
        text_body: str,
        html_body: str,
        idempotency_key: str,
    ) -> DeliverySendResult:
        headers = {
            "Authorization": f"Bearer {self._resend_key}",
            "Content-Type": "application/json",
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key[:128]
        payload: dict[str, Any] = {
            "from": self._from_addr,
            "to": [recipient],
            "subject": subject[:200],
            "text": text_body,
        }
        if html_body:
            payload["html"] = html_body

        try:
            if self._http_transport is not None:
                async with httpx.AsyncClient(
                    transport=self._http_transport,
                    timeout=self._timeout,
                    follow_redirects=False,
                ) as cli:
                    resp = await cli.post(_RESEND_API_URL, headers=headers, json=payload)
            else:
                async with create_safe_async_client(timeout=self._timeout) as cli:
                    resp = await safe_async_request(
                        cli,
                        "POST",
                        _RESEND_API_URL,
                        headers=headers,
                        json=payload,
                        max_redirects=0,
                    )
        except (httpx.TimeoutException, asyncio.TimeoutError):
            # Request may have been accepted by Resend before read timeout -> NEVER blindly resend!
            return DeliverySendResult(outcome="unknown_outcome", error_code="EMAIL_TIMEOUT_UNKNOWN")
        except Exception as exc:
            logger.warning("Email send transport error for %s: %s", mask_email(recipient), redact_secrets(str(exc))[:160])
            return DeliverySendResult(outcome="unknown_outcome", error_code="EMAIL_TRANSPORT_UNKNOWN")

        if 200 <= resp.status_code < 300:
            msg_id = ""
            try:
                msg_id = str((resp.json() or {}).get("id") or "")[:120]
            except Exception:
                pass
            return DeliverySendResult(outcome="accepted", provider_msg_id=msg_id)
        if resp.status_code in {408, 429} or resp.status_code >= 500:
            return DeliverySendResult(outcome="retryable_failed", error_code=f"EMAIL_HTTP_{resp.status_code}")
        return DeliverySendResult(outcome="terminal_failed", error_code=f"EMAIL_HTTP_{resp.status_code}")

    async def _send_via_smtp(
        self,
        *,
        recipient: str,
        subject: str,
        text_body: str,
        html_body: str,
    ) -> DeliverySendResult:
        msg = EmailMessage()
        msg["From"] = self._from_addr
        msg["To"] = recipient
        msg["Subject"] = subject[:200]
        msg.set_content(text_body)
        if html_body:
            msg.add_alternative(html_body, subtype="html")

        def _sync_send() -> None:
            ctx = ssl.create_default_context()
            if self._smtp_use_ssl:
                with smtplib.SMTP_SSL(self._smtp_host, self._smtp_port, timeout=self._timeout, context=ctx) as srv:
                    if self._smtp_user and self._smtp_password:
                        srv.login(self._smtp_user, self._smtp_password)
                    srv.send_message(msg)
            else:
                with smtplib.SMTP(self._smtp_host, self._smtp_port, timeout=self._timeout) as srv:
                    srv.starttls(context=ctx)
                    if self._smtp_user and self._smtp_password:
                        srv.login(self._smtp_user, self._smtp_password)
                    srv.send_message(msg)

        try:
            await asyncio.wait_for(asyncio.to_thread(_sync_send), timeout=self._timeout + 2.0)
            return DeliverySendResult(outcome="accepted")
        except (asyncio.TimeoutError, TimeoutError):
            return DeliverySendResult(outcome="unknown_outcome", error_code="SMTP_TIMEOUT_UNKNOWN")
        except smtplib.SMTPAuthenticationError:
            return DeliverySendResult(outcome="terminal_failed", error_code="SMTP_AUTH_FAILED")
        except smtplib.SMTPRecipientsRefused:
            return DeliverySendResult(outcome="terminal_failed", error_code="SMTP_RECIPIENT_REFUSED")
        except smtplib.SMTPResponseException as exc:
            if 400 <= int(exc.smtp_code or 0) < 500:
                return DeliverySendResult(outcome="retryable_failed", error_code=f"SMTP_{exc.smtp_code}")
            return DeliverySendResult(outcome="terminal_failed", error_code=f"SMTP_{exc.smtp_code}")
        except Exception as exc:
            logger.warning("SMTP send error for %s: %s", mask_email(recipient), redact_secrets(str(exc))[:160])
            return DeliverySendResult(outcome="unknown_outcome", error_code="SMTP_TRANSPORT_UNKNOWN")


class WxPusherDeliveryAdapter:
    """Optional WxPusher ready-notification sender (strictly pinned URL + official report origin only)."""

    def __init__(
        self,
        *,
        app_token: str | None = None,
        allowed_report_origins: tuple[str, ...] | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._app_token = (
            app_token if app_token is not None else os.getenv("ARGUS_WXPUSHER_APP_TOKEN", "")
        ).strip()
        self._allowed_report_origins = _configured_official_origins(allowed_report_origins)
        self._http_transport = http_transport
        self._timeout = max(3.0, float(timeout_seconds))

    @property
    def configured(self) -> bool:
        return bool(self._app_token)

    async def send_ready_alert_async(
        self,
        *,
        uid: str,
        summary: str,
        report_url: str,
    ) -> DeliverySendResult:
        """Send ONLY minimal report-ready alert + official pinned URL (never leaks quotes or foreign links)."""
        clean_uid = normalize_and_validate_wxpusher_uid(uid)
        if not self.configured:
            return DeliverySendResult(outcome="terminal_failed", error_code="WXPUSHER_NOT_CONFIGURED")
        try:
            validated_url = validate_official_app_url(
                report_url,
                allowed_origins=self._allowed_report_origins,
                allowed_path_prefixes=("/intel",),
            )
        except ValueError:
            return DeliverySendResult(outcome="terminal_failed", error_code="INVALID_REPORT_URL_ORIGIN")

        payload = {
            "appToken": self._app_token,
            "content": f"{summary[:180]}\n\n请点击下方原文链接登录查看完整统计报告。",
            "summary": summary[:90],
            "contentType": 1,  # plain text only
            "uids": [clean_uid],
            "url": validated_url[:500],
            "verifyPay": False,
        }
        try:
            if self._http_transport is not None:
                async with httpx.AsyncClient(
                    transport=self._http_transport,
                    timeout=self._timeout,
                    follow_redirects=False,
                ) as cli:
                    resp = await cli.post(_WXPUSHER_API_URL, json=payload)
            else:
                async with create_safe_async_client(timeout=self._timeout) as cli:
                    resp = await safe_async_request(
                        cli,
                        "POST",
                        _WXPUSHER_API_URL,
                        json=payload,
                        max_redirects=0,
                    )
        except (httpx.TimeoutException, asyncio.TimeoutError):
            return DeliverySendResult(outcome="unknown_outcome", error_code="WXPUSHER_TIMEOUT_UNKNOWN")
        except Exception as exc:
            logger.warning("WxPusher transport error for %s: %s", mask_wxpusher_uid(clean_uid), redact_secrets(str(exc))[:160])
            return DeliverySendResult(outcome="unknown_outcome", error_code="WXPUSHER_TRANSPORT_UNKNOWN")

        if 200 <= resp.status_code < 300:
            try:
                body = resp.json()
                code = int(body.get("code") or 0)
                if code == 1000:
                    data = body.get("data")
                    msg_id = ""
                    if isinstance(data, list) and data and isinstance(data[0], dict):
                        msg_id = str(data[0].get("messageId") or "")[:120]
                    return DeliverySendResult(outcome="accepted", provider_msg_id=msg_id)
                return DeliverySendResult(outcome="terminal_failed", error_code=f"WXPUSHER_CODE_{code}")
            except Exception:
                return DeliverySendResult(outcome="unknown_outcome", error_code="WXPUSHER_PARSE_UNKNOWN")
        if resp.status_code in {408, 429} or resp.status_code >= 500:
            return DeliverySendResult(outcome="retryable_failed", error_code=f"WXPUSHER_HTTP_{resp.status_code}")
        return DeliverySendResult(outcome="terminal_failed", error_code=f"WXPUSHER_HTTP_{resp.status_code}")


def _esc_feishu_md(val: Any) -> str:
    txt = "" if val is None else str(val)
    txt = re.sub(r"[\r\n\x00]+", " ", txt).strip()
    return (
        txt.replace("\\", "／")
        .replace("*", "＊")
        .replace("`", "'")
        .replace("[", "【")
        .replace("]", "】")
        .replace("<", "＜")
        .replace(">", "＞")
        .replace("~", "～")
        .replace("_", "＿")
        .replace("|", "｜")
    )


def build_feishu_market_card(
    *,
    trade_date: str,
    radar_name: str,
    summary_payload: dict[str, Any],
    report_url: str = "",
    allowed_origins: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Build an official Feishu Interactive Card for domestic futures multi-horizon strength & sector ranking."""
    counts = summary_payload.get("strength_counts") or {}
    sec_bull = summary_payload.get("sector_bull_top") or []
    sec_bear = summary_payload.get("sector_bear_top") or []
    var_bull = summary_payload.get("variety_bull_top") or []
    var_bear = summary_payload.get("variety_bear_top") or []
    brief_top = summary_payload.get("brief_top") or []

    def _fmt_sectors(rows: list[dict[str, Any]], is_bull: bool) -> str:
        if not rows:
            return "• 今日无达标板块"
        ldr_key = "leader_bull" if is_bull else "leader_bear"
        lines: list[str] = []
        for s in rows[:4]:
            ldr = s.get(ldr_key)
            ldr_s = f"｜龙头 {_esc_feishu_md(ldr['name_zh'])}({ldr['strength_score']})" if isinstance(ldr, dict) else ""
            l_val = s.get("long_strength")
            l_s = f"{float(l_val):+.1f}" if l_val is not None else "—"
            lines.append(
                f"• **#{s.get('direction_rank')} {_esc_feishu_md(s.get('sector_zh'))}** "
                f"综合 `{float(s.get('composite_strength', 0)):+.1f}` "
                f"(短{float(s.get('short_strength', 0)):+.1f}/中{float(s.get('medium_strength', 0)):+.1f}/长{l_s}) "
                f"广度 {float(s.get('breadth_pct', 0)):+.0f}%{ldr_s}"
            )
        return "\n".join(lines)

    def _fmt_varieties(rows: list[dict[str, Any]]) -> str:
        if not rows:
            return "• 今日无达标品种"
        lines: list[str] = []
        for v in rows[:5]:
            l_val = v.get("long_strength")
            l_s = f"{float(l_val):+.1f}" if l_val is not None else "—"
            lines.append(
                f"• **#{v.get('direction_rank')} {_esc_feishu_md(v.get('name_zh'))}({_esc_feishu_md(v.get('symbol'))})** "
                f"[{_esc_feishu_md(v.get('sector_zh'))}] 综合 `{float(v.get('strength_score', 0)):+.1f}` "
                f"(短{float(v.get('short_strength', 0)):+.1f}/中{float(v.get('medium_strength', 0)):+.1f}/长{l_s}) "
                f"{_esc_feishu_md(v.get('resonance_zh') or '')}"
            )
        return "\n".join(lines)

    elements: list[dict[str, Any]] = [
        {
            "tag": "markdown",
            "content": (
                f"**雷达**：{_esc_feishu_md(radar_name)} ｜ "
                f"多头强势 **{int(counts.get('bull', 0))}** ｜ 空头强势 **{int(counts.get('bear', 0))}** ｜ "
                f"震荡 **{int(counts.get('neutral', 0))}**"
            ),
        },
        {"tag": "hr"},
        {
            "tag": "markdown",
            "content": f"**一、板块多头强势榜 ↑**\n{_fmt_sectors(sec_bull, True)}\n\n**二、板块空头强势榜 ↓**\n{_fmt_sectors(sec_bear, False)}",
        },
        {"tag": "hr"},
        {
            "tag": "markdown",
            "content": f"**三、品种多头强势榜 Top 5 ↑**\n{_fmt_varieties(var_bull)}\n\n**四、品种空头强势榜 Top 5 ↓**\n{_fmt_varieties(var_bear)}",
        },
    ]

    if brief_top:
        b_lines = []
        for idx, b in enumerate(brief_top[:5], start=1):
            b_lines.append(
                f"• **#{idx} {_esc_feishu_md(b.get('direction_zh'))} · {_esc_feishu_md(b.get('name_zh'))}({_esc_feishu_md(b.get('symbol'))})** "
                f"热度 `{b.get('composite_score')}/100` ｜ 偏MA{b.get('ma_window', 20)} `{float(b.get('dist_ma_pct', 0)):+.2f}%` ｜ {_esc_feishu_md(b.get('flow_label'))}"
            )
        elements.append({"tag": "hr"})
        elements.append({"tag": "markdown", "content": "**五、关注池 MA 趋势热度 Top 5**\n" + "\n".join(b_lines)})

    if report_url:
        validated_url = validate_official_app_url(
            report_url,
            allowed_origins=allowed_origins,
            allowed_path_prefixes=("/intel",),
        )
        elements.append(
            {
                "tag": "action",
                "actions": [
                    {
                        "tag": "button",
                        "text": {"tag": "plain_text", "content": "查看完整交互榜单与历史归档"},
                        "type": "primary",
                        "url": validated_url[:500],
                    }
                ],
            }
        )

    elements.append(
        {
            "tag": "note",
            "elements": [
                {
                    "tag": "plain_text",
                    "content": "注：全部指标基于历史日K与20日ATR确定性计算，仅作客观行情统计与信息整理参考，不构成买卖、点位或仓位建议。",
                }
            ],
        }
    )

    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "wathet",
            "title": {
                "tag": "plain_text",
                "content": f"📊 ARGUS 内盘期货强弱与板块日报 · {_esc_feishu_md(trade_date)}",
            },
        },
        "elements": elements,
    }


def _assert_export_licensed_briefing_dto(briefing_dto: dict[str, Any]) -> None:
    """Defense-in-depth fail-closed license gate inside external briefing renderers.

    Rejects raw DB dicts, non-ready briefings, malformed evidence lists, or any evidence item
    lacking explicit `redacted is False` from `build_public_briefing_dto(..., for_export=True)`.
    """
    if not isinstance(briefing_dto, dict):
        raise PermissionError("Briefing export payload must be a verified public DTO dict")
    if briefing_dto.get("export_license_verified") is not True:
        raise PermissionError("Briefing DTO has not passed live for_export=True license verification")
    if str(briefing_dto.get("status") or "") != "ready":
        raise PermissionError(f"Briefing status {briefing_dto.get('status')!r} is not exportable")
    if briefing_dto.get("license_redacted") is not False:
        raise PermissionError("Briefing export blocked because one or more cited sources failed export license check")
    ev_list = briefing_dto.get("evidence")
    if ev_list is not None:
        if not isinstance(ev_list, list):
            raise PermissionError("Briefing evidence must be a verified list")
        for ev in ev_list:
            if not isinstance(ev, dict) or ev.get("redacted") is not False:
                raise PermissionError("Briefing export blocked due to unverified or redacted source evidence")


def build_feishu_briefing_card(
    *,
    radar_name: str,
    briefing_dto: dict[str, Any],
    intel_url: str = "",
    allowed_origins: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Build an official Feishu Interactive Card for ANY domain's daily/weekly briefing (AI, Tech, Robotics, SaaS, Commodities, Custom).

    Strictly enforces fail-closed export license verification, escapes every dynamic string,
    and enforces official origin allowlist on action links.
    """
    _assert_export_licensed_briefing_dto(briefing_dto)
    kind = str(briefing_dto.get("kind") or "daily")
    kind_zh = "周报复盘" if kind == "weekly" else "情报日报"
    wkey = str(briefing_dto.get("window_key") or "")
    st = briefing_dto.get("structured") if isinstance(briefing_dto.get("structured"), dict) else {}
    ev_list = [e for e in (briefing_dto.get("evidence") or []) if isinstance(e, dict) and not e.get("redacted")]

    title_txt = _esc_feishu_md(briefing_dto.get("title") or f"{radar_name} · {kind_zh}")[:96]
    elements: list[dict[str, Any]] = [
        {
            "tag": "markdown",
            "content": f"**方向**：{_esc_feishu_md(radar_name)} ｜ **周期**：{_esc_feishu_md(kind_zh)} (`{_esc_feishu_md(wkey)}`)",
        },
    ]

    exec_sum = str(st.get("executive_summary") or "").strip()
    if exec_sum:
        elements.append({"tag": "hr"})
        elements.append({"tag": "markdown", "content": f"**一、核心摘要**\n{_esc_feishu_md(exec_sum)[:700]}"})

    overall_jud = str(st.get("overall_judgment") or "").strip()
    key_trends = [t for t in (st.get("key_trends") or []) if isinstance(t, dict)][:4]
    if overall_jud or key_trends:
        lines: list[str] = []
        if overall_jud:
            lines.append(_esc_feishu_md(overall_jud)[:420])
        for t in key_trends:
            tt = _esc_feishu_md(t.get("trend_title") or "")[:60]
            ts = _esc_feishu_md(t.get("summary") or "")[:180]
            if tt and ts:
                lines.append(f"• **{tt}**：{ts}")
        if lines:
            elements.append({"tag": "hr"})
            elements.append({"tag": "markdown", "content": "**二、总体判断与核心趋势**\n" + "\n".join(lines)})

    cats = [c for c in (st.get("verified_catalysts") or []) if isinstance(c, dict)][:5]
    if cats:
        c_lines = [f"• {_esc_feishu_md(c.get('statement') or '')[:220]}" for c in cats if str(c.get("statement") or "").strip()]
        if c_lines:
            elements.append({"tag": "hr"})
            elements.append({"tag": "markdown", "content": "**三、已核验一手事实与催化**\n" + "\n".join(c_lines)})

    if ev_list:
        ev_lines: list[str] = []
        for ev in ev_list[:5]:
            eid = _esc_feishu_md(ev.get("evidence_id") or "")
            src = _esc_feishu_md(ev.get("source_name") or "")[:40]
            ttl = _esc_feishu_md(ev.get("title") or "")[:110]
            ev_lines.append(f"• `{eid}` [{src}] {ttl}")
        elements.append({"tag": "hr"})
        elements.append({"tag": "markdown", "content": "**四、核验原文索引**\n" + "\n".join(ev_lines)})

    if intel_url:
        validated_url = validate_official_app_url(
            intel_url,
            allowed_origins=allowed_origins,
            allowed_path_prefixes=("/intel",),
        )
        elements.append(
            {
                "tag": "action",
                "actions": [
                    {
                        "tag": "button",
                        "text": {"tag": "plain_text", "content": "打开 ARGUS 情报台查看原文与完整归档"},
                        "type": "primary",
                        "url": validated_url[:500],
                    }
                ],
            }
        )

    elements.append(
        {
            "tag": "note",
            "elements": [
                {
                    "tag": "plain_text",
                    "content": "注：本简报由 ARGUS 按严格时间窗汇总并核验一手公开信源，仅作信息整理与研究参考。",
                }
            ],
        }
    )

    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": "purple" if kind == "weekly" else "indigo",
            "title": {
                "tag": "plain_text",
                "content": f"📰 {title_txt}",
            },
        },
        "elements": elements,
    }


def render_safe_briefing_email_html(
    *,
    radar_name: str,
    briefing_dto: dict[str, Any],
    intel_url: str = "",
    allowed_origins: tuple[str, ...] | None = None,
) -> str:
    """Render XSS-safe HTML email body for any domain's daily/weekly briefing.

    Note on CSS boundary: `/intel` web pages enforce strict `Content-Security-Policy: style-src 'self'`
    with zero inline styles; outbound email HTML intentionally uses inline `style='...'` attributes
    for email-client compatibility (Gmail/Outlook/QQ/Apple Mail strip external stylesheets) and is
    NEVER injected into `/intel` DOM.
    """
    _assert_export_licensed_briefing_dto(briefing_dto)
    st = briefing_dto.get("structured") if isinstance(briefing_dto.get("structured"), dict) else {}
    ev_list = [e for e in (briefing_dto.get("evidence") or []) if isinstance(e, dict) and not e.get("redacted")]
    parts = [
        "<div style='font-family:-apple-system,BlinkMacSystemFont,Segoe UI,PingFang SC,sans-serif;max-width:720px;margin:0 auto;padding:16px;background:#ffffff;color:#0f172a;'>",
        f"<h2 style='margin:0 0 6px;font-size:18px;'>{_esc(briefing_dto.get('title') or radar_name)}</h2>",
        f"<p style='margin:0 0 14px;font-size:13px;color:#475569;'>方向：{_esc(radar_name)} ｜ 周期窗口：{_esc(briefing_dto.get('window_key') or '')}</p>",
    ]
    if st.get("executive_summary"):
        parts.append(f"<h3 style='font-size:15px;margin:14px 0 6px;'>核心摘要</h3><p style='font-size:13px;line-height:1.6;'>{_esc(st['executive_summary'])}</p>")
    if st.get("overall_judgment"):
        parts.append(f"<h3 style='font-size:15px;margin:14px 0 6px;'>总体判断</h3><p style='font-size:13px;line-height:1.6;'>{_esc(st['overall_judgment'])}</p>")
    cats = [c for c in (st.get("verified_catalysts") or []) if isinstance(c, dict)][:6]
    if cats:
        items = "".join(f"<li style='margin:4px 0;'>{_esc(c.get('statement') or '')}</li>" for c in cats if c.get("statement"))
        parts.append(f"<h3 style='font-size:15px;margin:14px 0 6px;'>已核验一手事实</h3><ul style='padding-left:18px;font-size:13px;'>{items}</ul>")
    if ev_list:
        ev_items = "".join(
            f"<li style='margin:4px 0;'>[{_esc(e.get('evidence_id'))}] {_esc(e.get('source_name'))} — {_esc(e.get('title'))}</li>"
            for e in ev_list[:8]
        )
        parts.append(f"<h3 style='font-size:15px;margin:14px 0 6px;'>核验原文索引</h3><ul style='padding-left:18px;font-size:12px;color:#334155;'>{ev_items}</ul>")
    if intel_url:
        validated = validate_official_app_url(intel_url, allowed_origins=allowed_origins, allowed_path_prefixes=("/intel",))
        parts.append(f"<p style='margin-top:16px;'><a href='{_esc(validated)}' style='color:#0f4c81;font-weight:600;'>打开 ARGUS 情报台查看完整简报与退订管理 →</a></p>")
    parts.append("</div>")
    return "".join(parts)


class FeishuDeliveryAdapter:
    """Official Feishu Group Custom Bot adapter (pinned `https://open.feishu.cn:443/open-apis/bot/v2/hook/<token>`).

    Zero user-supplied arbitrary URLs, zero redirects, optional HMAC-SHA256 signing,
    timeout/transport error settles strictly to `unknown_outcome`.
    """

    def __init__(
        self,
        *,
        http_transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._http_transport = http_transport
        self._timeout = max(3.0, float(timeout_seconds))

    @property
    def configured(self) -> bool:
        # Feishu custom bot requires per-target tenant hook token (zero global server credential needed!)
        return True

    async def _post_payload(
        self,
        *,
        hook_token: str,
        signing_secret: str,
        payload: dict[str, Any],
    ) -> DeliverySendResult:
        try:
            clean_tok = normalize_and_validate_feishu_hook_token(hook_token)
            clean_sec = normalize_and_validate_feishu_signing_secret(signing_secret)
        except ValueError:
            return DeliverySendResult(outcome="terminal_failed", error_code="FEISHU_INVALID_CREDENTIAL")

        body = dict(payload)
        if clean_sec:
            ts = int(time.time())
            body["timestamp"] = str(ts)
            body["sign"] = compute_feishu_webhook_sign(ts, clean_sec)

        raw_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
        if len(raw_bytes) > 28 * 1024:
            return DeliverySendResult(outcome="terminal_failed", error_code="FEISHU_PAYLOAD_TOO_LARGE")

        url = f"{_FEISHU_WEBHOOK_PREFIX}{clean_tok}"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        try:
            if self._http_transport is not None:
                async with httpx.AsyncClient(
                    transport=self._http_transport,
                    timeout=self._timeout,
                    follow_redirects=False,
                ) as cli:
                    resp = await cli.post(url, headers=headers, content=raw_bytes)
            else:
                async with create_safe_async_client(timeout=self._timeout) as cli:
                    resp = await safe_async_request(
                        cli,
                        "POST",
                        url,
                        headers=headers,
                        content=raw_bytes,
                        max_redirects=0,
                    )
        except (httpx.TimeoutException, asyncio.TimeoutError):
            return DeliverySendResult(outcome="unknown_outcome", error_code="FEISHU_TIMEOUT_UNKNOWN")
        except Exception as exc:
            # Never log raw exception text (httpx errors may embed the full webhook URL containing hook_token!)
            logger.warning("Feishu send error for %s: %s", mask_feishu_token(clean_tok), type(exc).__name__)
            return DeliverySendResult(outcome="unknown_outcome", error_code="FEISHU_TRANSPORT_UNKNOWN")

        if 200 <= resp.status_code < 300:
            try:
                data = resp.json()
            except Exception:
                return DeliverySendResult(outcome="unknown_outcome", error_code="FEISHU_PARSE_UNKNOWN")
            if not isinstance(data, dict):
                return DeliverySendResult(outcome="unknown_outcome", error_code="FEISHU_PARSE_UNKNOWN")
            # Official Feishu webhook returns {"code": 0, "msg": "success"} (or legacy {"StatusCode": 0})
            raw_code = data.get("code") if "code" in data else data.get("StatusCode")
            if isinstance(raw_code, bool) or not isinstance(raw_code, int):
                return DeliverySendResult(outcome="unknown_outcome", error_code="FEISHU_INVALID_CODE")
            if raw_code == 0:
                return DeliverySendResult(outcome="accepted", provider_msg_id=str(data.get("StatusMessage") or "ok")[:60])
            if raw_code in {9499, 11232, 19002}:  # Feishu rate-limit / transient busy codes
                return DeliverySendResult(outcome="retryable_failed", error_code=f"FEISHU_CODE_{raw_code}")
            return DeliverySendResult(outcome="terminal_failed", error_code=f"FEISHU_CODE_{raw_code}")
        if resp.status_code in {408, 429} or resp.status_code >= 500:
            return DeliverySendResult(outcome="retryable_failed", error_code=f"FEISHU_HTTP_{resp.status_code}")
        return DeliverySendResult(outcome="terminal_failed", error_code=f"FEISHU_HTTP_{resp.status_code}")

    async def send_market_card_async(
        self,
        *,
        hook_token: str,
        signing_secret: str = "",
        card: dict[str, Any],
    ) -> DeliverySendResult:
        return await self._post_payload(
            hook_token=hook_token,
            signing_secret=signing_secret,
            payload={"msg_type": "interactive", "card": card},
        )

    async def send_text_notice_async(
        self,
        *,
        hook_token: str,
        signing_secret: str = "",
        title: str,
        body_text: str,
    ) -> DeliverySendResult:
        card = {
            "config": {"wide_screen_mode": True},
            "header": {
                "template": "blue",
                "title": {"tag": "plain_text", "content": _esc_feishu_md(title)[:100]},
            },
            "elements": [
                {"tag": "markdown", "content": (body_text or "").strip()[:1500]},
            ],
        }
        return await self._post_payload(
            hook_token=hook_token,
            signing_secret=signing_secret,
            payload={"msg_type": "interactive", "card": card},
        )
