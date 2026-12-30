"""Centralized bilingual (zh-CN / en) internationalization utilities for ARGUS backend."""

from __future__ import annotations

import re
from typing import Any

DEFAULT_LANGUAGE = "zh-CN"
SUPPORTED_LANGUAGES: tuple[str, ...] = ("zh-CN", "en")

_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")

TOPIC_LABELS: dict[str, dict[str, str]] = {
    "ai-industry": {"zh-CN": "AI 行业", "en": "AI Industry"},
    "frontier-labs": {
        "zh-CN": "OpenAI / Anthropic / Google / DeepSeek",
        "en": "Frontier Labs (OpenAI / Anthropic / Google / DeepSeek)",
    },
    "ai-agent-harness": {
        "zh-CN": "AI Agent / Coding Agent / Harness",
        "en": "AI Agents / Coding Agents / Harness",
    },
    "github-oss": {"zh-CN": "GitHub 开源项目", "en": "GitHub Open Source"},
    "ai-video-image": {"zh-CN": "AI 视频和图像生成", "en": "AI Video & Image Generation"},
    "ai-products-startups": {"zh-CN": "AI 产品和创业机会", "en": "AI Products & Startups"},
    "business-models": {"zh-CN": "商业模式", "en": "Business Models"},
    "competitors": {"zh-CN": "竞争对手", "en": "Competitors"},
    "policy-compliance": {"zh-CN": "政策和合规", "en": "Policy & Compliance"},
    "pricing-service-changes": {"zh-CN": "产品价格与服务变化", "en": "Pricing & Service Changes"},
}

LENS_LABELS: dict[str, dict[str, dict[str, str]]] = {
    "lens-priority-today": {
        "name": {"zh-CN": "今日必看 P0/P1", "en": "Today's P0/P1 Must-Read"},
        "description": {
            "zh-CN": "最近 24 小时高价值 P0/P1 常规情报（排除 B站噪声）",
            "en": "High-value P0/P1 regular signals in the last 24h (excluding Bilibili noise)",
        },
    },
    "lens-frontier-labs": {
        "name": {"zh-CN": "前沿大模型实验室", "en": "Frontier AI Labs"},
        "description": {
            "zh-CN": "OpenAI / Anthropic / Google / DeepSeek / Qwen 核心发布与动向",
            "en": "Core launches and moves from OpenAI, Anthropic, Google, DeepSeek, and Qwen",
        },
    },
    "lens-coding-agents": {
        "name": {"zh-CN": "Coding Agent & Harness", "en": "Coding Agents & Harness"},
        "description": {
            "zh-CN": "Claude Code / Codex / OpenHands / Cline / MCP / Harness 生态进展",
            "en": "Claude Code, Codex, OpenHands, Cline, MCP, and agent harness updates",
        },
    },
    "lens-video-image": {
        "name": {"zh-CN": "AI 视频与图像生成", "en": "AI Video & Image Gen"},
        "description": {
            "zh-CN": "ComfyUI / LTX-Video / Runway / Sora / Veo / Diffusion 视觉生成突破",
            "en": "ComfyUI, LTX-Video, Runway, Sora, Veo, and diffusion visual breakthroughs",
        },
    },
    "lens-inference-oss": {
        "name": {"zh-CN": "推理引擎与开源大版本", "en": "Inference Engines & OSS Releases"},
        "description": {
            "zh-CN": "vLLM / SGLang / Ollama / GitHub Release 与算力优化",
            "en": "vLLM, SGLang, Ollama, GitHub releases, and inference performance optimizations",
        },
    },
    "lens-pricing-policy": {
        "name": {"zh-CN": "定价、政策与竞品异动", "en": "Pricing, Policy & Competitor Shifts"},
        "description": {
            "zh-CN": "API 价格调整、服务条款、合规监管与网页哨兵变更",
            "en": "API pricing shifts, terms changes, regulation, and webpage sentinel diffs",
        },
    },
}

VOICE_CATALOG: dict[str, dict[str, str]] = {
    "zh-CN-YunxiNeural": {
        "lang": "zh-CN",
        "label_zh": "云希 · 沉稳贾维斯男声（中文推荐）",
        "label_en": "Yunxi · J.A.R.V.I.S. Male (ZH · Rec.)",
    },
    "zh-CN-YunjianNeural": {
        "lang": "zh-CN",
        "label_zh": "云健 · 新闻播音男声（中文）",
        "label_en": "Yunjian · News Anchor (ZH)",
    },
    "zh-CN-XiaoxiaoNeural": {
        "lang": "zh-CN",
        "label_zh": "晓晓 · 清晰知性女主播（中文）",
        "label_en": "Xiaoxiao · Analyst Female (ZH)",
    },
    "zh-CN-XiaoyiNeural": {
        "lang": "zh-CN",
        "label_zh": "晓伊 · 轻快播报女声（中文）",
        "label_en": "Xiaoyi · Reporter Female (ZH)",
    },
    "en-US-AndrewNeural": {
        "lang": "en",
        "label_zh": "Andrew · 沉稳贾维斯男声（英文推荐）",
        "label_en": "Andrew · J.A.R.V.I.S. Male (EN-US · Rec.)",
    },
    "en-GB-RyanNeural": {
        "lang": "en",
        "label_zh": "Ryan · 英式管家男声（英文）",
        "label_en": "Ryan · British J.A.R.V.I.S. (EN-GB)",
    },
    "en-US-GuyNeural": {
        "lang": "en",
        "label_zh": "Guy · 新闻主播男声（英文）",
        "label_en": "Guy · News Anchor Male (EN-US)",
    },
    "en-US-AriaNeural": {
        "lang": "en",
        "label_zh": "Aria · 清晰知性女主播（英文）",
        "label_en": "Aria · Analyst Female (EN-US)",
    },
}


def has_cjk(text: str) -> bool:
    """Return True if text contains CJK ideographs."""
    return bool(_CJK_RE.search(text or ""))


def normalize_language(lang: str | None, default: str = DEFAULT_LANGUAGE) -> str:
    """Normalize arbitrary language code/tag to 'zh-CN' or 'en'."""
    fallback = "en" if str(default or "").strip().lower().startswith("en") else "zh-CN"
    raw = str(lang or "").strip().lower().replace("_", "-")
    if not raw:
        return fallback
    if raw == "en" or raw.startswith("en-") or raw in {"english", "eng"}:
        return "en"
    if raw == "zh" or raw.startswith("zh-") or raw in {"chinese", "cn", "chs", "hans"}:
        return "zh-CN"
    return fallback


def detect_request_language(
    *,
    explicit: str | None = None,
    accept_language: str | None = None,
    default: str = DEFAULT_LANGUAGE,
) -> str:
    """Resolve effective language: explicit param > Accept-Language header (RFC 9110 q-weighted) > configured default."""
    norm_default = normalize_language(default, default=DEFAULT_LANGUAGE)
    if explicit and str(explicit).strip():
        return normalize_language(explicit, default=norm_default)
    if accept_language:
        # Parse RFC 9110 Accept-Language tags with strict 0.0 <= q <= 1.0 quality weights and '*' wildcard support
        import math

        ranked: list[tuple[float, int, str]] = []
        for idx, raw_entry in enumerate(str(accept_language).split(",")):
            entry = raw_entry.strip()
            if not entry:
                continue
            segs = [s.strip() for s in entry.split(";")]
            tag = segs[0].lower().replace("_", "-")
            if not tag:
                continue
            q = 1.0
            valid_q = True
            for param in segs[1:]:
                if param.lower().startswith("q="):
                    try:
                        q = float(param[2:].strip())
                    except ValueError:
                        valid_q = False
                    break
            if not valid_q or math.isnan(q) or math.isinf(q) or q <= 0.0 or q > 1.0:
                continue
            ranked.append((q, -idx, tag))
        ranked.sort(reverse=True)
        for _, _, tag in ranked:
            if tag == "*":
                return norm_default
            if tag == "zh" or tag.startswith("zh-"):
                return "zh-CN"
            if tag == "en" or tag.startswith("en-"):
                return "en"
    return norm_default


def default_voice_for_lang(lang: str | None) -> str:
    """Return the recommended neural voice for the requested language."""
    return "en-US-AndrewNeural" if normalize_language(lang) == "en" else "zh-CN-YunxiNeural"


def resolve_voice_for_lang(voice_name: str | None, lang: str | None) -> str:
    """Ensure the chosen TTS voice matches the target spoken script language."""
    eff_lang = normalize_language(lang)
    v = str(voice_name or "").strip()
    meta = VOICE_CATALOG.get(v)
    if meta and meta["lang"] == eff_lang:
        return v
    return default_voice_for_lang(eff_lang)


def translate_topic_name(topic_id: str, raw_name: str, lang: str = DEFAULT_LANGUAGE) -> str:
    """Return localized display name for built-in profile topics, preserving custom names."""
    eff_lang = normalize_language(lang)
    entry = TOPIC_LABELS.get(str(topic_id or "").strip())
    if entry:
        return entry.get(eff_lang) or raw_name
    return raw_name


def translate_lens_meta(lens_id: str, raw_name: str, raw_desc: str, lang: str = DEFAULT_LANGUAGE) -> tuple[str, str]:
    """Return localized (name, description) for built-in lenses, preserving custom lenses."""
    eff_lang = normalize_language(lang)
    entry = LENS_LABELS.get(str(lens_id or "").strip())
    if not entry:
        return raw_name, raw_desc
    return (
        entry.get("name", {}).get(eff_lang) or raw_name,
        entry.get("description", {}).get(eff_lang) or raw_desc,
    )


def _extract_item_fields(item_or_dict: Any) -> tuple[str, str, str, dict[str, Any]]:
    if isinstance(item_or_dict, dict):
        title = str(item_or_dict.get("title") or "")
        summary = str(item_or_dict.get("summary") or "")
        content = str(item_or_dict.get("content") or "")
        nested = item_or_dict.get("analysis") if isinstance(item_or_dict.get("analysis"), dict) else {}
        # Support both raw Item dicts (nested analysis) AND serialize_item_summary() flat top-level fields
        merged_an = dict(nested)
        for field in ("chinese_title", "english_title", "summary_zh", "summary_en", "why_it_matters", "output_language"):
            if not merged_an.get(field) and item_or_dict.get(field):
                merged_an[field] = item_or_dict.get(field)
        return title, summary, content, merged_an
    title = str(getattr(item_or_dict, "title", "") or "")
    summary = str(getattr(item_or_dict, "summary", "") or "")
    content = str(getattr(item_or_dict, "content", "") or "")
    raw_an = getattr(item_or_dict, "analysis", None)
    analysis = raw_an if isinstance(raw_an, dict) else {}
    return title, summary, content, analysis


def resolve_item_title(item_or_dict: Any, lang: str = DEFAULT_LANGUAGE) -> str:
    """Resolve the best display title for the requested language without losing fidelity."""
    eff_lang = normalize_language(lang)
    orig_title, _, _, an = _extract_item_fields(item_or_dict)
    zh_title = str(an.get("chinese_title") or "").strip()
    en_title = str(an.get("english_title") or "").strip()

    if eff_lang == "en":
        if en_title:
            return en_title
        if orig_title and not has_cjk(orig_title):
            return orig_title
        return orig_title or zh_title
    return zh_title or orig_title or en_title


def resolve_item_summary(item_or_dict: Any, lang: str = DEFAULT_LANGUAGE, *, max_len: int = 360) -> str:
    """Resolve the best display summary for the requested language."""
    eff_lang = normalize_language(lang)
    orig_title, summary, content, an = _extract_item_fields(item_or_dict)
    zh_sum = str(an.get("summary_zh") or "").strip()
    en_sum = str(an.get("summary_en") or "").strip()
    why = str(an.get("why_it_matters") or "").strip()

    if eff_lang == "en":
        if en_sum:
            return en_sum[:max_len]
        if why and not has_cjk(why):
            return why[:max_len]
        if content and not has_cjk(content[:160]):
            return content[:max_len]
        return (zh_sum or summary or orig_title)[:max_len]
    return (zh_sum or why or summary or content or orig_title)[:max_len]


def resolve_address_title(address_title: str | None, lang: str = DEFAULT_LANGUAGE) -> str:
    """Adapt the default Chinese operator salutation cleanly when speaking English."""
    eff_lang = normalize_language(lang)
    raw = str(address_title or "").strip()
    if eff_lang == "en":
        if not raw or raw == "指挥官":
            return "Commander"
        return raw
    return raw or "指挥官"


def format_bilingual_voice_labels(lang: str = DEFAULT_LANGUAGE) -> dict[str, str]:
    """Return voice_id -> localized label map for UI selects and API responses."""
    eff_lang = normalize_language(lang)
    key = "label_en" if eff_lang == "en" else "label_zh"
    return {vid: meta[key] for vid, meta in VOICE_CATALOG.items()}
