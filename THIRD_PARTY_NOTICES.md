# Third-Party Notices

ARGUS is licensed under the MIT License (`LICENSE`). It builds upon and/or bundles the following open-source projects, whose respective licenses, copyright notices, and attribution terms remain in full force:

## Vendored Frontend Assets (Included in This Repository)

| Component | Version | License | Notice & License Files in Repository | Upstream |
|---|---|---|---|---|
| **Apache ECharts** (embeds **D3.js** subcomponents under BSD-3-Clause) | `5.6.0` | Apache-2.0 (with BSD-3-Clause D3 subcomponents) | `argus/static/vendor/echarts.LICENSE`, `argus/static/vendor/echarts.NOTICE`, `argus/static/vendor/echarts.LICENSE-d3` | https://echarts.apache.org/ |
| **Three.js** | `0.170.0` | MIT | `argus/static/vendor/three.LICENSE` | https://threejs.org/ |
| **IBM Plex Sans / Mono Fonts** | Latin subset | SIL OFL-1.1 (`Copyright © 2017 IBM Corp. with Reserved Font Name "Plex"`) | `argus/static/fonts/IBM-PLEX.LICENSE` | https://github.com/IBM/plex |

## Core Python & Runtime Dependencies (Installed via `pyproject.toml` / Docker)

| Component | License | Role in ARGUS | Upstream |
|---|---|---|---|
| **Thysrael/Horizon** (`v2.1.0`) | MIT | Core multi-source collector and RSS/HN/GitHub/Telegram adapter | https://github.com/Thysrael/Horizon |
| **ntfy** (`binwiederhier/ntfy`) | Apache-2.0 (dual Apache-2.0 / GPL-2.0) | Optional self-hosted mobile/PWA push server (`docker-compose.yml`) | https://github.com/binwiederhier/ntfy |
| **Apprise** | BSD-2-Clause | Multi-channel notification delivery (Telegram, Email, Webhooks, etc.) | https://github.com/caronc/apprise |
| **FastAPI** | MIT | Web/PWA API and read-only public showcase server | https://github.com/fastapi/fastapi |
| **Uvicorn** | BSD-3-Clause | ASGI server | https://github.com/encode/uvicorn |
| **httpx** | BSD-3-Clause | Async HTTP client wrapped by ARGUS SSRF `SafeAsyncTransport` | https://github.com/encode/httpx |
| **Pydantic** | MIT | Strict schema validation for LLM outputs and DTO isolation | https://github.com/pydantic/pydantic |
| **Trafilatura** | Apache-2.0 | Main-text extraction for webpage monitoring and full-text feeds | https://github.com/adbar/trafilatura |
| **BeautifulSoup4** | MIT | HTML parsing and sanitization helpers | https://www.crummy.com/software/BeautifulSoup/ |
| **feedparser** | BSD-2-Clause | RSS / Atom feed parsing | https://github.com/kurtmckee/feedparser |
| **python-dotenv** | BSD-3-Clause | Optional environment file loading | https://github.com/theskphys/python-dotenv |
| **qrcode** | BSD-3-Clause | Local SVG QR generation for mobile pairing | https://github.com/lincolnloop/python-qrcode |
| **edge-tts** | `LGPL-3.0-only AND MIT` | Runtime neural TTS client installed from PyPI (not vendored in git; if distributing prebuilt container images or binaries bundling `edge-tts`, verify LGPL-3.0-only redistribution obligations) | https://github.com/rany2/edge-tts |

If you believe any attribution or license notice is missing or inaccurate, please open an issue so we can update it promptly.
