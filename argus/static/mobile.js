/* ARGUS Mobile J.A.R.V.I.S. Voice Companion Client
 * Strictly zero innerHTML, scrubs #pair= hash immediately via history.replaceState,
 * authenticates via HttpOnly SameSite=Strict cookie, supports SSE auto-broadcast with broadcast_id dedup,
 * MP3 audio + Web Speech API fallback, MediaSession lock-screen controls, and Screen Wake Lock.
 */
'use strict';

(function () {
  const $ = (id) => document.getElementById(id);
  const I18N = window.ArgusI18n || {
    getLang: () => 'zh-CN',
    isEn: () => false,
    t: (k) => k,
    tr: (zh) => zh,
    lensLabel: (ln) => (ln ? ln.name : ''),
    topicLabel: (id, name) => name || id,
    speechLang: () => 'zh-CN',
    toggleLang: () => 'zh-CN',
    applyDom: () => {},
    onChange: () => () => {},
  };
  const tr = (zh, en) => I18N.tr(zh, en);

  const state = {
    paired: false,
    autoEnabled: false,
    es: null,
    wakeLock: null,
    playedIds: new Set(),
    queue: [],
    playing: false,
    currentBroadcast: null,
    lenses: [],
    historyRows: [],
    statusMode: 'checking',
    statusLive: false,
  };

  function el(tag, attrs, children) {
    const n = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'className') n.className = v;
        else if (k === 'text') n.textContent = String(v);
        else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2).toLowerCase(), v);
        else n.setAttribute(k, String(v));
      }
    }
    if (children) {
      for (const c of children) {
        if (c) n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
      }
    }
    return n;
  }

  function clearEl(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function setStatus(text, isLive, mode) {
    const elStatus = $('mobConnStatus');
    elStatus.textContent = text;
    elStatus.classList.toggle('is-live', Boolean(isLive));
    state.statusLive = Boolean(isLive);
    if (mode) state.statusMode = mode;
  }

  function refreshStaticStatus() {
    if (state.statusMode === 'paired_idle') {
      setStatus(
        tr('已安全配对 · 点击“开启实时自动播报”激活音频', 'Paired · Tap "Enable Live Auto-Speak" to activate audio'),
        true,
        'paired_idle'
      );
    } else if (state.statusMode === 'sse_live') {
      setStatus(
        tr('已连接实时自动播报信道（亮屏/支架自动出声）', 'Connected to live auto-speak stream (speaks while awake/docked)'),
        true,
        'sse_live'
      );
    } else if (state.statusMode === 'paused') {
      setStatus(tr('实时自动播报已暂停', 'Live auto-speak paused'), false, 'paused');
    } else if (state.statusMode === 'unpaired') {
      setStatus(tr('等待扫码配对', 'Waiting for QR pairing'), false, 'unpaired');
    }
  }

  function setSpeakingVisual(active) {
    const core = $('mobVoiceCore');
    if (core) core.classList.toggle('is-speaking', Boolean(active));
  }

  function stopPlayback() {
    const audio = $('mobAudioPlayer');
    if (audio) {
      audio.pause();
      audio.currentTime = 0;
    }
    if ('speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
    state.playing = false;
    state.queue = [];
    setSpeakingVisual(false);
  }

  function updateMediaSession(broadcast) {
    if (!('mediaSession' in navigator) || !broadcast) return;
    try {
      navigator.mediaSession.metadata = new MediaMetadata({
        title: broadcast.title || tr('ARGUS 实时语音播报', 'ARGUS Live Voice Broadcast'),
        artist: 'ARGUS J.A.R.V.I.S.',
        album: broadcast.priority_tier || 'Intelligence',
      });
      navigator.mediaSession.setActionHandler('play', () => {
        const a = $('mobAudioPlayer');
        if (a && a.src) a.play().catch(() => {});
      });
      navigator.mediaSession.setActionHandler('pause', () => {
        const a = $('mobAudioPlayer');
        if (a) a.pause();
      });
      navigator.mediaSession.setActionHandler('stop', stopPlayback);
    } catch (_) {
      // MediaSession optional
    }
  }

  function renderCurrentBroadcastMeta(broadcast) {
    if (!broadcast) return;
    $('mobNowTitle').textContent = broadcast.title || tr('ARGUS 语音播报', 'ARGUS Voice Broadcast');
    const engineLabel = broadcast.audio_ready
      ? tr('高清神经语音', 'HD Neural TTS')
      : tr('本地浏览器语音', 'Browser Speech');
    $('mobNowMeta').textContent = `${broadcast.priority_tier || 'P1'} · ${engineLabel} · ${(broadcast.created_at || '').slice(11, 19)}`;
  }

  async function playBroadcast(broadcast) {
    if (!broadcast) return;
    state.currentBroadcast = broadcast;
    renderCurrentBroadcastMeta(broadcast);
    $('mobScriptBox').textContent = broadcast.script_text || '';
    const fbBar = $('mobFeedbackBar');
    const fbStatus = $('mobFeedbackStatus');
    const hasItem = Array.isArray(broadcast.item_ids) && broadcast.item_ids.length > 0;
    if (fbBar) fbBar.classList.toggle('is-hidden', !hasItem);
    if (fbStatus) fbStatus.textContent = '';
    updateMediaSession(broadcast);

    const audio = $('mobAudioPlayer');
    if (broadcast.audio_ready && broadcast.audio_url && audio) {
      state.playing = true;
      setSpeakingVisual(true);
      audio.src = broadcast.audio_url;
      try {
        await audio.play();
        return;
      } catch (_) {
        // Autoplay blocked before gesture or audio decode error: try browser speechSynthesis
      }
    }

    if ('speechSynthesis' in window && broadcast.script_text) {
      window.speechSynthesis.cancel();
      const utt = new SpeechSynthesisUtterance(broadcast.script_text);
      utt.lang = I18N.speechLang(broadcast.script_text);
      utt.rate = 1.06;
      utt.onstart = () => {
        state.playing = true;
        setSpeakingVisual(true);
      };
      utt.onend = () => {
        state.playing = false;
        setSpeakingVisual(false);
        drainQueue();
      };
      utt.onerror = () => {
        state.playing = false;
        setSpeakingVisual(false);
        drainQueue();
      };
      window.speechSynthesis.speak(utt);
    } else {
      state.playing = false;
      setSpeakingVisual(false);
    }
  }

  function drainQueue() {
    if (state.playing || !state.queue.length) return;
    const next = state.queue.shift();
    playBroadcast(next);
  }

  function enqueueBroadcast(broadcast, { autoplay = true } = {}) {
    if (!broadcast || !broadcast.broadcast_id) return;
    if (state.playedIds.has(broadcast.broadcast_id) && autoplay) return;
    state.playedIds.add(broadcast.broadcast_id);
    if (!autoplay) {
      playBroadcast(broadcast);
      return;
    }
    state.queue.push(broadcast);
    drainQueue();
  }

  async function requestWakeLock() {
    if (!('wakeLock' in navigator)) return;
    try {
      state.wakeLock = await navigator.wakeLock.request('screen');
    } catch (_) {
      // Optional on unsupported browsers
    }
  }

  function releaseWakeLock() {
    if (state.wakeLock) {
      state.wakeLock.release().catch(() => {});
      state.wakeLock = null;
    }
  }

  function connectSse() {
    if (state.es) {
      state.es.close();
      state.es = null;
    }
    const es = new EventSource('/api/voice/stream');
    state.es = es;
    es.addEventListener('status', () => {
      setStatus(
        tr('已连接实时自动播报信道（亮屏/支架自动出声）', 'Connected to live auto-speak stream (speaks while awake/docked)'),
        true,
        'sse_live'
      );
    });
    es.addEventListener('broadcast', (ev) => {
      try {
        const b = JSON.parse(ev.data);
        loadHistory();
        if (state.autoEnabled) {
          enqueueBroadcast(b, { autoplay: true });
        }
      } catch (_) {}
    });
    es.onerror = () => {
      setStatus(tr('实时信道波动，正在自动重连...', 'Live stream interrupted; reconnecting...'), false, 'reconnecting');
    };
  }

  async function apiJson(url, opts) {
    const resp = await fetch(url, opts);
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const d = await resp.json();
        if (d && d.detail) detail = d.detail;
      } catch (_) {}
      const err = new Error(detail);
      err.status = resp.status;
      throw err;
    }
    return resp.json();
  }

  function renderLenses() {
    const wrap = $('mobLensChips');
    clearEl(wrap);
    for (const ln of (state.lenses || []).slice(0, 8)) {
      const displayName = I18N.lensLabel(ln);
      const countText = tr(
        `${ln.match_count ?? 0} 条${ln.voice_auto_broadcast ? ' · 自动播报' : ''}`,
        `${ln.match_count ?? 0} items${ln.voice_auto_broadcast ? ' · Auto-Speak' : ''}`
      );
      wrap.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: `mob-lens-btn ${ln.voice_auto_broadcast ? 'is-auto' : ''}`.trim(),
            onClick: async () => {
              setStatus(
                tr(`正在合成「${displayName}」语音播报...`, `Synthesizing voice for "${displayName}"...`),
                true,
                'custom'
              );
              try {
                const rec = await apiJson('/api/voice/speak', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json', 'X-ARGUS-CSRF': '1' },
                  body: JSON.stringify({ lens_id: ln.lens_id, max_items: 5, lang: I18N.getLang() }),
                });
                playBroadcast(rec);
                loadHistory();
              } catch (err) {
                setStatus(tr(`播报失败：${err.message}`, `Broadcast failed: ${err.message}`), false, 'custom');
              }
            },
          },
          [
            el('strong', { text: displayName }),
            el('span', { className: 'mob-meta-mono', text: countText }),
          ]
        )
      );
    }
  }

  async function loadLenses() {
    try {
      const lenses = await apiJson('/api/lenses');
      state.lenses = lenses;
      renderLenses();
    } catch (_) {}
  }

  function renderHistory() {
    const wrap = $('mobHistoryList');
    clearEl(wrap);
    const rows = state.historyRows || [];
    if (!rows.length) {
      wrap.appendChild(
        el('div', {
          className: 'mob-muted',
          text: tr(
            '暂无历史播报，点击“立即播报最新”即可生成首条语音。',
            'No broadcasts yet. Tap "Speak Latest Now" to synthesize your first voice briefing.'
          ),
        })
      );
      return;
    }
    for (const b of rows) {
      state.playedIds.add(b.broadcast_id);
      const durText = tr(`约 ${b.duration_est_sec}s`, `~${b.duration_est_sec}s`);
      wrap.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: 'mob-hist-btn',
            onClick: () => playBroadcast(b),
          },
          [
            el('strong', { text: b.title }),
            el('span', {
              className: 'mob-meta-mono',
              text: `${b.priority_tier} · ${(b.created_at || '').slice(5, 16).replace('T', ' ')} · ${durText}`,
            }),
          ]
        )
      );
    }
  }

  async function loadHistory() {
    try {
      const rows = await apiJson('/api/voice/broadcasts?limit=10');
      state.historyRows = rows;
      renderHistory();
    } catch (_) {}
  }

  async function checkOrExchangePairing() {
    // 1. Read one-time #pair=<code> from fragment and scrub immediately from URL/history
    const hash = window.location.hash || '';
    const match = hash.match(/pair=([A-Za-z0-9_-]{16,128})/);
    if (match) {
      const code = match[1];
      const keepSearch = window.location.search || '';
      window.history.replaceState(null, '', `/mobile${keepSearch}`);
      setStatus(tr('正在完成一次性安全配对...', 'Completing one-time secure pairing...'), false, 'custom');
      try {
        await apiJson('/api/mobile/session', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-ARGUS-CSRF': '1' },
          body: JSON.stringify({ pair_code: code }),
        });
      } catch (err) {
        $('mobUnpairedCard').classList.remove('is-hidden');
        $('mobPairMsg').textContent = tr(`配对失败：${err.message}`, `Pairing failed: ${err.message}`);
        setStatus(tr('配对未完成', 'Pairing incomplete'), false, 'unpaired');
        return;
      }
    }

    // 2. Verify active HttpOnly mobile session cookie (or local loopback preview)
    try {
      const vs = await apiJson(`/api/voice/settings?lang=${encodeURIComponent(I18N.getLang())}`);
      if (vs && vs.language) {
        let hasUserPref = false;
        try {
          const sp = new URLSearchParams(window.location.search || '');
          hasUserPref = Boolean(sp.get('lang') || window.localStorage.getItem('argus_lang'));
        } catch (_) {}
        if (!hasUserPref && vs.language !== I18N.getLang()) {
          I18N.setLang(vs.language, { persist: false });
        }
      }
      state.paired = true;
      $('mobUnpairedCard').classList.add('is-hidden');
      $('mobPairedView').classList.remove('is-hidden');
      $('mobLogoutBtn').classList.remove('is-hidden');
      setStatus(
        tr('已安全配对 · 点击“开启实时自动播报”激活音频', 'Paired · Tap "Enable Live Auto-Speak" to activate audio'),
        true,
        'paired_idle'
      );
      await Promise.all([loadLenses(), loadHistory()]);
    } catch (err) {
      $('mobUnpairedCard').classList.remove('is-hidden');
      $('mobPairedView').classList.add('is-hidden');
      setStatus(tr('等待扫码配对', 'Waiting for QR pairing'), false, 'unpaired');
    }
  }

  function wireEvents() {
    const audio = $('mobAudioPlayer');
    if (audio) {
      audio.addEventListener('ended', () => {
        state.playing = false;
        setSpeakingVisual(false);
        drainQueue();
      });
      audio.addEventListener('pause', () => {
        if (!audio.ended) setSpeakingVisual(false);
      });
      audio.addEventListener('play', () => setSpeakingVisual(true));
    }

    const langBtn = $('mobLangToggleBtn');
    if (langBtn) {
      langBtn.addEventListener('click', () => {
        I18N.toggleLang();
      });
    }

    I18N.onChange(() => {
      const autoBtn = $('mobAutoToggleBtn');
      if (autoBtn) {
        autoBtn.textContent = I18N.t(state.autoEnabled ? 'mob.autoRunning' : 'mob.autoStart');
      }
      refreshStaticStatus();
      if (state.currentBroadcast) {
        renderCurrentBroadcastMeta(state.currentBroadcast);
      }
      if (state.paired) {
        renderLenses();
        renderHistory();
      }
    });

    $('mobAutoToggleBtn').addEventListener('click', async () => {
      state.autoEnabled = !state.autoEnabled;
      const btn = $('mobAutoToggleBtn');
      btn.classList.toggle('is-active', state.autoEnabled);
      btn.textContent = I18N.t(state.autoEnabled ? 'mob.autoRunning' : 'mob.autoStart');
      if (state.autoEnabled) {
        await requestWakeLock();
        connectSse();
        // Unlock mobile audio pipeline inside direct user gesture and play latest
        try {
          const latest = await apiJson(`/api/voice/latest.json?lang=${encodeURIComponent(I18N.getLang())}`);
          playBroadcast(latest);
        } catch (err) {
          setStatus(
            tr(`自动播报已就绪，等待新情报：${err.message}`, `Auto-speak armed; waiting for signals: ${err.message}`),
            true,
            'custom'
          );
        }
      } else {
        if (state.es) {
          state.es.close();
          state.es = null;
        }
        releaseWakeLock();
        stopPlayback();
        setStatus(tr('实时自动播报已暂停', 'Live auto-speak paused'), false, 'paused');
      }
    });

    $('mobReplayBtn').addEventListener('click', async () => {
      setStatus(tr('正在合成最新情报语音...', 'Synthesizing latest intelligence voice...'), true, 'custom');
      try {
        const rec = await apiJson('/api/voice/speak', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-ARGUS-CSRF': '1' },
          body: JSON.stringify({ max_items: 5, lang: I18N.getLang() }),
        });
        playBroadcast(rec);
        loadHistory();
      } catch (err) {
        setStatus(tr(`播报失败：${err.message}`, `Broadcast failed: ${err.message}`), false, 'custom');
      }
    });

    $('mobStopBtn').addEventListener('click', stopPlayback);
    $('mobRefreshBtn').addEventListener('click', () => {
      loadLenses();
      loadHistory();
    });

    async function sendMobileFeedback(label) {
      const cur = state.currentBroadcast;
      const itemId = cur && Array.isArray(cur.item_ids) && cur.item_ids.length ? String(cur.item_ids[0]) : '';
      const broadcastId = cur && cur.broadcast_id ? String(cur.broadcast_id) : '';
      const fbStatus = $('mobFeedbackStatus');
      if (!itemId && !broadcastId) {
        if (fbStatus) fbStatus.textContent = tr('当前播报未绑定具体情报条目', 'Current broadcast has no bound intelligence item');
        return;
      }
      if (fbStatus) fbStatus.textContent = tr('正在记录反馈并校准画像权重...', 'Recording feedback and calibrating profile weights...');
      try {
        const res = await apiJson('/api/mobile/feedback', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-ARGUS-CSRF': '1' },
          body: JSON.stringify({ item_id: itemId, broadcast_id: broadcastId, label }),
        });
        const adapted = Array.isArray(res.adapted_topics) && res.adapted_topics.length
          ? res.adapted_topics.map((t) => `${I18N.topicLabel(t.id, t.name)} ${t.old_weight}→${t.new_weight}`).join(tr('、', ', '))
          : tr('已记录历史偏好', 'Preference logged');
        if (fbStatus) {
          const actionTxt = label === 'saved'
            ? tr('已标记有用', 'Marked useful')
            : tr('已降噪不感兴趣', 'Muted as not interested');
          fbStatus.textContent = `${actionTxt} · ${adapted}`;
        }
      } catch (err) {
        if (fbStatus) fbStatus.textContent = tr(`反馈失败：${err.message}`, `Feedback failed: ${err.message}`);
      }
    }

    const usefulBtn = $('mobUsefulBtn');
    const muteBtn = $('mobMuteBtn');
    if (usefulBtn) usefulBtn.addEventListener('click', () => sendMobileFeedback('saved'));
    if (muteBtn) muteBtn.addEventListener('click', () => sendMobileFeedback('not_interested'));

    $('mobLogoutBtn').addEventListener('click', async () => {
      stopPlayback();
      if (state.es) state.es.close();
      releaseWakeLock();
      await fetch('/api/mobile/session/logout', { method: 'POST', headers: { 'X-ARGUS-CSRF': '1' } }).catch(() => {});
      window.location.reload();
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    wireEvents();
    checkOrExchangePairing();
  });
})();
