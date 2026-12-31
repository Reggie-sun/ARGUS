/* ARGUS Public Showcase SEO Client Bridge
 * Handles deep-link URL parameters (?lang=, ?tab=, ?topic=, ?item=, ?q=) from SSR pages,
 * Google SearchAction, and shared links, and keeps document.title synchronized across workspaces.
 * Strictly zero innerHTML, zero external dependencies, CSP script-src 'self' compliant.
 */
'use strict';

(function () {
  let deepLinksApplied = false;

  function safeUrlParams() {
    try {
      return new URL(window.location.href).searchParams;
    } catch (_) {
      return new URLSearchParams();
    }
  }

  function applyQueryLang() {
    const params = safeUrlParams();
    const rawLang = (params.get('lang') || '').trim().toLowerCase();
    if (!rawLang || !window.ArgusI18n || typeof window.ArgusI18n.setLang !== 'function') return;
    if (rawLang === 'en' || rawLang === 'en-us' || rawLang === 'en-gb') {
      window.ArgusI18n.setLang('en');
    } else if (rawLang === 'zh' || rawLang === 'zh-cn') {
      window.ArgusI18n.setLang('zh-CN');
    }
  }

  function syncWorkspaceDocumentTitle(workspace) {
    const isEn = window.ArgusI18n && typeof window.ArgusI18n.isEn === 'function' && window.ArgusI18n.isEn();
    const brand = isEn ? 'ARGUS Global AI Intelligence Observatory' : 'ARGUS 全球 AI 情报态势台';
    const labels = isEn
      ? {
          overview: 'Situation Overview',
          holo: '4D Global Astrolabe',
          briefing: 'Daily Intelligence Briefings',
          stream: 'Intelligence Stream',
        }
      : {
          overview: '全球情报态势总览',
          holo: '4D 全局时空星盘',
          briefing: '每日简报与实体演化',
          stream: '多维情报流',
        };
    const label = labels[workspace];
    document.title = label && workspace !== 'overview' ? `${label} — ${brand}` : brand;
  }

  function applyDeepLinks() {
    if (deepLinksApplied) return;
    const bridge = window.__argusDeepLink;
    if (!bridge) return;
    deepLinksApplied = true;

    const params = safeUrlParams();
    const tab = (params.get('tab') || '').trim().toLowerCase();
    const q = (params.get('q') || '').trim();
    const topic = (params.get('topic') || '').trim();
    const item = (params.get('item') || '').trim();

    if (tab && ['overview', 'holo', 'briefing', 'stream'].includes(tab)) {
      bridge.switchTab(tab);
      syncWorkspaceDocumentTitle(tab);
    }
    if (q) {
      bridge.search(q);
      syncWorkspaceDocumentTitle('stream');
    } else if (topic) {
      bridge.applyTopic(topic);
    }
    if (item) {
      bridge.openItem(item);
    }
  }

  window.addEventListener('argus:ready', applyDeepLinks);

  document.addEventListener('DOMContentLoaded', () => {
    applyQueryLang();
    document.querySelectorAll('.nav-btn[data-workspace]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const ws = btn.getAttribute('data-workspace') || 'overview';
        window.setTimeout(() => syncWorkspaceDocumentTitle(ws), 0);
      });
    });
    if (window.__argusDeepLink) {
      applyDeepLinks();
    }
  });
})();
