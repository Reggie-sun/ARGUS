/* ARGUS Bilingual (zh-CN / en) Frontend Internationalization Engine
 * Shared by Desktop Command Center (/), 4D Hologram Cockpit, and Mobile Voice Companion (/mobile).
 * Strictly zero innerHTML (uses textContent & setAttribute only), zero external dependencies.
 */
'use strict';

(function () {
  const STORAGE_KEY = 'argus_lang';
  const BILINGUAL_STORAGE_KEY = 'argus_bilingual_show';
  const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;

  const TOPIC_LABELS = {
    'ai-industry': {
      'zh-CN': { full: 'AI 行业', short: 'AI 行业' },
      en: { full: 'AI Industry', short: 'AI Industry' },
    },
    'frontier-labs': {
      'zh-CN': { full: 'OpenAI / Anthropic / Google / DeepSeek', short: '前沿模型厂商' },
      en: { full: 'Frontier Labs (OpenAI / Anthropic / Google / DeepSeek)', short: 'Frontier Labs' },
    },
    'ai-agent-harness': {
      'zh-CN': { full: 'AI Agent / Coding Agent / Harness', short: 'Agent / Harness' },
      en: { full: 'AI Agents / Coding Agents / Harness', short: 'Agents & Harness' },
    },
    'github-oss': {
      'zh-CN': { full: 'GitHub 开源项目', short: 'GitHub 开源' },
      en: { full: 'GitHub Open Source', short: 'GitHub OSS' },
    },
    'ai-video-image': {
      'zh-CN': { full: 'AI 视频和图像生成', short: '视频与图像' },
      en: { full: 'AI Video & Image Generation', short: 'Video & Image' },
    },
    'ai-products-startups': {
      'zh-CN': { full: 'AI 产品和创业机会', short: '产品与创业' },
      en: { full: 'AI Products & Startups', short: 'Products & Startups' },
    },
    'business-models': {
      'zh-CN': { full: '商业模式', short: '商业模式' },
      en: { full: 'Business Models', short: 'Business Models' },
    },
    competitors: {
      'zh-CN': { full: '竞争对手', short: '竞争对手' },
      en: { full: 'Competitors', short: 'Competitors' },
    },
    'policy-compliance': {
      'zh-CN': { full: '政策和合规', short: '政策合规' },
      en: { full: 'Policy & Compliance', short: 'Policy & Compliance' },
    },
    'pricing-service-changes': {
      'zh-CN': { full: '产品价格与服务变化', short: '价格与服务' },
      en: { full: 'Pricing & Service Changes', short: 'Pricing & Service' },
    },
  };

  const TOPIC_NAME_TO_ID = {
    'AI 行业': 'ai-industry',
    'OpenAI / Anthropic / Google / DeepSeek': 'frontier-labs',
    'AI Agent / Coding Agent / Harness': 'ai-agent-harness',
    'GitHub 开源项目': 'github-oss',
    'AI 视频和图像生成': 'ai-video-image',
    'AI 产品和创业机会': 'ai-products-startups',
    '商业模式': 'business-models',
    '竞争对手': 'competitors',
    '政策和合规': 'policy-compliance',
    '产品价格与服务变化': 'pricing-service-changes',
  };

  const LENS_LABELS = {
    'lens-priority-today': {
      'zh-CN': { name: '今日必看 P0/P1', desc: '最近 24 小时高价值 P0/P1 常规情报（排除 B站噪声）' },
      en: { name: "Today's P0/P1 Must-Read", desc: 'High-value P0/P1 regular signals in the last 24h (excluding Bilibili noise)' },
    },
    'lens-frontier-labs': {
      'zh-CN': { name: '前沿大模型实验室', desc: 'OpenAI / Anthropic / Google / DeepSeek / Qwen 核心发布与动向' },
      en: { name: 'Frontier AI Labs', desc: 'Core launches and moves from OpenAI, Anthropic, Google, DeepSeek, and Qwen' },
    },
    'lens-coding-agents': {
      'zh-CN': { name: 'Coding Agent & Harness', desc: 'Claude Code / Codex / OpenHands / Cline / MCP / Harness 生态进展' },
      en: { name: 'Coding Agents & Harness', desc: 'Claude Code, Codex, OpenHands, Cline, MCP, and agent harness updates' },
    },
    'lens-video-image': {
      'zh-CN': { name: 'AI 视频与图像生成', desc: 'ComfyUI / LTX-Video / Runway / Sora / Veo / Diffusion 视觉生成突破' },
      en: { name: 'AI Video & Image Gen', desc: 'ComfyUI, LTX-Video, Runway, Sora, Veo, and diffusion visual breakthroughs' },
    },
    'lens-inference-oss': {
      'zh-CN': { name: '推理引擎与开源大版本', desc: 'vLLM / SGLang / Ollama / GitHub Release 与算力优化' },
      en: { name: 'Inference & OSS Releases', desc: 'vLLM, SGLang, Ollama, GitHub releases, and inference performance optimizations' },
    },
    'lens-pricing-policy': {
      'zh-CN': { name: '定价、政策与竞品异动', desc: 'API 价格调整、服务条款、合规监管与网页哨兵变更' },
      en: { name: 'Pricing, Policy & Competitors', desc: 'API pricing shifts, terms changes, regulation, and webpage sentinel diffs' },
    },
  };

  const VOICE_LABELS = {
    'zh-CN-YunxiNeural': {
      'zh-CN': '云希 · 沉稳贾维斯男声（中文推荐）',
      en: 'Yunxi · J.A.R.V.I.S. Male (ZH · Rec.)',
    },
    'zh-CN-YunjianNeural': {
      'zh-CN': '云健 · 新闻播音男声（中文）',
      en: 'Yunjian · News Anchor (ZH)',
    },
    'zh-CN-XiaoxiaoNeural': {
      'zh-CN': '晓晓 · 清晰知性女主播（中文）',
      en: 'Xiaoxiao · Analyst Female (ZH)',
    },
    'zh-CN-XiaoyiNeural': {
      'zh-CN': '晓伊 · 轻快播报女声（中文）',
      en: 'Xiaoyi · Reporter Female (ZH)',
    },
    'en-US-AndrewNeural': {
      'zh-CN': 'Andrew · 沉稳贾维斯男声（英文推荐）',
      en: 'Andrew · J.A.R.V.I.S. Male (EN-US · Rec.)',
    },
    'en-GB-RyanNeural': {
      'zh-CN': 'Ryan · 英式管家男声（英文）',
      en: 'Ryan · British J.A.R.V.I.S. (EN-GB)',
    },
    'en-US-GuyNeural': {
      'zh-CN': 'Guy · 新闻主播男声（英文）',
      en: 'Guy · News Anchor Male (EN-US)',
    },
    'en-US-AriaNeural': {
      'zh-CN': 'Aria · 清晰知性女主播（英文）',
      en: 'Aria · Analyst Female (EN-US)',
    },
  };

  const DICT = {
    'zh-CN': {
      // Document meta
      'doc.title': 'ARGUS 全球情报态势指挥台',
      'doc.description': 'ARGUS 个人全球情报态势指挥台：可追溯分析、价值可信度矩阵、画像盲区诊断与闭环雷达管理',
      'doc.mobileTitle': 'ARGUS 贾维斯手机语音伴侣',
      'a11y.skipMain': '跳到主内容',
      'a11y.brandHome': 'ARGUS 回到态势总览',
      'a11y.mainNav': '主工作区',

      // Topbar & Navigation
      'nav.overview': '态势总览',
      'nav.holo': '4D 全息',
      'nav.briefing': '每日简报',
      'nav.stream': '情报流',
      'nav.hunter': 'Hunter 与信源',
      'nav.memory': '记忆与运维',

      'topbar.searchLabel': '搜索情报',
      'topbar.searchPlaceholder': '搜索情报或信源',
      'topbar.scopeLabel': '样本口径',
      'topbar.scopeSignal': '常规情报',
      'topbar.scopeSignalDiscovery': '含 Hunter 发现',
      'topbar.scopeActive': '全部结构化',
      'topbar.scopeAll': '全库（含历史未分析）',
      'topbar.mobileQr': '手机扫码',
      'topbar.mobileQrTitle': '弹出手机扫码配对二维码',
      'topbar.mobileToolsTitle': '搜索、口径与工具',
      'topbar.mobileToolsOpenAria': '展开搜索与工具栏',
      'topbar.mobileToolsCloseAria': '收起搜索与工具栏',
      'topbar.themeTitle': '切换明暗主题',
      'topbar.langToggle': 'EN',
      'topbar.langToggleTitle': 'Switch to English (切换英文界面与双语输出)',
      'topbar.langToggleAria': '切换界面语言为英文',
      'topbar.collect': '立即采集',
      'topbar.collecting': '采集中...',

      // Banners & Global Bars
      'banner.offlineDefault': '本地 ARGUS 服务连接中断，正在等待重连。',
      'banner.retryConnect': '重新连接',
      'ws.loadingMeta': '正在读取本地 SQLite 情报库统计...',
      'ws.activeFiltersAria': '已生效筛选条件',

      // Workspace Titles
      'ws.title.overview': '全球情报态势总览',
      'ws.title.holo': '4D 全局情报空间指挥舱',
      'ws.title.briefing': '每日 5 分钟核心简报与实体演化',
      'ws.title.stream': '五维交叉筛选情报流',
      'ws.title.hunter': 'Hunter 主动发现与雷达信源',
      'ws.title.memory': '历史记忆、语音互联与运维账本',

      // Semantic Maps
      'kind.signal': '常规情报',
      'kind.discovery': 'Hunter 发现',
      'kind.baseline': '网页基线',
      'kind.diff': '网页变更',
      'kind.legacy': '历史未分析',

      'mode.llm': 'LLM 精析',
      'mode.fallback': '规则初筛',
      'mode.legacy': '历史未分析',

      'evidence.complete': '完整证据映射',
      'evidence.primary_only': '原文主证',
      'evidence.partial': '部分证据缺失',
      'evidence.source_only': '原链接摘要',

      'delivery.sent': '已推送',
      'delivery.archived': '已归档',
      'delivery.suppressed_rate_limit': '频控延迟',
      'delivery.suppressed_dnd': '免打扰延迟',
      'delivery.retry_wait': '重试等待',
      'delivery.pending': '待发送',
      'delivery.leased': '发送中',
      'delivery.dead_letter': '投递失败',
      'delivery.none': '未触发推送',

      'feedback.saved': '收藏',
      'feedback.ignored': '忽略',
      'feedback.not_interested': '不感兴趣',
      'feedback.deep_research': '深度研究',

      // Smart Intent Bar
      'smart.aria': '智能按需筛选与自定义镜头',
      'smart.inputLabel': '用自然语言描述想看的情报',
      'smart.inputPlaceholder': '输入想看的情报条件，例如：近24小时 OpenAI 和 DeepSeek 的 P0/P1 发布，7分以上，排除 B站',
      'smart.run': '智能筛选',
      'smart.saveLens': '存为镜头',
      'smart.speakCurrent': '播报当前筛选',
      'smart.lensesAria': '预设与自定义情报镜头',

      // Desktop Voice Bar
      'voiceBar.speaking': '语音播报中',
      'voiceBar.defaultTitle': 'ARGUS 实时语音',
      'voiceBar.stop': '停止播报',

      // Overview Workspace
      'overview.kpiAria': '核心态势指标',
      'overview.queueHeading': '优先决策与待核验事件',
      'overview.synthesisHeading': '总体判断与核心趋势',
      'overview.editWorkCtx': '填写 / 上传个人关注',
      'overview.refreshSynthesis': 'AI 深度重算',
      'overview.tierAria': '优先级快捷筛选',
      'overview.all': '全部',
      'overview.triageAria': '增量与已读筛选',
      'overview.unreadOnly': '仅未读',
      'overview.last6h': '近 6h',
      'overview.today24h': '今日 (24h)',
      'overview.foldClusters': '按事件折叠',
      'overview.markVisibleRead': '本页标已读',
      'overview.queueAria': '决策情报队列',

      'overview.quadrantHeading': '情报价值 × 模型可信度矩阵',
      'overview.quadrantCaption': '默认仅显示 LLM 精析信号',
      'overview.overlayFallback': '叠加规则初筛',
      'overview.dataTable': '数据表',
      'overview.quadrantAria': '情报价值与模型可信度四象限散点图',

      'overview.sentinelHeading': '网页定价与政策哨兵',

      'overview.coverageHeading': '10 维画像覆盖与监控盲区',
      'overview.coverageLegendAria': '覆盖条图例',
      'overview.legendHit': '常规命中',
      'overview.legendLlm': 'LLM 精析（共享同一比例尺）',
      'overview.modeMatrix': '覆盖矩阵',
      'overview.modeRadar': '十维雷达',
      'overview.coverageRadarAria': '十维画像权重与信号覆盖雷达图',

      'overview.timelineHeading': '信号脉冲时间轴',
      'overview.timelineCaption': '拖动下方时间滑块可联动筛选仪表盘',
      'overview.axisCollected': '采集时间',
      'overview.axisPublished': '发布时间',
      'overview.timelineAria': '按小时统计的情报信号时间轴',

      'overview.exploreHeading': '深度态势探索',
      'overview.exploreCaption': '按需切换关联网络、守恒漏斗与信源贡献',
      'overview.exploreTabsAria': '深度分析视图',
      'overview.tabGraph': '信源与主题网络',
      'overview.tabSankey': '处理守恒漏斗',
      'overview.tabSources': '信源贡献矩阵',
      'overview.resetGraph': '返回全局网络',
      'overview.graphAria': '信源、情报与画像方向关联网络图',
      'overview.sankeyCaption': '按条目严格守恒：入库总计 → 分析方式 → 业务分类 → 优先级',
      'overview.sankeyAria': '情报处理守恒桑基图',

      // 4D Hologram Cockpit
      'holo.aria': '4D 全局空间时空情报指挥舱',
      'holo.heading': '4D 全局态势沙盘',
      'holo.tabsAria': '空间指挥舱工作模式',
      'holo.tabPanorama': '4D 全局全景',
      'holo.tabHall': '焦点剧场',
      'holo.tabCompare': '双实体对照',
      'holo.intentLabel': '输入想看的情报条件或双实体对比指令',
      'holo.intentPlaceholder': '筛选情报，如：OpenAI / 只看 P0 / 对比 Claude 和 Codex',
      'holo.intentAria': '输入空间情报意图指令',
      'holo.intentSubmit': '空间直达',
      'holo.intentClear': '清除聚焦',
      'holo.speak': '语音播报',
      'holo.railToggleTitle': '收起或展开右侧实时态势侧栏',
      'holo.railCollapse': '收起侧栏',
      'holo.railExpand': '情报侧栏',
      'holo.quickChipsAria': '高频实体与主题直达',
      'holo.timeWindowAria': '时间窗口筛选',
      'holo.timeAll': '全部',
      'holo.timeToday': '今天',
      'holo.time3d': '3天',
      'holo.time7d': '7天',
      'holo.time30d': '30天',
      'holo.loadingSummary': '正在装载实时 4D 时空情报...',
      'holo.gimbalAria': '三维与四维空间镜头控制',
      'holo.toPrism': '切到 4D 时空棱镜',
      'holo.toAstrolabe': '切回 4D 全局星盘',
      'holo.orbitLeft': '左转 25°',
      'holo.orbitLeftAria': '向左旋转视角',
      'holo.orbitRight': '右转 25°',
      'holo.orbitRightAria': '向右旋转视角',
      'holo.topDown': '垂直俯视',
      'holo.topDownAria': '切换垂直俯视沙盘视角',
      'holo.toCorridor': '切换纵深走廊',
      'holo.toArc': '切换环形剧场',
      'holo.zoomIn': '拉近',
      'holo.zoomInAria': '拉近镜头',
      'holo.zoomOut': '拉远',
      'holo.zoomOutAria': '拉远镜头',
      'holo.resetCam': '复位视角',
      'holo.resetCamAria': '正视复位镜头',
      'holo.hudHintDefault': '拖动 360° 环视全局 · 悬停任意光柱检视 · 点击光柱飞镜解剖',
      'holo.railAria': '4D 实时态势与聚焦侧栏',
      'holo.railHeading': '当前视野高价值信号',
      'holo.railPriorityOnly': '仅看 P0/P1',
      'holo.railShowAll': '显示全部',
      'holo.railListAria': '4D 可见情报列表',
      'holo.tlConsoleAria': '4D 时空演化控制台',
      'holo.tlPlay': '▶ 4D 回放',
      'holo.tlPause': '⏸ 暂停回放',
      'holo.tlSpeedTitle': '切换 4D 播放倍速',
      'holo.tlBasisAria': '4D 时间基准',
      'holo.tlBasisPublished': '发布演化',
      'holo.tlBasisCollected': '采集波次',
      'holo.tlModeAria': '4D 时空切片模式',
      'holo.tlModeCumulative': '累计 ≤T',
      'holo.tlModeSlice': '时空切片',
      'holo.tlScrubberLabel': '拖动 4D 时间轴游标',
      'holo.tlLatestReadout': '最新全量',
      'holo.tlLatestBtn': '回到最新',
      'holo.telemetryLoading': '正在同步实时空间情报...',
      'holo.prevGroup': '上一组',
      'holo.nextGroup': '下一组',

      // Jarvis 3D WebGL fallback notices
      'jarvis3d.notReady': 'Three.js 或三维舞台容器未就绪',
      'jarvis3d.initFailed': 'WebGL 初始化失败：{msg}',
      'jarvis3d.contextLost': 'WebGL 上下文暂时中断，4D 时间轴与平面情报仍保持可用',

      // Briefing Workspace
      'briefing.aria': '每日简报与实体演化',
      'briefing.heading': '今日 5 分钟核心简报',
      'briefing.metaDefault': '自动按 P0 突发、竞品、Agent/开源与价格变动编排',
      'briefing.selectLabel': '切换历史简报',
      'briefing.loading': '加载中...',
      'briefing.genDaily': '生成今日简报',
      'briefing.genWeekly': '生成周报',
      'briefing.genMonthly': '生成月报',
      'briefing.entityHeading': '实体与竞品演化时间线',
      'briefing.entityMetaDefault': '按天纵向追踪版本发布、调价与社区争议',
      'briefing.entityDaysAria': '实体追踪周期',
      'briefing.days7': '近 7 天',
      'briefing.days30': '近 30 天',
      'briefing.days90': '近 90 天',
      'briefing.presetsAria': '预设追踪实体',
      'briefing.entitySearchLabel': '自定义追踪实体',
      'briefing.entitySearchPlaceholder': '输入任意实体或产品名（如 DeepSeek、Claude Code、ComfyUI、vLLM）',
      'briefing.trackEntity': '追踪演化',

      // Stream Workspace
      'stream.aria': '情报流',
      'stream.heading': '多维筛选与情报列表',
      'stream.facetScope': '业务类型',
      'stream.scopeSignalOnly': '常规情报',
      'stream.scopeSignalDiscovery': '常规 + Hunter 发现',
      'stream.scopeDiscoveryOnly': '仅 Hunter 发现',
      'stream.scopeBaselineOnly': '仅网页基线',
      'stream.scopeDiffOnly': '仅网页变更',
      'stream.scopeActive': '全部结构化',
      'stream.scopeAll': '全部（含历史未分析）',
      'stream.facetMode': '分析方式',
      'stream.facetTier': '优先级',
      'stream.tierP0': 'P0 紧急',
      'stream.tierP1': 'P1 重要',
      'stream.tierP2': 'P2 常规',
      'stream.facetEvidence': '证据状态',
      'stream.evComplete': '完整映射',
      'stream.evPrimary': '仅原文主证',
      'stream.evPartial': '历史映射缺失',
      'stream.evSourceOnly': '规则原链接',
      'stream.facetDelivery': '投递状态',
      'stream.delivSent': '已推送（外部通知）',
      'stream.delivArchived': '仅本地归档',
      'stream.delivRateLimit': '频控延迟',
      'stream.delivDnd': '免打扰延迟',
      'stream.delivPending': '排队待发',
      'stream.delivNone': '未触发推送',
      'stream.facetQuery': '全文检索 (FTS5)',
      'stream.queryPlaceholder': '输入模型、公司、技术关键词...',
      'stream.apply': '筛选',
      'stream.reset': '重置',

      // Hunter Workspace
      'hunter.aria': 'Hunter 与信源',
      'hunter.poolHeading': 'Hunter 候选源池与一键晋升',
      'hunter.poolMeta': '晋升前自动执行 OWASP SSRF 公网校验与源格式核验',
      'hunter.queryLabel': '主动探索主题',
      'hunter.queryPlaceholder': '输入自定义发现方向（留空按 10 维画像自动预算搜索）',
      'hunter.runBtn': '运行受控 Hunter',
      'hunter.activeSourcesHeading': '已激活雷达、网页哨兵与健康状态',
      'hunter.manualKindLabel': '监控源类型',
      'hunter.kindRss': 'RSS / Atom',
      'hunter.kindX': 'X / Twitter (RSSHub / RSS 桥接)',
      'hunter.kindGh': 'GitHub Releases（发版可升级提醒）',
      'hunter.kindGhCommit': 'GitHub Commits（提交进展 · 修没修）',
      'hunter.kindTg': 'Telegram 公开频道',
      'hunter.kindWatch': '网页定价/政策哨兵',
      'hunter.manualNameLabel': '名称',
      'hunter.manualNamePlaceholder': '名称（选填）',
      'hunter.manualTargetLabel': '链接或仓库/频道',
      'hunter.manualTargetPlaceholder': 'URL、owner/repo、owner/repo@branch 或 @channel',
      'hunter.manualSubmit': '校验并添加',
      'hunter.profileHeading': '用户关注方向配置',
      'hunter.profileCaption': '调整权重与关键词直接影响预评分与盲区评估',
      'hunter.topicIdPlaceholder': '方向 ID',
      'hunter.topicNamePlaceholder': '方向名称',
      'hunter.topicKwPlaceholder': '关键词（逗号分隔）',
      'hunter.topicSave': '保存方向',

      // Memory & Ops Workspace
      'memory.aria': '记忆与运维',
      'memory.qaHeading': '历史情报多轮可追溯问答',
      'memory.qaCaption': '严格基于本地 SQLite 记忆库，支持上下文追问，点击 [M#] 直接打开对应证据抽屉',
      'memory.qaClear': '清空对话',
      'memory.weeklyReport': '生成 7 天周报',
      'memory.qaEmptyHint': '输入问题开始多轮检索历史记忆，例如先问「最近 Coding Agent 有什么动态」，再追问「对比 Claude Code、Codex 和 Cline 的改动」。',
      'memory.qaInputLabel': '历史情报提问',
      'memory.qaInputPlaceholder': '输入问题或继续追问...',
      'memory.qaSubmit': '检索并回答',
      'memory.researchHeading': '深度研究与事件聚类',

      'memory.deliveryHeading': '推送通道、阈值与静默设置',
      'memory.deliveryCaption': '配置手机通知、静默时段与告警阈值，敏感凭据仅以 0600 落盘',
      'memory.testDelivery': '一键发送测试通知',
      'memory.setP0': 'P0 紧急阈值',
      'memory.setP1': 'P1 重要阈值',
      'memory.setP2': 'P2 归档阈值',
      'memory.setDndStart': '免打扰开始',
      'memory.setDndEnd': '免打扰结束',
      'memory.setMaxHour': '每小时推送上限',
      'memory.setMaxDay': '每日推送上限',
      'memory.setNtfyUrl': 'ntfy 服务地址',
      'memory.setNtfyTopic': 'ntfy Topic',
      'memory.setNtfyAuth': 'ntfy 令牌（选填）',
      'memory.setWebhook': 'Webhook 地址（飞书 / 企微 / 自定义 HTTPS）',
      'memory.setApprise': 'Apprise 手机通道（每行一条，如 tgram://bot/chat 或 mailto://...；留空不改动现有 0600 密钥）',
      'memory.setRedditId': 'Reddit Client ID（选填）',
      'memory.setRedditSecret': 'Reddit Secret（选填）',
      'memory.keepEmptyPlaceholder': '留空不改动',
      'memory.saveDelivery': '保存推送与阈值设置',

      'memory.opsHeading': '全自动调度与备份恢复演练',
      'memory.runBackup': '立即备份并校验恢复',
      'memory.archiveLegacy': '归档历史空壳',
      'memory.backupAuditHeading': 'SQLite 备份完整性校验记录',

      'memory.voiceHeading': 'J.A.R.V.I.S. 语音播报、多语言与隐私引擎',
      'memory.voiceCaption': '支持中英神经语音、全局输出语言切换或零云端纯本地浏览器朗读',
      'memory.testVoice': '本机试听播报',
      'memory.setLang': '系统默认语言（分析/简报/语音）',
      'memory.langZh': '简体中文 (zh-CN)',
      'memory.langEn': 'English (en)',
      'memory.setVoiceEngine': '语音引擎（隐私选项）',
      'memory.engineEdge': 'Edge 神经语音（高清 MP3，仅发摘要文本）',
      'memory.engineBrowser': '仅本地浏览器语音（零云端发送）',
      'memory.setVoiceName': '播报音色',
      'memory.setVoiceRate': '播报语速',
      'memory.rateSlow': '稍慢 (-10%)',
      'memory.rateNormal': '标准 (0%)',
      'memory.rateFastRec': '干练 (+6% 推荐)',
      'memory.rateFast': '快速 (+15%)',
      'memory.setVoiceTitle': '播报称呼',
      'memory.voiceTitlePlaceholder': '指挥官',
      'memory.setVoiceAuto': '采集后自动触发播报',
      'memory.voiceAutoOn': '开启（按自动播报镜头过滤）',
      'memory.voiceAutoOff': '关闭（仅手动或定时简报）',
      'memory.setVoiceMinTier': '无镜头时最低自动播报等级',
      'memory.minTierP0': '仅 P0 紧急',
      'memory.minTierP1': 'P0 + P1 重要',
      'memory.minTierP2': '全部（含 P2）',
      'memory.setMobileBase': '手机访问基址（留空自动识别 Tailscale HTTPS / 局域网 IP）',
      'memory.setTailscaleLogin': '允许的 Tailscale 账号（防 tailnet 内他人访问，留空默认仅限本机机主）',
      'memory.tailscaleLoginPlaceholder': '自动锁定本机 Tailscale 账号',
      'memory.saveVoice': '保存语言与语音互联配置',
      'memory.voiceHistoryHeading': '最近语音播报记录',

      'memory.pairingHeading': '手机安全扫码配对与锁屏自动化',
      'memory.issueQr': '生成一次性扫码配对码',
      'memory.qrTtlNote': '一次性配对码 120 秒内有效，扫码兑换后立即作废。',
      'memory.qrScopeNote': '手机端仅授予只读语音播报最小权限，严格隔离管理设置接口。',
      'memory.mobileGuideHeading': '手机自动播报三种互补方案',
      'memory.mobileGuide1Label': '前台/支架实时声波播报：',
      'memory.mobileGuide1Text': '手机扫码打开 /mobile 点击“开启实时自动播报”，通过 Tailscale HTTPS + SSE 实时自动出声。',
      'memory.mobileGuide2Label': 'iOS 快捷指令 / Android MacroDroid 锁屏自动朗读：',
      'memory.mobileGuide2Text': '点击下方生成只读令牌，配合 GET /api/voice/latest.json 或 .mp3，完全锁屏亦可自动朗读。',
      'memory.mobileGuide3Label': 'Telegram / 飞书 / ntfy 后台推送：',
      'memory.mobileGuide3Text': '锁屏秒级弹窗提醒，不携带长期 Token，点开手机伴侣即听。',
      'memory.rotateShortcut': '生成/轮换锁屏快捷指令令牌',
      'memory.revokeAllMobile': '一键吊销全部手机',
      'memory.pairedDevicesHeading': '已安全配对的手机设备',

      'memory.outboxHeading': 'Outbox 推送与频控账本',
      'memory.outboxMeta': '幂等去重 · 免打扰队列 · 指数退避重试',
      'memory.flushOutbox': '刷新并重试队列',
      'memory.runsHeading': '最近采集运行记录',

      // Evidence Drawer & QR Modal
      'drawer.title': '证据审查',
      'drawer.closeAria': '关闭证据抽屉',
      'drawer.closeTitle': '关闭 (Esc)',
      'drawer.bilingualShow': '双语对照',
      'drawer.bilingualHide': '隐藏原文',
      'drawer.bilingualHeading': '双语原文对照 (Original / Translation)',
      'drawer.origTitleLabel': '原始标题',
      'drawer.zhTitleLabel': '中文标题',
      'drawer.enTitleLabel': '英文标题',
      'drawer.origExcerptLabel': '原文摘录',

      'qrModal.title': '手机扫码连接 · 实时语音播报',
      'qrModal.generating': '正在生成一次性安全二维码...',
      'qrModal.closeAria': '关闭手机扫码弹窗',
      'qrModal.modesAria': '手机连接网络模式',
      'qrModal.slotLoading': '正在生成二维码...',
      'qrModal.defaultCountdown': '使用 iPhone 原生相机扫码，打开 Safari 即自动安全配对',
      'qrModal.refresh': '刷新二维码',
      'qrModal.copyLink': '复制一次性配对链接',
      'qrModal.testSpeak': '推送测试语音到手机',
      'qrModal.settings': '语音音色与锁屏设置',
      'qrModal.pairedDevices': '已配对手机设备',
      'qrModal.revokeAll': '全部吊销',

      // Mobile Voice Companion (/mobile)
      'mob.title': 'ARGUS 语音伴侣',
      'mob.checkingSession': '正在校验配对会话...',
      'mob.logout': '断开配对',
      'mob.unpairedAria': '配对说明',
      'mob.unpairedHeading': '尚未完成手机安全配对',
      'mob.unpairedDesc': '请在电脑端 ARGUS「记忆与运维」或「4D 全息」界面点击“生成手机扫码配对码”，使用手机相机扫码即可一次性安全绑定。',
      'mob.consoleAria': '语音播报主控制台',
      'mob.standbyTitle': '待命中 · 点击下方开启实时自动播报',
      'mob.ssePending': 'SSE 实时信道待连接',
      'mob.autoStart': '开启实时自动播报',
      'mob.autoRunning': '实时自动播报运行中（点击暂停）',
      'mob.replayLatest': '立即播报最新',
      'mob.stopMute': '静音停止',
      'mob.waitingScript': '等待接收新情报或点击下方自定义镜头立即语音播报...',
      'mob.feedbackAria': '情报价值反馈',
      'mob.useful': '有用（加权画像）',
      'mob.notInterested': '不感兴趣（降噪）',
      'mob.lensHeading': '按我的镜头立即播报',
      'mob.lensHint': '点击直接合成并播报',
      'mob.histHeading': '最近语音播报队列',
      'mob.refresh': '刷新',
      'mob.footnote': '提示：本页面保持亮屏/桌面支架时可实时自动接收并播放最新语音；若需手机完全锁屏后台自动朗读，请在电脑端复制“iOS 快捷指令 / MacroDroid 只读语音令牌”配合系统自动化使用。',
      'mob.langSwitch': 'EN',
      'mob.langSwitchAria': 'Switch mobile companion language to English',
    },

    en: {
      // Document meta
      'doc.title': 'ARGUS Global Intelligence Command Center',
      'doc.description': 'ARGUS personal global intelligence command center: traceable analysis, credibility-value matrix, blind-spot diagnostics, and closed-loop radar management',
      'doc.mobileTitle': 'ARGUS J.A.R.V.I.S. Mobile Voice Companion',
      'a11y.skipMain': 'Skip to main content',
      'a11y.brandHome': 'ARGUS Home — Situation Room',
      'a11y.mainNav': 'Main workspaces',

      // Topbar & Navigation
      'nav.overview': 'Situation Room',
      'nav.holo': '4D Hologram',
      'nav.briefing': 'Daily Brief',
      'nav.stream': 'Intel Stream',
      'nav.hunter': 'Hunter & Sources',
      'nav.memory': 'Memory & Ops',

      'topbar.searchLabel': 'Search intelligence',
      'topbar.searchPlaceholder': 'Search intel...',
      'topbar.scopeLabel': 'Corpus scope',
      'topbar.scopeSignal': 'Regular Signals',
      'topbar.scopeSignalDiscovery': 'Include Hunter',
      'topbar.scopeActive': 'All Structured',
      'topbar.scopeAll': 'Full Corpus (+Legacy)',
      'topbar.mobileQr': 'Phone QR',
      'topbar.mobileQrTitle': 'Open phone QR pairing modal',
      'topbar.mobileToolsTitle': 'Search, scope & tools',
      'topbar.mobileToolsOpenAria': 'Expand search and tools drawer',
      'topbar.mobileToolsCloseAria': 'Collapse search and tools drawer',
      'topbar.themeTitle': 'Toggle dark / light theme',
      'topbar.langToggle': '中文',
      'topbar.langToggleTitle': '切换为简体中文界面与输出 (Switch to Simplified Chinese)',
      'topbar.langToggleAria': 'Switch UI language to Simplified Chinese',
      'topbar.collect': 'Collect Now',
      'topbar.collecting': 'Collecting...',

      // Banners & Global Bars
      'banner.offlineDefault': 'Local ARGUS service connection lost. Waiting to reconnect.',
      'banner.retryConnect': 'Reconnect',
      'ws.loadingMeta': 'Loading local SQLite intelligence corpus metrics...',
      'ws.activeFiltersAria': 'Active filters',

      // Workspace Titles
      'ws.title.overview': 'Global Intelligence Situation Room',
      'ws.title.holo': '4D Spatial-Temporal Cockpit',
      'ws.title.briefing': '5-Minute Core Briefing & Entity Evolution',
      'ws.title.stream': '5D Cross-Filtered Intelligence Stream',
      'ws.title.hunter': 'Hunter Discovery & Active Radar Sources',
      'ws.title.memory': 'Long-Term Memory, Voice Bridge & Ops Ledger',

      // Semantic Maps
      'kind.signal': 'Regular Signal',
      'kind.discovery': 'Hunter Lead',
      'kind.baseline': 'Page Baseline',
      'kind.diff': 'Page Diff',
      'kind.legacy': 'Legacy Raw',

      'mode.llm': 'LLM Analyzed',
      'mode.fallback': 'Rule Screened',
      'mode.legacy': 'Legacy Raw',

      'evidence.complete': 'Complete Evidence',
      'evidence.primary_only': 'Primary Source',
      'evidence.partial': 'Partial Map',
      'evidence.source_only': 'Source Link Only',

      'delivery.sent': 'Delivered',
      'delivery.archived': 'Archived',
      'delivery.suppressed_rate_limit': 'Rate-Limited',
      'delivery.suppressed_dnd': 'Quiet Hours',
      'delivery.retry_wait': 'Retry Wait',
      'delivery.pending': 'Pending',
      'delivery.leased': 'Sending',
      'delivery.dead_letter': 'Dead Letter',
      'delivery.none': 'Not Triggered',

      'feedback.saved': 'Saved',
      'feedback.ignored': 'Ignored',
      'feedback.not_interested': 'Not Interested',
      'feedback.deep_research': 'Deep Research',

      // Smart Intent Bar
      'smart.aria': 'Smart intent filter and saved lenses',
      'smart.inputLabel': 'Describe the intelligence you want in natural language',
      'smart.inputPlaceholder': 'Filter in plain language, e.g. OpenAI and DeepSeek P0/P1 in last 24h, score 7+, exclude Bilibili',
      'smart.run': 'Smart Filter',
      'smart.saveLens': 'Save Lens',
      'smart.speakCurrent': 'Speak Current',
      'smart.lensesAria': 'Preset and custom intelligence lenses',

      // Desktop Voice Bar
      'voiceBar.speaking': 'Speaking',
      'voiceBar.defaultTitle': 'ARGUS Live Voice',
      'voiceBar.stop': 'Stop',

      // Overview Workspace
      'overview.kpiAria': 'Core situational KPIs',
      'overview.queueHeading': 'Priority Decision & Verification Queue',
      'overview.synthesisHeading': 'Overall Judgment & Core Trends',
      'overview.editWorkCtx': 'Set / Upload Focus',
      'overview.refreshSynthesis': 'AI Deep Refresh',
      'overview.tierAria': 'Quick priority filter',
      'overview.all': 'All',
      'overview.triageAria': 'Incremental and read-state filter',
      'overview.unreadOnly': 'Unread',
      'overview.last6h': '6h',
      'overview.today24h': 'Today (24h)',
      'overview.foldClusters': 'Group Events',
      'overview.markVisibleRead': 'Mark Page Read',
      'overview.queueAria': 'Decision intelligence queue',

      'overview.quadrantHeading': 'Value × Model Credibility Matrix',
      'overview.quadrantCaption': 'Shows LLM-analyzed signals by default',
      'overview.overlayFallback': 'Overlay Rule-Screened',
      'overview.dataTable': 'Table',
      'overview.quadrantAria': 'Intelligence value versus credibility quadrant scatter chart',

      'overview.sentinelHeading': 'Webpage Pricing & Policy Sentinel',

      'overview.coverageHeading': '10-Direction Coverage & Blind Spots',
      'overview.coverageLegendAria': 'Coverage bar legend',
      'overview.legendHit': 'Regular Hits',
      'overview.legendLlm': 'LLM Analyzed (shared scale)',
      'overview.modeMatrix': 'Matrix',
      'overview.modeRadar': '10D Radar',
      'overview.coverageRadarAria': '10-direction profile weight and hit coverage radar chart',

      'overview.timelineHeading': 'Hourly Signal Cadence Timeline',
      'overview.timelineCaption': 'Drag the range slider below to cross-filter the dashboard',
      'overview.axisCollected': 'Collected',
      'overview.axisPublished': 'Published',
      'overview.timelineAria': 'Hourly intelligence signal cadence timeline chart',

      'overview.exploreHeading': 'Deep Situational Exploration',
      'overview.exploreCaption': 'Switch on-demand between network graph, conservation Sankey, and source matrix',
      'overview.exploreTabsAria': 'Deep exploration views',
      'overview.tabGraph': 'Source-Topic Network',
      'overview.tabSankey': 'Conservation Sankey',
      'overview.tabSources': 'Source Matrix',
      'overview.resetGraph': 'Reset Global Graph',
      'overview.graphAria': 'Source, intelligence item, and profile direction relationship graph',
      'overview.sankeyCaption': 'Strict item conservation: Total Ingested → Analysis Mode → Class → Priority',
      'overview.sankeyAria': 'Intelligence pipeline conservation Sankey diagram',

      // 4D Hologram Cockpit
      'holo.aria': '4D Global Spatial-Temporal Intelligence Cockpit',
      'holo.heading': '4D Global Situational Sandbox',
      'holo.tabsAria': 'Spatial cockpit modes',
      'holo.tabPanorama': '4D Panorama',
      'holo.tabHall': 'Focal Theater',
      'holo.tabCompare': 'Dual Compare',
      'holo.intentLabel': 'Enter intelligence filter or dual-entity compare command',
      'holo.intentPlaceholder': 'Filter intel, e.g. OpenAI / P0 only / compare Claude vs Codex',
      'holo.intentAria': 'Spatial intelligence intent query',
      'holo.intentSubmit': 'Focus',
      'holo.intentClear': 'Clear Focus',
      'holo.speak': 'Speak',
      'holo.railToggleTitle': 'Collapse or expand right-hand live signal rail',
      'holo.railCollapse': 'Hide Rail',
      'holo.railExpand': 'Signal Rail',
      'holo.quickChipsAria': 'High-frequency entity and topic shortcuts',
      'holo.timeWindowAria': 'Time window filter',
      'holo.timeAll': 'All',
      'holo.timeToday': 'Today',
      'holo.time3d': '3d',
      'holo.time7d': '7d',
      'holo.time30d': '30d',
      'holo.loadingSummary': 'Loading live 4D spatial-temporal intelligence...',
      'holo.gimbalAria': '3D and 4D spatial camera controls',
      'holo.toPrism': '4D Space-Time Prism',
      'holo.toAstrolabe': '4D Global Astrolabe',
      'holo.orbitLeft': 'Left 25°',
      'holo.orbitLeftAria': 'Orbit camera left 25 degrees',
      'holo.orbitRight': 'Right 25°',
      'holo.orbitRightAria': 'Orbit camera right 25 degrees',
      'holo.topDown': 'Top-Down',
      'holo.topDownAria': 'Toggle top-down sandtable view',
      'holo.toCorridor': 'Corridor View',
      'holo.toArc': 'Arc Theater',
      'holo.zoomIn': 'Zoom In',
      'holo.zoomInAria': 'Zoom camera in',
      'holo.zoomOut': 'Zoom Out',
      'holo.zoomOutAria': 'Zoom camera out',
      'holo.resetCam': 'Reset',
      'holo.resetCamAria': 'Reset camera view',
      'holo.hudHintDefault': 'Drag to orbit 360° · Hover any spire to inspect · Click to fly into 3-Wing Dissection',
      'holo.railAria': '4D live signal and focus rail',
      'holo.railHeading': 'Top Signals in View',
      'holo.railPriorityOnly': 'P0/P1 Only',
      'holo.railShowAll': 'Show All',
      'holo.railListAria': 'Visible 4D intelligence list',
      'holo.tlConsoleAria': '4D temporal playback console',
      'holo.tlPlay': '▶ Play 4D',
      'holo.tlPause': '⏸ Pause 4D',
      'holo.tlSpeedTitle': 'Toggle 4D playback speed',
      'holo.tlBasisAria': '4D time axis basis',
      'holo.tlBasisPublished': 'Published',
      'holo.tlBasisCollected': 'Collected',
      'holo.tlModeAria': '4D time slice mode',
      'holo.tlModeCumulative': 'Cumulative ≤T',
      'holo.tlModeSlice': 'Time Slice',
      'holo.tlScrubberLabel': 'Scrub 4D timeline cursor',
      'holo.tlLatestReadout': 'Latest Full',
      'holo.tlLatestBtn': 'Latest',
      'holo.telemetryLoading': 'Syncing live spatial intelligence...',
      'holo.prevGroup': 'Prev',
      'holo.nextGroup': 'Next',

      // Jarvis 3D WebGL fallback notices
      'jarvis3d.notReady': 'Three.js or 3D stage container not ready',
      'jarvis3d.initFailed': 'WebGL initialization failed: {msg}',
      'jarvis3d.contextLost': 'WebGL context interrupted; 4D timeline and flat intelligence stack remain active',

      // Briefing Workspace
      'briefing.aria': 'Daily briefing and entity evolution',
      'briefing.heading': "Today's 5-Minute Core Briefing",
      'briefing.metaDefault': 'Auto-curated across P0 breaking, competitors, Agents/OSS, and pricing shifts',
      'briefing.selectLabel': 'Switch archived briefing',
      'briefing.loading': 'Loading...',
      'briefing.genDaily': 'Generate Daily',
      'briefing.genWeekly': 'Weekly',
      'briefing.genMonthly': 'Monthly',
      'briefing.entityHeading': 'Entity & Competitor Evolution Timeline',
      'briefing.entityMetaDefault': 'Day-by-day tracking of releases, pricing moves, and community debates',
      'briefing.entityDaysAria': 'Entity tracking window',
      'briefing.days7': '7 Days',
      'briefing.days30': '30 Days',
      'briefing.days90': '90 Days',
      'briefing.presetsAria': 'Preset tracked entities',
      'briefing.entitySearchLabel': 'Track custom entity',
      'briefing.entitySearchPlaceholder': 'Enter any entity or product (e.g. DeepSeek, Claude Code, ComfyUI, vLLM)',
      'briefing.trackEntity': 'Track Evolution',

      // Stream Workspace
      'stream.aria': 'Intelligence Stream',
      'stream.heading': 'Multi-Dimensional Filter & Intel Stream',
      'stream.facetScope': 'Business Class',
      'stream.scopeSignalOnly': 'Regular Signals',
      'stream.scopeSignalDiscovery': 'Signals + Hunter',
      'stream.scopeDiscoveryOnly': 'Hunter Leads Only',
      'stream.scopeBaselineOnly': 'Page Baselines Only',
      'stream.scopeDiffOnly': 'Page Diffs Only',
      'stream.scopeActive': 'All Structured',
      'stream.scopeAll': 'All (+Legacy Raw)',
      'stream.facetMode': 'Analysis Mode',
      'stream.facetTier': 'Priority',
      'stream.tierP0': 'P0 Critical',
      'stream.tierP1': 'P1 Important',
      'stream.tierP2': 'P2 Regular',
      'stream.facetEvidence': 'Evidence Status',
      'stream.evComplete': 'Complete Map',
      'stream.evPrimary': 'Primary Source Only',
      'stream.evPartial': 'Missing Legacy Map',
      'stream.evSourceOnly': 'Rule Link Only',
      'stream.facetDelivery': 'Delivery Status',
      'stream.delivSent': 'Delivered (External)',
      'stream.delivArchived': 'Local Archive Only',
      'stream.delivRateLimit': 'Rate-Limited',
      'stream.delivDnd': 'Quiet Hours',
      'stream.delivPending': 'Queued / Pending',
      'stream.delivNone': 'Not Triggered',
      'stream.facetQuery': 'Full-Text Search (FTS5)',
      'stream.queryPlaceholder': 'Search models, companies, technical terms...',
      'stream.apply': 'Apply',
      'stream.reset': 'Reset',

      // Hunter Workspace
      'hunter.aria': 'Hunter & Sources',
      'hunter.poolHeading': 'Hunter Candidate Pool & One-Click Promotion',
      'hunter.poolMeta': 'Runs OWASP SSRF public-network verification and feed validation before promotion',
      'hunter.queryLabel': 'Active discovery topic',
      'hunter.queryPlaceholder': 'Enter discovery focus (leave blank to auto-hunt from 10 profile directions)',
      'hunter.runBtn': 'Run Bounded Hunter',
      'hunter.activeSourcesHeading': 'Active Radar, Webpage Sentinels & Source Health',
      'hunter.manualKindLabel': 'Source type',
      'hunter.kindRss': 'RSS / Atom',
      'hunter.kindX': 'X / Twitter (RSSHub / RSS Bridge)',
      'hunter.kindGh': 'GitHub Releases (Upgrade alerts)',
      'hunter.kindGhCommit': 'GitHub Commits (Fix tracking)',
      'hunter.kindTg': 'Telegram Public Channel',
      'hunter.kindWatch': 'Webpage Pricing / Policy Sentinel',
      'hunter.manualNameLabel': 'Name',
      'hunter.manualNamePlaceholder': 'Name (optional)',
      'hunter.manualTargetLabel': 'URL, repo, or channel',
      'hunter.manualTargetPlaceholder': 'URL, owner/repo, owner/repo@branch, or @channel',
      'hunter.manualSubmit': 'Verify & Add',
      'hunter.profileHeading': 'Profile Monitoring Directions',
      'hunter.profileCaption': 'Weights and keywords directly drive pre-scoring and blind-spot evaluation',
      'hunter.topicIdPlaceholder': 'Direction ID',
      'hunter.topicNamePlaceholder': 'Direction Name',
      'hunter.topicKwPlaceholder': 'Keywords (comma-separated)',
      'hunter.topicSave': 'Save Direction',

      // Memory & Ops Workspace
      'memory.aria': 'Memory & Operations',
      'memory.qaHeading': 'Traceable Multi-Turn Historical Q&A',
      'memory.qaCaption': 'Strictly grounded in local SQLite memory with follow-up context; click [M#] to inspect source evidence',
      'memory.qaClear': 'Clear Chat',
      'memory.weeklyReport': 'Generate 7d Report',
      'memory.qaEmptyHint': 'Ask a question to query local memory, e.g. "What changed in Coding Agents recently?" then follow up with "Compare Claude Code, Codex, and Cline".',
      'memory.qaInputLabel': 'Ask historical intelligence',
      'memory.qaInputPlaceholder': 'Ask a question or follow up...',
      'memory.qaSubmit': 'Search & Answer',
      'memory.researchHeading': 'Deep Research & Event Clusters',

      'memory.deliveryHeading': 'Delivery Channels, Thresholds & Quiet Hours',
      'memory.deliveryCaption': 'Configure mobile push, quiet hours, and alert thresholds; secrets are stored strictly with 0600 permissions',
      'memory.testDelivery': 'Send Test Alert',
      'memory.setP0': 'P0 Critical Threshold',
      'memory.setP1': 'P1 Important Threshold',
      'memory.setP2': 'P2 Archive Threshold',
      'memory.setDndStart': 'Quiet Hours Start',
      'memory.setDndEnd': 'Quiet Hours End',
      'memory.setMaxHour': 'Max Pushes / Hour',
      'memory.setMaxDay': 'Max Pushes / Day',
      'memory.setNtfyUrl': 'ntfy Server URL',
      'memory.setNtfyTopic': 'ntfy Topic',
      'memory.setNtfyAuth': 'ntfy Token (optional)',
      'memory.setWebhook': 'Webhook URL (Feishu / Slack / Custom HTTPS)',
      'memory.setApprise': 'Apprise Mobile Channels (one per line, e.g. tgram://bot/chat; leave blank to preserve existing 0600 secrets)',
      'memory.setRedditId': 'Reddit Client ID (optional)',
      'memory.setRedditSecret': 'Reddit Secret (optional)',
      'memory.keepEmptyPlaceholder': 'Leave blank to keep',
      'memory.saveDelivery': 'Save Delivery & Thresholds',

      'memory.opsHeading': 'Autonomous Scheduler & Backup Verification',
      'memory.runBackup': 'Backup & Verify Now',
      'memory.archiveLegacy': 'Archive Legacy Shells',
      'memory.backupAuditHeading': 'SQLite Backup Integrity Audit Log',

      'memory.voiceHeading': 'J.A.R.V.I.S. Voice, Language & Privacy Engine',
      'memory.voiceCaption': 'Supports bilingual neural TTS, system output language switching, or zero-cloud local browser speech',
      'memory.testVoice': 'Test Voice Here',
      'memory.setLang': 'System Output Language (Analysis / Briefs / Voice)',
      'memory.langZh': '简体中文 (zh-CN)',
      'memory.langEn': 'English (en)',
      'memory.setVoiceEngine': 'Voice Engine (Privacy)',
      'memory.engineEdge': 'Edge Neural TTS (HD MP3, summary text only)',
      'memory.engineBrowser': 'Browser Speech Only (Zero Cloud)',
      'memory.setVoiceName': 'Voice Persona',
      'memory.setVoiceRate': 'Speech Rate',
      'memory.rateSlow': 'Slower (-10%)',
      'memory.rateNormal': 'Standard (0%)',
      'memory.rateFastRec': 'Crisp (+6% Recommended)',
      'memory.rateFast': 'Fast (+15%)',
      'memory.setVoiceTitle': 'Operator Salutation',
      'memory.voiceTitlePlaceholder': 'Commander',
      'memory.setVoiceAuto': 'Auto-Broadcast After Collect',
      'memory.voiceAutoOn': 'Enabled (follows auto-voice lenses)',
      'memory.voiceAutoOff': 'Disabled (manual & scheduled briefs only)',
      'memory.setVoiceMinTier': 'Fallback Min Tier (Without Lens)',
      'memory.minTierP0': 'P0 Critical Only',
      'memory.minTierP1': 'P0 + P1 Priority',
      'memory.minTierP2': 'All (including P2)',
      'memory.setMobileBase': 'Mobile Base URL (leave blank to auto-detect Tailscale HTTPS / LAN IP)',
      'memory.setTailscaleLogin': 'Allowed Tailscale Login (restricts tailnet access; leave blank for host owner only)',
      'memory.tailscaleLoginPlaceholder': 'Auto-locked to host Tailscale account',
      'memory.saveVoice': 'Save Language & Voice Config',
      'memory.voiceHistoryHeading': 'Recent Voice Broadcasts',

      'memory.pairingHeading': 'Phone QR Pairing & Lock-Screen Automation',
      'memory.issueQr': 'Generate One-Time QR Code',
      'memory.qrTtlNote': 'One-time pairing code expires in 120 seconds and invalidates immediately upon scan.',
      'memory.qrScopeNote': 'Mobile sessions are read-only voice companions and strictly isolated from admin settings.',
      'memory.mobileGuideHeading': 'Three Complementary Mobile Audio Modes',
      'memory.mobileGuide1Label': 'Foreground / Dock Live Voice Stream: ',
      'memory.mobileGuide1Text': 'Scan QR to open /mobile and tap "Enable Live Auto-Speak" for real-time Tailscale HTTPS + SSE voice delivery.',
      'memory.mobileGuide2Label': 'iOS Shortcuts / Android MacroDroid Lock-Screen Audio: ',
      'memory.mobileGuide2Text': 'Generate a read-only token below to fetch GET /api/voice/latest.json or .mp3 even while locked.',
      'memory.mobileGuide3Label': 'Telegram / Feishu / ntfy Push Alerts: ',
      'memory.mobileGuide3Text': 'Instant lock-screen alerts without long-lived tokens; tap to open the voice companion.',
      'memory.rotateShortcut': 'Generate / Rotate Lock-Screen Token',
      'memory.revokeAllMobile': 'Revoke All Phones',
      'memory.pairedDevicesHeading': 'Paired Mobile Devices',

      'memory.outboxHeading': 'Outbox Delivery & Rate-Limit Ledger',
      'memory.outboxMeta': 'Idempotent dedup · Quiet-hours queue · Exponential backoff',
      'memory.flushOutbox': 'Flush & Retry Queue',
      'memory.runsHeading': 'Recent Collection Runs',

      // Evidence Drawer & QR Modal
      'drawer.title': 'Evidence Inspector',
      'drawer.closeAria': 'Close evidence drawer',
      'drawer.closeTitle': 'Close (Esc)',
      'drawer.bilingualShow': 'Bilingual',
      'drawer.bilingualHide': 'Hide Original',
      'drawer.bilingualHeading': 'Bilingual Original Comparison',
      'drawer.origTitleLabel': 'Original Headline',
      'drawer.zhTitleLabel': 'Chinese Headline',
      'drawer.enTitleLabel': 'English Headline',
      'drawer.origExcerptLabel': 'Original Source Excerpt',

      'qrModal.title': 'Phone QR Pairing · Live Voice Companion',
      'qrModal.generating': 'Generating one-time secure QR code...',
      'qrModal.closeAria': 'Close phone QR modal',
      'qrModal.modesAria': 'Mobile connection network modes',
      'qrModal.slotLoading': 'Generating QR code...',
      'qrModal.defaultCountdown': 'Scan with iPhone Camera to open Safari and pair automatically',
      'qrModal.refresh': 'Refresh QR',
      'qrModal.copyLink': 'Copy One-Time Link',
      'qrModal.testSpeak': 'Push Test Voice to Phone',
      'qrModal.settings': 'Voice & Lock-Screen Settings',
      'qrModal.pairedDevices': 'Paired Mobile Devices',
      'qrModal.revokeAll': 'Revoke All',

      // Mobile Voice Companion (/mobile)
      'mob.title': 'ARGUS Voice',
      'mob.checkingSession': 'Verifying paired session...',
      'mob.logout': 'Disconnect',
      'mob.unpairedAria': 'Pairing instructions',
      'mob.unpairedHeading': 'Phone Not Paired Yet',
      'mob.unpairedDesc': 'On your desktop ARGUS console (Memory & Ops or 4D Hologram), click "Phone QR" and scan the one-time QR code with your phone camera.',
      'mob.consoleAria': 'Voice broadcast console',
      'mob.standbyTitle': 'Standby · Tap below to enable live auto-speak',
      'mob.ssePending': 'SSE live channel idle',
      'mob.autoStart': 'Enable Live Auto-Speak',
      'mob.autoRunning': 'Live Auto-Speak Active (Tap to Pause)',
      'mob.replayLatest': 'Speak Latest Now',
      'mob.stopMute': 'Mute / Stop',
      'mob.waitingScript': 'Waiting for incoming intelligence or tap a lens below to speak immediately...',
      'mob.feedbackAria': 'Intelligence value feedback',
      'mob.useful': 'Useful (+Weight)',
      'mob.notInterested': 'Not Interested (-Noise)',
      'mob.lensHeading': 'Speak by My Lenses',
      'mob.lensHint': 'Tap to synthesize and speak',
      'mob.histHeading': 'Recent Broadcast Queue',
      'mob.refresh': 'Refresh',
      'mob.footnote': 'Tip: Keep this page awake on a desk dock for real-time audio. For fully locked-screen audio, copy the read-only Shortcuts / MacroDroid voice token from the desktop console.',
      'mob.langSwitch': '中文',
      'mob.langSwitchAria': '将手机语音伴侣界面切换为中文',
    },
  };

  function normalizeLang(raw) {
    const s = String(raw || '').trim().toLowerCase().replace(/_/g, '-');
    if (s === 'en' || s.startsWith('en-') || s === 'english') return 'en';
    return 'zh-CN';
  }

  function hasCjk(text) {
    return CJK_RE.test(String(text || ''));
  }

  function readInitialLang() {
    try {
      const sp = new URLSearchParams(window.location.search || '');
      const q = sp.get('lang');
      if (q) return normalizeLang(q);
    } catch (_) {}
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved) return normalizeLang(saved);
    } catch (_) {}
    return 'zh-CN';
  }

  function readInitialBilingual() {
    try {
      const v = window.localStorage.getItem(BILINGUAL_STORAGE_KEY);
      if (v === '0' || v === 'false') return false;
      if (v === '1' || v === 'true') return true;
    } catch (_) {}
    return true;
  }

  let currentLang = readInitialLang();
  let showBilingual = readInitialBilingual();
  const listeners = new Set();

  function getLang() {
    return currentLang;
  }

  function isEn() {
    return currentLang === 'en';
  }

  function getBilingualEnabled() {
    return showBilingual;
  }

  function setBilingualEnabled(val) {
    showBilingual = Boolean(val);
    try {
      window.localStorage.setItem(BILINGUAL_STORAGE_KEY, showBilingual ? '1' : '0');
    } catch (_) {}
    notify();
  }

  function t(key, vars) {
    const table = DICT[currentLang] || DICT['zh-CN'];
    let out = Object.prototype.hasOwnProperty.call(table, key)
      ? table[key]
      : (DICT['zh-CN'][key] !== undefined ? DICT['zh-CN'][key] : String(key));
    if (vars && typeof vars === 'object') {
      for (const [k, v] of Object.entries(vars)) {
        out = out.split(`{${k}}`).join(v === undefined || v === null ? '' : String(v));
      }
    }
    return out;
  }

  function tr(zhText, enText) {
    return currentLang === 'en' ? enText : zhText;
  }

  function topicLabel(topicIdOrName, fallbackName, shortMode) {
    const key = TOPIC_LABELS[topicIdOrName]
      ? topicIdOrName
      : (TOPIC_NAME_TO_ID[topicIdOrName] || TOPIC_NAME_TO_ID[fallbackName] || '');
    if (key && TOPIC_LABELS[key]) {
      const entry = TOPIC_LABELS[key][currentLang] || TOPIC_LABELS[key]['zh-CN'];
      return shortMode ? entry.short : entry.full;
    }
    return fallbackName || topicIdOrName || '';
  }

  function lensLabel(lens) {
    if (!lens) return '';
    const entry = LENS_LABELS[lens.lens_id];
    if (entry && entry[currentLang]) return entry[currentLang].name;
    return lens.name || '';
  }

  function lensDescription(lens) {
    if (!lens) return '';
    const entry = LENS_LABELS[lens.lens_id];
    if (entry && entry[currentLang]) return entry[currentLang].desc;
    return lens.description || '';
  }

  function voiceLabel(voiceId, fallback) {
    const entry = VOICE_LABELS[voiceId];
    if (entry) return entry[currentLang] || entry['zh-CN'];
    return fallback || voiceId || '';
  }

  function resolveItemTitle(item) {
    if (!item || typeof item !== 'object') return '';
    const an = item.analysis && typeof item.analysis === 'object' ? item.analysis : {};
    const orig = String(item.title || '').trim();
    const zh = String(item.chinese_title || an.chinese_title || '').trim();
    const en = String(item.english_title || an.english_title || '').trim();
    if (currentLang === 'en') {
      if (en) return en;
      if (orig && !hasCjk(orig)) return orig;
      return orig || zh;
    }
    return zh || orig || en;
  }

  function resolveItemSummary(item, maxLen) {
    if (!item || typeof item !== 'object') return '';
    const an = item.analysis && typeof item.analysis === 'object' ? item.analysis : {};
    const lim = maxLen || 360;
    const zh = String(item.summary_zh || an.summary_zh || '').trim();
    const en = String(item.summary_en || an.summary_en || '').trim();
    const why = String(item.why_it_matters || an.why_it_matters || '').trim();
    const content = String(item.content || '').trim();
    const summary = String(item.summary || '').trim();

    if (currentLang === 'en') {
      if (en) return en.slice(0, lim);
      if (why && !hasCjk(why)) return why.slice(0, lim);
      if (content && !hasCjk(content.slice(0, 160))) return content.slice(0, lim);
      return (zh || why || summary).slice(0, lim);
    }
    return (zh || why || summary || content).slice(0, lim);
  }

  function getBilingualMeta(item) {
    const an = item && item.analysis && typeof item.analysis === 'object' ? item.analysis : {};
    const origTitle = String((item && item.title) || '').trim();
    const zhTitle = String((item && item.chinese_title) || an.chinese_title || '').trim();
    const enTitle = String((item && item.english_title) || an.english_title || '').trim();
    const primaryTitle = resolveItemTitle(item);
    let secondaryTitle = '';
    if (currentLang === 'en') {
      if (zhTitle && zhTitle.toLowerCase() !== primaryTitle.toLowerCase()) secondaryTitle = zhTitle;
      else if (origTitle && origTitle.toLowerCase() !== primaryTitle.toLowerCase()) secondaryTitle = origTitle;
    } else {
      if (origTitle && origTitle.toLowerCase() !== primaryTitle.toLowerCase()) secondaryTitle = origTitle;
      else if (enTitle && enTitle.toLowerCase() !== primaryTitle.toLowerCase()) secondaryTitle = enTitle;
    }
    const zhSum = String((item && item.summary_zh) || an.summary_zh || '').trim();
    const enSum = String((item && item.summary_en) || an.summary_en || '').trim();
    const origLang = hasCjk(origTitle) ? 'zh-CN' : 'en';
    return {
      primaryTitle,
      secondaryTitle,
      origTitle,
      zhTitle,
      enTitle,
      zhSummary: zhSum,
      enSummary: enSum,
      origLang,
      hasDualTitle: Boolean(secondaryTitle),
      hasDualSummary: Boolean(zhSum && enSum && zhSum !== enSum),
    };
  }

  function speechLang(scriptText) {
    const txt = String(scriptText || '').trim();
    if (txt) {
      const cjkCount = (txt.match(/[\u4e00-\u9fff]/g) || []).length;
      const latinCount = (txt.match(/[A-Za-z]/g) || []).length;
      if (cjkCount >= 6 && cjkCount * 2 >= latinCount) return 'zh-CN';
      if (latinCount >= 16 && cjkCount < 4) return 'en-US';
    }
    return currentLang === 'en' ? 'en-US' : 'zh-CN';
  }

  function formatTime(iso) {
    if (!iso) return tr('未标注', 'Unspecified');
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso).slice(0, 16);
      return new Intl.DateTimeFormat(currentLang === 'en' ? 'en-US' : 'zh-CN', {
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      }).format(d);
    } catch (_) {
      return String(iso).slice(0, 16).replace('T', ' ');
    }
  }

  function applyDom(root) {
    const doc = root || document;
    if (doc === document) {
      document.documentElement.lang = currentLang === 'en' ? 'en' : 'zh-CN';
      const isMobile = Boolean(document.getElementById('mobPairedView'));
      document.title = t(isMobile ? 'doc.mobileTitle' : 'doc.title');
      const descMeta = document.querySelector('meta[name="description"]');
      if (descMeta && !isMobile) descMeta.setAttribute('content', t('doc.description'));
    }

    doc.querySelectorAll('[data-i18n]').forEach((node) => {
      const k = node.getAttribute('data-i18n');
      if (k) node.textContent = t(k);
    });
    doc.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
      const k = node.getAttribute('data-i18n-placeholder');
      if (k) node.setAttribute('placeholder', t(k));
    });
    doc.querySelectorAll('[data-i18n-title]').forEach((node) => {
      const k = node.getAttribute('data-i18n-title');
      if (k) node.setAttribute('title', t(k));
    });
    doc.querySelectorAll('[data-i18n-aria]').forEach((node) => {
      const k = node.getAttribute('data-i18n-aria');
      if (k) node.setAttribute('aria-label', t(k));
    });
    doc.querySelectorAll('[data-i18n-voice]').forEach((node) => {
      const vid = node.getAttribute('data-i18n-voice');
      if (vid) node.textContent = voiceLabel(vid, node.textContent);
    });
  }

  function notify() {
    for (const fn of Array.from(listeners)) {
      try {
        fn(currentLang);
      } catch (_) {}
    }
  }

  function setLang(nextLang, opts) {
    const norm = normalizeLang(nextLang);
    const options = opts || {};
    const changed = norm !== currentLang;
    currentLang = norm;
    if (options.persist !== false) {
      try {
        window.localStorage.setItem(STORAGE_KEY, currentLang);
      } catch (_) {}
    }
    applyDom(document);
    if (changed || options.force) {
      notify();
    }
    return currentLang;
  }

  function toggleLang(opts) {
    return setLang(currentLang === 'en' ? 'zh-CN' : 'en', opts);
  }

  function onChange(fn) {
    if (typeof fn !== 'function') return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  // Apply immediately when DOM is ready so initial paint matches persisted/query locale
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => applyDom(document), { once: true });
  } else {
    applyDom(document);
  }

  window.ArgusI18n = {
    getLang,
    isEn,
    normalizeLang,
    hasCjk,
    setLang,
    toggleLang,
    onChange,
    t,
    tr,
    topicLabel,
    lensLabel,
    lensDescription,
    voiceLabel,
    VOICE_LABELS,
    resolveItemTitle,
    resolveItemSummary,
    getBilingualMeta,
    getBilingualEnabled,
    setBilingualEnabled,
    speechLang,
    formatTime,
    applyDom,
  };
})();
