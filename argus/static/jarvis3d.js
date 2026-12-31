/* ARGUS 4D Global Spatial-Temporal & Holographic Cockpit Engine
 *
 * Dual-mode True 3D/4D WebGL + Pixel-Locked CSS3D Engine (zero external CDN, self-hosted Three.js r170):
 *  - Mode 1 (`panorama`): Global 4D Intelligence Panorama displaying ALL corpus signals (110+–240+)
 *    simultaneously across two switchable 4D projections:
 *      A. `radial` — 4D Global Tactical Astrolabe (Azimuth = Profile Domains + Explicit Blind-Spot Arc,
 *         Outward Radius = Piecewise Non-Linear Time Freshness, Altitude Y = Fixed Value Score,
 *         4th Dim T = Live Scrubbing & Playback Wavefront Ring).
 *      B. `prism` — 4D Space-Time Prism Tunnel (X = Domain Lanes, Y = Fixed Value Score,
 *         Z = Time Flow with Sliding Translucent 4D Wavefront Slice Frame).
 *    Decoupled screen-space depth picking + anti-jitter Top-N callout projection + honest 3-tier link encoding.
 *  - Mode 2 (`hall` / `focus` / `inspect` / `compare`): Exact Three.js CSS3DRenderer matrix3d projection lock
 *    (0.00px error verified across viewports & DPRs) for 7-card 3D Theater, 0°-flat 3-Wing Dissection Desk,
 *    and Twin V-Formation Compare Walls.
 */
'use strict';

(function () {
  const CSS_SCALE = 68; // 1 WebGL world unit = 68 CSS px
  const FLOOR_Y = -3.45;
  const RADIAL_INNER = 3.5;
  const RADIAL_OUTER = 11.4;
  const PRISM_Z_MIN = -10.2;
  const PRISM_Z_MAX = 7.4;

  function eps(v) {
    return Math.abs(v) < 1e-6 ? 0 : Number(v.toFixed(6));
  }

  function getCameraCSSMatrix(m, scale) {
    const e = m.elements;
    return (
      'matrix3d(' +
      eps(e[0]) + ',' + eps(-e[1]) + ',' + eps(e[2]) + ',' + eps(e[3]) + ',' +
      eps(e[4]) + ',' + eps(-e[5]) + ',' + eps(e[6]) + ',' + eps(e[7]) + ',' +
      eps(e[8]) + ',' + eps(-e[9]) + ',' + eps(e[10]) + ',' + eps(e[11]) + ',' +
      eps(e[12] * scale) + ',' + eps(-e[13] * scale) + ',' + eps(e[14] * scale) + ',' + eps(e[15]) +
      ')'
    );
  }

  function getObjectCSSMatrix(m, scale) {
    const e = m.elements;
    return (
      'matrix3d(' +
      eps(e[0]) + ',' + eps(e[1]) + ',' + eps(e[2]) + ',' + eps(e[3]) + ',' +
      eps(-e[4]) + ',' + eps(-e[5]) + ',' + eps(-e[6]) + ',' + eps(-e[7]) + ',' +
      eps(e[8]) + ',' + eps(e[9]) + ',' + eps(e[10]) + ',' + eps(e[11]) + ',' +
      eps(e[12] * scale) + ',' + eps(e[13] * scale) + ',' + eps(e[14] * scale) + ',' + eps(e[15]) +
      ')'
    );
  }

  function disposeObjectTree(group, sharedGeos, sharedTextures) {
    if (!group) return;
    while (group.children.length > 0) {
      const child = group.children[0];
      group.remove(child);
      if (child.children && child.children.length) disposeObjectTree(child, sharedGeos, sharedTextures);
      if (child.geometry && typeof child.geometry.dispose === 'function') {
        if (!sharedGeos || !sharedGeos.has(child.geometry)) {
          child.geometry.dispose();
        }
      }
      if (child.material) {
        const mats = Array.isArray(child.material) ? child.material : [child.material];
        for (const m of mats) {
          if (m.map && typeof m.map.dispose === 'function' && (!sharedTextures || !sharedTextures.has(m.map))) {
            m.map.dispose();
          }
          if (typeof m.dispose === 'function') m.dispose();
        }
      }
    }
  }

  function makeBezierGeo(THREE, p0, p1, p2, p3, segments) {
    const n = segments || 28;
    const pts = [];
    for (let i = 0; i <= n; i++) {
      const t = i / n;
      const u = 1 - t;
      const u3 = u * u * u;
      const u2t = 3 * u * u * t;
      const ut2 = 3 * u * t * t;
      const t3 = t * t * t;
      pts.push(
        new THREE.Vector3(
          u3 * p0.x + u2t * p1.x + ut2 * p2.x + t3 * p3.x,
          u3 * p0.y + u2t * p1.y + ut2 * p2.y + t3 * p3.y,
          u3 * p0.z + u2t * p1.z + ut2 * p2.z + t3 * p3.z
        )
      );
    }
    return new THREE.BufferGeometry().setFromPoints(pts);
  }

  // Luminous vertex-colored Bezier arc (bright endpoints & crest, silky translucent span)
  function makeGradientBezierGeo(THREE, p0, p1, p2, p3, segments) {
    const n = segments || 32;
    const pos = [];
    const cols = [];
    for (let i = 0; i <= n; i++) {
      const t = i / n;
      const u = 1 - t;
      const u3 = u * u * u;
      const u2t = 3 * u * u * t;
      const ut2 = 3 * u * t * t;
      const t3 = t * t * t;
      pos.push(
        u3 * p0.x + u2t * p1.x + ut2 * p2.x + t3 * p3.x,
        u3 * p0.y + u2t * p1.y + ut2 * p2.y + t3 * p3.y,
        u3 * p0.z + u2t * p1.z + ut2 * p2.z + t3 * p3.z
      );
      const crest = Math.sin(t * Math.PI);
      const endHot = Math.pow(Math.abs(t - 0.5) * 2, 2.2);
      const lum = Math.min(1.0, 0.36 + crest * 0.42 + endHot * 0.58);
      cols.push(lum, lum, lum);
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3));
    geo.setAttribute('color', new THREE.Float32BufferAttribute(cols, 3));
    return geo;
  }

  function makeRingLine(THREE, radius, y, segments, startDeg, endDeg) {
    const pts = [];
    const s = ((startDeg === undefined ? 0 : startDeg) * Math.PI) / 180;
    const e = ((endDeg === undefined ? 360 : endDeg) * Math.PI) / 180;
    const n = segments || 96;
    for (let i = 0; i <= n; i++) {
      const a = s + ((e - s) * i) / n;
      pts.push(new THREE.Vector3(Math.sin(a) * radius, y, Math.cos(a) * radius));
    }
    return new THREE.BufferGeometry().setFromPoints(pts);
  }

  // Slender 8-sided tapered crystalline optical spire (y = 0 -> 1) with smooth per-vertex luminance ramp
  // Multiplies cleanly with material.color so 1 shared geometry renders ALL tiers with glass-like depth!
  function makeOpticalSpireGeo(THREE, rBot, rTop) {
    const sides = 8;
    const rb = rBot || 0.088;
    const rt = rTop || 0.036;
    const rm = rb * 0.62 + rt * 0.38;
    const yMid = 0.56;
    const verts = [];
    const cols = [];
    const pushV = (x, y, z, r, g, b) => {
      verts.push(x, y, z);
      cols.push(r, g, b);
    };
    for (let i = 0; i < sides; i++) {
      const a0 = (i / sides) * Math.PI * 2;
      const a1 = ((i + 1) / sides) * Math.PI * 2;
      // Subtle directional facet modulation (subtle architectural specular shading without extra lights)
      const fShade0 = 0.84 + 0.16 * Math.cos(a0 - 0.6);
      const fShade1 = 0.84 + 0.16 * Math.cos(a1 - 0.6);
      const c0 = Math.cos(a0), s0 = Math.sin(a0);
      const c1 = Math.cos(a1), s1 = Math.sin(a1);

      // Lower translucent emergence (y: 0 -> yMid)
      const lb0 = 0.11 * fShade0, lb1 = 0.11 * fShade1;
      const lm0 = 0.58 * fShade0, lm1 = 0.58 * fShade1;
      const lt0 = 0.98 * fShade0, lt1 = 0.98 * fShade1;

      pushV(c0 * rb, 0, s0 * rb, lb0, lb0 * 1.05, lb0 * 1.15);
      pushV(c1 * rb, 0, s1 * rb, lb1, lb1 * 1.05, lb1 * 1.15);
      pushV(c1 * rm, yMid, s1 * rm, lm1, lm1, lm1);

      pushV(c0 * rb, 0, s0 * rb, lb0, lb0 * 1.05, lb0 * 1.15);
      pushV(c1 * rm, yMid, s1 * rm, lm1, lm1, lm1);
      pushV(c0 * rm, yMid, s0 * rm, lm0, lm0, lm0);

      // Upper luminous optical spire (y: yMid -> 1.0)
      pushV(c0 * rm, yMid, s0 * rm, lm0, lm0, lm0);
      pushV(c1 * rm, yMid, s1 * rm, lm1, lm1, lm1);
      pushV(c1 * rt, 1, s1 * rt, lt1, lt1, lt1);

      pushV(c0 * rm, yMid, s0 * rm, lm0, lm0, lm0);
      pushV(c1 * rt, 1, s1 * rt, lt1, lt1, lt1);
      pushV(c0 * rt, 1, s0 * rt, lt0, lt0, lt0);

      // Incandescent top cap
      pushV(0, 1.015, 0, 1.0, 1.0, 1.0);
      pushV(c0 * rt, 1, s0 * rt, 0.96, 0.96, 0.98);
      pushV(c1 * rt, 1, s1 * rt, 0.96, 0.96, 0.98);
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.Float32BufferAttribute(verts, 3));
    geo.setAttribute('color', new THREE.Float32BufferAttribute(cols, 3));
    return geo;
  }

  // Hair-thin inner fiber-optic core filament (y = 0 -> 1)
  function makeFilamentGeo(THREE) {
    const pos = [0, 0.02, 0, 0, 0.55, 0, 0, 1.01, 0];
    const cols = [0.15, 0.18, 0.24, 0.78, 0.82, 0.88, 1.0, 1.0, 1.0];
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3));
    geo.setAttribute('color', new THREE.Float32BufferAttribute(cols, 3));
    return geo;
  }

  // Unit vertical quad centered at origin (width 1, height 1) with UVs — zero dependency on PlaneGeometry!
  function makeQuadGeo(THREE) {
    const verts = [
      -0.5, -0.5, 0,  0.5, -0.5, 0,  0.5,  0.5, 0,
      -0.5, -0.5, 0,  0.5,  0.5, 0, -0.5,  0.5, 0,
    ];
    const uvs = [
      0, 0,  1, 0,  1, 1,
      0, 0,  1, 1,  0, 1,
    ];
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.Float32BufferAttribute(verts, 3));
    geo.setAttribute('uv', new THREE.Float32BufferAttribute(uvs, 2));
    return geo;
  }

  // Procedural multi-stop Gaussian optical bokeh texture (used for crown flares & central telemetry plasma)
  function makeRadialGlowTexture(THREE, size, stops) {
    const s = size || 128;
    const cvs = document.createElement('canvas');
    cvs.width = s;
    cvs.height = s;
    const ctx = cvs.getContext('2d');
    const c = s * 0.5;
    const grad = ctx.createRadialGradient(c, c, 0, c, c, c);
    for (const [stop, color] of stops) {
      grad.addColorStop(stop, color);
    }
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, s, s);
    const tex = new THREE.CanvasTexture(cvs);
    tex.needsUpdate = true;
    return tex;
  }

  // Procedural frosted-aurora 4D Space-Time Prism wavefront glass curtain texture
  function makePrismWaveTexture(THREE) {
    const cvs = document.createElement('canvas');
    cvs.width = 64;
    cvs.height = 256;
    const ctx = cvs.getContext('2d');
    const vGrad = ctx.createLinearGradient(0, 0, 0, 256);
    vGrad.addColorStop(0.0, 'rgba(186, 230, 253, 0.52)');
    vGrad.addColorStop(0.04, 'rgba(56, 189, 248, 0.22)');
    vGrad.addColorStop(0.55, 'rgba(30, 108, 178, 0.08)');
    vGrad.addColorStop(0.94, 'rgba(56, 189, 248, 0.28)');
    vGrad.addColorStop(1.0, 'rgba(224, 242, 254, 0.72)');
    ctx.fillStyle = vGrad;
    ctx.fillRect(0, 0, 64, 256);
    // Subtle precision horizontal telemetry scanlines
    ctx.fillStyle = 'rgba(186, 230, 253, 0.08)';
    for (let y = 16; y < 248; y += 16) {
      ctx.fillRect(0, y, 64, 1);
    }
    const tex = new THREE.CanvasTexture(cvs);
    tex.needsUpdate = true;
    return tex;
  }

  // Curated aerospace optical palette (high contrast, refined champagne-electrum P1, surgical coral P0, quiet titanium-ice P2)
  function tierColorHex(tier, dimmed) {
    if (dimmed) return 0x17263d;
    if (tier === 'P0') return 0xff4d6d;
    if (tier === 'P1') return 0xe5b769;
    return 0x4d9de0;
  }

  function tierGlowHex(tier, dimmed) {
    if (dimmed) return 0x1e3352;
    if (tier === 'P0') return 0xff8098;
    if (tier === 'P1') return 0xf8dba0;
    return 0x7dd3fc;
  }

  function tierCoreHex(tier, dimmed) {
    if (dimmed) return 0x263b5c;
    if (tier === 'P0') return 0xffe4ea;
    if (tier === 'P1') return 0xfff5de;
    return 0xcce8ff;
  }

  function tierBaseOpacity(tier, isDim, isFocus) {
    if (isDim) return 0.14;
    if (isFocus) return 0.96;
    if (tier === 'P0') return 0.88;
    if (tier === 'P1') return 0.72;
    return 0.42;
  }

  function mount(webglHost, css3dView, css3dCamera, stageEl, callbacks) {
    const cb = callbacks || {};
    const THREE = window.THREE;
    const I18N = window.ArgusI18n;
    const t3 = (k, vars, fb) => (I18N && typeof I18N.t === 'function' ? I18N.t(k, vars) : fb);
    if (!THREE || !webglHost || !css3dView || !css3dCamera) {
      if (cb.onFallback) cb.onFallback(t3('jarvis3d.notReady', null, 'Three.js 或三维舞台容器未就绪'));
      return null;
    }

    const reducedMotion = Boolean(
      window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );

    let renderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch (err) {
      if (cb.onFallback) cb.onFallback(t3('jarvis3d.initFailed', { msg: err.message || err }, `WebGL 初始化失败：${err.message || err}`));
      return null;
    }

    // Shared geometries (never disposed per-frame; freed cleanly in destroy())
    const sharedPillarGeo = makeOpticalSpireGeo(THREE, 0.088, 0.036);
    const sharedFilamentGeo = makeFilamentGeo(THREE);
    const sharedBeaconGeo = new THREE.IcosahedronGeometry(0.092, 0);
    const sharedPadGeo = new THREE.RingGeometry(0.14, 0.21, 24);
    const sharedWaveHaloGeo = new THREE.RingGeometry(0.24, 0.34, 28);
    const sharedQuadGeo = makeQuadGeo(THREE);
    const sharedGeos = new Set([
      sharedPillarGeo,
      sharedFilamentGeo,
      sharedBeaconGeo,
      sharedPadGeo,
      sharedWaveHaloGeo,
      sharedQuadGeo,
    ]);

    // Shared procedural optical CanvasTextures (zero external CDN, freed in destroy())
    const sharedTextures = new Set();
    let crownGlowTex = null;
    let floorGlowTex = null;
    let corePlasmaTex = null;
    let prismWaveTex = null;

    function buildOpticalTextures() {
      for (const t of sharedTextures) {
        if (t && typeof t.dispose === 'function') t.dispose();
      }
      sharedTextures.clear();
      crownGlowTex = makeRadialGlowTexture(THREE, 128, [
        [0.0, 'rgba(255, 255, 255, 1.0)'],
        [0.14, 'rgba(255, 255, 255, 0.78)'],
        [0.34, 'rgba(255, 255, 255, 0.28)'],
        [0.65, 'rgba(255, 255, 255, 0.06)'],
        [1.0, 'rgba(255, 255, 255, 0.0)'],
      ]);
      floorGlowTex = makeRadialGlowTexture(THREE, 256, [
        [0.0, 'rgba(56, 189, 248, 0.26)'],
        [0.24, 'rgba(24, 96, 178, 0.16)'],
        [0.56, 'rgba(12, 42, 86, 0.08)'],
        [0.84, 'rgba(6, 18, 38, 0.02)'],
        [1.0, 'rgba(4, 7, 14, 0.0)'],
      ]);
      corePlasmaTex = makeRadialGlowTexture(THREE, 128, [
        [0.0, 'rgba(224, 246, 255, 0.96)'],
        [0.18, 'rgba(125, 211, 252, 0.62)'],
        [0.45, 'rgba(30, 128, 214, 0.22)'],
        [0.78, 'rgba(14, 52, 108, 0.05)'],
        [1.0, 'rgba(4, 7, 14, 0.0)'],
      ]);
      prismWaveTex = makePrismWaveTexture(THREE);
      sharedTextures.add(crownGlowTex);
      sharedTextures.add(floorGlowTex);
      sharedTextures.add(corePlasmaTex);
      sharedTextures.add(prismWaveTex);
    }
    buildOpticalTextures();

    const state = {
      width: Math.max(320, webglHost.clientWidth || 1200),
      height: Math.max(340, webglHost.clientHeight || 480),
      mode: 'panorama', // 'panorama' | 'hall' | 'focus' | 'inspect' | 'compare'
      formation: 'arc', // 'arc' | 'corridor'
      projection: 'radial', // 'radial' | 'prism'
      speaking: false,
      destroyed: false,
      contextLost: false,
      active3D: true,
      clockT: 0,
      // Spherical 3D orbit camera centered on targetLookAt
      yaw: 0.18,
      pitch: 0.48,
      radius: 21.8,
      targetYaw: 0.18,
      targetPitch: 0.48,
      targetRadius: 21.8,
      lookAt: new THREE.Vector3(0, -1.35, -0.4),
      targetLookAt: new THREE.Vector3(0, -1.35, -0.4),
      hoverX: 0,
      hoverY: 0,
      pointerClientX: -9999,
      pointerClientY: -9999,
      pointerInside: false,
      pointerTarget: null,
      hostRect: null,
      hostRectDirty: true,
      pickDirty: false,
      lastPickMs: 0,
      pickCooldownUntil: 0,
      hoverSource: '',
      hoverClearTimer: 0,
      // Pointer orbit drag state (with strict multi-pointer isolation + pointerCapture tracking)
      dragging: false,
      activePointerId: null,
      pointerCaptureHeld: false,
      dragStartX: 0,
      dragStartY: 0,
      lastX: 0,
      lastY: 0,
      dragMoved: false,
      // Active CSS3D panel descriptors (modes: hall / focus / inspect / compare)
      panels: [],
      // Active 4D Global Panorama scene data
      panorama: null, // { projection, items, links, sectors, timeCursor, timeMode, selectedId, hoveredId, highlightFilterActive }
      panoNodeMap: new Map(), // id -> { item, pillarMesh, beaconMesh, padMesh, waveHaloMesh, pillarMat, beaconMat, padMat, haloMat }
      panoLinkEntries: [], // [{ lk, line, mat }] — built once per layout, toggled in-place with ZERO allocation during 4D playback!
      linkBuildCount: 0,
      hoveredId: '',
      hoveredCandidates: [],
      frameCount: 0,
      lastProjEmitMs: 0,
      lastOverlaySig: '',
      userMovedCamera: false,
      presetAspect: 0,
    };

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(state.width, state.height, false);
    renderer.domElement.className = 'spatial-webgl-canvas';
    renderer.domElement.setAttribute('aria-hidden', 'true');
    webglHost.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x04070e);

    const camera = new THREE.PerspectiveCamera(44, state.width / state.height, 0.1, 220);

    const deckGroup = new THREE.Group();
    const coreGroup = new THREE.Group();
    const anchorGroup = new THREE.Group(); // Card mode floor pads + tethers
    const panoDeckGroup = new THREE.Group(); // Panorama sector/time floor overlays + wavefront
    const panoNodesGroup = new THREE.Group(); // All 110+ optical spires & bokeh beacons
    const panoLinksGroup = new THREE.Group(); // Cluster, topic, and entity-timeline 3D optical arcs
    const dustGroup = new THREE.Group();
    const pulseGroup = new THREE.Group();
    scene.add(
      deckGroup,
      coreGroup,
      anchorGroup,
      panoDeckGroup,
      panoNodesGroup,
      panoLinksGroup,
      dustGroup,
      pulseGroup
    );

    let coreOuter = null;
    let coreInner = null;
    let coreRingA = null;
    let coreRingB = null;
    let astrolabeCalipers = [];
    let dustPoints = null;
    let pulseRings = [];
    let beamMats = [];
    let wavefrontRingMesh = null;
    let wavefrontPrismGroup = null;
    let rafId = 0;

    function buildBaseEnvironment() {
      disposeObjectTree(deckGroup, sharedGeos, sharedTextures);
      disposeObjectTree(coreGroup, sharedGeos, sharedTextures);
      disposeObjectTree(pulseGroup, sharedGeos, sharedTextures);
      pulseRings = [];

      // Soft studio atmospheric radial floor halo (eliminates flat black box feel!)
      const floorHalo = new THREE.Mesh(
        sharedQuadGeo,
        new THREE.MeshBasicMaterial({
          map: floorGlowTex,
          transparent: true,
          opacity: 0.92,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
          side: THREE.DoubleSide,
        })
      );
      floorHalo.rotation.x = -Math.PI / 2;
      floorHalo.position.set(0, FLOOR_Y + 0.006, 0);
      floorHalo.scale.set(36, 36, 1);
      deckGroup.add(floorHalo);

      // Radially fading precision coordinate field (smoothly dissolves into deep obsidian — ZERO hard square edge!)
      const gPos = [];
      const gCol = [];
      const maxFadeR = 20.5;
      const pushFadeSeg = (x0, z0, x1, z1) => {
        const steps = 6;
        for (let s = 0; s < steps; s++) {
          const t0 = s / steps;
          const t1 = (s + 1) / steps;
          const ax = x0 + (x1 - x0) * t0;
          const az = z0 + (z1 - z0) * t0;
          const bx = x0 + (x1 - x0) * t1;
          const bz = z0 + (z1 - z0) * t1;
          const fa = Math.pow(Math.max(0, 1 - Math.hypot(ax, az) / maxFadeR), 1.85);
          const fb = Math.pow(Math.max(0, 1 - Math.hypot(bx, bz) / maxFadeR), 1.85);
          if (fa < 0.01 && fb < 0.01) continue;
          gPos.push(ax, FLOOR_Y, az, bx, FLOOR_Y, bz);
          gCol.push(0.11 * fa, 0.28 * fa, 0.48 * fa, 0.11 * fb, 0.28 * fb, 0.48 * fb);
        }
      };
      for (let x = -18; x <= 18; x += 2.25) pushFadeSeg(x, -18, x, 18);
      for (let z = -18; z <= 18; z += 2.25) pushFadeSeg(-18, z, 18, z);
      const gridGeo = new THREE.BufferGeometry();
      gridGeo.setAttribute('position', new THREE.Float32BufferAttribute(gPos, 3));
      gridGeo.setAttribute('color', new THREE.Float32BufferAttribute(gCol, 3));
      deckGroup.add(
        new THREE.LineSegments(
          gridGeo,
          new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.72, depthWrite: false })
        )
      );

      // Precision Aerospace Gyroscope Telemetry Core (clean luminous orb + razor-thin orbital rings)
      coreGroup.position.set(0, FLOOR_Y + 0.78, 0);
      const coreGlow = new THREE.Sprite(
        new THREE.SpriteMaterial({
          map: corePlasmaTex,
          color: 0xbae6fd,
          transparent: true,
          opacity: 0.92,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        })
      );
      coreGlow.scale.set(2.35, 2.35, 1);
      coreGroup.add(coreGlow);

      const coreGeo = new THREE.IcosahedronGeometry(0.28, 0);
      coreInner = new THREE.Mesh(
        coreGeo,
        new THREE.MeshBasicMaterial({ color: 0xe0f2fe, transparent: true, opacity: 0.92 })
      );
      coreGroup.add(coreInner);

      const outerEdgeGeo = new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(0.56, 0));
      coreOuter = new THREE.LineSegments(
        outerEdgeGeo,
        new THREE.LineBasicMaterial({ color: 0x7dd3fc, transparent: true, opacity: 0.48, blending: THREE.AdditiveBlending })
      );
      coreGroup.add(coreOuter);

      coreRingA = new THREE.Mesh(
        new THREE.TorusGeometry(0.96, 0.011, 8, 96),
        new THREE.MeshBasicMaterial({ color: 0x93c5fd, transparent: true, opacity: 0.68, blending: THREE.AdditiveBlending })
      );
      coreRingA.rotation.x = Math.PI / 2.25;
      coreGroup.add(coreRingA);

      coreRingB = new THREE.Mesh(
        new THREE.TorusGeometry(1.42, 0.008, 8, 96),
        new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.42, blending: THREE.AdditiveBlending })
      );
      coreRingB.rotation.set(Math.PI / 3.1, 0.45, 0);
      coreGroup.add(coreRingB);

      // Voice acoustic floor pulse rings
      for (let i = 0; i < 3; i++) {
        const ring = new THREE.Mesh(
          new THREE.RingGeometry(1.18, 1.26, 72),
          new THREE.MeshBasicMaterial({
            color: 0x7dd3fc,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.0,
            blending: THREE.AdditiveBlending,
          })
        );
        ring.rotation.x = -Math.PI / 2;
        ring.position.set(0, FLOOR_Y + 0.08, 0);
        ring.userData = { phase: i * 0.33 };
        pulseGroup.add(ring);
        pulseRings.push(ring);
      }
    }

    function buildSpatialDust() {
      disposeObjectTree(dustGroup, sharedGeos, sharedTextures);
      const count = 110;
      const positions = new Float32Array(count * 3);
      for (let i = 0; i < count; i++) {
        const s1 = Math.sin((i + 1) * 12.9898) * 43758.5453;
        const s2 = Math.sin((i + 1) * 78.233) * 43758.5453;
        const s3 = Math.sin((i + 1) * 39.425) * 43758.5453;
        const f1 = s1 - Math.floor(s1);
        const f2 = s2 - Math.floor(s2);
        const f3 = s3 - Math.floor(s3);
        positions[i * 3] = (f1 - 0.5) * 34;
        positions[i * 3 + 1] = FLOOR_Y + 0.7 + f2 * 9.5;
        positions[i * 3 + 2] = 10 - f3 * 30;
      }
      const geo = new THREE.BufferGeometry();
      geo.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
      dustPoints = new THREE.Points(
        geo,
        new THREE.PointsMaterial({
          color: 0x93c5fd,
          size: 0.06,
          transparent: true,
          opacity: 0.32,
          sizeAttenuation: true,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        })
      );
      dustGroup.add(dustPoints);
    }

    /* ===================== 4D GLOBAL PANORAMA BUILDERS ===================== */

    function rebuildPanoramaScene() {
      disposeObjectTree(panoDeckGroup, sharedGeos, sharedTextures);
      disposeObjectTree(panoNodesGroup, sharedGeos, sharedTextures);
      disposeObjectTree(panoLinksGroup, sharedGeos, sharedTextures);
      state.panoNodeMap.clear();
      astrolabeCalipers = [];
      wavefrontRingMesh = null;
      wavefrontPrismGroup = null;

      const pano = state.panorama;
      if (!pano || state.mode !== 'panorama') {
        panoDeckGroup.visible = false;
        panoNodesGroup.visible = false;
        panoLinksGroup.visible = false;
        return;
      }

      panoDeckGroup.visible = true;
      panoNodesGroup.visible = true;
      panoLinksGroup.visible = true;
      coreGroup.visible = pano.projection === 'radial';
      coreGroup.position.set(0, FLOOR_Y + 0.78, 0);

      // 1. Build Projection-Specific 4D Floor Scale, Vernier Compass & Wavefront
      if (pano.projection === 'radial') {
        // Precision concentric astrolabe orbital rings (delicate hairline hierarchy)
        const ringDefs = [
          { r: 2.35, col: 0x3b82f6, op: 0.24 },
          { r: RADIAL_INNER, col: 0x38bdf8, op: 0.36 },
          { r: RADIAL_INNER + (RADIAL_OUTER - RADIAL_INNER) * 0.38, col: 0x7dd3fc, op: 0.56 }, // 72h widened optical ring
          { r: RADIAL_INNER + (RADIAL_OUTER - RADIAL_INNER) * 0.69, col: 0x38bdf8, op: 0.30 },
          { r: RADIAL_OUTER, col: 0x93c5fd, op: 0.52 },
          { r: 11.78, col: 0x38bdf8, op: 0.28 },
          { r: 12.45, col: 0x1e3a5f, op: 0.22 },
        ];
        for (const rd of ringDefs) {
          panoDeckGroup.add(
            new THREE.Line(
              makeRingLine(THREE, rd.r, FLOOR_Y + 0.03, 128),
              new THREE.LineBasicMaterial({ color: rd.col, transparent: true, opacity: rd.op, blending: THREE.AdditiveBlending })
            )
          );
        }

        // 360° Aerospace Vernier Compass Degree Ticks (every 5° minor, every 30° major)
        const tickPos = [];
        const tickCol = [];
        for (let deg = 0; deg < 360; deg += 5) {
          const a = (deg * Math.PI) / 180;
          const isMajor = deg % 30 === 0;
          const r0 = 11.78;
          const r1 = isMajor ? 12.24 : 11.98;
          tickPos.push(
            Math.sin(a) * r0, FLOOR_Y + 0.035, Math.cos(a) * r0,
            Math.sin(a) * r1, FLOOR_Y + 0.035, Math.cos(a) * r1
          );
          const lum = isMajor ? 0.68 : 0.26;
          tickCol.push(0.45 * lum, 0.78 * lum, 1.0 * lum, 0.25 * lum, 0.58 * lum, 0.92 * lum);
        }
        const tickGeo = new THREE.BufferGeometry();
        tickGeo.setAttribute('position', new THREE.Float32BufferAttribute(tickPos, 3));
        tickGeo.setAttribute('color', new THREE.Float32BufferAttribute(tickCol, 3));
        panoDeckGroup.add(
          new THREE.LineSegments(
            tickGeo,
            new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.85, blending: THREE.AdditiveBlending })
          )
        );

        // Two counter-rotating subtle translucent azimuth caliper arcs (museum-grade instrument polish)
        const caliperSpecs = [
          { r: 12.16, start: 18, end: 72, speed: 0.032, op: 0.42 },
          { r: 12.16, start: 198, end: 252, speed: 0.032, op: 0.42 },
          { r: RADIAL_INNER - 0.35, start: 110, end: 175, speed: -0.055, op: 0.34 },
        ];
        for (const cs of caliperSpecs) {
          const arc = new THREE.Line(
            makeRingLine(THREE, cs.r, FLOOR_Y + 0.045, 36, cs.start, cs.end),
            new THREE.LineBasicMaterial({ color: 0xbae6fd, transparent: true, opacity: cs.op, blending: THREE.AdditiveBlending })
          );
          arc.userData = { rotSpeed: cs.speed };
          panoDeckGroup.add(arc);
          astrolabeCalipers.push(arc);
        }

        // Fixed sector boundary spokes + subtle muted stone perimeter for the 0-hit Blind-Spot arc
        const spokePos = [];
        const spokeCol = [];
        for (const sec of pano.sectors || []) {
          const a = sec.startAngle;
          spokePos.push(
            Math.sin(a) * 2.35, FLOOR_Y + 0.038, Math.cos(a) * 2.35,
            Math.sin(a) * 11.78, FLOOR_Y + 0.038, Math.cos(a) * 11.78
          );
          spokeCol.push(0.16, 0.42, 0.72, 0.36, 0.72, 0.98);
          if (sec.isBlindGroup) {
            const startDeg = (sec.startAngle * 180) / Math.PI;
            const endDeg = (sec.endAngle * 180) / Math.PI;
            for (const rr of [RADIAL_INNER + 0.15, (RADIAL_INNER + RADIAL_OUTER) * 0.5, RADIAL_OUTER]) {
              panoDeckGroup.add(
                new THREE.Line(
                  makeRingLine(THREE, rr, FLOOR_Y + 0.05, 28, startDeg, endDeg),
                  new THREE.LineBasicMaterial({ color: 0x94a3b8, transparent: true, opacity: 0.36 })
                )
              );
            }
          }
        }
        if (spokePos.length) {
          const spGeo = new THREE.BufferGeometry();
          spGeo.setAttribute('position', new THREE.Float32BufferAttribute(spokePos, 3));
          spGeo.setAttribute('color', new THREE.Float32BufferAttribute(spokeCol, 3));
          panoDeckGroup.add(
            new THREE.LineSegments(
              spGeo,
              new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.48, blending: THREE.AdditiveBlending })
            )
          );
        }

        // Refined Optical 4D Temporal Wavefront Ring (razor-crisp core ring + subtle soft outer aura)
        wavefrontRingMesh = new THREE.Group();
        const wfCore = new THREE.Mesh(
          new THREE.RingGeometry(0.992, 1.008, 128),
          new THREE.MeshBasicMaterial({
            color: 0xbae6fd,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.76,
            blending: THREE.AdditiveBlending,
            depthWrite: false,
          })
        );
        wfCore.rotation.x = -Math.PI / 2;
        const wfSoft = new THREE.Mesh(
          new THREE.RingGeometry(0.965, 1.032, 128),
          new THREE.MeshBasicMaterial({
            color: 0x38bdf8,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.16,
            blending: THREE.AdditiveBlending,
            depthWrite: false,
          })
        );
        wfSoft.rotation.x = -Math.PI / 2;
        wavefrontRingMesh.add(wfSoft, wfCore);
        wavefrontRingMesh.position.y = FLOOR_Y + 0.075;
        const initR = RADIAL_INNER + (pano.timeCursor ?? 1) * (RADIAL_OUTER - RADIAL_INNER);
        wavefrontRingMesh.scale.setScalar(initR);
        panoDeckGroup.add(wavefrontRingMesh);
      } else {
        // Projection B: 4D Space-Time Prism Tunnel (X = Domain Lanes, Y = Value Score, Z = Real Time Flow!)
        const xMin = -13.2;
        const xMax = 13.2;
        const lanePts = [];
        const lanes = pano.prismLanes || [];
        for (const ln of lanes) {
          lanePts.push(
            new THREE.Vector3(ln.xEdge, FLOOR_Y + 0.04, PRISM_Z_MIN),
            new THREE.Vector3(ln.xEdge, FLOOR_Y + 0.04, PRISM_Z_MAX)
          );
        }
        lanePts.push(
          new THREE.Vector3(xMax, FLOOR_Y + 0.04, PRISM_Z_MIN),
          new THREE.Vector3(xMax, FLOOR_Y + 0.04, PRISM_Z_MAX)
        );
        panoDeckGroup.add(
          new THREE.LineSegments(
            new THREE.BufferGeometry().setFromPoints(lanePts),
            new THREE.LineBasicMaterial({ color: 0x3b82f6, transparent: true, opacity: 0.34, blending: THREE.AdditiveBlending })
          )
        );

        // Date Isochrone floor cross-lines along Z + delicate left vertical scale ticks
        const isoPts = [];
        for (const tk of pano.timeTicks || []) {
          const zPos = PRISM_Z_MIN + tk.tNorm * (PRISM_Z_MAX - PRISM_Z_MIN);
          isoPts.push(
            new THREE.Vector3(xMin - 0.6, FLOOR_Y + 0.05, zPos),
            new THREE.Vector3(xMax, FLOOR_Y + 0.05, zPos)
          );
        }
        if (isoPts.length) {
          panoDeckGroup.add(
            new THREE.LineSegments(
              new THREE.BufferGeometry().setFromPoints(isoPts),
              new THREE.LineBasicMaterial({ color: 0x7dd3fc, transparent: true, opacity: 0.38, blending: THREE.AdditiveBlending })
            )
          );
        }

        // Translucent Frosted-Aurora 4D Time-Slice Wavefront Glass Frame gliding along Z!
        wavefrontPrismGroup = new THREE.Group();
        const frameW = xMax - xMin;
        const frameH = 5.4;
        const glassMesh = new THREE.Mesh(
          sharedQuadGeo,
          new THREE.MeshBasicMaterial({
            map: prismWaveTex,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.85,
            blending: THREE.AdditiveBlending,
            depthWrite: false,
          })
        );
        glassMesh.scale.set(frameW, frameH, 1);
        glassMesh.position.set(0, FLOOR_Y + frameH * 0.5, 0);
        wavefrontPrismGroup.add(glassMesh);

        const hw = frameW * 0.5;
        const borderPts = [
          new THREE.Vector3(-hw, FLOOR_Y + 0.05, 0),
          new THREE.Vector3(hw, FLOOR_Y + 0.05, 0),
          new THREE.Vector3(hw, FLOOR_Y + frameH, 0),
          new THREE.Vector3(-hw, FLOOR_Y + frameH, 0),
          new THREE.Vector3(-hw, FLOOR_Y + 0.05, 0),
        ];
        wavefrontPrismGroup.add(
          new THREE.Line(
            new THREE.BufferGeometry().setFromPoints(borderPts),
            new THREE.LineBasicMaterial({ color: 0xbae6fd, transparent: true, opacity: 0.72, blending: THREE.AdditiveBlending })
          )
        );
        const initZ = PRISM_Z_MIN + (pano.timeCursor ?? 1) * (PRISM_Z_MAX - PRISM_Z_MIN);
        wavefrontPrismGroup.position.z = initZ;
        panoDeckGroup.add(wavefrontPrismGroup);
      }

      // 2. Build All 110+–240+ Volumetric Optical Spires + Inner Fiber Cores + Bokeh Glow Crowns + Floor Pools!
      for (const item of pano.items || []) {
        const isDim = pano.highlightFilterActive && !item.matched;
        const col = tierColorHex(item.tier, isDim);
        const glowCol = tierGlowHex(item.tier, isDim);
        const coreCol = tierCoreHex(item.tier, isDim);
        const isFocus = item.id === pano.selectedId || item.id === state.hoveredId;
        const rScale = item.tier === 'P0' ? 1.28 : (item.tier === 'P1' ? 0.96 : 0.72);
        const baseOp = tierBaseOpacity(item.tier, isDim, isFocus);

        // Translucent vertically-graded crystalline outer sheath
        const pillarMat = new THREE.MeshBasicMaterial({
          color: col,
          vertexColors: true,
          transparent: true,
          opacity: baseOp,
          blending: item.tier === 'P2' && !isFocus ? THREE.NormalBlending : THREE.AdditiveBlending,
          depthWrite: false,
        });
        const pillarMesh = new THREE.Mesh(sharedPillarGeo, pillarMat);
        pillarMesh.position.set(item.x, FLOOR_Y + 0.04, item.z);
        pillarMesh.scale.set(rScale, item.pillarH, rScale);

        // Hair-thin incandescent inner fiber-optic core filament
        const filamentMat = new THREE.LineBasicMaterial({
          color: isFocus ? 0xffffff : coreCol,
          vertexColors: true,
          transparent: true,
          opacity: isDim ? 0.08 : (isFocus ? 0.98 : (item.tier === 'P0' ? 0.90 : (item.tier === 'P1' ? 0.68 : 0.28))),
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        });
        const filamentLine = new THREE.Line(sharedFilamentGeo, filamentMat);
        filamentLine.position.set(item.x, FLOOR_Y + 0.04, item.z);
        filamentLine.scale.set(1, item.pillarH, 1);

        // Precision diamond micro-prism crown (slender & jewel-like, NOT clunky icosahedron ball!)
        const beaconMat = new THREE.MeshBasicMaterial({
          color: isFocus ? 0xffffff : coreCol,
          transparent: true,
          opacity: isDim ? 0.18 : (item.tier === 'P2' ? 0.72 : 0.96),
          blending: THREE.AdditiveBlending,
        });
        const beaconMesh = new THREE.Mesh(sharedBeaconGeo, beaconMat);
        const bScale = (item.tier === 'P0' ? 1.22 : (item.tier === 'P1' ? 0.92 : 0.64)) * (isFocus ? 1.4 : 1);
        beaconMesh.position.set(item.x, FLOOR_Y + 0.04 + item.pillarH + 0.09, item.z);
        beaconMesh.scale.set(bScale * 0.85, bScale * 1.28, bScale * 0.85);

        // Soft multi-stop Gaussian bokeh glow halo sprite at the crown!
        const glowScaleBase = item.tier === 'P0' ? 1.32 : (item.tier === 'P1' ? 0.78 : 0.42);
        const glowMat = new THREE.SpriteMaterial({
          map: crownGlowTex,
          color: isFocus ? 0xffffff : glowCol,
          transparent: true,
          opacity: isDim ? 0.08 : (isFocus ? 0.98 : (item.tier === 'P0' ? 0.88 : (item.tier === 'P1' ? 0.58 : 0.30))),
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        });
        const glowSprite = new THREE.Sprite(glowMat);
        glowSprite.position.set(item.x, FLOOR_Y + 0.04 + item.pillarH + 0.1, item.z);
        glowSprite.scale.setScalar(glowScaleBase * (isFocus ? 1.45 : 1.0));

        // Delicate precision base reticle ring (and subtle light reflection pool for P0)
        const padMat = new THREE.MeshBasicMaterial({
          color: col,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: isDim ? 0.06 : (item.tier === 'P0' ? 0.62 : (item.tier === 'P1' ? 0.34 : 0.18)),
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        });
        const padMesh = new THREE.Mesh(sharedPadGeo, padMat);
        padMesh.rotation.x = -Math.PI / 2;
        padMesh.position.set(item.x, FLOOR_Y + 0.055, item.z);
        padMesh.scale.setScalar(item.tier === 'P0' ? 1.45 : 1.0);

        // Arrival pulse halo (ONLY lights up when node is inside current 4D wavefront arrival window or hovered!)
        const haloMat = new THREE.MeshBasicMaterial({
          color: item.tier === 'P0' ? 0xffa6b8 : 0xbae6fd,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: item.isWavefront && !isDim ? 0.78 : 0.0,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        });
        const waveHaloMesh = new THREE.Mesh(sharedWaveHaloGeo, haloMat);
        waveHaloMesh.rotation.x = -Math.PI / 2;
        waveHaloMesh.position.set(item.x, FLOOR_Y + 0.04 + item.pillarH, item.z);

        const vis = Boolean(item.visibleAtT);
        pillarMesh.visible = vis;
        filamentLine.visible = vis;
        beaconMesh.visible = vis;
        glowSprite.visible = vis;
        padMesh.visible = vis;
        waveHaloMesh.visible = vis && (item.isWavefront || isFocus);

        panoNodesGroup.add(pillarMesh, filamentLine, beaconMesh, glowSprite, padMesh, waveHaloMesh);
        state.panoNodeMap.set(item.id, {
          item,
          pillarMesh,
          filamentLine,
          beaconMesh,
          glowSprite,
          padMesh,
          waveHaloMesh,
          pillarMat,
          filamentMat,
          beaconMat,
          glowMat,
          padMat,
          haloMat,
          glowScaleBase,
        });
      }

      buildPanoramaLinkMeshes();
    }

    // Build all luminous gradient link geometries ONCE per layout; 4D playback & hover ONLY mutate visibility/opacity in-place!
    function buildPanoramaLinkMeshes() {
      disposeObjectTree(panoLinksGroup, sharedGeos, sharedTextures);
      state.panoLinkEntries = [];
      const pano = state.panorama;
      if (!pano || state.mode !== 'panorama') return;
      state.linkBuildCount += 1;

      const allItemMap = new Map();
      for (const it of pano.items || []) allItemMap.set(it.id, it);

      for (const lk of pano.links || []) {
        const a = allItemMap.get(lk.source);
        const b = allItemMap.get(lk.target);
        if (!a || !b) continue;

        const col = lk.kind === 'cluster' ? 0xff6b86 : (lk.kind === 'entity_timeline' ? 0xe5b769 : 0x56a8ec);
        const yA = FLOOR_Y + 0.04 + a.pillarH + 0.1;
        const yB = FLOOR_Y + 0.04 + b.pillarH + 0.1;
        const dist = Math.hypot(a.x - b.x, a.z - b.z);
        const archLift = Math.min(3.4, 0.82 + dist * 0.19);
        const p0 = new THREE.Vector3(a.x, yA, a.z);
        const p3 = new THREE.Vector3(b.x, yB, b.z);
        const p1 = new THREE.Vector3(a.x + (b.x - a.x) * 0.33, Math.max(yA, yB) + archLift, a.z + (b.z - a.z) * 0.33);
        const p2 = new THREE.Vector3(a.x + (b.x - a.x) * 0.67, Math.max(yA, yB) + archLift, a.z + (b.z - a.z) * 0.67);

        const mat = new THREE.LineBasicMaterial({
          color: col,
          vertexColors: true,
          transparent: true,
          opacity: 0.0,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        });
        const line = new THREE.Line(makeGradientBezierGeo(THREE, p0, p1, p2, p3, 30), mat);
        line.visible = false;
        panoLinksGroup.add(line);
        state.panoLinkEntries.push({ lk, line, mat });
      }
      syncPanoramaLinkVisibility();
    }

    function syncPanoramaLinkVisibility() {
      const pano = state.panorama;
      if (!pano || state.mode !== 'panorama') return;
      const focusId = state.hoveredId || pano.selectedId || '';

      for (const entry of state.panoLinkEntries) {
        const { lk, line, mat } = entry;
        const recA = state.panoNodeMap.get(lk.source);
        const recB = state.panoNodeMap.get(lk.target);
        const a = recA && recA.item && recA.item.visibleAtT ? recA.item : null;
        const b = recB && recB.item && recB.item.visibleAtT ? recB.item : null;
        if (!a || !b) {
          line.visible = false;
          continue; // Strict 0 future leakage & 0 per-frame Map allocations!
        }

        const touchesFocus = Boolean(focusId && (lk.source === focusId || lk.target === focusId));
        const bothMatched = !pano.highlightFilterActive || (a.matched && b.matched);

        let op = 0.0;
        if (lk.kind === 'cluster') {
          op = touchesFocus ? 0.92 : (bothMatched ? 0.72 : 0.16);
        } else if (lk.kind === 'entity_timeline') {
          op = touchesFocus ? 0.88 : (pano.highlightFilterActive && bothMatched ? 0.62 : 0.0);
        } else {
          op = touchesFocus ? 0.78 : (bothMatched ? 0.18 : 0.06);
        }
        line.visible = op > 0.02;
        if (line.visible) mat.opacity = op;
      }
    }

    // Fast in-place 4D time update during playback / scrubbing (STRICTLY 0 geometry/material allocations!)
    function updatePanoramaTimeState(timeCursor, itemsUpdate, sectorsUpdate, lanesUpdate) {
      const pano = state.panorama;
      if (!pano) return;
      pano.timeCursor = timeCursor;
      if (Array.isArray(sectorsUpdate)) pano.sectors = sectorsUpdate;
      if (Array.isArray(lanesUpdate)) pano.prismLanes = lanesUpdate;
      if (Array.isArray(itemsUpdate)) {
        pano.items = itemsUpdate;
        for (const it of itemsUpdate) {
          const entry = state.panoNodeMap.get(it.id);
          if (!entry) continue;
          entry.item = it;
          const isDim = pano.highlightFilterActive && !it.matched;
          const isFocus = it.id === pano.selectedId || it.id === state.hoveredId;
          const vis = Boolean(it.visibleAtT);
          entry.pillarMesh.visible = vis;
          entry.filamentLine.visible = vis;
          entry.beaconMesh.visible = vis;
          entry.glowSprite.visible = vis;
          entry.padMesh.visible = vis;
          entry.waveHaloMesh.visible = vis && (it.isWavefront || isFocus);
          entry.haloMat.opacity = it.isWavefront && !isDim ? 0.78 : (isFocus ? 0.72 : 0.0);
          entry.pillarMat.opacity = tierBaseOpacity(it.tier, isDim, isFocus);
          entry.filamentMat.opacity = isDim ? 0.08 : (isFocus ? 0.98 : (it.tier === 'P0' ? 0.90 : (it.tier === 'P1' ? 0.68 : 0.28)));
          entry.glowMat.opacity = isDim ? 0.08 : (isFocus ? 0.98 : (it.tier === 'P0' ? 0.88 : (it.tier === 'P1' ? 0.58 : 0.30)));
        }
      }
      if (wavefrontRingMesh) {
        const rWave = RADIAL_INNER + timeCursor * (RADIAL_OUTER - RADIAL_INNER);
        wavefrontRingMesh.scale.setScalar(rWave);
      }
      if (wavefrontPrismGroup) {
        wavefrontPrismGroup.position.z = PRISM_Z_MIN + timeCursor * (PRISM_Z_MAX - PRISM_Z_MIN);
      }
      syncPanoramaLinkVisibility();
      emitProjectedOverlay(true);
    }

    /* ===================== CARD MODE ANCHORS (HALL / FOCUS / INSPECT / COMPARE) ===================== */

    function tierHexCard(tier, role) {
      if (role === 'compare-right') return 0xf59e0b;
      if (role === 'wing-right') return 0x10b981;
      if (tier === 'P0') return 0xf87171;
      if (tier === 'P1') return 0xfbbf24;
      return 0x38bdf8;
    }

    function rebuildPanelAnchors() {
      disposeObjectTree(anchorGroup, sharedGeos, sharedTextures);
      beamMats = [];
      if (state.mode === 'panorama') {
        anchorGroup.visible = false;
        return;
      }
      anchorGroup.visible = true;
      coreGroup.visible = true;
      const deckCenterZ = -1.6;
      coreGroup.position.set(0, FLOOR_Y + 0.65, deckCenterZ);

      // Add concentric theater floor rings under card modes
      for (const [r, col, op] of [
        [2.2, 0x38bdf8, 0.74],
        [4.8, 0x0ea5e9, 0.52],
        [7.8, 0x38bdf8, 0.42],
        [11.2, 0x0284c7, 0.30],
      ]) {
        const ringLine = new THREE.Line(
          makeRingLine(THREE, r, FLOOR_Y + 0.03, 84),
          new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: op })
        );
        ringLine.position.z = deckCenterZ;
        anchorGroup.add(ringLine);
      }

      const deckCenter = new THREE.Vector3(0, FLOOR_Y + 0.65, deckCenterZ);
      const primaryAnchors = [];
      for (const p of state.panels) {
        const col = tierHexCard(p.tier, p.role);
        const isRear = p.role === 'rear';
        const padOp = isRear ? 0.28 : 0.68;
        const tetherOp = isRear ? 0.24 : 0.58;
        const halfH = ((p.hPx || 240) / CSS_SCALE) * 0.5;
        const bottomY = Math.max(FLOOR_Y + 0.15, p.y - halfH);

        const pad = new THREE.Mesh(
          new THREE.RingGeometry(isRear ? 0.55 : 0.88, isRear ? 0.64 : 1.02, 40),
          new THREE.MeshBasicMaterial({ color: col, side: THREE.DoubleSide, transparent: true, opacity: padOp })
        );
        pad.rotation.x = -Math.PI / 2;
        pad.position.set(p.x, FLOOR_Y + 0.07, p.z);
        anchorGroup.add(pad);

        const tetherMat = new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: tetherOp });
        tetherMat.userData = { baseOpacity: tetherOp };
        beamMats.push(tetherMat);
        anchorGroup.add(
          new THREE.Line(
            new THREE.BufferGeometry().setFromPoints([
              new THREE.Vector3(p.x, FLOOR_Y + 0.08, p.z),
              new THREE.Vector3(p.x, bottomY, p.z),
            ]),
            tetherMat
          )
        );

        if (!isRear) {
          const feedMat = new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: 0.34 });
          feedMat.userData = { baseOpacity: 0.34 };
          beamMats.push(feedMat);
          const mid = new THREE.Vector3(p.x * 0.5, FLOOR_Y + 0.55, (deckCenter.z + p.z) * 0.5);
          anchorGroup.add(
            new THREE.Line(
              makeBezierGeo(
                THREE,
                new THREE.Vector3(deckCenter.x, FLOOR_Y + 0.22, deckCenter.z),
                mid,
                new THREE.Vector3(p.x * 0.82, FLOOR_Y + 0.35, p.z),
                new THREE.Vector3(p.x, FLOOR_Y + 0.08, p.z),
                24
              ),
              feedMat
            )
          );
          primaryAnchors.push(p);
        }
      }

      if (state.mode === 'inspect') {
        const center = primaryAnchors.find((x) => x.role === 'inspect-center');
        const left = primaryAnchors.find((x) => x.role === 'wing-left');
        const right = primaryAnchors.find((x) => x.role === 'wing-right');
        if (center && left) {
          for (const dy of [0.65, -0.65]) {
            const m = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.72 });
            m.userData = { baseOpacity: 0.72 };
            beamMats.push(m);
            anchorGroup.add(
              new THREE.Line(
                makeBezierGeo(
                  THREE,
                  new THREE.Vector3(center.x - 3.6, center.y + dy, center.z),
                  new THREE.Vector3(center.x - 4.4, center.y + dy * 1.15, center.z - 0.6),
                  new THREE.Vector3(left.x + 2.1, left.y + dy * 1.05, left.z - 0.3),
                  new THREE.Vector3(left.x + 1.6, left.y + dy, left.z),
                  28
                ),
                m
              )
            );
          }
        }
        if (center && right) {
          for (const dy of [0.65, -0.65]) {
            const m = new THREE.LineBasicMaterial({ color: 0x10b981, transparent: true, opacity: 0.72 });
            m.userData = { baseOpacity: 0.72 };
            beamMats.push(m);
            anchorGroup.add(
              new THREE.Line(
                makeBezierGeo(
                  THREE,
                  new THREE.Vector3(center.x + 3.6, center.y + dy, center.z),
                  new THREE.Vector3(center.x + 4.4, center.y + dy * 1.15, center.z - 0.6),
                  new THREE.Vector3(right.x - 2.1, right.y + dy * 1.05, right.z - 0.3),
                  new THREE.Vector3(right.x - 1.6, right.y + dy, right.z),
                  28
                ),
                m
              )
            );
          }
        }
      } else if (state.mode === 'compare') {
        const left = primaryAnchors.find((x) => x.role === 'compare-left');
        const right = primaryAnchors.find((x) => x.role === 'compare-right');
        if (left && right) {
          const m = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.56 });
          m.userData = { baseOpacity: 0.56 };
          beamMats.push(m);
          anchorGroup.add(
            new THREE.Line(
              makeBezierGeo(
                THREE,
                new THREE.Vector3(left.x + 2.5, left.y, left.z),
                new THREE.Vector3(-1.0, left.y + 1.1, left.z - 0.8),
                new THREE.Vector3(1.0, right.y + 1.1, right.z - 0.8),
                new THREE.Vector3(right.x - 2.5, right.y, right.z),
                28
              ),
              m
            )
          );
        }
      }
    }

    buildBaseEnvironment();
    buildSpatialDust();

    /* ===================== SCREEN-SPACE PROJECTION & DECOUPLED PICKING ===================== */

    const projVec = new THREE.Vector3();

    function projectWorldToScreen(wx, wy, wz) {
      projVec.set(wx, wy, wz).project(camera);
      if (projVec.z < -1 || projVec.z > 1) return null;
      return {
        x: (projVec.x * 0.5 + 0.5) * state.width,
        y: (-projVec.y * 0.5 + 0.5) * state.height,
        z: projVec.z,
      };
    }

    function getHostRect(force) {
      if (force || state.hostRectDirty || !state.hostRect || state.hostRect.width <= 0) {
        state.hostRect = interactHost.getBoundingClientRect();
        state.hostRectDirty = false;
      }
      return state.hostRect;
    }

    function cancelHoverClear() {
      if (state.hoverClearTimer) {
        clearTimeout(state.hoverClearTimer);
        state.hoverClearTimer = 0;
      }
    }

    function scheduleHoverClear(delayMs) {
      if (!state.hoveredId || state.hoverSource !== 'stage') return;
      if (state.hoverClearTimer) return;
      state.hoverClearTimer = setTimeout(() => {
        state.hoverClearTimer = 0;
        if (!state.destroyed && !state.dragging && state.hoverSource === 'stage') {
          applyHoverHighlight('', [], '');
        }
      }, delayMs || 180);
    }

    function pickPanoramaAt(clientX, clientY, rectOverride) {
      const pano = state.panorama;
      if (!pano || state.mode !== 'panorama' || !state.active3D) return { primaryId: '', candidateIds: [] };
      const rect = rectOverride || getHostRect(false);
      const mx = clientX - rect.left;
      const my = clientY - rect.top;
      if (mx < 0 || my < 0 || mx > rect.width || my > rect.height) {
        return { primaryId: '', candidateIds: [] };
      }

      const hits = [];
      let stickyHit = null;
      for (const it of pano.items || []) {
        if (!it.visibleAtT) continue;
        const topP = projectWorldToScreen(it.x, FLOOR_Y + 0.04 + it.pillarH + 0.14, it.z);
        const midP = projectWorldToScreen(it.x, FLOOR_Y + 0.04 + it.pillarH * 0.52, it.z);
        let bestDist = Infinity;
        let bestZ = 1;
        if (topP) {
          const d = Math.hypot(topP.x - mx, topP.y - my);
          if (d < bestDist) { bestDist = d; bestZ = topP.z; }
        }
        if (midP) {
          const d = Math.hypot(midP.x - mx, midP.y - my);
          if (d < bestDist) { bestDist = d; bestZ = midP.z; }
        }
        const isCurrentSticky = Boolean(state.hoveredId && it.id === state.hoveredId);
        if (bestDist <= 22 || (isCurrentSticky && bestDist <= 26)) {
          const rec = {
            id: it.id,
            dist: bestDist,
            z: bestZ,
            matched: !pano.highlightFilterActive || it.matched,
            p0Bonus: it.tier === 'P0' ? -4 : (it.tier === 'P1' ? -1.5 : 0),
          };
          if (isCurrentSticky) stickyHit = rec;
          if (bestDist <= 22) hits.push(rec);
        }
      }
      if (!hits.length && stickyHit) {
        return { primaryId: stickyHit.id, candidateIds: [stickyHit.id] };
      }
      // Strict transitive total-order picking comparator
      hits.sort((a, b) => {
        if (a.matched !== b.matched) return a.matched ? -1 : 1;
        const qa = Math.round((a.dist + a.p0Bonus) / 4);
        const qb = Math.round((b.dist + b.p0Bonus) / 4);
        if (qa !== qb) return qa - qb;
        if (a.z !== b.z) return a.z - b.z;
        return String(a.id).localeCompare(String(b.id));
      });
      // Anti-jitter stickiness: keep current hovered pillar when another candidate is nearly equidistant
      if (stickyHit && hits.length && hits[0].id !== stickyHit.id && stickyHit.dist <= hits[0].dist + 5 && stickyHit.matched === hits[0].matched) {
        const rest = hits.filter((h) => h.id !== stickyHit.id).slice(0, 4).map((h) => h.id);
        return { primaryId: stickyHit.id, candidateIds: [stickyHit.id, ...rest] };
      }
      return {
        primaryId: hits.length ? hits[0].id : '',
        candidateIds: hits.slice(0, 5).map((h) => h.id),
      };
    }

    function applyHoverHighlight(nextId, candidates, source) {
      cancelHoverClear();
      const nextCands = Array.isArray(candidates) ? candidates : [];
      const candSig = nextCands.join(',');
      const prevCandSig = state.hoveredCandidates.join(',');
      if (state.hoveredId === nextId && candSig === prevCandSig) {
        if (nextId && source) state.hoverSource = source;
        return;
      }
      const prevId = state.hoveredId;
      state.hoveredId = nextId;
      state.hoveredCandidates = nextCands;
      state.hoverSource = nextId ? (source || state.hoverSource || 'stage') : '';
      const pano = state.panorama;
      if (pano && state.mode === 'panorama' && prevId !== nextId) {
        for (const id of [prevId, nextId]) {
          if (!id) continue;
          const entry = state.panoNodeMap.get(id);
          if (!entry) continue;
          const it = entry.item;
          const isDim = pano.highlightFilterActive && !it.matched;
          const isFocus = id === state.hoveredId || id === pano.selectedId;
          const col = tierColorHex(it.tier, isDim);
          const glowCol = tierGlowHex(it.tier, isDim);
          const coreCol = tierCoreHex(it.tier, isDim);
          entry.beaconMat.color.setHex(isFocus ? 0xffffff : coreCol);
          const bScale = (it.tier === 'P0' ? 1.22 : (it.tier === 'P1' ? 0.92 : 0.64)) * (isFocus ? 1.48 : 1);
          entry.beaconMesh.scale.set(bScale * 0.85, bScale * 1.28, bScale * 0.85);
          entry.glowMat.color.setHex(isFocus ? 0xffffff : glowCol);
          entry.glowMat.opacity = isDim ? 0.08 : (isFocus ? 0.98 : (it.tier === 'P0' ? 0.88 : (it.tier === 'P1' ? 0.58 : 0.30)));
          entry.glowSprite.scale.setScalar(entry.glowScaleBase * (isFocus ? 1.55 : 1.0));
          entry.pillarMat.color.setHex(isFocus ? 0xffffff : col);
          entry.pillarMat.opacity = tierBaseOpacity(it.tier, isDim, isFocus);
          entry.filamentMat.color.setHex(isFocus ? 0xffffff : coreCol);
          entry.filamentMat.opacity = isDim ? 0.08 : (isFocus ? 0.98 : (it.tier === 'P0' ? 0.90 : (it.tier === 'P1' ? 0.68 : 0.28)));
          entry.waveHaloMesh.visible = Boolean(it.visibleAtT) && (it.isWavefront || isFocus);
          entry.haloMat.opacity = isFocus ? 0.9 : (it.isWavefront && !isDim ? 0.78 : 0.0);
        }
        syncPanoramaLinkVisibility();
      }
      interactHost.classList.toggle('is-picking', Boolean(nextId));
      if (cb.onHoverNode) cb.onHoverNode(nextId, state.hoveredCandidates);
    }

    function emitProjectedOverlay(forceNow) {
      if (!cb.onProjectOverlay || !state.active3D || state.mode !== 'panorama' || !state.panorama) return;
      const now = performance.now();
      if (!forceNow && now - state.lastProjEmitMs < 55) return;
      const pano = state.panorama;
      const sig = [
        camera.position.x.toFixed(3),
        camera.position.y.toFixed(3),
        camera.position.z.toFixed(3),
        state.width,
        state.height,
        pano.projection,
        Number(pano.timeCursor ?? 1).toFixed(3),
        (pano.items || []).length,
      ].join('|');
      if (!forceNow && sig === state.lastOverlaySig) return;
      state.lastOverlaySig = sig;
      state.lastProjEmitMs = now;
      const beacons = [];
      for (const it of pano.items || []) {
        if (!it.visibleAtT) continue;
        const p = projectWorldToScreen(it.x, FLOOR_Y + 0.04 + it.pillarH + 0.18, it.z);
        if (!p) continue;
        beacons.push({
          id: it.id,
          sx: p.x,
          sy: p.y,
          sz: p.z,
          tier: it.tier,
          score: it.score,
          matched: !pano.highlightFilterActive || it.matched,
          isWavefront: Boolean(it.isWavefront),
        });
      }

      const waypoints = [];
      if (pano.projection === 'radial') {
        for (const sec of pano.sectors || []) {
          const midA = (sec.startAngle + sec.endAngle) * 0.5;
          const rLbl = 12.15;
          const p = projectWorldToScreen(Math.sin(midA) * rLbl, FLOOR_Y + 0.35, Math.cos(midA) * rLbl);
          if (p) {
            waypoints.push({
              id: sec.id,
              label: sec.label,
              count: sec.visibleCount !== undefined ? sec.visibleCount : sec.count,
              isBlindGroup: Boolean(sec.isBlindGroup),
              sx: p.x,
              sy: p.y,
              sz: p.z,
            });
          }
        }
      } else {
        const lanes = pano.prismLanes || [];
        lanes.forEach((ln, idx) => {
          const zOff = idx % 2 === 0 ? 0.45 : 3.25; // Clean two-tier stagger for 0px waypoint overlap!
          const p = projectWorldToScreen(ln.xCenter, FLOOR_Y + 0.35, PRISM_Z_MAX + zOff);
          if (p) {
            waypoints.push({
              id: ln.id,
              label: ln.shortLabel || ln.label,
              count: ln.visibleCount !== undefined ? ln.visibleCount : ln.count,
              isBlindGroup: Boolean(ln.isBlindGroup),
              sx: p.x,
              sy: p.y,
              sz: p.z,
            });
          }
        });
        for (const tk of pano.timeTicks || []) {
          const zPos = PRISM_Z_MIN + tk.tNorm * (PRISM_Z_MAX - PRISM_Z_MIN);
          const p = projectWorldToScreen(-17.8, FLOOR_Y + 0.25, zPos);
          if (p) {
            waypoints.push({
              id: `tick:${tk.label}`,
              label: tk.label,
              isTimeTick: true,
              sx: p.x,
              sy: p.y,
              sz: p.z,
            });
          }
        }
      }

      cb.onProjectOverlay({
        width: state.width,
        height: state.height,
        beacons,
        waypoints,
        hoveredId: state.hoveredId,
      });
    }

    /* ===================== POINTER ORBIT, ZOOM & CLICK PICKING ===================== */

    const interactHost = stageEl || css3dView;

    function isInteractiveTarget(target) {
      if (!target || typeof target.closest !== 'function') return false;
      return Boolean(target.closest('button, a, input, select, textarea, label, .spatial-4d-hud-card'));
    }

    function isRightRailTarget(target) {
      if (!target || typeof target.closest !== 'function') return false;
      return Boolean(target.closest('#spatialIntelRail, .spatial-intel-rail'));
    }

    function releaseDrag() {
      if (state.pointerCaptureHeld && state.activePointerId !== null && typeof interactHost.releasePointerCapture === 'function') {
        try {
          if (typeof interactHost.hasPointerCapture !== 'function' || interactHost.hasPointerCapture(state.activePointerId)) {
            interactHost.releasePointerCapture(state.activePointerId);
          }
        } catch (_) {}
      }
      state.activePointerId = null;
      state.pointerCaptureHeld = false;
      if (!state.dragging) return;
      state.dragging = false;
      interactHost.classList.remove('is-orbiting');
    }

    function onPointerEnter() {
      state.hostRectDirty = true;
    }

    function onWindowScroll() {
      state.hostRectDirty = true;
    }

    function onPointerDown(ev) {
      if (!state.active3D || ev.button !== 0) return;
      if (state.dragging && state.activePointerId !== null) return;
      if (isInteractiveTarget(ev.target)) return;
      getHostRect(true);
      cancelHoverClear();
      state.pickDirty = false;
      state.dragging = true;
      state.activePointerId = ev.pointerId;
      state.pointerCaptureHeld = false;
      state.dragMoved = false;
      state.dragStartX = ev.clientX;
      state.dragStartY = ev.clientY;
      state.lastX = ev.clientX;
      state.lastY = ev.clientY;
      if (typeof interactHost.setPointerCapture === 'function') {
        try {
          interactHost.setPointerCapture(ev.pointerId);
          state.pointerCaptureHeld = true;
        } catch (_) {
          state.pointerCaptureHeld = false;
        }
      }
      interactHost.classList.add('is-orbiting');
    }

    function onPointerMove(ev) {
      if (!state.active3D) return;
      state.pointerClientX = ev.clientX;
      state.pointerClientY = ev.clientY;
      state.pointerTarget = ev.target;

      // Never fight with the docked right-hand intelligence rail (scrolling or inspecting)!
      if (!state.dragging && isRightRailTarget(ev.target)) {
        state.pointerInside = false;
        state.pickDirty = false;
        return;
      }

      if (state.dragging) {
        if (state.activePointerId !== null && ev.pointerId !== state.activePointerId) return;
        const dx = ev.clientX - state.lastX;
        const dy = ev.clientY - state.lastY;
        state.lastX = ev.clientX;
        state.lastY = ev.clientY;
        if (Math.hypot(ev.clientX - state.dragStartX, ev.clientY - state.dragStartY) > 5) {
          state.dragMoved = true;
          state.userMovedCamera = true;
        }
        state.pickDirty = false;
        state.pickCooldownUntil = performance.now() + 140;
        const maxYaw = state.mode === 'panorama' ? Math.PI * 2 : 0.92;
        if (state.mode === 'panorama') {
          state.targetYaw -= dx * 0.0062;
          state.targetPitch = Math.max(0.12, Math.min(1.18, state.targetPitch + dy * 0.0046));
        } else {
          state.targetYaw = Math.max(-maxYaw, Math.min(maxYaw, state.targetYaw - dx * 0.0052));
          state.targetPitch = Math.max(-0.08, Math.min(0.68, state.targetPitch + dy * 0.0042));
        }
        return;
      }

      const rect = getHostRect(false);
      const inside = rect.width > 0 && rect.height > 0 &&
        ev.clientX >= rect.left && ev.clientX <= rect.right &&
        ev.clientY >= rect.top && ev.clientY <= rect.bottom;
      state.pointerInside = inside;

      if (inside) {
        const nx = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
        const ny = ((ev.clientY - rect.top) / rect.height) * 2 - 1;
        state.hoverX = Math.max(-1, Math.min(1, nx));
        state.hoverY = Math.max(-1, Math.min(1, ny));
        if (state.mode === 'panorama') {
          state.pickDirty = !isInteractiveTarget(ev.target);
        }
      } else {
        state.pickDirty = false;
        if (state.hoveredId && state.hoverSource === 'stage' && !isInteractiveTarget(ev.target)) {
          scheduleHoverClear(140);
        }
      }
    }

    function onPointerUp(ev) {
      if (state.activePointerId !== null && ev && ev.pointerId !== undefined && ev.pointerId !== state.activePointerId) {
        return;
      }
      const wasClick = state.dragging && !state.dragMoved;
      const wasDrag = state.dragging && state.dragMoved;
      releaseDrag();
      if (wasDrag) {
        state.pickCooldownUntil = performance.now() + 140;
      }
      if (wasClick && state.mode === 'panorama' && ev && !isInteractiveTarget(ev.target)) {
        const picked = pickPanoramaAt(ev.clientX, ev.clientY, getHostRect(false));
        if (picked.primaryId && cb.onClickNode) {
          cb.onClickNode(picked.primaryId, picked.candidateIds);
        }
      }
    }

    function onPointerCancel(ev) {
      if (state.activePointerId !== null && ev && ev.pointerId !== undefined && ev.pointerId !== state.activePointerId) {
        return;
      }
      releaseDrag();
    }

    function onPointerLeave(ev) {
      state.hoverX = 0;
      state.hoverY = 0;
      state.pointerInside = false;
      state.pickDirty = false;
      if (state.dragging && !state.pointerCaptureHeld) {
        releaseDrag();
      }
      // If pointer transitions straight into the docked right rail, keep the hovered pillar focused so its action buttons stay clickable!
      if (ev && isRightRailTarget(ev.relatedTarget)) {
        cancelHoverClear();
        return;
      }
      if (!state.dragging && state.hoveredId && state.hoverSource === 'stage') {
        scheduleHoverClear(120);
      }
    }

    function onWindowBlur() {
      state.hoverX = 0;
      state.hoverY = 0;
      state.pickDirty = false;
      cancelHoverClear();
      releaseDrag();
    }

    function onWheel(ev) {
      if (!state.active3D) return;
      const scrollEl = ev.target && typeof ev.target.closest === 'function'
        ? ev.target.closest('.spatial-panel-scroll, .spatial-center-reader, .spatial-wing-panel, .spatial-compare-list, .spatial-compare-overlap, .spatial-4d-hud-card')
        : null;
      if (scrollEl && scrollEl.scrollHeight > scrollEl.clientHeight + 2) {
        return;
      }
      ev.preventDefault();
      const minR = state.mode === 'panorama' ? 11.5 : 9.0;
      const maxR = state.mode === 'panorama' ? 48.0 : 23.5;
      state.userMovedCamera = true;
      state.pickDirty = false;
      state.pickCooldownUntil = performance.now() + 160;
      state.targetRadius = Math.max(minR, Math.min(maxR, state.targetRadius + ev.deltaY * 0.013));
    }

    interactHost.addEventListener('pointerenter', onPointerEnter, { passive: true });
    interactHost.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    window.addEventListener('pointerup', onPointerUp, { passive: true });
    window.addEventListener('pointercancel', onPointerCancel, { passive: true });
    window.addEventListener('scroll', onWindowScroll, { passive: true });
    interactHost.addEventListener('pointercancel', onPointerCancel, { passive: true });
    interactHost.addEventListener('lostpointercapture', onPointerCancel, { passive: true });
    interactHost.addEventListener('pointerleave', onPointerLeave, { passive: true });
    window.addEventListener('blur', onWindowBlur, { passive: true });
    interactHost.addEventListener('wheel', onWheel, { passive: false });

    const canvas = renderer.domElement;
    function onContextLost(ev) {
      ev.preventDefault();
      state.contextLost = true;
      releaseDrag();
      if (cb.onFallback) cb.onFallback(t3('jarvis3d.contextLost', null, 'WebGL 上下文暂时中断，4D 时间轴与平面情报仍保持可用'));
    }
    function onContextRestored() {
      state.contextLost = false;
      scene.background = new THREE.Color(0x04070e);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      buildOpticalTextures();
      buildBaseEnvironment();
      buildSpatialDust();
      if (state.mode === 'panorama') {
        rebuildPanoramaScene();
      } else {
        rebuildPanelAnchors();
      }
      resize();
      if (state.active3D) {
        updateCameraImmediate();
        renderer.render(scene, camera);
        syncCSS3DFrame(true);
        emitProjectedOverlay(true);
      }
      if (cb.onRestored) cb.onRestored();
    }
    canvas.addEventListener('webglcontextlost', onContextLost);
    canvas.addEventListener('webglcontextrestored', onContextRestored);

    const tempObj = new THREE.Group();

    function applyCameraPresetForMode(mode, formation, projection) {
      const aspect = Math.max(1.12, state.width / Math.max(1, state.height));
      const cardBoost = aspect < 1.72 ? Math.min(1.38, 1.72 / aspect) : 1.0;
      const shortStage = state.height < 480;
      state.userMovedCamera = false;
      state.presetAspect = aspect;
      if (mode === 'panorama') {
        if (projection === 'prism') {
          // Aspect-aware elevated front-isometric framing filling full-height stage cleanly!
          const prismR = Math.max(30.5, Math.min(44.5, 56.0 / aspect));
          state.targetYaw = 0.08;
          state.targetPitch = 0.58;
          state.targetRadius = prismR;
          state.targetLookAt.set(-0.45, -1.95, -0.35);
        } else {
          // 4D Global Astrolabe — optically centered framing keeping full vernier rim & all 6 waypoints above gimbal dock!
          const radialR = Math.max(30.4, Math.min(38.5, 45.5 / aspect)) * (shortStage ? 1.08 : 1.0);
          state.targetYaw = 0.22;
          state.targetPitch = shortStage ? 0.72 : 0.70;
          state.targetRadius = radialR;
          state.targetLookAt.set(0.0, -1.55, shortStage ? 1.80 : 2.35);
        }
      } else if (mode === 'inspect') {
        state.targetYaw = 0.0;
        state.targetPitch = 0.05;
        state.targetRadius = 12.6 * cardBoost;
        state.targetLookAt.set(0, 0.1, 0.2);
      } else if (mode === 'compare') {
        state.targetYaw = 0.0;
        state.targetPitch = 0.09;
        state.targetRadius = 15.6 * cardBoost;
        state.targetLookAt.set(0, -0.15, -0.5);
      } else if (formation === 'corridor') {
        state.targetYaw = 0.08;
        state.targetPitch = 0.16;
        state.targetRadius = 17.2 * cardBoost;
        state.targetLookAt.set(0, 0.55, -2.4);
      } else {
        state.targetYaw = 0.0;
        state.targetPitch = 0.14;
        state.targetRadius = 16.4 * cardBoost;
        state.targetLookAt.set(0, 0.35, -1.6);
      }
    }

    function updateCameraImmediate() {
      const cosP = Math.cos(state.pitch);
      camera.position.set(
        state.lookAt.x + state.radius * cosP * Math.sin(state.yaw),
        state.lookAt.y + state.radius * Math.sin(state.pitch),
        state.lookAt.z + state.radius * cosP * Math.cos(state.yaw)
      );
      camera.lookAt(state.lookAt);
      camera.updateMatrixWorld(true);
    }

    function syncCSS3DFrame(snapNow) {
      if (!state.active3D || state.mode === 'panorama') return;
      const fovPx = camera.projectionMatrix.elements[5] * (state.height * 0.5);
      css3dView.style.perspective = `${fovPx.toFixed(2)}px`;
      css3dCamera.style.transform =
        `translate(${(state.width * 0.5).toFixed(2)}px, ${(state.height * 0.5).toFixed(2)}px) ` +
        `translateZ(${fovPx.toFixed(2)}px) ` +
        getCameraCSSMatrix(camera.matrixWorldInverse, CSS_SCALE);

      const lerpAlpha = (reducedMotion || snapNow) ? 1 : 0.16;
      for (const p of state.panels) {
        if (!p.el || !p.el.isConnected) continue;
        p.curX += (p.x - p.curX) * lerpAlpha;
        p.curY += (p.y - p.curY) * lerpAlpha;
        p.curZ += (p.z - p.curZ) * lerpAlpha;
        p.curRx += (p.rx - p.curRx) * lerpAlpha;
        p.curRy += (p.ry - p.curRy) * lerpAlpha;
        p.curRz += (p.rz - p.curRz) * lerpAlpha;

        tempObj.position.set(p.curX, p.curY, p.curZ);
        tempObj.rotation.set(p.curRx, p.curRy, p.curRz);
        tempObj.updateMatrixWorld(true);
        p.el.style.transform = `${getObjectCSSMatrix(tempObj.matrixWorld, CSS_SCALE)} translate(-50%, -50%)`;
      }
    }

    function resize() {
      if (state.destroyed) return;
      const wasActive3D = state.active3D;
      const stageW = Math.max(
        300,
        (stageEl && stageEl.clientWidth) || webglHost.clientWidth || window.innerWidth || 960
      );
      const viewportW = window.innerWidth || stageW;
      const nextActive3D = viewportW > 980;
      state.active3D = nextActive3D;
      if (stageEl) {
        stageEl.classList.toggle('is-flat-responsive', !nextActive3D);
      }
      if (!nextActive3D) {
        releaseDrag();
        webglHost.style.display = 'none';
        css3dView.style.perspective = '';
        css3dCamera.style.transform = '';
        for (const p of state.panels) {
          if (p.el) p.el.style.transform = '';
        }
        state.width = stageW;
        if (wasActive3D !== nextActive3D && cb.onMode3DChange) {
          cb.onMode3DChange(false);
        }
        return;
      }

      webglHost.style.display = '';
      const w = Math.max(300, (stageEl && stageEl.clientWidth) || webglHost.clientWidth || stageW);
      const h = Math.max(320, (stageEl && stageEl.clientHeight) || webglHost.clientHeight || 460);
      const nextAspect = w / Math.max(1, h);
      const aspectChanged = !state.presetAspect || Math.abs(nextAspect - state.presetAspect) > 0.06;
      const prevShort = state.height < 480;
      const nextShort = h < 480;
      state.width = w;
      state.height = h;
      state.hostRectDirty = true;
      if (stageEl) {
        stageEl.classList.toggle('is-compact-hud', w < 1100);
      }
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      camera.aspect = nextAspect;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
      if ((aspectChanged || prevShort !== nextShort) && !state.userMovedCamera) {
        applyCameraPresetForMode(state.mode, state.formation, state.projection);
        state.radius = state.targetRadius;
        state.yaw = state.targetYaw;
        state.pitch = state.targetPitch;
        state.lookAt.copy(state.targetLookAt);
      }
      updateCameraImmediate();
      if (!state.contextLost) {
        renderer.render(scene, camera);
      }
      syncCSS3DFrame(!wasActive3D);
      emitProjectedOverlay(true);
      if (wasActive3D !== nextActive3D && cb.onMode3DChange) {
        cb.onMode3DChange(true);
      }
    }

    applyCameraPresetForMode('panorama', 'arc', 'radial');
    state.yaw = state.targetYaw;
    state.pitch = state.targetPitch;
    state.radius = state.targetRadius;
    state.lookAt.copy(state.targetLookAt);
    resize();

    let lastTs = performance.now();
    function animate(now) {
      if (state.destroyed) return;
      rafId = requestAnimationFrame(animate);
      if (state.contextLost || !state.active3D || document.hidden) return;
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;
      state.clockT += dt;
      state.frameCount += 1;

      const hoverYaw = reducedMotion || state.dragging || state.mode === 'inspect' || state.mode === 'panorama' ? 0 : state.hoverX * 0.055;
      const hoverPitch = reducedMotion || state.dragging || state.mode === 'inspect' || state.mode === 'panorama' ? 0 : -state.hoverY * 0.025;
      const camLerp = reducedMotion ? 1 : (1 - Math.exp(-8.5 * dt));

      state.yaw += (state.targetYaw + hoverYaw - state.yaw) * camLerp;
      state.pitch += (state.targetPitch + hoverPitch - state.pitch) * camLerp;
      state.radius += (state.targetRadius - state.radius) * camLerp;
      state.lookAt.lerp(state.targetLookAt, camLerp);

      updateCameraImmediate();

      if (!reducedMotion) {
        if (coreOuter) {
          coreOuter.rotation.y += dt * 0.42;
          coreOuter.rotation.x += dt * 0.16;
        }
        if (coreInner) coreInner.rotation.y -= dt * 0.65;
        if (coreRingA) coreRingA.rotation.z += dt * 0.55;
        if (coreRingB) coreRingB.rotation.y -= dt * 0.35;
        if (dustPoints) dustPoints.rotation.y = Math.sin(state.clockT * 0.06) * 0.05;

        const pulse = 0.88 + 0.12 * Math.sin(state.clockT * 2.1);
        for (const bm of beamMats) {
          bm.opacity = (bm.userData.baseOpacity || 0.4) * pulse;
        }

        // Gentle arrival halo breathe & subtle aerospace azimuth caliper drift (score height stays 100% FIXED!)
        if (state.mode === 'panorama') {
          for (const cal of astrolabeCalipers) {
            cal.rotation.y += dt * (cal.userData.rotSpeed || 0.03);
          }
          const haloScale = 1.0 + 0.24 * (0.5 + 0.5 * Math.sin(state.clockT * 2.8));
          for (const entry of state.panoNodeMap.values()) {
            if (entry.beaconMesh.visible) {
              entry.beaconMesh.rotation.y += dt * (entry.item.tier === 'P0' ? 1.0 : 0.55);
            }
            if (entry.waveHaloMesh.visible) {
              entry.waveHaloMesh.scale.setScalar(haloScale);
            }
          }
        }
      }

      for (const pr of pulseRings) {
        if (state.speaking && !reducedMotion) {
          const ph = (state.clockT * 0.58 + pr.userData.phase) % 1;
          pr.scale.setScalar(1 + ph * 5.2);
          pr.material.opacity = (1 - ph) * 0.52;
        } else {
          pr.material.opacity = 0;
        }
      }

      renderer.render(scene, camera);
      if (state.mode === 'panorama') {
        if (state.pickDirty && !state.dragging && now >= state.pickCooldownUntil && (now - state.lastPickMs >= 32)) {
          state.pickDirty = false;
          state.lastPickMs = now;
          if (state.pointerInside && !isInteractiveTarget(state.pointerTarget)) {
            const picked = pickPanoramaAt(state.pointerClientX, state.pointerClientY, getHostRect(false));
            if (picked.primaryId) {
              applyHoverHighlight(picked.primaryId, picked.candidateIds, 'stage');
            } else if (state.hoveredId && state.hoverSource === 'stage') {
              scheduleHoverClear(180);
            }
          }
        }
        emitProjectedOverlay(false);
      } else {
        syncCSS3DFrame(false);
      }
    }

    rafId = requestAnimationFrame(animate);

    return {
      isActive3D() {
        return state.active3D;
      },
      wasDragged() {
        return state.dragMoved;
      },
      getCameraSnapshot() {
        return {
          yaw: state.targetYaw,
          pitch: state.targetPitch,
          radius: state.targetRadius,
          lookAt: [state.targetLookAt.x, state.targetLookAt.y, state.targetLookAt.z],
        };
      },
      restoreCameraSnapshot(snap, immediate) {
        if (!snap) return;
        if (Number.isFinite(snap.yaw)) state.targetYaw = snap.yaw;
        if (Number.isFinite(snap.pitch)) state.targetPitch = snap.pitch;
        if (Number.isFinite(snap.radius)) state.targetRadius = snap.radius;
        if (Array.isArray(snap.lookAt) && snap.lookAt.length === 3) {
          state.targetLookAt.set(snap.lookAt[0], snap.lookAt[1], snap.lookAt[2]);
        }
        if (immediate || reducedMotion) {
          state.yaw = state.targetYaw;
          state.pitch = state.targetPitch;
          state.radius = state.targetRadius;
          state.lookAt.copy(state.targetLookAt);
          if (state.active3D) {
            updateCameraImmediate();
            if (!state.contextLost) renderer.render(scene, camera);
            if (state.mode === 'panorama') emitProjectedOverlay(true);
            else syncCSS3DFrame(true);
          }
        }
      },
      getDiagnostics() {
        return {
          active3D: state.active3D,
          contextLost: state.contextLost,
          dragging: state.dragging,
          width: state.width,
          height: state.height,
          panelCount: state.panels.length,
          panoNodeCount: state.panoNodeMap.size,
          linkBuildCount: state.linkBuildCount,
          mode: state.mode,
          formation: state.formation,
          projection: state.projection,
          frameCount: state.frameCount,
        };
      },
      setMode(nextMode, formation, projection) {
        const m = ['panorama', 'hall', 'focus', 'inspect', 'compare'].includes(nextMode) ? nextMode : 'panorama';
        const f = formation === 'corridor' ? 'corridor' : 'arc';
        const pr = projection === 'prism' ? 'prism' : 'radial';
        const changed = state.mode !== m || state.formation !== f || state.projection !== pr;
        state.mode = m;
        state.formation = f;
        state.projection = pr;
        if (m === 'panorama') {
          anchorGroup.visible = false;
          css3dView.style.perspective = '';
          css3dCamera.style.transform = '';
        } else {
          panoDeckGroup.visible = false;
          panoNodesGroup.visible = false;
          panoLinksGroup.visible = false;
          applyHoverHighlight('', []);
        }
        if (changed) {
          applyCameraPresetForMode(m, f, pr);
        }
      },
      setPanorama(panoSpec) {
        state.panorama = panoSpec || null;
        if (panoSpec && panoSpec.projection) {
          state.projection = panoSpec.projection === 'prism' ? 'prism' : 'radial';
        }
        rebuildPanoramaScene();
        if (state.active3D) {
          updateCameraImmediate();
          if (!state.contextLost) renderer.render(scene, camera);
          emitProjectedOverlay(true);
        }
      },
      updatePanoramaTime(timeCursor, itemsUpdate, sectorsUpdate, lanesUpdate) {
        updatePanoramaTimeState(timeCursor, itemsUpdate, sectorsUpdate, lanesUpdate);
      },
      setHoveredNode(id) {
        cancelHoverClear();
        applyHoverHighlight(id || '', id ? [id] : [], id ? 'external' : '');
      },
      setPanels(panelSpecs) {
        state.panels = (panelSpecs || []).map((spec) => ({
          el: spec.el,
          x: Number(spec.x || 0),
          y: Number(spec.y || 0),
          z: Number(spec.z || 0),
          rx: Number(spec.rx || 0),
          ry: Number(spec.ry || 0),
          rz: Number(spec.rz || 0),
          wPx: Number(spec.wPx || 340),
          hPx: Number(spec.hPx || 240),
          tier: spec.tier || 'P2',
          role: spec.role || 'card',
          curX: reducedMotion ? Number(spec.x || 0) : Number(spec.x || 0) * 1.06,
          curY: Number(spec.y || 0),
          curZ: reducedMotion ? Number(spec.z || 0) : Number(spec.z || 0) - 1.8,
          curRx: Number(spec.rx || 0),
          curRy: Number(spec.ry || 0),
          curRz: Number(spec.rz || 0),
        }));
        rebuildPanelAnchors();
        if (state.active3D && state.mode !== 'panorama') {
          syncCSS3DFrame(false);
        } else {
          for (const p of state.panels) {
            if (p.el) p.el.style.transform = '';
          }
        }
      },
      orbitStep(dYaw, dPitch) {
        state.userMovedCamera = true;
        if (state.mode === 'panorama') {
          state.targetYaw += Number(dYaw || 0);
          state.targetPitch = Math.max(0.12, Math.min(1.18, state.targetPitch + Number(dPitch || 0)));
        } else {
          state.targetYaw = Math.max(-0.92, Math.min(0.92, state.targetYaw + Number(dYaw || 0)));
          state.targetPitch = Math.max(-0.08, Math.min(0.68, state.targetPitch + Number(dPitch || 0)));
        }
      },
      zoomStep(dRadius) {
        state.userMovedCamera = true;
        const minR = state.mode === 'panorama' ? 11.5 : 9.0;
        const maxR = state.mode === 'panorama' ? 48.0 : 23.5;
        state.targetRadius = Math.max(minR, Math.min(maxR, state.targetRadius + Number(dRadius || 0)));
      },
      setTopDownView() {
        state.userMovedCamera = true;
        if (state.mode === 'panorama') {
          state.targetYaw = 0.0;
          state.targetPitch = 1.12;
          state.targetRadius = 25.5;
          state.targetLookAt.set(0, -2.2, 0.0);
        } else {
          state.targetYaw = 0.22;
          state.targetPitch = 0.42;
          state.targetRadius = 21.0;
          state.targetLookAt.set(0, 0.1, -1.8);
        }
      },
      setSandtableView() {
        state.userMovedCamera = true;
        if (state.mode === 'panorama') {
          state.targetYaw = 0.0;
          state.targetPitch = 1.12;
          state.targetRadius = 25.5;
          state.targetLookAt.set(0, -2.2, 0.0);
        } else {
          state.targetYaw = 0.22;
          state.targetPitch = 0.42;
          state.targetRadius = 21.0;
          state.targetLookAt.set(0, 0.1, -1.8);
        }
      },
      resetCamera() {
        applyCameraPresetForMode(state.mode, state.formation, state.projection);
      },
      setVoiceSpeaking(active) {
        state.speaking = Boolean(active);
      },
      resize,
      destroy() {
        state.destroyed = true;
        cancelHoverClear();
        releaseDrag();
        cancelAnimationFrame(rafId);
        interactHost.removeEventListener('pointerenter', onPointerEnter);
        interactHost.removeEventListener('pointerdown', onPointerDown);
        window.removeEventListener('pointermove', onPointerMove);
        window.removeEventListener('pointerup', onPointerUp);
        window.removeEventListener('pointercancel', onPointerCancel);
        window.removeEventListener('scroll', onWindowScroll);
        interactHost.removeEventListener('pointercancel', onPointerCancel);
        interactHost.removeEventListener('lostpointercapture', onPointerCancel);
        interactHost.removeEventListener('pointerleave', onPointerLeave);
        window.removeEventListener('blur', onWindowBlur);
        interactHost.removeEventListener('wheel', onWheel);
        canvas.removeEventListener('webglcontextlost', onContextLost);
        canvas.removeEventListener('webglcontextrestored', onContextRestored);
        disposeObjectTree(deckGroup, sharedGeos, sharedTextures);
        disposeObjectTree(coreGroup, sharedGeos, sharedTextures);
        disposeObjectTree(anchorGroup, sharedGeos, sharedTextures);
        disposeObjectTree(panoDeckGroup, sharedGeos, sharedTextures);
        disposeObjectTree(panoNodesGroup, sharedGeos, sharedTextures);
        disposeObjectTree(panoLinksGroup, sharedGeos, sharedTextures);
        disposeObjectTree(dustGroup, sharedGeos, sharedTextures);
        disposeObjectTree(pulseGroup, sharedGeos, sharedTextures);
        for (const g of sharedGeos) g.dispose();
        for (const t of sharedTextures) t.dispose();
        sharedTextures.clear();
        renderer.dispose();
        if (canvas.parentElement === webglHost) webglHost.removeChild(canvas);
      },
    };
  }

  window.ARGUS_HOLO = { mount };
})();
