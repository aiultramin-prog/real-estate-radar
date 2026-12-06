(() => {
  'use strict';

  const VAULT_KEY = 're_radar_vault_v1';
  const PREFS_KEY = 're_radar_prefs_v1';
  const PBKDF2_ITER = 150000;
  const BASELINE_CUTOFF_DATE = '2026-11-15';

  // ---------- Runtime State ----------
  const state = {
    market: null,
    portfolio: null,
    activePin: null,
    pendingSetupToken: null,
    lockMode: 'onboarding', // 'setup' | 'unlock' | 'onboarding'
    pinBuffer: '',
    unlocking: false,
    sessionUnlocked: false,

    // UI preferences (non-sensitive)
    prefs: {
      theme: 'dark',
      scenario: 'realistic',     // 'conservative' | 'realistic' | 'optimistic'
      floorStrength: 'standard', // 'standard' | 'conservative' | 'none'
      estimateMode: 'auto',      // 'auto' | 'fixed'
      excludeDirect: false,
      deductBrokerage: false,
      sortBy: 'default',
    },
    appMode: 'live',             // 'live' | 'sim'
    simPct: { seoul: 0, local: 0 },
    expandedId: null,
    chartPropertyId: null,
  };

  let toastTimer = null;

  // ---------- Utility & Formatting ----------
  function escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
  }

  function fmtWonCompact(won, signed = false) {
    if (!Number.isFinite(won)) return '--';
    const sign = won < 0 ? '-' : (signed && won > 0 ? '+' : '');
    const absMan = Math.round(Math.abs(won) / 10000);
    if (absMan === 0) return signed ? '0원' : '0만 원';
    const eok = Math.floor(absMan / 10000);
    const man = absMan % 10000;
    if (eok > 0 && man > 0) return `${sign}${eok}억 ${man.toLocaleString('ko-KR')}만`;
    if (eok > 0) return `${sign}${eok}억 원`;
    return `${sign}${man.toLocaleString('ko-KR')}만 원`;
  }

  function fmtWonExact(won, signed = false) {
    if (!Number.isFinite(won)) return '--';
    const r = Math.round(won);
    const absStr = Math.abs(r).toLocaleString('ko-KR');
    if (signed) {
      if (r > 0) return `+${absStr}원`;
      if (r < 0) return `-${absStr}원`;
      return '0원';
    }
    return `${r < 0 ? '-' : ''}${absStr}원`;
  }

  function fmtMan(man) {
    if (!Number.isFinite(man) || man <= 0) return '--';
    return fmtWonCompact(man * 10000, false);
  }

  function fmtPct(pct, signed = true) {
    if (!Number.isFinite(pct) || Math.abs(pct) < 0.005) return '0.0%';
    const sign = signed && pct > 0 ? '+' : '';
    return `${sign}${pct.toFixed(1)}%`;
  }

  function dirClass(val) {
    if (val > 0.0001) return 'txt-up';
    if (val < -0.0001) return 'txt-down';
    return 'txt-flat';
  }

  function chgClass(val) {
    if (val > 0.05) return 'up';
    if (val < -0.05) return 'down';
    return 'flat';
  }

  // ---------- WebCrypto Vault (v1: PBKDF2-SHA256 + AES-256-CBC + HMAC-SHA256) ----------
  function toBase64Url(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function fromBase64Url(str) {
    const clean = str.trim().replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (clean.length % 4)) % 4;
    const b64 = clean + '='.repeat(padLen);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveKeys(pin, salt) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(pin),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' },
      baseKey,
      512
    );
    const raw = new Uint8Array(bits);
    const encKey = await crypto.subtle.importKey(
      'raw',
      raw.subarray(0, 32),
      { name: 'AES-CBC' },
      false,
      ['encrypt', 'decrypt']
    );
    const macKey = await crypto.subtle.importKey(
      'raw',
      raw.subarray(32, 64),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign', 'verify']
    );
    return { encKey, macKey };
  }

  async function encryptVault(obj, pin) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const { encKey, macKey } = await deriveKeys(pin, salt);
    const plaintext = new TextEncoder().encode(JSON.stringify(obj));
    const ctBuf = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, encKey, plaintext);
    const ct = new Uint8Array(ctBuf);

    // MAC input: version(1B) || salt(16B) || iv(16B) || ciphertext
    const macInput = new Uint8Array(1 + 16 + 16 + ct.length);
    macInput[0] = 0x01;
    macInput.set(salt, 1);
    macInput.set(iv, 17);
    macInput.set(ct, 33);
    const macBuf = await crypto.subtle.sign('HMAC', macKey, macInput);
    const mac = new Uint8Array(macBuf);

    const blob = new Uint8Array(1 + 16 + 16 + 32 + ct.length);
    blob[0] = 0x01;
    blob.set(salt, 1);
    blob.set(iv, 17);
    blob.set(mac, 33);
    blob.set(ct, 65);
    return toBase64Url(blob);
  }

  async function decryptVault(token, pin) {
    const raw = fromBase64Url(token);
    if (raw.length < 81 || raw[0] !== 0x01) {
      throw new Error('INVALID_FORMAT');
    }
    const salt = raw.subarray(1, 17);
    const iv = raw.subarray(17, 33);
    const mac = raw.subarray(33, 65);
    const ct = raw.subarray(65);

    const { encKey, macKey } = await deriveKeys(pin, salt);
    const macInput = new Uint8Array(1 + 16 + 16 + ct.length);
    macInput[0] = 0x01;
    macInput.set(salt, 1);
    macInput.set(iv, 17);
    macInput.set(ct, 33);

    const validMac = await crypto.subtle.verify('HMAC', macKey, mac, macInput);
    if (!validMac) {
      throw new Error('BAD_PIN_OR_TAMPERED');
    }
    const ptBuf = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, encKey, ct);
    const jsonStr = new TextDecoder().decode(ptBuf);
    const parsed = JSON.parse(jsonStr);
    if (!parsed || !Array.isArray(parsed.properties)) {
      throw new Error('INVALID_PAYLOAD');
    }
    return parsed;
  }

  function extractSetupToken(rawInput) {
    const s = String(rawInput || '').trim();
    if (!s) return '';
    const hashIdx = s.indexOf('#setup=');
    if (hashIdx >= 0) return s.slice(hashIdx + 7).split('&')[0].trim();
    if (s.startsWith('setup=')) return s.slice(6).split('&')[0].trim();
    return s;
  }

  async function persistEncryptedPortfolio() {
    if (!state.portfolio || !state.activePin) return;
    const token = await encryptVault(state.portfolio, state.activePin);
    localStorage.setItem(VAULT_KEY, token);
  }

  // ---------- Preferences ----------
  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        state.prefs = { ...state.prefs, ...parsed };
      }
    } catch {}
    applyTheme(state.prefs.theme);
  }

  function savePrefs() {
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(state.prefs));
    } catch {}
  }

  function applyTheme(theme) {
    state.prefs.theme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.prefs.theme);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', state.prefs.theme === 'light' ? '#f2f4f6' : '#0d1016');
    const sun = document.getElementById('themeIconSun');
    const moon = document.getElementById('themeIconMoon');
    if (sun && moon) {
      sun.hidden = state.prefs.theme === 'light';
      moon.hidden = state.prefs.theme === 'dark';
    }
  }

  // ---------- Lock Screen & Unlock Flow ----------
  function detectInitialLockMode() {
    const hash = location.hash || '';
    const match = hash.match(/#setup=([^&]+)/);
    if (match && match[1]) {
      state.pendingSetupToken = decodeURIComponent(match[1]);
      // Strip sensitive fragment immediately from address bar / history
      history.replaceState(null, '', location.pathname + location.search);
      state.lockMode = 'setup';
      return;
    }
    const existing = localStorage.getItem(VAULT_KEY);
    if (existing) {
      state.lockMode = 'unlock';
      return;
    }
    state.lockMode = 'onboarding';
  }

  function renderLockScreen() {
    const lockScreen = document.getElementById('lockScreen');
    const appShell = document.getElementById('appShell');
    const pinPadView = document.getElementById('pinPadView');
    const onboardingView = document.getElementById('onboardingView');
    const pill = document.getElementById('pinStatusPill');
    const errEl = document.getElementById('pinError');
    const backBtn = document.getElementById('backToPinPadBtn');

    lockScreen.hidden = false;
    appShell.hidden = true;
    state.pinBuffer = '';
    errEl.textContent = '';
    updatePinDots();

    if (state.lockMode === 'setup') {
      pinPadView.hidden = false;
      onboardingView.hidden = true;
      pill.textContent = '새 기기 초기 설정 · PIN 8자리를 입력하세요';
    } else if (state.lockMode === 'unlock') {
      pinPadView.hidden = false;
      onboardingView.hidden = true;
      pill.textContent = 'PIN 8자리를 입력해 잠금을 해제하세요';
    } else {
      pinPadView.hidden = true;
      onboardingView.hidden = false;
      if (backBtn) backBtn.hidden = !localStorage.getItem(VAULT_KEY);
    }
  }

  function updatePinDots() {
    const dots = document.querySelectorAll('#pinDots .pin-dot');
    dots.forEach((d, idx) => {
      d.classList.toggle('filled', idx < state.pinBuffer.length);
    });
  }

  function triggerPinError(msg) {
    const dotsWrap = document.getElementById('pinDots');
    const errEl = document.getElementById('pinError');
    errEl.textContent = msg;
    dotsWrap.classList.remove('shake');
    void dotsWrap.offsetWidth;
    dotsWrap.classList.add('shake');
    state.pinBuffer = '';
    updatePinDots();
  }

  async function handlePinDigit(digit) {
    if (state.unlocking) return;
    if (state.pinBuffer.length >= 8) return;
    state.pinBuffer += digit;
    document.getElementById('pinError').textContent = '';
    updatePinDots();

    if (state.pinBuffer.length === 8) {
      const pin = state.pinBuffer;
      const token = state.lockMode === 'setup'
        ? state.pendingSetupToken
        : localStorage.getItem(VAULT_KEY);

      if (!token) {
        state.lockMode = 'onboarding';
        renderLockScreen();
        return;
      }

      state.unlocking = true;
      try {
        const decrypted = await decryptVault(token, pin);
        if (state.lockMode === 'setup') {
          localStorage.setItem(VAULT_KEY, token);
          state.pendingSetupToken = null;
          showToast('이 기기에 안전하게 저장되었습니다.');
        }
        await enterUnlockedApp(decrypted, pin);
      } catch {
        triggerPinError('PIN이 일치하지 않거나 코드가 손상되었습니다.');
      } finally {
        state.unlocking = false;
      }
    }
  }

  async function enterUnlockedApp(portfolio, pin) {
    state.portfolio = normalizePortfolio(portfolio);
    state.activePin = pin;
    state.sessionUnlocked = true;
    state.pinBuffer = '';

    if (!state.chartPropertyId && state.portfolio.properties.length > 0) {
      state.chartPropertyId = state.portfolio.properties[0].id;
    }

    document.getElementById('lockScreen').hidden = true;
    document.getElementById('appShell').hidden = false;

    syncControlsFromPrefs();
    await fetchMarketData();
    renderAll();
  }

  function lockAppNow() {
    state.portfolio = null;
    state.activePin = null;
    state.sessionUnlocked = false;
    state.expandedId = null;
    state.lockMode = localStorage.getItem(VAULT_KEY) ? 'unlock' : 'onboarding';
    renderLockScreen();
    showToast('앱이 잠겼습니다.');
  }

  function normalizePortfolio(raw) {
    const props = (raw.properties || []).map((p) => ({
      id: p.id || `prop_${Math.random().toString(36).slice(2, 8)}`,
      complexId: p.complexId || 'custom',
      name: p.name || '미지정 단지',
      unitLabel: p.unitLabel || '',
      region: p.region || '',
      regionGroup: p.regionGroup || (String(p.region || '').includes('서울') ? 'seoul' : 'local'),
      status: p.status || '등기완료',
      area: Number(p.area) || 59.99,
      areaTolerance: Number(p.areaTolerance) || 2.5,
      floor: Number(p.floor) || 1,
      maxFloor: Number(p.maxFloor) || 20,
      purchasePrice: Number(p.purchasePrice) || 0,
      deposit: Number(p.deposit) || 0,
      loan: Number(p.loan) || 0,
      unpaidBalance: Number(p.unpaidBalance) || 0,
      isRegisteredRental: Boolean(p.isRegisteredRental),
      note: p.note || '',
      baseline: {
        conservative: Number(p.baseline?.conservative ?? p.baseline?.realistic ?? 0),
        realistic: Number(p.baseline?.realistic ?? 0),
        optimistic: Number(p.baseline?.optimistic ?? p.baseline?.realistic ?? 0),
      },
      manualTrades: Array.isArray(p.manualTrades) ? p.manualTrades : [],
    }));
    const otherAssets = {
      nonRealEstate: Number(raw.otherAssets?.nonRealEstate) || 0,
      carLease: Number(raw.otherAssets?.carLease) || 0,
      carValue: Number(raw.otherAssets?.carValue) || 0,
      includeCar: Boolean(raw.otherAssets?.includeCar),
    };
    return { properties: props, otherAssets };
  }

  // ---------- Market Data Fetch ----------
  async function fetchMarketData(showToastOnDone = false) {
    const sub = document.getElementById('marketStatusText');
    const badge = document.getElementById('syncStatusBadge');
    const badgeTxt = document.getElementById('syncStatusText');

    try {
      const res = await fetch(`./market-data.json?t=${Date.now()}`, { cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      state.market = data;

      const isApi = data.source === 'molit_api';
      if (badge && badgeTxt) {
        badge.className = isApi ? 'live-pill connected' : 'live-pill';
        badgeTxt.textContent = isApi ? '국토부 자동동기화' : '기준 시드 데이터';
      }
      if (sub) {
        sub.textContent = isApi
          ? `국토부 실거래가 매일 갱신 · 최근 동기화 ${data.updatedKst || ''}`
          : `2026-11-15 실거래 기준 (${data.updatedKst || ''}) · 설정에서 API 키 등록 시 매일 자동 갱신`;
      }
      if (showToastOnDone) showToast('최신 실거래 데이터를 불러왔습니다.');
    } catch {
      if (badge && badgeTxt) {
        badge.className = 'live-pill';
        badgeTxt.textContent = '오프라인 시드';
      }
      if (sub) sub.textContent = 'market-data.json 로드 대기 중';
    }
  }

  // ---------- Floor-Aware Valuation Engine ----------
  function getFloorTier(floor, maxFloor) {
    const f = Number(floor) || 1;
    const m = Math.max(Number(maxFloor) || 20, f);
    if (f <= 4) return { key: 'low', label: `${f}층 · 저층`, cls: 'floor-low' };
    if (f >= m) return { key: 'high', label: `${f}층 · 탑층`, cls: 'floor-high' };
    if (f / m >= 0.72) return { key: 'high', label: `${f}층 · 고층`, cls: 'floor-high' };
    return { key: 'mid', label: `${f}층 · 중층`, cls: 'floor-mid' };
  }

  function getFloorFactor(floor, maxFloor, strength) {
    if (strength === 'none') return 1.0;
    const f = Number(floor) || 1;
    const m = Math.max(Number(maxFloor) || 20, f);
    let base = 1.0;
    if (f <= 1) base = 0.945;
    else if (f === 2) base = 0.970;
    else if (f <= 4) base = 0.985;
    else if (f >= m) base = 1.005;
    else if (f / m >= 0.75) base = 1.018;

    if (strength === 'conservative' && base < 1.0) {
      return 1.0 - (1.0 - base) * 1.25;
    }
    return base;
  }

  // Korean statutory residential brokerage cap (상한요율)
  function calcBrokerageCap(priceWon, status) {
    if (!Number.isFinite(priceWon) || priceWon <= 0) return 0;
    if (status && status.includes('분양권')) return 0; // 분양권 미등기 단계 제외
    if (priceWon < 50_000_000) return Math.min(priceWon * 0.006, 250_000);
    if (priceWon < 200_000_000) return Math.min(priceWon * 0.005, 800_000);
    if (priceWon < 900_000_000) return Math.round(priceWon * 0.004);
    if (priceWon < 1_200_000_000) return Math.round(priceWon * 0.005);
    if (priceWon < 1_500_000_000) return Math.round(priceWon * 0.006);
    return Math.round(priceWon * 0.007);
  }

  function getComparableTrades(prop) {
    const cx = state.market?.complexes?.[prop.complexId];
    const marketTrades = (cx?.trades || []).map((t) => ({ ...t, isManual: false }));
    const manualTrades = (prop.manualTrades || []).map((t) => ({ ...t, isManual: true }));
    const all = [...manualTrades, ...marketTrades];
    const tol = prop.areaTolerance || 2.5;

    let filtered = all.filter((t) => Math.abs((Number(t.area) || 0) - prop.area) <= tol);
    if (state.prefs.excludeDirect) {
      const brokered = filtered.filter((t) => t.dealType !== '직거래');
      if (brokered.length > 0) filtered = brokered;
    }
    filtered.sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
    return filtered;
  }

  function getComparableRents(prop) {
    const cx = state.market?.complexes?.[prop.complexId];
    if (!cx || !Array.isArray(cx.rents)) return [];
    const tol = prop.areaTolerance || 3.0;
    return cx.rents
      .filter((r) => Math.abs((Number(r.area) || 0) - prop.area) <= tol)
      .sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
  }

  function evaluateProperty(prop) {
    const cx = state.market?.complexes?.[prop.complexId];
    const maxFloor = Math.max(prop.maxFloor || 20, cx?.maxFloor || 20);
    const strength = state.prefs.floorStrength;
    const scenario = state.prefs.scenario;
    const myFactor = getFloorFactor(prop.floor, maxFloor, strength);
    const stdFactor = getFloorFactor(prop.floor, maxFloor, 'standard');
    const comparables = getComparableTrades(prop);
    const rents = getComparableRents(prop);

    const hasNewTrades = comparables.some((t) => t.isManual || String(t.date || '') > BASELINE_CUTOFF_DATE);

    const enrichedTrades = comparables.map((t) => {
      const txFactor = getFloorFactor(t.floor, maxFloor, strength);
      const adjustedMan = Math.round(t.priceMan * (myFactor / txFactor));
      return { ...t, adjustedMan, txFactor };
    });

    let estByScenario = {
      conservative: prop.baseline.conservative,
      realistic: prop.baseline.realistic,
      optimistic: prop.baseline.optimistic,
    };

    if (state.prefs.estimateMode === 'auto') {
      if (hasNewTrades && enrichedTrades.length > 0) {
        const newestMs = Math.max(...enrichedTrades.map((t) => Date.parse(t.date) || Date.now()));
        const myTier = getFloorTier(prop.floor, maxFloor).key;
        let wSum = 0;
        let wVal = 0;
        const adjVals = [];
        for (const t of enrichedTrades) {
          const daysAgo = Math.max(0, (newestMs - (Date.parse(t.date) || newestMs)) / 86400000);
          const recencyW = Math.exp(-daysAgo / 120);
          const dealW = t.dealType === '직거래' ? 0.45 : 1.0;
          const areaW = Math.abs(t.area - prop.area) <= 0.5 ? 1.0 : 0.75;
          const tierBonus = getFloorTier(t.floor, maxFloor).key === myTier ? 1.5 : 1.0;
          const manualBonus = t.isManual ? 1.35 : 1.0;
          const w = recencyW * dealW * areaW * tierBonus * manualBonus;
          wSum += w;
          wVal += t.adjustedMan * w;
          adjVals.push(t.adjustedMan * 10000);
        }
        const realisticWon = Math.round((wVal / (wSum || 1)) / 100) * 100 * 10000;
        const minAdj = Math.min(...adjVals);
        const maxAdj = Math.max(...adjVals);
        estByScenario = {
          realistic: realisticWon,
          conservative: Math.min(Math.round(realisticWon * 0.955), Math.round((realisticWon + minAdj) / 2)),
          optimistic: Math.max(Math.round(realisticWon * 1.055), Math.round((realisticWon + maxAdj) / 2)),
        };
      } else {
        // Apply floor-strength delta relative to standard calibration
        const rel = stdFactor > 0 ? myFactor / stdFactor : 1.0;
        estByScenario = {
          conservative: Math.round(prop.baseline.conservative * rel),
          realistic: Math.round(prop.baseline.realistic * rel),
          optimistic: Math.round(prop.baseline.optimistic * rel),
        };
      }
    }

    let priceWon = estByScenario[scenario] || estByScenario.realistic;

    // Apply What-If simulator shock when in simulation mode
    if (state.appMode === 'sim') {
      const pct = prop.regionGroup === 'seoul' ? state.simPct.seoul : state.simPct.local;
      priceWon = Math.round(priceWon * (1 + pct / 100));
    }

    const baseRefWon = prop.baseline[scenario] || prop.baseline.realistic;
    const deltaWon = priceWon - baseRefWon;
    const deltaPct = baseRefWon > 0 ? (deltaWon / baseRefWon) * 100 : 0;

    const totalDebt = prop.deposit + prop.loan + prop.unpaidBalance;
    const netEquity = priceWon - totalDebt;
    const brokerageCap = calcBrokerageCap(priceWon, prop.status);
    const costGain = prop.purchasePrice > 0 ? priceWon - prop.purchasePrice : 0;

    const latestTrade = enrichedTrades[0] || null;
    const latestJeonse = rents.find((r) => (Number(r.monthlyMan) || 0) === 0) || null;
    const jeonseRatio = latestJeonse && priceWon > 0
      ? ((latestJeonse.depositMan * 10000) / priceWon) * 100
      : (prop.deposit > 0 && priceWon > 0 && prop.status !== '조합원 분양권' && prop.deposit >= 50_000_000
        ? (prop.deposit / priceWon) * 100
        : null);

    return {
      prop,
      cx,
      maxFloor,
      floorTier: getFloorTier(prop.floor, maxFloor),
      myFactor,
      priceWon,
      baseRefWon,
      deltaWon,
      deltaPct,
      totalDebt,
      netEquity,
      brokerageCap,
      costGain,
      enrichedTrades,
      latestTrade,
      latestJeonse,
      jeonseRatio,
      hasNewTrades,
    };
  }

  // ---------- Render Pipeline ----------
  function renderAll() {
    if (!state.sessionUnlocked || !state.portfolio) return;
    const evals = state.portfolio.properties.map(evaluateProperty);
    renderSummaryStrip(evals);
    renderHero(evals);
    renderSimPreviews(evals);
    renderChartSelector(evals);
    renderChart(evals);
    renderHoldingsList(evals);
  }

  function renderSummaryStrip(evals) {
    const seoul = evals.filter((e) => e.prop.regionGroup === 'seoul' && !e.prop.status.includes('분양권'));
    const local = evals.filter((e) => e.prop.regionGroup !== 'seoul' && !e.prop.status.includes('분양권'));
    const pre = evals.filter((e) => e.prop.status.includes('분양권'));

    const sumGroup = (list) => {
      const val = list.reduce((a, e) => a + e.priceWon, 0);
      const base = list.reduce((a, e) => a + e.baseRefWon, 0);
      const eq = list.reduce((a, e) => a + e.netEquity, 0);
      const pct = base > 0 ? ((val - base) / base) * 100 : 0;
      return { count: list.length, val, eq, pct };
    };

    const gS = sumGroup(seoul);
    document.getElementById('stripSeoulCount').textContent = `${gS.count}건`;
    document.getElementById('stripSeoulVal').textContent = fmtWonCompact(gS.val);
    document.getElementById('stripSeoulEquity').textContent = `순지분 ${fmtWonCompact(gS.eq)}`;
    const chgS = document.getElementById('stripSeoulChg');
    chgS.textContent = fmtPct(gS.pct);
    chgS.className = `coin-chg ${chgClass(gS.pct)}`;

    const gL = sumGroup(local);
    document.getElementById('stripLocalCount').textContent = `${gL.count}건`;
    document.getElementById('stripLocalVal').textContent = fmtWonCompact(gL.val);
    document.getElementById('stripLocalEquity').textContent = `순지분 ${fmtWonCompact(gL.eq)}`;
    const chgL = document.getElementById('stripLocalChg');
    chgL.textContent = fmtPct(gL.pct);
    chgL.className = `coin-chg ${chgClass(gL.pct)}`;

    const gP = sumGroup(pre);
    document.getElementById('stripPreCount').textContent = `${gP.count}건`;
    document.getElementById('stripPreVal').textContent = fmtWonCompact(gP.val);
    document.getElementById('stripPreEquity').textContent = `순지분 ${fmtWonCompact(gP.eq)}`;
    const chgP = document.getElementById('stripPreChg');
    chgP.textContent = fmtPct(gP.pct);
    chgP.className = `coin-chg ${chgClass(gP.pct)}`;

    // Latest MOLIT trade across tracked complexes
    let latestTx = null;
    let totalTxCount = 0;
    for (const e of evals) {
      totalTxCount += e.enrichedTrades.length;
      if (e.latestTrade && (!latestTx || e.latestTrade.date > latestTx.date)) {
        latestTx = { ...e.latestTrade, complexName: e.prop.name };
      }
    }
    document.getElementById('stripRecentCount').textContent = `총 ${totalTxCount}건`;
    document.getElementById('stripRecentDate').textContent = latestTx ? latestTx.date : '거래 없음';
    document.getElementById('stripRecentComplex').textContent = latestTx
      ? `${latestTx.complexName} ${latestTx.floor}층 ${fmtMan(latestTx.priceMan)}`
      : '실거래 대기';
    const rBadge = document.getElementById('stripRecentBadge');
    rBadge.textContent = state.market?.source === 'molit_api' ? 'LIVE' : '시드';
    rBadge.className = `coin-chg ${state.market?.source === 'molit_api' ? 'up' : 'flat'}`;
  }

  function renderHero(evals) {
    const totalPrice = evals.reduce((a, e) => a + e.priceWon, 0);
    const totalBase = evals.reduce((a, e) => a + e.baseRefWon, 0);
    const totalDeposit = evals.reduce((a, e) => a + e.prop.deposit, 0);
    const totalLoan = evals.reduce((a, e) => a + e.prop.loan, 0);
    const totalUnpaid = evals.reduce((a, e) => a + e.prop.unpaidBalance, 0);
    const totalBrokerage = evals.reduce((a, e) => a + e.brokerageCap, 0);

    const totalDelta = totalPrice - totalBase;
    const totalDeltaPct = totalBase > 0 ? (totalDelta / totalBase) * 100 : 0;

    let netEquity = totalPrice - totalDeposit - totalLoan - totalUnpaid;
    if (state.prefs.deductBrokerage) netEquity -= totalBrokerage;

    const costTracked = evals.filter((e) => e.prop.purchasePrice > 0);
    const costBase = costTracked.reduce((a, e) => a + e.prop.purchasePrice, 0);
    const costPrice = costTracked.reduce((a, e) => a + e.priceWon, 0);
    const costGain = costPrice - costBase;
    const costGainPct = costBase > 0 ? (costGain / costBase) * 100 : 0;

    document.getElementById('simModePill').hidden = state.appMode !== 'sim';
    document.getElementById('heroTotalValue').textContent = fmtWonCompact(totalPrice);

    const refEl = document.getElementById('heroBaselineRef');
    const scenarioLabel = { conservative: '보수적', realistic: '현실적', optimistic: '낙관적' }[state.prefs.scenario];
    refEl.innerHTML = `${scenarioLabel} · 11.15 기준(${fmtWonCompact(totalBase)}) 대비 <strong class="${dirClass(totalDelta)}">${fmtWonCompact(totalDelta, true)} (${fmtPct(totalDeltaPct)})</strong>`;

    const eqEl = document.getElementById('heroNetEquity');
    eqEl.textContent = `${fmtWonCompact(netEquity)} (${(netEquity / 100_000_000).toFixed(2)}억)`;
    eqEl.className = `pnl-value ${dirClass(netEquity)}`;

    const cgEl = document.getElementById('heroCostGain');
    cgEl.textContent = costBase > 0 ? `${fmtWonCompact(costGain, true)} (${fmtPct(costGainPct)})` : '취득가 미입력';
    cgEl.className = `pnl-value ${costBase > 0 ? dirClass(costGain) : 'txt-flat'}`;

    document.getElementById('deductDeposit').textContent = fmtWonCompact(totalDeposit);
    document.getElementById('deductLoan').textContent = fmtWonCompact(totalLoan);
    document.getElementById('deductUnpaid').textContent = fmtWonCompact(totalUnpaid);
    document.getElementById('deductBrokerageVal').textContent = `-${fmtWonCompact(totalBrokerage)}`;

    // Integrated Net Worth (Real Estate + Other Assets - Car Lease + Optional Car)
    const oa = state.portfolio.otherAssets;
    const netWorth = netEquity + oa.nonRealEstate - oa.carLease + (oa.includeCar ? oa.carValue : 0);
    document.getElementById('totalNetWorthText').textContent = `${fmtWonCompact(netWorth)} (${(netWorth / 100_000_000).toFixed(2)}억)`;

    const oaInput = document.getElementById('otherAssetsInput');
    const clInput = document.getElementById('carLeaseInput');
    const cvInput = document.getElementById('carValueInput');
    const icChk = document.getElementById('includeCarValueChk');
    if (document.activeElement !== oaInput) oaInput.value = oa.nonRealEstate;
    if (document.activeElement !== clInput) clInput.value = oa.carLease;
    if (document.activeElement !== cvInput) cvInput.value = oa.carValue;
    icChk.checked = oa.includeCar;
  }

  function renderSimPreviews(evals) {
    const seoulVal = evals.filter((e) => e.prop.regionGroup === 'seoul').reduce((a, e) => a + e.priceWon, 0);
    const localVal = evals.filter((e) => e.prop.regionGroup !== 'seoul').reduce((a, e) => a + e.priceWon, 0);

    document.getElementById('simSeoulPreview').textContent = fmtWonCompact(seoulVal);
    document.getElementById('simLocalPreview').textContent = fmtWonCompact(localVal);

    const pS = document.getElementById('simPctSeoul');
    pS.textContent = fmtPct(state.simPct.seoul);
    pS.className = `sim-pct ${dirClass(state.simPct.seoul)}`;

    const pL = document.getElementById('simPctLocal');
    pL.textContent = fmtPct(state.simPct.local);
    pL.className = `sim-pct ${dirClass(state.simPct.local)}`;
  }

  function renderChartSelector(evals) {
    const sel = document.getElementById('chartHoldingSelect');
    if (!sel) return;
    const prev = state.chartPropertyId;
    sel.innerHTML = evals
      .map((e) => `<option value="${escapeHtml(e.prop.id)}">${escapeHtml(e.prop.name)} (${e.prop.area}㎡)</option>`)
      .join('');
    if (evals.some((e) => e.prop.id === prev)) {
      sel.value = prev;
    } else if (evals.length > 0) {
      state.chartPropertyId = evals[0].prop.id;
      sel.value = state.chartPropertyId;
    }
  }

  function renderChart(evals) {
    const wrap = document.getElementById('chartContainer');
    const noteEl = document.getElementById('chartAreaNote');
    const target = evals.find((e) => e.prop.id === state.chartPropertyId) || evals[0];
    if (!target) {
      wrap.innerHTML = '<div class="chart-loading">표시할 부동산이 없습니다.</div>';
      return;
    }

    noteEl.textContent = `(${target.prop.area}㎡ · 내 집 ${target.prop.floor}층)`;
    const trades = [...target.enrichedTrades].sort((a, b) => String(a.date).localeCompare(String(b.date)));

    if (trades.length === 0) {
      wrap.innerHTML = '<div class="chart-loading">동일 평형 실거래 기록이 아직 없습니다. (+ 수동 실거래 입력 가능)</div>';
      return;
    }

    const myMan = Math.round(target.priceWon / 10000);
    const allPrices = trades.map((t) => t.priceMan).concat([myMan]);
    const minP = Math.min(...allPrices) * 0.96;
    const maxP = Math.max(...allPrices) * 1.04;
    const spanP = Math.max(maxP - minP, 100);

    const W = 540;
    const H = 175;
    const padL = 56;
    const padR = 18;
    const padT = 18;
    const padB = 28;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const xOf = (idx) => trades.length === 1 ? padL + plotW / 2 : padL + (idx / (trades.length - 1)) * plotW;
    const yOf = (man) => padT + ((maxP - man) / spanP) * plotH;

    const myY = yOf(myMan);
    const polyPts = trades.map((t, i) => `${xOf(i).toFixed(1)},${yOf(t.priceMan).toFixed(1)}`).join(' ');

    const gridTicks = [minP, (minP + maxP) / 2, maxP];
    const gridSvg = gridTicks.map((val) => {
      const y = yOf(val).toFixed(1);
      return `
        <line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="currentColor" stroke-opacity="0.08" />
        <text x="${padL - 6}" y="${Number(y) + 3}" text-anchor="end" fill="currentColor" fill-opacity="0.48" font-size="10">${escapeHtml(fmtMan(val))}</text>
      `;
    }).join('');

    const dotsSvg = trades.map((t, i) => {
      const cx = xOf(i).toFixed(1);
      const cy = yOf(t.priceMan).toFixed(1);
      const tier = getFloorTier(t.floor, target.maxFloor).key;
      const color = tier === 'low' ? '#3182f6' : (tier === 'high' ? '#f5b731' : '#10c982');
      const label = `${t.date} · ${t.floor}층 · ${fmtMan(t.priceMan)} (${t.dealType})`;
      return `
        <g class="chart-pt">
          <circle cx="${cx}" cy="${cy}" r="5" fill="${color}" stroke="#0d1016" stroke-width="1.5">
            <title>${escapeHtml(label)}</title>
          </circle>
          <text x="${cx}" y="${H - 8}" text-anchor="middle" fill="currentColor" fill-opacity="0.48" font-size="9.5">${escapeHtml(t.date.slice(2, 7))}</text>
        </g>
      `;
    }).join('');

    wrap.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" width="100%" height="100%" style="overflow:visible;display:block">
        ${gridSvg}
        <line x1="${padL}" y1="${myY.toFixed(1)}" x2="${W - padR}" y2="${myY.toFixed(1)}" stroke="#f04452" stroke-width="1.5" stroke-dasharray="4 4" />
        <text x="${W - padR}" y="${(myY - 5).toFixed(1)}" text-anchor="end" fill="#f04452" font-size="10" font-weight="700">내 집 추정 ${escapeHtml(fmtMan(myMan))}</text>
        ${trades.length > 1 ? `<polyline fill="none" stroke="#3182f6" stroke-width="2" stroke-opacity="0.65" points="${polyPts}" />` : ''}
        ${dotsSvg}
      </svg>
    `;
  }

  function renderHoldingsList(evals) {
    const listEl = document.getElementById('holdingsList');
    document.getElementById('holdingCountBadge').textContent = evals.length;

    const sorted = [...evals];
    const sortBy = state.prefs.sortBy;
    if (sortBy === 'equity_desc') sorted.sort((a, b) => b.netEquity - a.netEquity);
    else if (sortBy === 'price_desc') sorted.sort((a, b) => b.priceWon - a.priceWon);
    else if (sortBy === 'delta_desc') sorted.sort((a, b) => b.deltaPct - a.deltaPct);
    else if (sortBy === 'recent_desc') {
      sorted.sort((a, b) => String(b.latestTrade?.date || '').localeCompare(String(a.latestTrade?.date || '')));
    }

    if (sorted.length === 0) {
      listEl.innerHTML = '<div class="chart-loading" style="height:120px">+ 물건 추가 버튼으로 내 부동산을 등록하세요.</div>';
      return;
    }

    listEl.innerHTML = sorted.map((ev) => {
      const p = ev.prop;
      const isExp = state.expandedId === p.id;
      const badgeCls = p.region.includes('서대문') ? 'badge-seoul'
        : p.region.includes('노원') ? 'badge-nowon'
        : p.region.includes('인천') ? 'badge-incheon'
        : p.region.includes('구미') ? 'badge-gumi'
        : 'badge-chungju';
      const shortRegion = p.region.split(' ').pop()?.slice(0, 3) || '주택';

      const txSummary = ev.latestTrade
        ? `최근 ${ev.latestTrade.date.slice(2)} · ${ev.latestTrade.floor}층 ${fmtMan(ev.latestTrade.priceMan)} → 내 층수 ${fmtMan(ev.latestTrade.adjustedMan)}`
        : '동일평형 최근 실거래 대기 (기준가 반영)';

      const naverQuery = encodeURIComponent(`${p.region} ${p.name}`);
      const hognnQuery = encodeURIComponent(p.name);

      const tradesRows = ev.enrichedTrades.length > 0
        ? ev.enrichedTrades.slice(0, 8).map((t) => `
            <tr>
              <td>${escapeHtml(t.date)}</td>
              <td>${escapeHtml(t.area)}㎡</td>
              <td>${t.floor}층</td>
              <td>${escapeHtml(t.dealType)}${t.isManual ? '·수동' : ''}</td>
              <td class="num">${escapeHtml(fmtMan(t.priceMan))}</td>
              <td class="num"><strong>${escapeHtml(fmtMan(t.adjustedMan))}</strong></td>
            </tr>
          `).join('')
        : '<tr><td colspan="6" style="text-align:center;color:var(--text-3)">실거래 기록이 없습니다. 아래에서 수동 입력하거나 API 키를 연동하세요.</td></tr>';

      return `
        <article class="prop-item ${isExp ? 'expanded' : ''}" data-propid="${escapeHtml(p.id)}">
          <div class="prop-row" role="button" tabindex="0" aria-expanded="${isExp}">
            <div class="prop-badge ${badgeCls}">${escapeHtml(shortRegion)}</div>
            <div class="prop-main">
              <div class="prop-title-line">
                <span class="prop-name">${escapeHtml(p.name)}</span>
                <span class="prop-unit">${escapeHtml(p.unitLabel)}</span>
                <span class="meta-pill ${ev.floorTier.cls}">${escapeHtml(ev.floorTier.label)}</span>
                ${p.isRegisteredRental ? '<span class="meta-pill rental">등록임대</span>' : ''}
                ${p.status.includes('분양권') ? '<span class="meta-pill floor-high">분양권</span>' : ''}
              </div>
              <div class="prop-sub-line">
                <span>${escapeHtml(p.region)} · 전용 ${p.area}㎡</span>
                <span>·</span>
                <span>${escapeHtml(txSummary)}</span>
              </div>
            </div>
            <div class="prop-right">
              <span class="prop-primary">${escapeHtml(fmtWonCompact(ev.priceWon))}</span>
              <span class="prop-secondary ${dirClass(ev.deltaWon)}">${escapeHtml(fmtWonCompact(ev.deltaWon, true))} (${escapeHtml(fmtPct(ev.deltaPct))})</span>
              <span class="prop-equity">순지분 ${escapeHtml(fmtWonCompact(ev.netEquity))}</span>
            </div>
          </div>

          ${isExp ? `
            <div class="prop-drawer">
              <div class="drawer-summary-bar">
                <div>
                  <span>층수 보정 계수</span>
                  <strong>${(ev.myFactor * 100 - 100).toFixed(1)}% (기준 100%)</strong>
                </div>
                <div>
                  <span>임대보증금 / 전세가율</span>
                  <strong>${escapeHtml(fmtWonCompact(p.deposit))}${ev.jeonseRatio ? ` (${ev.jeonseRatio.toFixed(1)}%)` : ''}</strong>
                </div>
                <div>
                  <span>대출 · 미납잔금 합계</span>
                  <strong>${escapeHtml(fmtWonCompact(p.loan + p.unpaidBalance))}</strong>
                </div>
              </div>

              <div class="tx-table-wrap">
                <div class="tx-table-head">
                  <span>동일 평형 실거래 내역 (내 ${p.floor}층 기준 환산)</span>
                  <span>${ev.enrichedTrades.length}건</span>
                </div>
                <table class="tx-table">
                  <thead>
                    <tr>
                      <th>계약일</th>
                      <th>면적</th>
                      <th>층</th>
                      <th>유형</th>
                      <th class="num">실거래가</th>
                      <th class="num">내 층수 환산</th>
                    </tr>
                  </thead>
                  <tbody>${tradesRows}</tbody>
                </table>
              </div>

              <div class="drawer-grid">
                <div class="drawer-field">
                  <label>내 집 층수</label>
                  <input type="number" class="prop-edit-input" data-field="floor" value="${p.floor}" step="1" />
                </div>
                <div class="drawer-field">
                  <label>임대보증금 (원)</label>
                  <input type="number" class="prop-edit-input" data-field="deposit" value="${p.deposit}" step="10000" />
                </div>
                <div class="drawer-field">
                  <label>대출잔액 (원)</label>
                  <input type="number" class="prop-edit-input" data-field="loan" value="${p.loan}" step="10000" />
                </div>
                <div class="drawer-field">
                  <label>미납잔금 (원)</label>
                  <input type="number" class="prop-edit-input" data-field="unpaidBalance" value="${p.unpaidBalance}" step="10000" />
                </div>
                <div class="drawer-field">
                  <label>취득·분양가 (원)</label>
                  <input type="number" class="prop-edit-input" data-field="purchasePrice" value="${p.purchasePrice}" step="10000" />
                </div>
                <div class="drawer-field">
                  <label>현실 기준시세 (원)</label>
                  <input type="number" class="prop-edit-input" data-field="baselineRealistic" value="${p.baseline.realistic}" step="100000" />
                </div>
                <div class="drawer-field full">
                  <label>권리 · 관리 메모</label>
                  <input type="text" class="prop-edit-input" data-field="note" value="${escapeHtml(p.note)}" />
                </div>
              </div>

              <details class="manual-tx-box">
                <summary>+ 새 실거래 / 호가 수동 입력하기</summary>
                <form class="manual-tx-form">
                  <div class="manual-tx-grid">
                    <div>
                      <label style="font-size:0.68rem;color:var(--text-3)">계약일</label>
                      <input type="date" name="date" value="${new Date().toISOString().slice(0, 10)}" required />
                    </div>
                    <div>
                      <label style="font-size:0.68rem;color:var(--text-3)">층수</label>
                      <input type="number" name="floor" value="${p.floor}" step="1" required />
                    </div>
                    <div>
                      <label style="font-size:0.68rem;color:var(--text-3)">전용(㎡)</label>
                      <input type="number" name="area" value="${p.area}" step="0.01" required />
                    </div>
                    <div>
                      <label style="font-size:0.68rem;color:var(--text-3)">금액(만원)</label>
                      <input type="number" name="priceMan" placeholder="39500" step="10" required />
                    </div>
                    <button type="submit" class="btn-primary" style="padding:6px 8px;font-size:0.76rem">추가</button>
                  </div>
                </form>
              </details>

              <div class="ext-links-row">
                <div class="ext-links">
                  <a class="ext-link-btn" href="https://new.land.naver.com/search?sk=${naverQuery}" target="_blank" rel="noopener">네이버 부동산 ↗</a>
                  <a class="ext-link-btn" href="https://hogangnono.com/search?q=${hognnQuery}" target="_blank" rel="noopener">호갱노노 ↗</a>
                  <a class="ext-link-btn" href="https://asil.kr/asil/index.jsp" target="_blank" rel="noopener">아실 ↗</a>
                </div>
                <button type="button" class="danger-btn delete-prop-btn">이 물건 삭제</button>
              </div>
            </div>
          ` : ''}
        </article>
      `;
    }).join('');
  }

  // ---------- Controls & Event Binding ----------
  function syncControlsFromPrefs() {
    document.querySelectorAll('#scenarioSelector .pill-btn-mini').forEach((b) => {
      b.classList.toggle('active', b.dataset.scenario === state.prefs.scenario);
    });
    document.querySelectorAll('#floorStrengthSelector .pill-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.strength === state.prefs.floorStrength);
    });
    document.querySelectorAll('#estimateModeSelector .pill-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.estmode === state.prefs.estimateMode);
    });
    document.getElementById('excludeDirectChk').checked = state.prefs.excludeDirect;
    document.getElementById('deductBrokerageChk').checked = state.prefs.deductBrokerage;
    document.getElementById('sortSelect').value = state.prefs.sortBy;
  }

  function bindEvents() {
    // Lock Screen Keypad
    document.getElementById('pinKeypad').addEventListener('click', (e) => {
      const btn = e.target.closest('.key-btn');
      if (!btn) return;
      const k = btn.dataset.key;
      if (k === 'clear') {
        state.pinBuffer = '';
        updatePinDots();
      } else if (k === 'back') {
        state.pinBuffer = state.pinBuffer.slice(0, -1);
        updatePinDots();
      } else if (/^\d$/.test(k)) {
        handlePinDigit(k);
      }
    });

    // Keyboard input while locked
    document.addEventListener('keydown', (e) => {
      if (state.sessionUnlocked || state.lockMode === 'onboarding') return;
      if (/^\d$/.test(e.key)) {
        e.preventDefault();
        handlePinDigit(e.key);
      } else if (e.key === 'Backspace') {
        e.preventDefault();
        state.pinBuffer = state.pinBuffer.slice(0, -1);
        updatePinDots();
      } else if (e.key === 'Escape') {
        state.pinBuffer = '';
        updatePinDots();
      }
    });

    document.getElementById('switchToImportBtn').addEventListener('click', () => {
      state.lockMode = 'onboarding';
      renderLockScreen();
    });

    document.getElementById('backToPinPadBtn').addEventListener('click', () => {
      state.lockMode = localStorage.getItem(VAULT_KEY) ? 'unlock' : 'onboarding';
      renderLockScreen();
    });

    // Onboarding tabs
    document.querySelectorAll('.onboard-tabs .mode-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('.onboard-tabs .mode-tab').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        const mode = tab.dataset.onboard;
        document.getElementById('importVaultForm').hidden = mode !== 'import';
        document.getElementById('freshVaultForm').hidden = mode !== 'fresh';
      });
    });

    // Import encrypted code form
    document.getElementById('importVaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const raw = document.getElementById('importCodeInput').value;
      const pin = document.getElementById('importPinInput').value.trim();
      const errEl = document.getElementById('importError');
      errEl.textContent = '';

      if (!/^\d{8}$/.test(pin)) {
        errEl.textContent = 'PIN은 숫자 8자리여야 합니다.';
        return;
      }
      const token = extractSetupToken(raw);
      try {
        const decrypted = await decryptVault(token, pin);
        localStorage.setItem(VAULT_KEY, token);
        showToast('복호화 완료 · 이 기기에 저장되었습니다.');
        await enterUnlockedApp(decrypted, pin);
      } catch {
        errEl.textContent = '복호화 실패: 설정 코드 또는 PIN 8자리를 확인하세요.';
      }
    });

    // Create empty portfolio form
    document.getElementById('freshVaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const p1 = document.getElementById('freshPinInput').value.trim();
      const p2 = document.getElementById('freshPinConfirmInput').value.trim();
      const errEl = document.getElementById('freshError');
      errEl.textContent = '';

      if (!/^\d{8}$/.test(p1)) {
        errEl.textContent = 'PIN은 숫자 8자리여야 합니다.';
        return;
      }
      if (p1 !== p2) {
        errEl.textContent = 'PIN 확인 값이 서로 다릅니다.';
        return;
      }
      const emptyPortfolio = {
        properties: [],
        otherAssets: { nonRealEstate: 0, carLease: 0, carValue: 0, includeCar: false },
      };
      const token = await encryptVault(emptyPortfolio, p1);
      localStorage.setItem(VAULT_KEY, token);
      showToast('새 암호화 볼트가 생성되었습니다.');
      await enterUnlockedApp(emptyPortfolio, p1);
    });

    // Header actions
    document.getElementById('lockAppBtn').addEventListener('click', lockAppNow);

    document.getElementById('themeToggleBtn').addEventListener('click', () => {
      applyTheme(state.prefs.theme === 'dark' ? 'light' : 'dark');
      savePrefs();
    });

    // Scenario selector
    document.getElementById('scenarioSelector').addEventListener('click', (e) => {
      const btn = e.target.closest('.pill-btn-mini');
      if (!btn) return;
      state.prefs.scenario = btn.dataset.scenario;
      savePrefs();
      syncControlsFromPrefs();
      renderAll();
    });

    // Brokerage deduction checkbox
    document.getElementById('deductBrokerageChk').addEventListener('change', (e) => {
      state.prefs.deductBrokerage = e.target.checked;
      savePrefs();
      renderAll();
    });

    // Other assets inputs (auto-save encrypted)
    const bindOtherInput = (id, key, isBool = false) => {
      document.getElementById(id).addEventListener('change', async (e) => {
        if (!state.portfolio) return;
        state.portfolio.otherAssets[key] = isBool ? e.target.checked : (Number(e.target.value) || 0);
        await persistEncryptedPortfolio();
        renderAll();
      });
    };
    bindOtherInput('otherAssetsInput', 'nonRealEstate');
    bindOtherInput('carLeaseInput', 'carLease');
    bindOtherInput('carValueInput', 'carValue');
    bindOtherInput('includeCarValueChk', 'includeCar', true);

    // Live vs Sim tabs
    document.querySelectorAll('.controls-card .mode-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('.controls-card .mode-tab').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        state.appMode = tab.dataset.appmode;
        document.getElementById('liveControlsPanel').hidden = state.appMode !== 'live';
        document.getElementById('simControlsPanel').hidden = state.appMode !== 'sim';
        renderAll();
      });
    });

    // Floor strength & estimate mode pills
    document.getElementById('floorStrengthSelector').addEventListener('click', (e) => {
      const btn = e.target.closest('.pill-btn');
      if (!btn) return;
      state.prefs.floorStrength = btn.dataset.strength;
      savePrefs();
      syncControlsFromPrefs();
      renderAll();
    });

    document.getElementById('estimateModeSelector').addEventListener('click', (e) => {
      const btn = e.target.closest('.pill-btn');
      if (!btn) return;
      state.prefs.estimateMode = btn.dataset.estmode;
      savePrefs();
      syncControlsFromPrefs();
      renderAll();
    });

    document.getElementById('excludeDirectChk').addEventListener('change', (e) => {
      state.prefs.excludeDirect = e.target.checked;
      savePrefs();
      renderAll();
    });

    // Simulator sliders & quick buttons
    document.getElementById('simRangeSeoul').addEventListener('input', (e) => {
      state.simPct.seoul = Number(e.target.value) || 0;
      renderAll();
    });
    document.getElementById('simRangeLocal').addEventListener('input', (e) => {
      state.simPct.local = Number(e.target.value) || 0;
      renderAll();
    });
    document.querySelectorAll('.quick-pcts button').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.closest('.quick-pcts').dataset.simtarget;
        const pct = Number(btn.dataset.pct) || 0;
        state.simPct[target] = pct;
        document.getElementById(target === 'seoul' ? 'simRangeSeoul' : 'simRangeLocal').value = pct;
        renderAll();
      });
    });
    document.getElementById('simResetBtn').addEventListener('click', () => {
      state.simPct = { seoul: 0, local: 0 };
      document.getElementById('simRangeSeoul').value = 0;
      document.getElementById('simRangeLocal').value = 0;
      renderAll();
    });

    // Chart property selector & Sort selector
    document.getElementById('chartHoldingSelect').addEventListener('change', (e) => {
      state.chartPropertyId = e.target.value;
      renderAll();
    });

    document.getElementById('sortSelect').addEventListener('change', (e) => {
      state.prefs.sortBy = e.target.value;
      savePrefs();
      renderAll();
    });

    document.getElementById('refreshMarketBtn').addEventListener('click', async () => {
      await fetchMarketData(true);
      renderAll();
    });

    // Holdings List Delegation (Expand, Edit, Manual Trade, Delete)
    const holdingsList = document.getElementById('holdingsList');
    holdingsList.addEventListener('click', async (e) => {
      const item = e.target.closest('.prop-item');
      if (!item) return;
      const propId = item.dataset.propid;

      if (e.target.closest('.prop-row')) {
        state.expandedId = state.expandedId === propId ? null : propId;
        state.chartPropertyId = propId;
        renderAll();
        return;
      }

      if (e.target.closest('.delete-prop-btn')) {
        if (!confirm('이 부동산 물건을 현재 기기 목록에서 삭제할까요?')) return;
        state.portfolio.properties = state.portfolio.properties.filter((p) => p.id !== propId);
        if (state.expandedId === propId) state.expandedId = null;
        await persistEncryptedPortfolio();
        renderAll();
        showToast('물건이 삭제되었습니다.');
      }
    });

    holdingsList.addEventListener('change', async (e) => {
      const input = e.target.closest('.prop-edit-input');
      if (!input || !state.portfolio) return;
      const item = input.closest('.prop-item');
      const prop = state.portfolio.properties.find((p) => p.id === item?.dataset.propid);
      if (!prop) return;

      const field = input.dataset.field;
      if (field === 'note') {
        prop.note = input.value;
      } else if (field === 'baselineRealistic') {
        const v = Number(input.value) || 0;
        prop.baseline.realistic = v;
        if (!prop.baseline.conservative) prop.baseline.conservative = Math.round(v * 0.95);
        if (!prop.baseline.optimistic) prop.baseline.optimistic = Math.round(v * 1.05);
      } else {
        prop[field] = Number(input.value) || 0;
      }
      await persistEncryptedPortfolio();
      renderAll();
      showToast('암호화 저장 완료');
    });

    holdingsList.addEventListener('submit', async (e) => {
      const form = e.target.closest('.manual-tx-form');
      if (!form || !state.portfolio) return;
      e.preventDefault();
      const item = form.closest('.prop-item');
      const prop = state.portfolio.properties.find((p) => p.id === item?.dataset.propid);
      if (!prop) return;

      const fd = new FormData(form);
      const tx = {
        date: String(fd.get('date') || '').trim(),
        floor: Number(fd.get('floor')) || prop.floor,
        area: Number(fd.get('area')) || prop.area,
        priceMan: Number(fd.get('priceMan')) || 0,
        dealType: '수동입력',
      };
      if (!tx.date || tx.priceMan <= 0) return;

      prop.manualTrades.unshift(tx);
      await persistEncryptedPortfolio();
      renderAll();
      showToast('새 실거래가 추가 및 반영되었습니다.');
    });

    // Add Property Modal
    const addBackdrop = document.getElementById('addModalBackdrop');
    document.getElementById('openAddModalBtn').addEventListener('click', () => {
      const sel = document.getElementById('newComplexSelect');
      const complexes = state.market?.complexes || {};
      sel.innerHTML = '<option value="custom">직접 입력 (수동 관리)</option>' +
        Object.entries(complexes).map(([id, c]) => `<option value="${escapeHtml(id)}">${escapeHtml(c.name)} (${escapeHtml(c.region)})</option>`).join('');
      addBackdrop.hidden = false;
    });

    document.getElementById('newComplexSelect').addEventListener('change', (e) => {
      const cx = state.market?.complexes?.[e.target.value];
      if (!cx) return;
      document.getElementById('newName').value = cx.name;
      document.getElementById('newRegion').value = cx.region;
      document.getElementById('newMaxFloor').value = cx.maxFloor || 20;
    });

    const closeAddModal = () => { addBackdrop.hidden = true; };
    document.getElementById('closeAddModalBtn').addEventListener('click', closeAddModal);
    document.getElementById('cancelAddModalBtn').addEventListener('click', closeAddModal);

    document.getElementById('addHoldingForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!state.portfolio) return;
      const baseVal = Number(document.getElementById('newBaseline').value) || 0;
      const status = document.getElementById('newStatus').value;
      const region = document.getElementById('newRegion').value.trim();

      const newProp = {
        id: `prop_${Date.now().toString(36)}`,
        complexId: document.getElementById('newComplexSelect').value,
        name: document.getElementById('newName').value.trim(),
        unitLabel: document.getElementById('newUnitLabel').value.trim(),
        region,
        regionGroup: region.includes('서울') ? 'seoul' : 'local',
        status: status === '등록임대' ? '등기완료' : status,
        area: Number(document.getElementById('newArea').value) || 59.99,
        areaTolerance: 2.5,
        floor: Number(document.getElementById('newFloor').value) || 1,
        maxFloor: Number(document.getElementById('newMaxFloor').value) || 20,
        purchasePrice: Number(document.getElementById('newPurchase').value) || 0,
        deposit: Number(document.getElementById('newDeposit').value) || 0,
        loan: Number(document.getElementById('newLoan').value) || 0,
        unpaidBalance: 0,
        isRegisteredRental: status === '등록임대',
        note: '',
        baseline: {
          conservative: Math.round(baseVal * 0.95),
          realistic: baseVal,
          optimistic: Math.round(baseVal * 1.05),
        },
        manualTrades: [],
      };
      state.portfolio.properties.push(newProp);
      await persistEncryptedPortfolio();
      closeAddModal();
      e.target.reset();
      renderAll();
      showToast('새 물건이 암호화 저장되었습니다.');
    });

    // Settings Modal
    const settingsBackdrop = document.getElementById('settingsModalBackdrop');
    document.getElementById('openSettingsBtn').addEventListener('click', () => {
      settingsBackdrop.hidden = false;
    });
    document.getElementById('closeSettingsModalBtn').addEventListener('click', () => {
      settingsBackdrop.hidden = true;
    });

    document.getElementById('copySyncUrlBtn').addEventListener('click', async () => {
      const token = localStorage.getItem(VAULT_KEY);
      if (!token) return;
      const url = `${location.origin}${location.pathname}#setup=${token}`;
      await navigator.clipboard.writeText(url);
      showToast('암호화 설정 링크가 복사되었습니다.');
    });

    document.getElementById('copyVaultCodeBtn').addEventListener('click', async () => {
      const token = localStorage.getItem(VAULT_KEY);
      if (!token) return;
      await navigator.clipboard.writeText(token);
      showToast('암호화 코드가 복사되었습니다.');
    });

    document.getElementById('downloadBackupBtn').addEventListener('click', () => {
      const token = localStorage.getItem(VAULT_KEY);
      if (!token) return;
      const url = `${location.origin}${location.pathname}#setup=${token}`;
      const content = `내 집 실거래 레이더 암호화 백업\n\n[1-Tap 설정 링크]\n${url}\n\n[암호화 코드]\n${token}\n`;
      const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `real-estate-radar-backup-${new Date().toISOString().slice(0, 10)}.txt`;
      a.click();
      URL.revokeObjectURL(a.href);
    });

    document.getElementById('changePinForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const p1 = document.getElementById('newPinInput').value.trim();
      const p2 = document.getElementById('confirmNewPinInput').value.trim();
      if (!/^\d{8}$/.test(p1)) {
        showToast('PIN은 숫자 8자리여야 합니다.');
        return;
      }
      if (p1 !== p2) {
        showToast('새 PIN 확인 값이 일치하지 않습니다.');
        return;
      }
      state.activePin = p1;
      await persistEncryptedPortfolio();
      e.target.reset();
      showToast('PIN이 변경되었고 볼트가 재암호화되었습니다.');
    });

    document.getElementById('wipeDeviceBtn').addEventListener('click', () => {
      if (!confirm('이 기기의 암호화 데이터를 삭제하고 초기화할까요?')) return;
      localStorage.removeItem(VAULT_KEY);
      localStorage.removeItem(PREFS_KEY);
      settingsBackdrop.hidden = true;
      lockAppNow();
      showToast('현재 기기 데이터가 초기화되었습니다.');
    });
  }

  // ---------- Bootstrap ----------
  loadPrefs();
  bindEvents();
  detectInitialLockMode();
  renderLockScreen();

  window.addEventListener('hashchange', () => {
    if ((location.hash || '').includes('#setup=')) {
      state.sessionUnlocked = false;
      state.portfolio = null;
      state.activePin = null;
      detectInitialLockMode();
      renderLockScreen();
    }
  });
})();
