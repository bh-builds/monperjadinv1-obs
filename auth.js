(function (global) {
  'use strict';

  const API_URL = 'https://script.google.com/macros/s/AKfycbxNANEJO-7NGGWhXCZ-LuQR-2HzpawTkBLUkIATmJq3dSV8FHzIMBYgA_sw6csOBQ_m_w/exec';
  const COOKIE_NAME = 'monperjadin_session';
  const SESSION_STORAGE_KEY = 'monperjadin_auth_v2';
  const LEGACY_SESSION_KEYS = ['monperjadin_auth_v1'];
  const DATA_CACHE_KEY = 'monperjadin_data_v3';
  const LEGACY_CACHE_KEYS = ['monperjadin_data_v2'];
  const PING_THROTTLE_KEY = 'monperjadin_last_ping_ts';
  const PING_COOLDOWN_MS = 15000;            // Prevent spamming concurrent ping GETs
  const DEFAULT_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
  const EXPIRY_BUFFER_MS = 60 * 1000;        // 60 seconds safety margin
  const DEFAULT_TIMEOUT_MS = 25000;
  const ATTEMPT_TIMEOUTS_MS = [16000, 24000, 30000, 32000];

  const MONTH_ORDER = [
    'January', 'February', 'March', 'April', 'May', 'June',
    'July', 'August', 'September', 'October', 'November', 'December'
  ];

  const MONTH_EN_TO_IDX = {
    jan: 0, feb: 1, mar: 2, apr: 3, mei: 4, may: 4,
    jun: 5, jul: 6, agu: 7, aug: 7, sep: 8, okt: 9, oct: 9,
    nov: 10, des: 11, dec: 11
  };

  let activePingController = null;
  let inFlightReadPromise = null;

  function readCookie(name) {
    try {
      const prefix = encodeURIComponent(name) + '=';
      const parts = document.cookie ? document.cookie.split(';') : [];
      for (let i = 0; i < parts.length; i++) {
        const item = parts[i].trim();
        if (item.indexOf(prefix) === 0) {
          return decodeURIComponent(item.substring(prefix.length));
        }
      }
    } catch (_) {}
    return null;
  }

  function writeCookie(name, value, maxAgeSeconds) {
    try {
      const secureFlag = (global.location && global.location.protocol === 'https:') ? '; Secure' : '';
      const maxAge = Math.max(0, Math.floor(maxAgeSeconds));
      const expiresUtc = new Date(Date.now() + maxAge * 1000).toUTCString();
      document.cookie = `${encodeURIComponent(name)}=${encodeURIComponent(value)}; max-age=${maxAge}; expires=${expiresUtc}; path=/; SameSite=Lax${secureFlag}`;
    } catch (_) {}
  }

  function deleteCookie(name) {
    try {
      const secureFlag = (global.location && global.location.protocol === 'https:') ? '; Secure' : '';
      document.cookie = `${encodeURIComponent(name)}=; max-age=0; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/; SameSite=Lax${secureFlag}`;
    } catch (_) {}
  }

  function cleanupLegacySessions() {
    try {
      for (let i = 0; i < LEGACY_SESSION_KEYS.length; i++) {
        sessionStorage.removeItem(LEGACY_SESSION_KEYS[i]);
        localStorage.removeItem(LEGACY_SESSION_KEYS[i]);
      }
    } catch (_) {}
  }

  function parseValidSession(rawStr) {
    if (!rawStr) return null;
    try {
      const obj = JSON.parse(rawStr);
      if (!obj || !obj.username || !obj.token) return null;
      const exp = Number(obj.exp) || 0;
      if (!exp || (Date.now() + EXPIRY_BUFFER_MS) >= exp) {
        return null;
      }
      return {
        username: String(obj.username),
        token: String(obj.token),
        isAdmin: Boolean(obj.isAdmin),
        exp: exp
      };
    } catch (_) {
      return null;
    }
  }

  function getSession() {
    cleanupLegacySessions();

    const fromCookie = parseValidSession(readCookie(COOKIE_NAME));
    if (fromCookie) {
      try {
        sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(fromCookie));
      } catch (_) {}
      return fromCookie;
    }

    let fromSession = null;
    try {
      fromSession = parseValidSession(sessionStorage.getItem(SESSION_STORAGE_KEY));
    } catch (_) {}

    if (fromSession) {
      const remainingSec = Math.max(60, Math.floor((fromSession.exp - Date.now()) / 1000));
      writeCookie(COOKIE_NAME, JSON.stringify(fromSession), remainingSec);
      return fromSession;
    }

    let fromLocal = null;
    try {
      fromLocal = parseValidSession(localStorage.getItem(SESSION_STORAGE_KEY));
    } catch (_) {}

    if (fromLocal) {
      const serialized = JSON.stringify(fromLocal);
      const remainingSec = Math.max(60, Math.floor((fromLocal.exp - Date.now()) / 1000));
      writeCookie(COOKIE_NAME, serialized, remainingSec);
      try {
        sessionStorage.setItem(SESSION_STORAGE_KEY, serialized);
      } catch (_) {}
      return fromLocal;
    }

    clearSession(false);
    return null;
  }

  function setSession(sessionObj) {
    cleanupLegacySessions();
    const exp = Number(sessionObj.exp) || (Date.now() + DEFAULT_TTL_MS);
    const clean = {
      username: String(sessionObj.username),
      token: String(sessionObj.token),
      isAdmin: Boolean(sessionObj.isAdmin),
      exp: exp
    };
    const serialized = JSON.stringify(clean);
    const maxAgeSec = Math.max(60, Math.floor((exp - Date.now()) / 1000));
    writeCookie(COOKIE_NAME, serialized, maxAgeSec);
    try {
      sessionStorage.setItem(SESSION_STORAGE_KEY, serialized);
      localStorage.setItem(SESSION_STORAGE_KEY, serialized);
    } catch (_) {}
    return clean;
  }

  function clearSession(clearDataCache) {
    deleteCookie(COOKIE_NAME);
    cleanupLegacySessions();
    try {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
      localStorage.removeItem(SESSION_STORAGE_KEY);
      if (clearDataCache) {
        localStorage.removeItem(DATA_CACHE_KEY);
        for (let i = 0; i < LEGACY_CACHE_KEYS.length; i++) {
          localStorage.removeItem(LEGACY_CACHE_KEYS[i]);
        }
      }
    } catch (_) {}
  }

  function requireAuth(loginPath) {
    const targetLogin = loginPath || './login.html';
    const session = getSession();
    if (!session) {
      global.location.replace(targetLogin);
      return null;
    }
    return session;
  }

  function redirectIfAuthenticated(appPath) {
    const targetApp = appPath || './rekap.html';
    const session = getSession();
    if (session) {
      global.location.replace(targetApp);
      return session;
    }
    return null;
  }

  function logout(loginPath) {
    abortPing();
    clearSession(true);
    global.location.replace(loginPath || './login.html');
  }

  function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  function abortPing() {
    if (activePingController) {
      try {
        activePingController.abort();
      } catch (_) {}
      activePingController = null;
    }
  }

  function pingBackend() {
    try {
      if (typeof navigator !== 'undefined' && navigator.onLine === false) return;
      if (activePingController) return;

      const now = Date.now();
      try {
        const lastPing = Number(sessionStorage.getItem(PING_THROTTLE_KEY)) || 0;
        if (now - lastPing < PING_COOLDOWN_MS) return;
        sessionStorage.setItem(PING_THROTTLE_KEY, String(now));
      } catch (_) {}

      const controller = new AbortController();
      activePingController = controller;
      const timerId = setTimeout(() => {
        if (activePingController === controller) activePingController = null;
        try { controller.abort(); } catch (_) {}
      }, 12000);

      const sep = API_URL.indexOf('?') === -1 ? '?' : '&';
      fetch(`${API_URL}${sep}ping=1&_t=${now}`, {
        method: 'GET',
        redirect: 'follow',
        cache: 'no-store',
        credentials: 'omit',
        signal: controller.signal
      })
        .catch(() => {})
        .finally(() => {
          clearTimeout(timerId);
          if (activePingController === controller) activePingController = null;
        });
    } catch (_) {}
  }

  function deriveMonthFromDateStr(str) {
    if (!str) return '';
    const s = String(str).trim();
    const iso = s.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})/);
    if (iso) return MONTH_ORDER[Number(iso[2]) - 1] || '';
    const dmy = s.match(/^(\d{1,2})[-/](\d{1,2})[-/](\d{4})/);
    if (dmy) return MONTH_ORDER[Number(dmy[2]) - 1] || '';
    const txt = s.match(/^(\d{1,2})\s+([A-Za-z]+)\s+(\d{4})/);
    if (txt) {
      const prefix = txt[2].toLowerCase().slice(0, 3);
      if (prefix in MONTH_EN_TO_IDX) return MONTH_ORDER[MONTH_EN_TO_IDX[prefix]] || '';
    }
    return '';
  }

  function normalizePayload(result) {
    const list = result && Array.isArray(result.data) ? result.data : [];
    if (result && result.compact) {
      return list.map((r, idx) => {
        const berangkat = r[3] || '';
        return {
          no: r[0] || '',
          nama: r[1] || '',
          nip: r[2] || '',
          berangkat: berangkat,
          pulang: r[4] || '',
          durasi: Number(r[5]) || 0,
          uh: Number(r[6]) || 0,
          transport: Number(r[7]) || 0,
          penginapan: Number(r[8]) || 0,
          representatif: Number(r[9]) || 0,
          lokus: r[10] || '',
          total: Number(r[11]) || 0,
          helperMonth: r[12] || deriveMonthFromDateStr(berangkat),
          rowIndex: Number(r[13]) || (idx + 2)
        };
      });
    }
    return list.map((row, idx) => ({
      ...row,
      helperMonth: row.helperMonth || deriveMonthFromDateStr(row.berangkat),
      rowIndex: Number(row.rowIndex) || (idx + 2)
    }));
  }

  function getTimeoutForAttempt(attempt, customTimeoutMs) {
    if (customTimeoutMs) return customTimeoutMs;
    return ATTEMPT_TIMEOUTS_MS[Math.min(attempt, ATTEMPT_TIMEOUTS_MS.length - 1)] || DEFAULT_TIMEOUT_MS;
  }

  function getRetryDelayMs(attempt) {
    const base = [750, 1600, 2600][Math.min(attempt - 1, 2)] || 2600;
    const jitter = Math.floor(Math.random() * 250);
    return base + jitter;
  }

  async function singlePostRequest(payload, timeoutMs) {
    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      const offlineErr = new Error('Tidak ada koneksi internet. Periksa jaringan Anda lalu coba lagi.');
      offlineErr.retryable = true;
      throw offlineErr;
    }

    const controller = new AbortController();
    const effectiveTimeout = timeoutMs || DEFAULT_TIMEOUT_MS;
    const timerId = setTimeout(() => controller.abort(), effectiveTimeout);

    try {
      const response = await fetch(API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify(payload),
        redirect: 'follow',
        cache: 'no-store',
        credentials: 'omit',
        keepalive: false,
        signal: controller.signal
      });

      if (!response.ok) {
        const httpErr = new Error('Kesalahan HTTP ' + response.status);
        httpErr.retryable = response.status >= 500 || response.status === 429 || response.status === 408 || response.status === 0;
        throw httpErr;
      }

      const rawText = await response.text();
      const trimmed = (rawText || '').trim();
      if (!trimmed) {
        const emptyErr = new Error('Respons server kosong. Mencoba menghubungkan ulang...');
        emptyErr.retryable = true;
        throw emptyErr;
      }

      try {
        return JSON.parse(trimmed);
      } catch (_) {
        const isLoginPage = /accounts\.google\.com|ServiceLogin/i.test(trimmed);
        const parseErr = new Error(
          isLoginPage
            ? 'Akses Web App ditolak oleh Google. Pastikan Web App Apps Script di-deploy dengan akses "Anyone".'
            : 'Respons server sementara tidak valid (bukan JSON). Pastikan Web App di-deploy untuk "Anyone".'
        );
        // Transient GAS gateway/cold-start HTML pages often resolve on retry
        parseErr.retryable = !isLoginPage;
        throw parseErr;
      }
    } catch (err) {
      if (err && err.name === 'AbortError') {
        const timeoutErr = new Error('Koneksi ke server habis waktu (timeout).');
        timeoutErr.retryable = true;
        throw timeoutErr;
      }
      if (err instanceof TypeError) {
        const netErr = new Error('Koneksi terputus saat menghubungi server.');
        netErr.retryable = true;
        throw netErr;
      }
      throw err;
    } finally {
      clearTimeout(timerId);
    }
  }

  async function executeWithRetry(payload, opts) {
    const retries = Number.isInteger(opts.retries) ? opts.retries : 3;
    const customTimeoutMs = Number(opts.timeoutMs) || 0;
    const skipAuth = Boolean(opts.skipAuth);
    const loginPath = opts.loginPath || './login.html';

    let attempt = 0;
    while (true) {
      try {
        const timeoutMs = getTimeoutForAttempt(attempt, customTimeoutMs);
        const result = await singlePostRequest(payload, timeoutMs);
        if (!skipAuth && result && result.code === 'AUTH_EXPIRED') {
          logout(loginPath);
          const expiredErr = new Error(result.message || 'Sesi tidak valid atau telah berakhir.');
          expiredErr.code = 'AUTH_EXPIRED';
          throw expiredErr;
        }
        return result;
      } catch (err) {
        if (err && err.code === 'AUTH_EXPIRED') throw err;
        if (!err || !err.retryable || attempt >= retries) throw err;
        attempt += 1;
        if (typeof opts.onRetry === 'function') {
          try { opts.onRetry(attempt, err); } catch (_) {}
        }
        await sleep(getRetryDelayMs(attempt));
      }
    }
  }

  async function apiPost(action, extraBody, options) {
    const opts = options || {};
    const skipAuth = Boolean(opts.skipAuth);
    const loginPath = opts.loginPath || './login.html';

    // Cancel any background prewarm ping so it does not compete with live requests
    abortPing();

    const payload = Object.assign({ action: action }, extraBody || {});

    if (!skipAuth) {
      const session = requireAuth(loginPath);
      if (!session) {
        const authErr = new Error('Sesi berakhir. Silakan masuk kembali.');
        authErr.code = 'AUTH_EXPIRED';
        throw authErr;
      }
      payload.token = session.token;
    }

    // Deduplicate concurrent 'read' calls so parallel triggers don't collide on GAS
    if (action === 'read' && !payload.nocache && inFlightReadPromise) {
      return inFlightReadPromise;
    }

    const reqPromise = executeWithRetry(payload, opts);

    if (action === 'read' && !payload.nocache) {
      inFlightReadPromise = reqPromise.finally(() => {
        if (inFlightReadPromise === reqPromise) {
          inFlightReadPromise = null;
        }
      });
      return inFlightReadPromise;
    }

    return reqPromise;
  }

  async function apiGetRead(nocache, options) {
    return apiPost('read', { nocache: Boolean(nocache) }, options);
  }

  global.addEventListener('storage', function (e) {
    if (e.key === SESSION_STORAGE_KEY && !e.newValue) {
      deleteCookie(COOKIE_NAME);
      try { sessionStorage.removeItem(SESSION_STORAGE_KEY); } catch (_) {}
      if (global.location && !/login\.html$/i.test(global.location.pathname)) {
        global.location.replace('./login.html');
      }
    }
  });

  global.MonAuth = {
    API_URL: API_URL,
    DATA_CACHE_KEY: DATA_CACHE_KEY,
    getSession: getSession,
    setSession: setSession,
    clearSession: clearSession,
    requireAuth: requireAuth,
    redirectIfAuthenticated: redirectIfAuthenticated,
    logout: logout,
    pingBackend: pingBackend,
    abortPing: abortPing,
    normalizePayload: normalizePayload,
    deriveMonthFromDateStr: deriveMonthFromDateStr,
    apiGetRead: apiGetRead,
    apiPost: apiPost
  };
})(window);
