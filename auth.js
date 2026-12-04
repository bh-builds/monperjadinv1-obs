(function (global) {
  'use strict';

  const API_URL = 'https://script.google.com/macros/s/AKfycbxnKC368E18uUWsiKqy1LAT1Cpp5OChatRnMi5LAx-QkleqGzLNcj28wLufZo7nb74yNA/exec';
  const COOKIE_NAME = 'monperjadin_session';
  const SESSION_STORAGE_KEY = 'monperjadin_auth_v1';
  const DATA_CACHE_KEY = 'monperjadin_data_v2';
  const DEFAULT_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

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
      document.cookie = `${encodeURIComponent(name)}=${encodeURIComponent(value)}; max-age=${Math.max(0, Math.floor(maxAgeSeconds))}; path=/; SameSite=Lax${secureFlag}`;
    } catch (_) {}
  }

  function deleteCookie(name) {
    try {
      const secureFlag = (global.location && global.location.protocol === 'https:') ? '; Secure' : '';
      document.cookie = `${encodeURIComponent(name)}=; max-age=0; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/; SameSite=Lax${secureFlag}`;
    } catch (_) {}
  }

  function parseValidSession(rawStr) {
    if (!rawStr) return null;
    try {
      const obj = JSON.parse(rawStr);
      if (!obj || !obj.token || !obj.username) return null;
      const exp = Number(obj.exp) || 0;
      if (exp && Date.now() >= exp) {
        return null;
      }
      return {
        token: String(obj.token),
        username: String(obj.username),
        isAdmin: Boolean(obj.isAdmin),
        exp: exp || (Date.now() + DEFAULT_TTL_MS)
      };
    } catch (_) {
      return null;
    }
  }

  function getSession() {
    const fromCookie = parseValidSession(readCookie(COOKIE_NAME));
    if (fromCookie) {
      try {
        sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(fromCookie));
      } catch (_) {}
      return fromCookie;
    }

    let fromStorage = null;
    try {
      fromStorage = parseValidSession(sessionStorage.getItem(SESSION_STORAGE_KEY));
    } catch (_) {}

    if (fromStorage) {
      const remainingSec = Math.max(60, Math.floor((fromStorage.exp - Date.now()) / 1000));
      writeCookie(COOKIE_NAME, JSON.stringify(fromStorage), remainingSec);
      return fromStorage;
    }

    clearSession(false);
    return null;
  }

  function setSession(sessionObj) {
    const exp = Number(sessionObj.exp) || (Date.now() + DEFAULT_TTL_MS);
    const clean = {
      token: String(sessionObj.token),
      username: String(sessionObj.username),
      isAdmin: Boolean(sessionObj.isAdmin),
      exp: exp
    };
    const serialized = JSON.stringify(clean);
    const maxAgeSec = Math.max(60, Math.floor((exp - Date.now()) / 1000));
    writeCookie(COOKIE_NAME, serialized, maxAgeSec);
    try {
      sessionStorage.setItem(SESSION_STORAGE_KEY, serialized);
    } catch (_) {}
    return clean;
  }

  function clearSession(clearDataCache) {
    deleteCookie(COOKIE_NAME);
    try {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
      localStorage.removeItem(SESSION_STORAGE_KEY);
      if (clearDataCache) {
        localStorage.removeItem(DATA_CACHE_KEY);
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
    clearSession(true);
    global.location.replace(loginPath || './login.html');
  }

  global.MonAuth = {
    API_URL: API_URL,
    DATA_CACHE_KEY: DATA_CACHE_KEY,
    getSession: getSession,
    setSession: setSession,
    clearSession: clearSession,
    requireAuth: requireAuth,
    redirectIfAuthenticated: redirectIfAuthenticated,
    logout: logout
  };
})(window);
