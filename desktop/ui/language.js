/* 데스크톱 관리자 프런트엔드 다국어(i18n) 모듈입니다.
 * Tauri CSP(connect-src ipc:)를 유지하기 위해 네이티브 백엔드(desktop/ui/lang/*.json 내장)로부터
 * IPC로 번역 사전을 직접 전달받아 렌더링합니다.
 */
(() => {
  "use strict";
  const STORAGE_KEY = "wmcp.locale";
  const SUPPORTED = ["ko", "en", "ja", "zh", "es"];
  const DATE_LOCALES = {
    ko: "ko-KR",
    en: "en-US",
    ja: "ja-JP",
    zh: "zh-CN",
    es: "es-ES",
  };
  let pref = "auto";
  let active = "ko";
  let messages = Object.create(null);

  // 저장된 사용자 언어 선호도를 불러옵니다(기본값: auto).
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "auto" || SUPPORTED.includes(saved)) pref = saved;
  } catch {}

  // 번역 키와 변수 치환({key})을 적용해 문자열을 반환합니다.
  function t(key, vars) {
    let text = messages[key] || key;
    if (vars) {
      for (const [k, v] of Object.entries(vars)) {
        text = text.replaceAll("{" + k + "}", String(v));
      }
    }
    return text;
  }

  // DOM의 data-i18n 속성을 현재 활성 언어로 일괄 갱신합니다.
  function apply(root = document) {
    document.documentElement.lang = active;
    if (messages["app.title"]) document.title = t("app.title");
    for (const node of root.querySelectorAll("[data-i18n]")) {
      const k = node.dataset.i18n;
      if (messages[k]) node.textContent = t(k);
    }
    for (const node of root.querySelectorAll("[data-i18n-placeholder]")) {
      const k = node.dataset.i18nPlaceholder;
      if (messages[k]) node.setAttribute("placeholder", t(k));
    }
    for (const node of root.querySelectorAll("[data-i18n-title]")) {
      const k = node.dataset.i18nTitle;
      if (messages[k]) node.setAttribute("title", t(k));
    }
    for (const node of root.querySelectorAll("[data-i18n-aria]")) {
      const k = node.dataset.i18nAria;
      if (messages[k]) node.setAttribute("aria-label", t(k));
    }
  }

  // 백엔드 set_locale/get_locale 응답(active, preference, messages)을 적용합니다.
  function applyBackendStatus(info) {
    if (!info || typeof info !== "object") return;
    if (SUPPORTED.includes(info.active)) active = info.active;
    if (info.preference === "auto" || SUPPORTED.includes(info.preference)) {
      pref = info.preference;
      try { localStorage.setItem(STORAGE_KEY, pref); } catch {}
    }
    if (info.messages && typeof info.messages === "object") {
      messages = info.messages;
      apply(document);
    }
  }

  // 사용자 언어 설정을 저장합니다(실제 사전 반영은 백엔드 set_locale 응답으로 수행).
  function setPref(next) {
    pref = next === "auto" || SUPPORTED.includes(next) ? next : "auto";
    try { localStorage.setItem(STORAGE_KEY, pref); } catch {}
    return pref;
  }

  window.WMCP_I18N = {
    t,
    apply,
    applyBackendStatus,
    getPref: () => pref,
    setPref,
    activeLang: () => active,
    dateLocale: () => DATE_LOCALES[active] || "en-US",
  };
})();
