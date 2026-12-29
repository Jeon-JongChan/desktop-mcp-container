//! desktop/ui/lang/*.json 언어 파일을 단일 소스(Single Source of Truth)로 사용해
//! 백엔드(에러, 상태 안내, 네이티브 다이얼로그, 트레이 메뉴) 다국어와 OS 시스템 언어 감지를 관리합니다.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

/// 사용자가 선택할 수 있는 언어 설정입니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageSetting {
    Auto,
    Ko,
    En,
    Ja,
    Zh,
    Es,
}

/// 실제로 적용되는 지원 언어입니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Ko = 0,
    En = 1,
    Ja = 2,
    Zh = 3,
    Es = 4,
}

/// UI와 백엔드 간 언어 동기화에 사용하는 상태 및 전체 번역 사전 스냅샷입니다.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanguageStatus {
    pub preference: LanguageSetting,
    pub active: Language,
    pub system: Language,
    pub messages: &'static HashMap<String, String>,
}

const PREF_AUTO: u8 = 0;
const PREF_KO: u8 = 1;
const PREF_EN: u8 = 2;
const PREF_JA: u8 = 3;
const PREF_ZH: u8 = 4;
const PREF_ES: u8 = 5;

static CURRENT_PREF: AtomicU8 = AtomicU8::new(PREF_AUTO);
static DICTS: OnceLock<[HashMap<String, String>; 5]> = OnceLock::new();

// 컴파일 타임에 내장된 desktop/ui/lang/*.json 사전을 1회 파싱해 메모리에 보관합니다.
fn dicts() -> &'static [HashMap<String, String>; 5] {
    DICTS.get_or_init(|| {
        [
            serde_json::from_str(include_str!("../ui/lang/ko.json")).expect("valid ko.json"),
            serde_json::from_str(include_str!("../ui/lang/en.json")).expect("valid en.json"),
            serde_json::from_str(include_str!("../ui/lang/ja.json")).expect("valid ja.json"),
            serde_json::from_str(include_str!("../ui/lang/zh.json")).expect("valid zh.json"),
            serde_json::from_str(include_str!("../ui/lang/es.json")).expect("valid es.json"),
        ]
    })
}

// 로케일 문자열 접두사를 지원 언어(Lang)로 매핑합니다.
fn lang_from_tag(tag: &str) -> Language {
    let lower = tag.trim().to_ascii_lowercase();
    if lower.starts_with("ko") {
        Language::Ko
    } else if lower.starts_with("ja") {
        Language::Ja
    } else if lower.starts_with("zh") {
        Language::Zh
    } else if lower.starts_with("es") {
        Language::Es
    } else {
        Language::En
    }
}

// 현재 OS의 사용자 기본 로케일을 감지해 지원 언어(Language)로 변환합니다.
pub fn detect_system_language() -> Language {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
        }
        let mut buf = [0u16; 85];
        // SAFETY: 버퍼 크기(85)는 Windows LOCALE_NAME_MAX_LENGTH와 일치합니다.
        let n = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
        if n > 0 {
            let len = (n as usize).saturating_sub(1).min(buf.len());
            let name = String::from_utf16_lossy(&buf[..len]);
            return lang_from_tag(&name);
        }
    }
    #[cfg(not(windows))]
    {
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                let lower = val.to_ascii_lowercase();
                if !lower.is_empty() && lower != "c" && lower != "posix" {
                    return lang_from_tag(&lower);
                }
            }
        }
    }
    Language::En
}

// 현재 설정된 언어 선호도를 반환합니다.
pub fn current_setting() -> LanguageSetting {
    match CURRENT_PREF.load(Ordering::Acquire) {
        PREF_KO => LanguageSetting::Ko,
        PREF_EN => LanguageSetting::En,
        PREF_JA => LanguageSetting::Ja,
        PREF_ZH => LanguageSetting::Zh,
        PREF_ES => LanguageSetting::Es,
        _ => LanguageSetting::Auto,
    }
}

// 언어 선호도를 변경하고 갱신된 LanguageStatus를 반환합니다.
pub fn set_setting(pref: LanguageSetting) -> LanguageStatus {
    let raw = match pref {
        LanguageSetting::Auto => PREF_AUTO,
        LanguageSetting::Ko => PREF_KO,
        LanguageSetting::En => PREF_EN,
        LanguageSetting::Ja => PREF_JA,
        LanguageSetting::Zh => PREF_ZH,
        LanguageSetting::Es => PREF_ES,
    };
    CURRENT_PREF.store(raw, Ordering::Release);
    get_status()
}

// 현재 적용 중인 실제 언어(Language)를 반환합니다.
pub fn active_language() -> Language {
    match current_setting() {
        LanguageSetting::Auto => detect_system_language(),
        LanguageSetting::Ko => Language::Ko,
        LanguageSetting::En => Language::En,
        LanguageSetting::Ja => Language::Ja,
        LanguageSetting::Zh => Language::Zh,
        LanguageSetting::Es => Language::Es,
    }
}

// 현재 선호도·활성 언어·시스템 감지 언어 정보를 반환합니다.
pub fn get_status() -> LanguageStatus {
    let preference = current_setting();
    let system = detect_system_language();
    let active = match preference {
        LanguageSetting::Auto => system,
        LanguageSetting::Ko => Language::Ko,
        LanguageSetting::En => Language::En,
        LanguageSetting::Ja => Language::Ja,
        LanguageSetting::Zh => Language::Zh,
        LanguageSetting::Es => Language::Es,
    };
    LanguageStatus {
        preference,
        active,
        system,
        messages: &dicts()[active as usize],
    }
}

// 키에 해당하는 현재 언어의 정적 번역 문자열을 반환합니다(누락 시 영어 → 키 순으로 폴백).
pub fn text(key: &'static str) -> &'static str {
    let all = dicts();
    let idx = active_language() as usize;
    all[idx]
        .get(key)
        .or_else(|| all[Language::En as usize].get(key))
        .map(String::as_str)
        .unwrap_or(key)
}

// 키 번역 문자열 안의 `{0}` 자리표시자를 값으로 치환해 반환합니다.
pub fn format_text(key: &'static str, v0: impl std::fmt::Display) -> String {
    text(key).replace("{0}", &v0.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_all_five_lang_files_and_switches_messages() {
        let prev = current_setting();
        let all = dicts();
        let en_keys = all[Language::En as usize].len();
        for (i, d) in all.iter().enumerate() {
            assert_eq!(d.len(), en_keys, "lang index {i} key count mismatch");
        }
        set_setting(LanguageSetting::Ko);
        assert_eq!(text("tray.open"), "창 열기");
        set_setting(LanguageSetting::En);
        assert_eq!(text("tray.open"), "Open Window");
        set_setting(LanguageSetting::Ja);
        assert_eq!(text("tray.open"), "ウィンドウを開く");
        set_setting(LanguageSetting::Zh);
        assert_eq!(text("tray.open"), "打开窗口");
        set_setting(LanguageSetting::Es);
        assert_eq!(text("tray.open"), "Abrir ventana");
        assert_eq!(lang_from_tag("ja-JP"), Language::Ja);
        assert_eq!(lang_from_tag("zh-CN"), Language::Zh);
        assert_eq!(lang_from_tag("es-MX"), Language::Es);
        set_setting(prev);
    }
}
