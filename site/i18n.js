(function () {
  var LOCALES = ["en", "es", "fr", "de", "ja", "ko", "zh", "ar", "pt", "hi"];
  var RTL = { ar: true };
  var COPY = {
    en: {
      brand: "Roshi's Google Photos MCP",
      nav_home: "Overview",
      nav_caps: "Capabilities",
      nav_sec: "Security & Custody",
      nav_setup: "Setup & CLI",
      hero_title: "Encrypted Evidence-Grade Safe Vault for Google Photos & Videos",
      hero_desc: "Automatically vaults photos and videos as they are taken with AES-256-GCM encryption and a chained SHA-256 custody ledger — surviving phone safety wipes or remote abuser deletions.",
      card1_t: "Survives Phone Wipes & Remote Deletion",
      card1_d: "Non-destructive retention guarantees vaulted originals, EXIF/GPS, and hashes remain safe even when wiped locally for safety or deleted from Google Photos.",
      card2_t: "AES-256-GCM + Chained Custody",
      card2_d: "Every media item is sealed at rest with unique nonces, DPAPI or POSIX 0600 key protection, and linked SHA-256 custody_events.",
      card3_t: "4 Real Ingestion Pipelines",
      card3_d: "Supports Official OAuth2/Picker sync, TWiN's Bridge live Chrome, offline Google Takeout sidecars, and real-time watch folders.",
      footer: "Roshi's Google Photos MCP · 100% Local Encrypted Safe Vault · MIT Open Source"
    },
    es: {
      brand: "Google Photos MCP de Roshi",
      nav_home: "Inicio",
      nav_caps: "Capacidades",
      nav_sec: "Seguridad y Custodia",
      nav_setup: "Instalación y CLI",
      hero_title: "Bóveda Segura Cifrada para Fotos y Videos de Evidencia",
      hero_desc: "Resguarda fotos y videos automáticamente al capturarse con cifrado AES-256-GCM y cadena de custodia SHA-256 — sobrevive borrados del teléfono o eliminaciones remotas.",
      card1_t: "Sobrevive Borrados de Seguridad y Eliminación Remota",
      card1_d: "La retención no destructiva garantiza que los originales, metadatos EXIF/GPS y hashes permanezcan intactos.",
      card2_t: "AES-256-GCM + Custodia Encadenada",
      card2_d: "Cada archivo se cifra en reposo con claves protegidas por el sistema operativo y registro encadenado SHA-256.",
      card3_t: "4 Vías Reales de Captura",
      card3_d: "OAuth2/Picker oficial, TWiN's Bridge en Chrome, importador de Google Takeout y carpetas vigiladas en tiempo real.",
      footer: "Roshi's Google Photos MCP · Bóveda Local Cifrada 100% · Licencia MIT"
    },
    fr: {
      brand: "Google Photos MCP de Roshi",
      nav_home: "Accueil",
      nav_caps: "Capacités",
      nav_sec: "Sécurité et Preuves",
      nav_setup: "Installation et CLI",
      hero_title: "Coffre-Fort Chiffré pour Photos et Vidéos Probantes",
      hero_desc: "Sauvegarde automatiquement vos photos et vidéos dès leur capture avec chiffrement AES-256-GCM et journal SHA-256 — résiste à l'effacement du téléphone ou à la suppression à distance.",
      card1_t: "Résiste aux Effacements et Suppressions",
      card1_d: "La conservation non destructive préserve les originaux, EXIF/GPS et empreintes SHA-256 hors ligne.",
      card2_t: "AES-256-GCM + Chaîne de Traçabilité",
      card2_d: "Chaque média est chiffré localement avec protection matérielle OS et journal lié SHA-256.",
      card3_t: "4 Pipelines d'Ingestion",
      card3_d: "Synchronisation OAuth2/Picker, session Chrome TWiN's Bridge, export Google Takeout et dossiers surveillés.",
      footer: "Roshi's Google Photos MCP · Coffre-Fort Local Chiffré 100% · Licence MIT"
    },
    de: {
      brand: "Roshis Google Photos MCP",
      nav_home: "Übersicht",
      nav_caps: "Funktionen",
      nav_sec: "Sicherheit & Beweiskette",
      nav_setup: "Setup & CLI",
      hero_title: "Verschlüsselter Beweis-Tresor für Google Fotos & Videos",
      hero_desc: "Sichert Fotos und Videos sofort bei Aufnahme mit AES-256-GCM und verkettetem SHA-256-Protokoll — übersteht Sicherheits-Löschungen auf dem Handy und fremdes Entfernen.",
      card1_t: "Übersteht Geräte-Wipe & Fernlöschung",
      card1_d: "Nicht-destruktive Speicherung bewahrt Originale, EXIF/GPS und Hashes dauerhaft lokal auf.",
      card2_t: "AES-256-GCM + Verkettete Historie",
      card2_d: "Medien werden lokal mit OS-Schlüsselschutz verschlüsselt und im SHA-256-Ledger verankert.",
      card3_t: "4 Echte Import-Wege",
      card3_d: "Offizielles OAuth2/Picker, TWiN's Bridge Chrome, Google Takeout und Echtzeit-Überwachungsordner.",
      footer: "Roshi's Google Photos MCP · 100% Lokaler Verschlüsselter Safe Vault · MIT-Lizenz"
    },
    ja: {
      brand: "Roshi Google Photos MCP",
      nav_home: "概要",
      nav_caps: "機能",
      nav_sec: "セキュリティと保全",
      nav_setup: "導入と CLI",
      hero_title: "Google フォト・動画の暗号化証拠セーフボルト",
      hero_desc: "撮影と同時に AES-256-GCM で暗号化し SHA-256 連続保全ログに記録。端末消去や遠隔削除後も原本を守ります。",
      card1_t: "端末消去・遠隔削除への耐性",
      card1_d: "非破壊保存により、安全消去やクラウド側削除の後も原本と EXIF/GPS を保護します。",
      card2_t: "AES-256-GCM + 連鎖監査ログ",
      card2_d: "OS 保護鍵でローカル暗号化し、SHA-256 連鎖イベントで改ざんを検知します。",
      card3_t: "4つの取り込み経路",
      card3_d: "公式 OAuth2/Picker、TWiN's Bridge Chrome、Google Takeout、監視フォルダ自動取込に対応。",
      footer: "Roshi's Google Photos MCP · 100% ローカル暗号化保管庫 · MIT ライセンス"
    },
    ko: {
      brand: "Roshi Google Photos MCP",
      nav_home: "개요",
      nav_caps: "기능",
      nav_sec: "보안 및 무결성",
      nav_setup: "설치 및 CLI",
      hero_title: "암호화된 증거 보호 Google 포토 & 영상 금고",
      hero_desc: "촬영 즉시 AES-256-GCM 암호화 및 SHA-256 연속 보관 이력으로 저장되어 기기 초기화나 원격 삭제에도 원본을 지킵니다.",
      card1_t: "기기 초기화 및 원격 삭제 방어",
      card1_d: "비파괴 보존 정책으로 안전 삭제나 클라우드 삭제 이후에도 원본과 EXIF/GPS가 유지됩니다.",
      card2_t: "AES-256-GCM + 연쇄 보관 로그",
      card2_d: "OS 키 보호 기반 로컬 암호화와 SHA-256 해시 체인으로 무결성을 검증합니다.",
      card3_t: "4가지 실제 수집 경로",
      card3_d: "공식 OAuth2/Picker, TWiN's Bridge Chrome, Google Takeout, 실시간 감시 폴더를 지원합니다.",
      footer: "Roshi's Google Photos MCP · 100% 로컬 암호화 금고 · MIT 라이선스"
    },
    zh: {
      brand: "Roshi Google Photos MCP",
      nav_home: "概览",
      nav_caps: "核心功能",
      nav_sec: "安全与存证",
      nav_setup: "安装与 CLI",
      hero_title: "加密证据级 Google 相册与视频安全保险库",
      hero_desc: "拍摄即自动归档并用 AES-256-GCM 加密及 SHA-256 链式存证，即使安全清空手机或遭恶意远程删除仍完整保留证据。",
      card1_t: "抵御设备清空与恶意删除",
      card1_d: "非破坏性保留策略确保原始文件、EXIF/GPS 与哈希校验持续留存本地保险库。",
      card2_t: "AES-256-GCM + 链式存证账本",
      card2_d: "采用系统密钥保护在本地加密静态存储，并以 SHA-256 前后哈希链接防篡改。",
      card3_t: "4 种真实采集方式",
      card3_d: "支持官方 OAuth2/Picker、TWiN's Bridge 浏览器、Google Takeout 及实时监控目录。",
      footer: "Roshi's Google Photos MCP · 100% 本地加密安全保险库 · MIT 开源协议"
    },
    ar: {
      brand: "خزنة صور جوجل الآمنة — روشى",
      nav_home: "نظرة عامة",
      nav_caps: "القدرات",
      nav_sec: "الأمان وسلسلة الحفظ",
      nav_setup: "التثبيت وواجهة الأوامر",
      hero_title: "خزنة محلية مشفرة لحفظ الصور ومقاطع الفيديو كأدلة موثقة",
      hero_desc: "تحفظ الصور ومقاطع الفيديو تلقائياً فور التقاطها بتشفير AES-256-GCM وسلسلة توثيق SHA-256، وتبقى محمية حتى بعد مسح الهاتف أو الحذف عن بُعد.",
      card1_t: "الصمود بعد مسح الهاتف أو الحذف القسري",
      card1_d: "الاحتفاظ غير التدميري يحافظ على النسخ الأصلية وبيانات EXIF/GPS والبصمات محلياً.",
      card2_t: "تشفير AES-256-GCM + سجل سلسلة الحفظ",
      card2_d: "تشفير محلي بمفاتيح محمية من نظام التشغيل وسجل أحداث متسلسل بـ SHA-256.",
      card3_t: "4 مسارات استيراد حقيقية",
      card3_d: "واجهة OAuth2 الرسمية، وTWiN's Bridge لمتصفح كروم، واستيراد Google Takeout، ومجلدات المراقبة الفورية.",
      footer: "Roshi's Google Photos MCP · خزنة محلية مشفرة 100% · رخصة MIT"
    },
    pt: {
      brand: "Google Photos MCP de Roshi",
      nav_home: "Visão Geral",
      nav_caps: "Recursos",
      nav_sec: "Segurança e Custódia",
      nav_setup: "Instalação e CLI",
      hero_title: "Cofre Seguro Criptografado para Fotos e Vídeos de Evidência",
      hero_desc: "Protege fotos e vídeos automaticamente ao serem capturados com criptografia AES-256-GCM e cadeia de custódia SHA-256 — sobrevive à limpeza do celular ou exclusão remota.",
      card1_t: "Sobrevive à Limpeza do Aparelho e Exclusão Remota",
      card1_d: "A retenção não destrutiva mantém originais, EXIF/GPS e hashes preservados localmente.",
      card2_t: "AES-256-GCM + Custódia Encadeada",
      card2_d: "Mídia selada localmente com proteção de chave do sistema operacional e ledger SHA-256.",
      card3_t: "4 Fontes Reais de Captura",
      card3_d: "OAuth2/Picker oficial, TWiN's Bridge Chrome, Google Takeout e pastas monitoradas em tempo real.",
      footer: "Roshi's Google Photos MCP · Cofre Local 100% Criptografado · Licença MIT"
    },
    hi: {
      brand: "रोशी Google फ़ोटो MCP",
      nav_home: "अवलोकन",
      nav_caps: "क्षमताएँ",
      nav_sec: "सुरक्षा और कस्टडी",
      nav_setup: "सेटअप और CLI",
      hero_title: "Google फ़ोटो और वीडियो के लिए एन्क्रिप्टेड साक्ष्य सुरक्षित वॉल्ट",
      hero_desc: "फ़ोटो और वीडियो लेते ही AES-256-GCM एन्क्रिप्शन और SHA-256 कस्टडी चेन में सहेजता है — फ़ोन वाइप या रिमोट डिलीट के बाद भी सुरक्षित।",
      card1_t: "फ़ोन वाइप और रिमोट डिलीट से सुरक्षा",
      card1_d: "गैर-विनाशकारी संरक्षण मूल फ़ाइलें, EXIF/GPS और SHA-256 हैश स्थानीय स्तर पर सुरक्षित रखता है।",
      card2_t: "AES-256-GCM + चैन कस्टडी लेजर",
      card2_d: "OS-सुरक्षित मास्टर कुंजी और SHA-256 लिंक किए गए ऑडिट इवेंट्स के साथ स्थानीय एन्क्रिप्शन।",
      card3_t: "4 वास्तविक इनजेस्ट पाइपलाइन",
      card3_d: "आधिकारिक OAuth2/Picker, TWiN's Bridge Chrome, Google Takeout और रीयल-टाइम वॉच फ़ोल्डर।",
      footer: "Roshi's Google Photos MCP · 100% स्थानीय एन्क्रिप्टेड वॉल्ट · MIT लाइसेंस"
    }
  };

  function detectLocale() {
    try {
      var saved = localStorage.getItem("roshi_photos_lang");
      if (saved && LOCALES.indexOf(saved) !== -1) return saved;
    } catch (e) {}
    var langs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || "en"];
    for (var i = 0; i < langs.length; i++) {
      var base = String(langs[i] || "").toLowerCase().split("-")[0];
      if (LOCALES.indexOf(base) !== -1) return base;
    }
    return "en";
  }

  function applyLocale(lang) {
    var code = LOCALES.indexOf(lang) !== -1 ? lang : "en";
    var dict = COPY[code] || COPY.en;
    document.documentElement.lang = code;
    document.documentElement.dir = RTL[code] ? "rtl" : "ltr";
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var k = nodes[i].getAttribute("data-i18n");
      if (dict[k]) nodes[i].textContent = dict[k];
    }
    var sel = document.getElementById("lang-select");
    if (sel) sel.value = code;
    try { localStorage.setItem("roshi_photos_lang", code); } catch (e) {}
  }

  window.addEventListener("DOMContentLoaded", function () {
    var sel = document.getElementById("lang-select");
    if (sel) {
      sel.addEventListener("change", function (ev) {
        applyLocale(ev.target.value);
      });
    }
    applyLocale(detectLocale());
  });
})();
