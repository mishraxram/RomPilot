export type UiLocale = 'en' | 'hi';

export interface TranslationDictionary {
  appSubtitle: string;
  languageLabel: string;
  languageEnglish: string;
  languageHindi: string;
  activeModeLabel: string;
  modeSimulator: string;
  modeLive: string;
  liveModeNoticePrefix: string;
  scoutLimitsHeading: string;
  pairingHeading: string;
  discoveryHeading: string;
  reportHeading: string;
  oracleHeading: string;
  vaultHeading: string;
  rehearsalHeading: string;
  lifelineHeading: string;
  firstFlightHeading: string;
  fleetHeading: string;
  armorHeading: string;
  vaultBackupNotice: string;
  rehearsalConsent: string;
  lifelineConsent: string;
  firstFlightConsent: string;
  publicBetaHeading: string;
  publicBetaHonestyNotice: string;
  publicBetaRunButton: string;
  publicBetaRunningButton: string;
  incidentPlaybookHeading: string;
  incidentEmergencyRulesNotice: string;
  incidentOptInLabel: string;
  incidentConsentRequiredError: string;
  incidentSeverityLabel: string;
  incidentFamilyLabel: string;
  incidentCodenameLabel: string;
  incidentStepLabel: string;
  incidentSymptomLabel: string;
  incidentBuildButton: string;
  incidentBuildingButton: string;
  incidentDownloadMarkdownButton: string;
  incidentCopyMarkdownButton: string;
  betaPillLedgerStatus: string;
  betaPillLocales: string;
  betaPillPlaybook: string;
  gaHeading: string;
  gaHonestyNotice: string;
  gaRunButton: string;
  gaRunningButton: string;
  gaPillRegistry: string;
  gaPillUpdater: string;
  gaPillGate: string;
  gaUpdaterHeading: string;
  gaUpdaterManifestLabel: string;
  gaUpdaterKeyLabel: string;
  gaUpdaterCheckButton: string;
  gaUpdaterCheckingButton: string;
  gaRegistryCheckButton: string;
  gaRegistryCheckingButton: string;
}

export const TRANSLATIONS: Record<UiLocale, TranslationDictionary> = {
  en: {
    appSubtitle: 'Read-only wireless Android compatibility scout and evidence reporter',
    languageLabel: 'Language / भाषा:',
    languageEnglish: 'English',
    languageHindi: 'हिन्दी',
    activeModeLabel: 'Active Mode:',
    modeSimulator: 'Simulator (crates/sim)',
    modeLive: 'Live Wireless ADB (Real Hardware)',
    liveModeNoticePrefix:
      'Live Wireless ADB selected: real adb read-only commands run only when you click Pair, Discover, or Scan Device.',
    scoutLimitsHeading: 'Architecture & Honest Limits',
    pairingHeading: 'Wireless Pairing (WIFI:T:ADB QR & Pairing Code)',
    discoveryHeading: 'Device Discovery & Read-Only Scan',
    reportHeading: 'Scan Report, Verdict & Export',
    oracleHeading: 'v0.2 Oracle — Signed Registry & “Why” Verdict',
    vaultHeading: 'v0.3 Vault — Verified Artifacts & Media Backup',
    rehearsalHeading: 'v0.4 Rehearsal — Planner, Journal & Fault Injection',
    lifelineHeading: 'v0.5 Lifeline — USB Transport & Stock Restore',
    firstFlightHeading: 'v0.6 First Flight — Guided Unlock & Verified ROM Install',
    fleetHeading: 'v0.7 Fleet — Multi-Family Device Recipes & Per-Family Gates',
    armorHeading: 'v0.8 Armor — Threat Model, Signing & Opt-In Diagnostics',
    vaultBackupNotice:
      'Media and shared files only (/sdcard/DCIM, Pictures, Documents, Download). Android app data, system settings, accounts, and keystore secrets are NOT backed up. Bootloader unlocking erases all data on the phone.',
    rehearsalConsent:
      'I understand that unlocking the bootloader and flashing a custom ROM erases all apps, settings, and user files on this phone, and that RomPilot backs up media/shared files only.',
    lifelineConsent:
      'I understand that restoring factory stock images over USB overwrites device partitions and erases user data; bootloader lock remains unlocked (S7) and no non-media app data is backed up.',
    firstFlightConsent:
      'I understand that unlocking the bootloader and installing LineageOS erases all apps and user files on this reference phone; verified stock restore images (S4) are on disk for automatic rollback.',
    publicBetaHeading: 'v0.9 Public Beta — Bilingual UI (EN/हिन्दी), Success Rate & Incident Playbook',
    publicBetaHonestyNotice:
      'Public Beta software delivers English + हिन्दी UI, offline opt-in success-rate accounting, P0–P2 Incident Playbook rules, and 100/100 simulated runs; 100 physical hardware opt-in installs and external human audit remain pending (0 real units tested).',
    publicBetaRunButton: 'Run 100-Install Beta Success-Rate Simulation',
    publicBetaRunningButton: 'Running 100 Beta Runs...',
    incidentPlaybookHeading: 'Incident Response Playbook & Scrubbed Triage (OFF by Default)',
    incidentEmergencyRulesNotice:
      'P0 Emergency Rules: (1) STOP ad-hoc writes immediately. (2) NEVER relock the bootloader (Invariant S7). (3) Recover strictly via your verified Lifeline stock image on disk (Invariant S4) or official vendor rescue guide.',
    incidentOptInLabel:
      'I opt in to build an offline, privacy-scrubbed incident triage report (never auto-uploaded)',
    incidentConsentRequiredError:
      'Incident report opt-in is OFF by default. Enable explicit consent above before building a scrubbed triage draft.',
    incidentSeverityLabel: 'Incident Severity',
    incidentFamilyLabel: 'Beta Device Family',
    incidentCodenameLabel: 'Device Codename',
    incidentStepLabel: 'Failing Step ID',
    incidentSymptomLabel: 'Observed Symptom (paths, IPs & custom tokens are scrubbed)',
    incidentBuildButton: 'Build Scrubbed Incident Report',
    incidentBuildingButton: 'Building Triage Report...',
    incidentDownloadMarkdownButton: 'Download Incident Playbook Markdown',
    incidentCopyMarkdownButton: 'Copy Incident Playbook Markdown',
    betaPillLedgerStatus: 'Real Beta Opt-In Units: 0 (Sim 100 Ready)',
    betaPillLocales: 'UI Locales: English + हिन्दी',
    betaPillPlaybook: 'Incident Playbook: S7 & P0 Freeze Active',
    gaHeading: 'v1.0 General Availability (GA) — Stable Registry 1.0.0, Signed Updater & Exit Gate',
    gaHonestyNotice:
      'v1.0 GA software freezes the 1.0.0 registry schema, enforces Ed25519 + SHA-256 anti-rollback auto-updates, and gates GA on zero unrecovered bricks in the final beta window. Production GA stays BLOCKED until 100 physical beta installs, external audit, and release signing secrets complete.',
    gaRunButton: 'Run v1.0 GA Readiness Simulation',
    gaRunningButton: 'Running v1.0 GA Readiness Suite...',
    gaPillRegistry: 'Registry Format: 1.0.0 Frozen',
    gaPillUpdater: 'Auto-Update: Ed25519 + SemVer Monotonic',
    gaPillGate: 'GA Exit Gate: Zero-Brick Beta Window',
    gaUpdaterHeading: 'Offline Signed Auto-Update & Registry 1.0.0 Verifier',
    gaUpdaterManifestLabel: 'Signed Update Manifest JSON (rompilot.update.v1) or Bundle JSON',
    gaUpdaterKeyLabel: 'Ed25519 Verifying Public Key (64 hex chars)',
    gaUpdaterCheckButton: 'Verify Signed Update Manifest',
    gaUpdaterCheckingButton: 'Verifying Update Manifest...',
    gaRegistryCheckButton: 'Check Registry 1.0.0 Compatibility',
    gaRegistryCheckingButton: 'Checking Registry Compatibility...',
  },
  hi: {
    appSubtitle: 'रीड-ऑनली वायरलेस Android संगतता जाँचकर्ता और प्रमाण-आधारित रिपोर्ट उपकरण',
    languageLabel: 'Language / भाषा:',
    languageEnglish: 'English',
    languageHindi: 'हिन्दी',
    activeModeLabel: 'सक्रिय मोड:',
    modeSimulator: 'सिम्युलेटर (crates/sim)',
    modeLive: 'लाइव वायरलेस ADB (वास्तविक फ़ोन)',
    liveModeNoticePrefix:
      'लाइव वायरलेस ADB चुना गया है: वास्तविक रीड-ऑनली adb कमांड केवल Pair, Discover, या Scan Device दबाने पर ही चलते हैं।',
    scoutLimitsHeading: 'आर्किटेक्चर और स्पष्ट सीमाएँ',
    pairingHeading: 'वायरलेस पेयरिंग (WIFI:T:ADB QR और पेयरिंग कोड)',
    discoveryHeading: 'डिवाइस खोज और रीड-ऑनली स्कैन',
    reportHeading: 'स्कैन रिपोर्ट, निर्णय और निर्यात',
    oracleHeading: 'v0.2 ओरेकल — हस्ताक्षरित रजिस्ट्री और “क्यों” निर्णय',
    vaultHeading: 'v0.3 वॉल्ट — सत्यापित फ़ाइलें और मीडिया बैकअप',
    rehearsalHeading: 'v0.4 रिहर्सल — योजना, जर्नल और फ़ॉल्ट परीक्षण',
    lifelineHeading: 'v0.5 लाइफ़लाइन — USB परिवहन और स्टॉक पुनर्स्थापना',
    firstFlightHeading: 'v0.6 फ़र्स्ट फ़्लाइट — अनलॉक मार्गदर्शन और सत्यापित ROM इंस्टॉल',
    fleetHeading: 'v0.7 फ़्लीट — मल्टी-फ़ैमिली रेसिपी और सुरक्षा द्वार',
    armorHeading: 'v0.8 आर्मर — थ्रेट मॉडल, साइनिंग और ऑप्ट-इन डायग्नोस्टिक्स',
    vaultBackupNotice:
      'केवल मीडिया और साझा फ़ाइलें (/sdcard/DCIM, Pictures, Documents, Download)। Android ऐप डेटा, सिस्टम सेटिंग्स, खाते और कीस्टोर कुंजियाँ बैकअप नहीं होतीं। बूटलोडर अनलॉक करने से फ़ोन का पूरा डेटा मिट जाता है।',
    rehearsalConsent:
      'मैं समझता/समझती हूँ कि बूटलोडर अनलॉक करने और कस्टम ROM फ़्लैश करने से इस फ़ोन के सभी ऐप, सेटिंग्स और फ़ाइलें मिट जाएँगी, और RomPilot केवल मीडिया/साझा फ़ाइलों का बैकअप लेता है।',
    lifelineConsent:
      'मैं समझता/समझती हूँ कि USB के माध्यम से फ़ैक्टरी स्टॉक इमेज पुनर्स्थापित करने पर पार्टीशन ओवरराइट होते हैं और उपयोगकर्ता डेटा मिट जाता है; बूटलोडर अनलॉक रहता है (नियम S7) और गैर-मीडिया ऐप डेटा बैकअप नहीं होता।',
    firstFlightConsent:
      'मैं समझता/समझती हूँ कि बूटलोडर अनलॉक करने और LineageOS इंस्टॉल करने से इस संदर्भ फ़ोन के सभी ऐप और उपयोगकर्ता फ़ाइलें मिट जाएँगी; स्वचालित रोलबैक के लिए सत्यापित स्टॉक इमेज (नियम S4) डिस्क पर मौजूद हैं।',
    publicBetaHeading: 'v0.9 पब्लिक बीटा — द्विभाषी UI (EN/हिन्दी), सफलता दर और इन्सिडेंट प्लेबुक',
    publicBetaHonestyNotice:
      'पब्लिक बीटा सॉफ़्टवेयर में अंग्रेज़ी + हिन्दी UI, ऑफ़लाइन ऑप्ट-इन सफलता-दर खाता, P0–P2 इन्सिडेंट प्लेबुक नियम और 100/100 सिम्युलेटर रन शामिल हैं; वास्तविक फ़ोन पर 100 ऑप्ट-इन इंस्टॉल और बाहरी ऑडिट अभी शेष हैं (0 वास्तविक उपकरण परीक्षित)।',
    publicBetaRunButton: '100-इंस्टॉल बीटा सफलता-दर सिम्युलेशन चलाएँ',
    publicBetaRunningButton: '100 बीटा रन चल रहे हैं...',
    incidentPlaybookHeading: 'इन्सिडेंट प्रतिक्रिया प्लेबुक और गोपनीयता-शोधित रिपोर्ट (डिफ़ॉल्ट बंद)',
    incidentEmergencyRulesNotice:
      'P0 आपातकालीन नियम: (1) तुरंत मैन्युअल राइट कमांड रोकें। (2) बूटलोडर को कभी री-लॉक न करें (नियम S7)। (3) केवल डिस्क पर सत्यापित Lifeline स्टॉक इमेज (नियम S4) या आधिकारिक निर्माता गाइड से रिकवरी करें।',
    incidentOptInLabel:
      'मैं ऑफ़लाइन, गोपनीयता-शोधित इन्सिडेंट ट्राइएज रिपोर्ट तैयार करने की सहमति देता/देती हूँ (कोई स्वचालित अपलोड नहीं)',
    incidentConsentRequiredError:
      'इन्सिडेंट रिपोर्ट ऑप्ट-इन डिफ़ॉल्ट रूप से बंद है। रिपोर्ट बनाने से पहले ऊपर स्पष्ट सहमति चुनें।',
    incidentSeverityLabel: 'इन्सिडेंट गंभीरता',
    incidentFamilyLabel: 'बीटा डिवाइस परिवार',
    incidentCodenameLabel: 'डिवाइस कोडनेम',
    incidentStepLabel: 'विफल चरण ID',
    incidentSymptomLabel: 'लक्षण विवरण (पाथ, IP और गुप्त टोकन स्वतः हटाए जाते हैं)',
    incidentBuildButton: 'शोधित इन्सिडेंट रिपोर्ट बनाएँ',
    incidentBuildingButton: 'रिपोर्ट बन रही है...',
    incidentDownloadMarkdownButton: 'इन्सिडेंट प्लेबुक Markdown डाउनलोड करें',
    incidentCopyMarkdownButton: 'इन्सिडेंट प्लेबुक Markdown कॉपी करें',
    betaPillLedgerStatus: 'वास्तविक बीटा ऑप्ट-इन: 0 (सिम 100 तैयार)',
    betaPillLocales: 'UI भाषाएँ: English + हिन्दी',
    betaPillPlaybook: 'इन्सिडेंट प्लेबुक: S7 व P0 फ़्रीज़ सक्रिय',
    gaHeading: 'v1.0 सामान्य उपलब्धता (GA) — स्थिर रजिस्ट्री 1.0.0, हस्ताक्षरित अपडेटर व निकास द्वार',
    gaHonestyNotice:
      'v1.0 GA सॉफ़्टवेयर 1.0.0 रजिस्ट्री प्रारूप स्थिर करता है, Ed25519 + SHA-256 एंटी-रोलबैक ऑटो-अपडेट लागू करता है, और अंतिम बीटा विंडो में शून्य अनरिकवर्ड ब्रिक की शर्त रखता है। 100 वास्तविक बीटा इंस्टॉल, बाहरी ऑडिट व साइनिंग कुंजियों तक प्रोडक्शन GA बंद रहेगा।',
    gaRunButton: 'v1.0 GA तत्परता सिम्युलेशन चलाएँ',
    gaRunningButton: 'v1.0 GA तत्परता जाँच चल रही है...',
    gaPillRegistry: 'रजिस्ट्री प्रारूप: 1.0.0 स्थिर',
    gaPillUpdater: 'ऑटो-अपडेट: Ed25519 + SemVer मोनोटोनिक',
    gaPillGate: 'GA निकास द्वार: शून्य-ब्रिक बीटा विंडो',
    gaUpdaterHeading: 'ऑफ़लाइन हस्ताक्षरित ऑटो-अपडेट और रजिस्ट्री 1.0.0 सत्यापनकर्ता',
    gaUpdaterManifestLabel: 'हस्ताक्षरित अपडेट मैनिफ़ेस्ट JSON (rompilot.update.v1) या बंडल JSON',
    gaUpdaterKeyLabel: 'Ed25519 सत्यापन पब्लिक कुंजी (64 हेक्स अक्षर)',
    gaUpdaterCheckButton: 'हस्ताक्षरित अपडेट सत्यापित करें',
    gaUpdaterCheckingButton: 'अपडेट सत्यापन जारी...',
    gaRegistryCheckButton: 'रजिस्ट्री 1.0.0 संगतता जाँचें',
    gaRegistryCheckingButton: 'रजिस्ट्री संगतता जाँच जारी...',
  },
};

export function t(locale: UiLocale, key: keyof TranslationDictionary): string {
  return TRANSLATIONS[locale][key];
}
