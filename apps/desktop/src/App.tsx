import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { t, type UiLocale } from './i18n';
import { defaultPreviewRuntimeMode, hasTauriRuntime } from './preview';
import { ConnectScanScreen } from './screens/ConnectScanScreen';
import { DeveloperSimScreen } from './screens/DeveloperSimScreen';
import { DiagnosticsIncidentScreen } from './screens/DiagnosticsIncidentScreen';
import { DropCheckScreen } from './screens/DropCheckScreen';
import { PlatformToolsBanner } from './screens/PlatformToolsBanner';
import { SourcesScreen } from './screens/SourcesScreen';
import { VerdictScreen } from './screens/VerdictScreen';
import type {
  DropCheckPrefill,
  OracleViewState,
  RuntimeMode,
  RuntimeModeDto,
  ScoutScanViewState,
} from './types';

export * from './types';

export default function App() {
  const [locale, setLocale] = useState<UiLocale>('en');
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const [developerMode, setDeveloperMode] = useState(false);
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>('live');
  const [resetCounter, setResetCounter] = useState(0);
  const useSimulator = developerMode && runtimeMode === 'simulator';

  const [runtimeInfo, setRuntimeInfo] = useState<RuntimeModeDto>(defaultPreviewRuntimeMode);
  const [scanResult, setScanResult] = useState<ScoutScanViewState | null>(null);
  const [oracleView, setOracleView] = useState<OracleViewState | null>(null);
  const [bundleJsonInput, setBundleJsonInput] = useState('');
  const [verifyingKeyInput, setVerifyingKeyInput] = useState('');
  const [sensitiveTokens, setSensitiveTokens] = useState<string[]>([]);
  const [dropCheckPrefill, setDropCheckPrefill] = useState<DropCheckPrefill | null>(null);

  useEffect(() => {
    if (!hasTauriRuntime()) {
      return;
    }
    let active = true;
    void invoke<RuntimeModeDto>('get_runtime_mode')
      .then((info) => {
        if (active && info && typeof info.app_version === 'string') {
          setRuntimeInfo(info);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  function handleScanResultChange(next: ScoutScanViewState | null) {
    setScanResult(next);
    if (next === null) {
      setOracleView(null);
    }
  }

  function clearTransientState() {
    setScanResult(null);
    setOracleView(null);
    setSensitiveTokens([]);
    setDropCheckPrefill(null);
    setResetCounter((count) => count + 1);
  }

  function handleDeveloperModeToggle(enabled: boolean) {
    setDeveloperMode(enabled);
    if (!enabled) {
      setRuntimeMode('live');
      clearTransientState();
    }
  }

  function switchRuntimeMode(nextMode: RuntimeMode) {
    if (nextMode === runtimeMode) {
      return;
    }
    setRuntimeMode(nextMode);
    clearTransientState();
  }

  return (
    <main className="app-shell">
      <header className="app-header">
        <div>
          <h1>RomPilot</h1>
          <p className="subtitle">{t(locale, 'appSubtitle')}</p>
        </div>
        <div className="header-badges">
          <span className="badge">v0.0.1 Pre-Alpha</span>
          <span className="badge">Read-Only USB / Wi-Fi ADB &amp; Fastboot Probe</span>
          <span className="badge">Flashing Not Implemented Yet</span>
        </div>
        <div className="mode-bar" role="group" aria-label={t(locale, 'languageLabel')}>
          <span className="mode-label">{t(locale, 'languageLabel')}</span>
          <button
            type="button"
            className={locale === 'en' ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={locale === 'en'}
            onClick={() => setLocale('en')}
          >
            {t(locale, 'languageEnglish')}
          </button>
          <button
            type="button"
            className={locale === 'hi' ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={locale === 'hi'}
            onClick={() => setLocale('hi')}
          >
            {t(locale, 'languageHindi')}
          </button>
        </div>
      </header>

      <PlatformToolsBanner locale={locale} runtimeInfo={runtimeInfo} />

      <ConnectScanScreen
        key={resetCounter}
        locale={locale}
        useSimulator={useSimulator}
        scanResult={scanResult}
        onScanResultChange={handleScanResultChange}
        onSensitiveTokensChange={setSensitiveTokens}
      />

      <SourcesScreen
        locale={locale}
        runtimeInfo={runtimeInfo}
        scanResult={scanResult}
        resetCounter={resetCounter}
        onPrefillDropCheck={(args) =>
          setDropCheckPrefill((prev) => ({
            seq: (prev?.seq ?? 0) + 1,
            filePath: args.filePath,
            sourceUrl: args.sourceUrl,
            expectedSha256: args.expectedSha256,
          }))
        }
      />

      <DropCheckScreen
        locale={locale}
        scanResult={scanResult}
        resetCounter={resetCounter}
        bundleJson={bundleJsonInput}
        prefill={dropCheckPrefill}
      />

      <VerdictScreen
        locale={locale}
        runtimeInfo={runtimeInfo}
        scanResult={scanResult}
        resetCounter={resetCounter}
        bundleJsonInput={bundleJsonInput}
        verifyingKeyInput={verifyingKeyInput}
        oracleView={oracleView}
        onBundleJsonChange={setBundleJsonInput}
        onVerifyingKeyChange={setVerifyingKeyInput}
        onOracleViewChange={setOracleView}
      />

      <DiagnosticsIncidentScreen
        locale={locale}
        runtimeInfo={runtimeInfo}
        scanResult={scanResult}
        oracleView={oracleView}
        sensitiveTokens={sensitiveTokens}
      />

      <section className="card" aria-labelledby="developer-mode-heading">
        <h2 id="developer-mode-heading">Developer Options</h2>
        <p className="panel-hint">{t(locale, 'developerModeOffNotice')}</p>
        <label
          className="notice notice-preview"
          style={{ display: 'flex', gap: '0.6rem', alignItems: 'center', cursor: 'pointer' }}
        >
          <input
            type="checkbox"
            checked={developerMode}
            onChange={(e) => handleDeveloperModeToggle(e.target.checked)}
          />
          <span>{t(locale, 'developerModeToggleLabel')}</span>
        </label>
      </section>

      {developerMode && (
        <DeveloperSimScreen
          locale={locale}
          runtimeInfo={runtimeInfo}
          runtimeMode={runtimeMode}
          onSwitchRuntimeMode={switchRuntimeMode}
          onApplySimOracleOutcome={(_scenario, view, bundleJson, keyHex) => {
            setOracleView(view);
            if (bundleJson !== undefined) setBundleJsonInput(bundleJson);
            if (keyHex !== undefined) setVerifyingKeyInput(keyHex);
          }}
        />
      )}
    </main>
  );
}
