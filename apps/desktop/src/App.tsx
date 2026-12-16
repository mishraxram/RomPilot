import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import {
  ActivityIcon,
  CheckCircleIcon,
  SearchIcon,
  ShieldCheckIcon,
  TerminalIcon,
  UploadDropIcon,
  UsbCableIcon,
} from './components/Icons';
import { t, type UiLocale } from './i18n';
import { defaultPreviewPlatformToolsStatus, defaultPreviewRuntimeMode, hasTauriRuntime } from './preview';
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
  PlatformToolsStatus,
  RuntimeMode,
  RuntimeModeDto,
  ScoutScanViewState,
} from './types';

export * from './types';

export type WorkspaceTab =
  | 'connect'
  | 'sources'
  | 'drop-check'
  | 'verdict'
  | 'diagnostics'
  | 'simulator';

export default function App() {
  const [locale, setLocale] = useState<UiLocale>('en');
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const [activeTab, setActiveTab] = useState<WorkspaceTab>('connect');
  const [developerMode, setDeveloperMode] = useState(false);
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>('live');
  const [resetCounter, setResetCounter] = useState(0);
  const useSimulator = developerMode && runtimeMode === 'simulator';

  const [runtimeInfo, setRuntimeInfo] = useState<RuntimeModeDto>(defaultPreviewRuntimeMode);
  const [toolsStatus, setToolsStatus] = useState<PlatformToolsStatus>(
    defaultPreviewPlatformToolsStatus,
  );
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
      setActiveTab((prev) => (prev === 'simulator' ? 'connect' : prev));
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

  const scannedProfile = scanResult?.data.report.profile ?? null;

  return (
    <main className="app-shell">
      <header className="app-topbar">
        <div className="app-header">
          <div className="brand-block">
            <span className="brand-icon">
              <ShieldCheckIcon size={20} />
            </span>
            <div>
              <h1>RomPilot</h1>
              <p className="subtitle">{t(locale, 'appSubtitle')}</p>
            </div>
          </div>

          <div className="topbar-controls">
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

            <label className="dev-toggle-chip" title={t(locale, 'developerModeOffNotice')}>
              <input
                type="checkbox"
                checked={developerMode}
                onChange={(e) => handleDeveloperModeToggle(e.target.checked)}
              />
              <span>{t(locale, 'developerModeToggleLabel')}</span>
            </label>
          </div>
        </div>

        <div className="topbar-telemetry">
          <span className="badge">v0.0.1 Pre-Alpha</span>
          <span className="badge">Read-Only USB / Wi-Fi ADB &amp; Fastboot Probe</span>
          <span className="badge badge-warn">Flashing Not Implemented Yet</span>
          <span className={scannedProfile ? 'pill pill-safe' : 'pill'}>
            <span className={scannedProfile ? 'live-dot live-dot-active' : 'live-dot'} />
            {scannedProfile
              ? `${scannedProfile.model} (${scannedProfile.codename})`
              : t(locale, 'devicePillNone')}
          </span>
          <span className={toolsStatus.installed ? 'pill pill-safe' : 'pill pill-warn'}>
            {toolsStatus.installed ? t(locale, 'toolsPillReady') : t(locale, 'toolsPillSetup')}
          </span>
        </div>

        <nav className="workspace-nav" role="tablist" aria-label="RomPilot Workspace Navigation">
          <button
            id="tab-connect"
            type="button"
            role="tab"
            aria-selected={activeTab === 'connect'}
            aria-controls="panel-connect"
            className={
              activeTab === 'connect' ? 'workspace-tab workspace-tab-active' : 'workspace-tab'
            }
            onClick={() => setActiveTab('connect')}
          >
            <UsbCableIcon size={15} />
            <span>{t(locale, 'navConnectTab')}</span>
          </button>

          <button
            id="tab-sources"
            type="button"
            role="tab"
            aria-selected={activeTab === 'sources'}
            aria-controls="panel-sources"
            className={
              activeTab === 'sources' ? 'workspace-tab workspace-tab-active' : 'workspace-tab'
            }
            onClick={() => setActiveTab('sources')}
          >
            <SearchIcon size={15} />
            <span>{t(locale, 'navSourcesTab')}</span>
          </button>

          <button
            id="tab-drop-check"
            type="button"
            role="tab"
            aria-selected={activeTab === 'drop-check'}
            aria-controls="panel-drop-check"
            className={
              activeTab === 'drop-check' ? 'workspace-tab workspace-tab-active' : 'workspace-tab'
            }
            onClick={() => setActiveTab('drop-check')}
          >
            <UploadDropIcon size={15} />
            <span>{t(locale, 'navDropCheckTab')}</span>
          </button>

          <button
            id="tab-verdict"
            type="button"
            role="tab"
            aria-selected={activeTab === 'verdict'}
            aria-controls="panel-verdict"
            className={
              activeTab === 'verdict' ? 'workspace-tab workspace-tab-active' : 'workspace-tab'
            }
            onClick={() => setActiveTab('verdict')}
          >
            <CheckCircleIcon size={15} />
            <span>{t(locale, 'navVerifyTab')}</span>
          </button>

          <button
            id="tab-diagnostics"
            type="button"
            role="tab"
            aria-selected={activeTab === 'diagnostics'}
            aria-controls="panel-diagnostics"
            className={
              activeTab === 'diagnostics' ? 'workspace-tab workspace-tab-active' : 'workspace-tab'
            }
            onClick={() => setActiveTab('diagnostics')}
          >
            <ActivityIcon size={15} />
            <span>{t(locale, 'navDiagnosticsTab')}</span>
          </button>

          {developerMode && (
            <button
              id="tab-simulator"
              type="button"
              role="tab"
              aria-selected={activeTab === 'simulator'}
              aria-controls="panel-simulator"
              className={
                activeTab === 'simulator'
                  ? 'workspace-tab workspace-tab-dev workspace-tab-active'
                  : 'workspace-tab workspace-tab-dev'
              }
              onClick={() => setActiveTab('simulator')}
            >
              <TerminalIcon size={15} />
              <span>{t(locale, 'navSimulatorTab')}</span>
            </button>
          )}
        </nav>
      </header>

      <PlatformToolsBanner
        locale={locale}
        runtimeInfo={runtimeInfo}
        onStatusChange={setToolsStatus}
      />

      <div
        id="panel-connect"
        role="tabpanel"
        aria-labelledby="tab-connect"
        className="workspace-panel"
        hidden={activeTab !== 'connect'}
      >
        <ConnectScanScreen
          key={resetCounter}
          locale={locale}
          useSimulator={useSimulator}
          scanResult={scanResult}
          onScanResultChange={handleScanResultChange}
          onSensitiveTokensChange={setSensitiveTokens}
          onNavigateTab={setActiveTab}
        />
      </div>

      <div
        id="panel-sources"
        role="tabpanel"
        aria-labelledby="tab-sources"
        className="workspace-panel"
        hidden={activeTab !== 'sources'}
      >
        <SourcesScreen
          locale={locale}
          runtimeInfo={runtimeInfo}
          scanResult={scanResult}
          resetCounter={resetCounter}
          onPrefillDropCheck={(args) => {
            setDropCheckPrefill((prev) => ({
              seq: (prev?.seq ?? 0) + 1,
              filePath: args.filePath,
              sourceUrl: args.sourceUrl,
              expectedSha256: args.expectedSha256,
            }));
            setActiveTab('drop-check');
          }}
        />
      </div>

      <div
        id="panel-drop-check"
        role="tabpanel"
        aria-labelledby="tab-drop-check"
        className="workspace-panel"
        hidden={activeTab !== 'drop-check'}
      >
        <DropCheckScreen
          locale={locale}
          scanResult={scanResult}
          resetCounter={resetCounter}
          bundleJson={bundleJsonInput}
          prefill={dropCheckPrefill}
        />
      </div>

      <div
        id="panel-verdict"
        role="tabpanel"
        aria-labelledby="tab-verdict"
        className="workspace-panel"
        hidden={activeTab !== 'verdict'}
      >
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
      </div>

      <div
        id="panel-diagnostics"
        role="tabpanel"
        aria-labelledby="tab-diagnostics"
        className="workspace-panel"
        hidden={activeTab !== 'diagnostics'}
      >
        <DiagnosticsIncidentScreen
          locale={locale}
          runtimeInfo={runtimeInfo}
          scanResult={scanResult}
          oracleView={oracleView}
          sensitiveTokens={sensitiveTokens}
        />
      </div>

      {developerMode && (
        <div
          id="panel-simulator"
          role="tabpanel"
          aria-labelledby="tab-simulator"
          className="workspace-panel"
          hidden={activeTab !== 'simulator'}
        >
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
            onOpenVerdictTab={() => setActiveTab('verdict')}
          />
        </div>
      )}
    </main>
  );
}
