import { useEffect, useRef, useState, type ReactNode } from "react";
import type {
  M1Overview,
  M3FleetStatus,
  UpdaterState,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2OnboardingStatus,
  V2Project,
  V2ProviderStatus,
} from "../shared/types";
import { AccountsProvidersPanel } from "./AccountsProvidersPanel";
import { FleetPanel } from "./FleetPanel";
import { HomeRelayPanel } from "./HomeRelayPanel";
import { MemoryPanel, type MemoryForm } from "./MemoryPanel";
import { Row, Section, Switch } from "./settingsUi";
import "./settings.css";

/** `appearance` is the former name of `general` and still opens it. `fleet` is there only
 * while shared conversations are read-only here, and opens `devices` otherwise. */
export type SettingsTab = "general" | "accounts" | "devices" | "memory" | "fleet" | "appearance";

export type Appearance = "light" | "dark" | "system";

const SETTINGS_NAV: { id: Exclude<SettingsTab, "appearance">; label: string }[] = [
  { id: "general", label: "通用" },
  { id: "accounts", label: "账号" },
  { id: "devices", label: "设备" },
  { id: "memory", label: "记忆" },
  { id: "fleet", label: "共用对话" },
];

const APPEARANCES: { id: Appearance; label: string }[] = [
  { id: "light", label: "浅色" },
  { id: "dark", label: "深色" },
  { id: "system", label: "跟随系统" },
];

/** What App.tsx still passes for settings that are gone. Nothing here reads any of it. */
interface RetiredProps {
  timeline?: unknown;
  catalog?: unknown;
  presence?: unknown;
  theme?: unknown;
  layout?: unknown;
  layoutError?: unknown;
  onSwitchTheme?: unknown;
  onChooseLayout?: unknown;
  onScrubWal?: unknown;
}

export interface SettingsModalProps extends RetiredProps {
  open: boolean;
  activeTab: SettingsTab;
  onSelectTab: (tab: SettingsTab) => void;
  /** Missing where histories cannot be imported, i.e. in the copy of another Home. */
  onOpenImport?: () => void;
  onClose: () => void;
  overview: M1Overview | null;
  buddyId: string;
  activeProject: V2Project | null;
  providers: V2ProviderStatus[];
  fleet: M3FleetStatus | null;
  fleetError: string | null;
  homeStatus?: V2HomeStatus | null;
  onboarding?: V2OnboardingStatus | null;
  lastDeviceEvent?: { seq: number; report: V2HomeRevokeDeviceResult | null };
  modalSessionId?: number;
  onHomeStatusChange?: (next: V2HomeStatus) => void;
  onOnboardingChange?: (next: V2OnboardingStatus) => void;
  onRefreshHome?: () => Promise<V2HomeStatus | null>;
  onRefreshOnboardingAndHome?: () => Promise<void>;
  onOpenLanding?: (expectedSessionId?: number) => void;
  updaterState: UpdaterState | null;
  /** Without both of these the row is left out. */
  appearance?: Appearance;
  onAppearance?: (next: Appearance) => void;
  /** Without it only the version is shown. */
  onCheckUpdate?: () => void;
  reduceMotion: boolean;
  memoryForm: MemoryForm;
  pendingProposals: number;
  onMemoryForm: (form: MemoryForm) => void;
  onRefreshOverview: () => Promise<void>;
  onRefreshFleet: () => Promise<M3FleetStatus | null>;
  onReloadProviders: () => Promise<void>;
  onProviders: (changed: V2ProviderStatus[]) => void;
  onToggleReduceMotion: (next: boolean) => void;
  onStatus: (text: string) => void;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
}

export function SettingsModal({
  open,
  activeTab,
  onSelectTab,
  onOpenImport,
  onClose,
  overview,
  buddyId,
  activeProject,
  providers,
  fleet,
  fleetError,
  homeStatus = null,
  onboarding = null,
  lastDeviceEvent,
  modalSessionId,
  onHomeStatusChange,
  onOnboardingChange,
  onRefreshHome,
  onRefreshOnboardingAndHome,
  onOpenLanding,
  updaterState,
  appearance,
  onAppearance,
  onCheckUpdate,
  reduceMotion,
  memoryForm,
  pendingProposals,
  onMemoryForm,
  onRefreshOverview,
  onRefreshFleet,
  onReloadProviders,
  onProviders,
  onToggleReduceMotion,
  onStatus,
  hasHostApproval = false,
  onJumpToHostBar,
}: SettingsModalProps) {
  /** Reported by the devices page while it is open. */
  const [deviceRequests, setDeviceRequests] = useState<number | null>(null);
  const [closing, setClosing] = useState(false);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const closeTimerRef = useRef(0);

  const requestClose = () => {
    window.clearTimeout(closeTimerRef.current);
    if (reduceMotion) {
      onClose();
      return;
    }
    setClosing(true);
    closeTimerRef.current = window.setTimeout(() => {
      setClosing(false);
      onClose();
    }, 150);
  };

  const readOnly = fleet?.home_mode === "restored_read_only" || fleet?.home_mode === "sealed";
  const tab =
    activeTab === "appearance"
      ? "general"
      : activeTab === "fleet" && !readOnly
        ? "devices"
        : activeTab;

  // Settle on the page shown instead, so that a later change of state does not take it away again.
  const fellBack = open && fleet !== null && activeTab === "fleet" && !readOnly;
  useEffect(() => {
    if (!fellBack) return;
    onSelectTab("devices");
    // The entry that had the focus is gone.
    if (document.activeElement === document.body) {
      dialogRef.current?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fellBack]);

  useEffect(() => {
    if (!open) {
      window.clearTimeout(closeTimerRef.current);
      setClosing(false);
      return;
    }
    requestAnimationFrame(() => {
      const activeTabEl = dialogRef.current?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
      (activeTabEl ?? closeBtnRef.current)?.focus();
    });
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        // If focus is currently in `.host-stack`, let App's F6/Escape bridge return focus to modal first.
        if (document.activeElement?.closest(".host-stack")) return;
        e.preventDefault();
        requestClose();
      } else if (e.key === "Tab" && dialogRef.current && dialogRef.current.contains(document.activeElement)) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, [tabindex]:not([tabindex="-1"])'
        );
        if (focusables.length > 0) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey && document.activeElement === first) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault();
            first.focus();
          }
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(closeTimerRef.current);
      window.removeEventListener("keydown", onKey);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, reduceMotion]);

  if (!open) return null;

  const badges: Partial<Record<SettingsTab, number | string>> = {
    devices: deviceRequests ?? homeStatus?.home.pending_pairings.length ?? 0,
    memory: pendingProposals,
    fleet: readOnly ? "!" : 0,
  };

  const renderContent = (): ReactNode => {
    switch (tab) {
      case "general":
        return (
          <div className="set" data-panel="general">
            <Section>
              {appearance && onAppearance && (
                <Row label="外观">
                  <div className="set-segments" role="radiogroup" aria-label="外观">
                    {APPEARANCES.map((a) => (
                      <button
                        type="button"
                        key={a.id}
                        role="radio"
                        aria-checked={appearance === a.id}
                        data-appearance={a.id}
                        onClick={() => onAppearance(a.id)}
                      >
                        {a.label}
                      </button>
                    ))}
                  </div>
                </Row>
              )}
              <Row label="减少动效">
                <Switch
                  label="减少动效"
                  checked={reduceMotion}
                  data-action="toggle-reduce-motion"
                  onChange={onToggleReduceMotion}
                />
              </Row>
              {onOpenImport && (
                <Row label="历史对话">
                  <button
                    type="button"
                    className="set-btn"
                    data-action="open-import-settings"
                    onClick={onOpenImport}
                  >
                    导入对话
                  </button>
                </Row>
              )}
              {updaterState && (
                <Row label="版本">
                  <span className="set-value" data-settings-version={updaterState.currentVersion}>
                    {updaterState.currentVersion}
                  </span>
                  {onCheckUpdate && (
                    <button
                      type="button"
                      className="set-btn"
                      data-action="check-update-settings"
                      disabled={
                        updaterState.phase === "checking" || updaterState.phase === "downloading"
                      }
                      onClick={onCheckUpdate}
                    >
                      {updaterState.phase === "checking"
                        ? "正在检查…"
                        : updaterState.phase === "not-available"
                          ? "已是最新"
                          : "检查更新"}
                    </button>
                  )}
                </Row>
              )}
            </Section>
          </div>
        );
      case "accounts":
        return (
          <AccountsProvidersPanel
            providers={providers}
            onReload={onReloadProviders}
            onProviders={onProviders}
            onStatus={onStatus}
          />
        );
      case "devices":
        return (
          <HomeRelayPanel
            modalSessionId={modalSessionId}
            homeStatus={homeStatus}
            onboarding={onboarding}
            lastDeviceEvent={lastDeviceEvent}
            onHomeStatusChange={onHomeStatusChange}
            onOnboardingChange={onOnboardingChange}
            onRefreshHome={onRefreshHome}
            onRefreshOnboardingAndHome={onRefreshOnboardingAndHome}
            onOpenLanding={onOpenLanding}
            onStatus={onStatus}
            onBadgeCount={setDeviceRequests}
          />
        );
      case "memory":
        return overview ? (
          <MemoryPanel
            overview={overview}
            buddyId={buddyId}
            project={activeProject}
            form={memoryForm}
            onForm={onMemoryForm}
            refresh={onRefreshOverview}
            onStatus={onStatus}
          />
        ) : (
          <div className="set">
            <div className="set-empty">正在加载…</div>
          </div>
        );
      case "fleet":
        return (
          <FleetPanel
            fleet={fleet}
            fleetError={fleetError}
            onRefreshFleet={onRefreshFleet}
            onStatus={onStatus}
            onChangeHome={onOpenLanding ? () => onOpenLanding(modalSessionId) : undefined}
          />
        );
    }
  };

  return (
    <div
      className="modal-backdrop motion-backdrop"
      data-modal="settings"
      data-closing={closing ? "true" : "false"}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) requestClose();
      }}
    >
      <div
        ref={dialogRef}
        className="settings-modal motion-dialog"
        role="dialog"
        aria-label="设置"
        data-closing={closing ? "true" : "false"}
      >
        <nav className="settings-nav" role="tablist" aria-label="设置分类" aria-orientation="vertical">
          <div className="settings-nav-title">设置</div>
          {SETTINGS_NAV.filter((item) => item.id !== "fleet" || readOnly).map((item) => (
            <button
              type="button"
              key={item.id}
              role="tab"
              aria-selected={tab === item.id}
              data-settings-tab={item.id}
              className="settings-nav-item"
              onClick={() => onSelectTab(item.id)}
            >
              <span>{item.label}</span>
              {Boolean(badges[item.id]) && <span className="set-badge">{badges[item.id]}</span>}
            </button>
          ))}
        </nav>

        <div className="settings-content">
          <div className="settings-content-head">
            <strong>{SETTINGS_NAV.find((n) => n.id === tab)?.label}</strong>
            <div className="settings-head-actions">
              {hasHostApproval && onJumpToHostBar && (
                <button
                  type="button"
                  className="ghost modal-host-jump-btn"
                  data-action="jump-to-hostbar"
                  title="查看待批准项 (F6)"
                  onClick={onJumpToHostBar}
                >
                  查看待批准项
                </button>
              )}
              <button
                ref={closeBtnRef}
                type="button"
                className="settings-close"
                data-action="close-settings"
                aria-label="关闭"
                title="关闭 (Esc)"
                onClick={requestClose}
              >
                <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
                  <path
                    d="m4 4 8 8m0-8-8 8"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.4"
                    strokeLinecap="round"
                  />
                </svg>
              </button>
            </div>
          </div>
          <div className="settings-content-body" key={tab}>
            {renderContent()}
          </div>
        </div>
      </div>
    </div>
  );
}
