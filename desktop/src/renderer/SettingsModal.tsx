import { useEffect, useRef, useState, type ReactNode } from "react";
import type {
  LayoutConfig,
  M1Overview,
  M3FleetStatus,
  ThemeConfig,
  UpdaterState,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2OnboardingStatus,
  V2PresenceStatus,
  V2Project,
  V2ProviderStatus,
  V2RuntimeCatalog,
} from "../shared/types";
import { AccountsProvidersPanel } from "./AccountsProvidersPanel";
import { DevicesPairingPanel } from "./DevicesPairingPanel";
import { FleetPanel } from "./FleetPanel";
import { HomeRelayPanel } from "./HomeRelayPanel";
import { MemoryPanel, type MemoryForm } from "./MemoryPanel";
import type { Timeline } from "./SessionPanel";

export type SettingsTab = "accounts" | "devices" | "fleet" | "memory" | "appearance";

const SETTINGS_NAV: { id: SettingsTab; label: string; desc: string }[] = [
  { id: "accounts", label: "订阅账号与模型别名", desc: "Claude / Codex / Antigravity" },
  { id: "devices", label: "设备与配对", desc: "QR 配对、角色权限与审批" },
  { id: "fleet", label: "多机 Fleet", desc: "Runner 节点、备份与演练" },
  { id: "memory", label: "记忆中心", desc: "项目/用户/伙伴记忆与提案" },
  { id: "appearance", label: "外观与动效", desc: "主题、布局、动效与版本" },
];

export function SettingsModal({
  open,
  activeTab,
  onSelectTab,
  onOpenImport,
  onClose,
  overview,
  buddyId,
  activeProject,
  timeline,
  providers,
  catalog,
  presence,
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
  theme,
  layout,
  layoutError,
  reduceMotion,
  memoryForm,
  pendingProposals,
  onMemoryForm,
  onRefreshOverview,
  onRefreshFleet,
  onReloadProviders,
  onProviders,
  onSwitchTheme,
  onChooseLayout,
  onToggleReduceMotion,
  onScrubWal,
  onStatus,
  hasHostApproval = false,
  onJumpToHostBar,
}: {
  open: boolean;
  activeTab: SettingsTab;
  onSelectTab: (tab: SettingsTab) => void;
  /** Missing where histories cannot be imported, i.e. in the copy of another Home. */
  onOpenImport?: () => void;
  onClose: () => void;
  overview: M1Overview | null;
  buddyId: string;
  activeProject: V2Project | null;
  timeline: Timeline;
  providers: V2ProviderStatus[];
  catalog: V2RuntimeCatalog | null;
  presence: V2PresenceStatus | null;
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
  theme: ThemeConfig | undefined;
  appearance?: "light" | "dark" | "system";
  onAppearance?: (next: "light" | "dark" | "system") => void;
  layout: LayoutConfig;
  layoutError: string | null;
  reduceMotion: boolean;
  memoryForm: MemoryForm;
  pendingProposals: number;
  onMemoryForm: (form: MemoryForm) => void;
  onRefreshOverview: () => Promise<void>;
  onRefreshFleet: () => Promise<M3FleetStatus | null>;
  onReloadProviders: () => Promise<void>;
  onProviders: (changed: V2ProviderStatus[]) => void;
  onSwitchTheme: (theme: ThemeConfig) => Promise<void>;
  onChooseLayout: (preset: LayoutConfig) => void;
  onToggleReduceMotion: (next: boolean) => void;
  onScrubWal: () => Promise<void>;
  onStatus: (text: string) => void;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
}) {
  const [m2PendingCount, setM2PendingCount] = useState(0);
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
          'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'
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

  const authedCount = providers.filter((p) => p.authenticated).length;
  const m3Alert = fleet?.home_mode === "restored_read_only" || fleet?.home_mode === "sealed";

  const renderContent = (): ReactNode => {
    switch (activeTab) {
      case "accounts":
        return (
          <>
            {onOpenImport && (
              <div className="settings-import-entry">
                <div>
                  <strong>导入历史对话</strong>
                  <div className="v2-muted-note">
                    从 Claude Code / Codex / Lody / Cindy 只读导入，凭据自动脱敏
                  </div>
                </div>
                <button
                  type="button"
                  className="v2-mini-btn"
                  data-action="open-import-settings"
                  onClick={onOpenImport}
                >
                  打开导入向导
                </button>
              </div>
            )}
            <AccountsProvidersPanel
              providers={providers}
              aliases={catalog?.aliases ?? []}
              presence={presence}
              onReload={onReloadProviders}
              onProviders={onProviders}
              onStatus={onStatus}
            />
          </>
        );
      case "devices":
        return (
          <div className="scroll-pane settings-devices-stack" data-panel="devices-home">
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
            />
            <DevicesPairingPanel onStatus={onStatus} onBadgeCount={setM2PendingCount} />
          </div>
        );
      case "fleet":
        return (
          <FleetPanel
            fleet={fleet}
            fleetError={fleetError}
            onRefreshFleet={onRefreshFleet}
            onStatus={onStatus}
          />
        );
      case "memory":
        return overview ? (
          <div className="settings-memory-wrap" data-panel="memory">
            <MemoryPanel
              overview={overview}
              buddyId={buddyId}
              project={activeProject}
              form={memoryForm}
              onForm={onMemoryForm}
              refresh={onRefreshOverview}
              onStatus={onStatus}
            />
          </div>
        ) : (
          <div className="empty-state">等待连接 wovrad…</div>
        );
      case "appearance":
        return (
          <div className="scroll-pane settings-appearance" data-panel="appearance">
            <div className="pane-title">主题外观</div>
            {overview && (
              <div className="settings-theme-grid">
                {overview.theme_presets.map((preset) => {
                  const active = theme?.id === preset.id;
                  return (
                    <button
                      type="button"
                      key={preset.id}
                      className={`settings-theme-card ${active ? "active" : ""}`}
                      data-theme-preset={preset.id}
                      aria-pressed={active}
                      onClick={() => void onSwitchTheme(preset)}
                    >
                      <span className="settings-theme-swatches" aria-hidden="true">
                        <span style={{ background: preset.tokens.bg_base }} />
                        <span style={{ background: preset.tokens.bg_panel }} />
                        <span style={{ background: preset.tokens.accent }} />
                      </span>
                      <span className="settings-theme-meta">
                        <strong>{preset.name}</strong>
                        <span>{preset.mode}</span>
                      </span>
                    </button>
                  );
                })}
              </div>
            )}

            <div className="pane-title">动效与无障碍</div>
            <div className="sub-card info-card">
              <div className="kv-row">
                <div>
                  <strong>减少动效（Reduce Motion）</strong>
                  <div className="v2-muted-note">
                    开启后与系统 prefers-reduced-motion 同步，所有位移与过渡坍缩为 0ms。
                  </div>
                </div>
                <button
                  type="button"
                  className={`v2-mini-btn ${reduceMotion ? "primary" : "ghost"}`}
                  data-action="toggle-reduce-motion"
                  aria-pressed={reduceMotion}
                  onClick={() => onToggleReduceMotion(!reduceMotion)}
                >
                  {reduceMotion ? "已开启" : "已关闭"}
                </button>
              </div>
            </div>

            {overview && overview.layout_presets.length > 0 && (
              <>
                <div className="pane-title">工作台布局预设</div>
                <div className="sub-card info-card">
                  <div className="btn-group" role="group" aria-label="布局预设">
                    {overview.layout_presets.map((p) => {
                      const active = !layoutError && layout.preset_id === p.preset_id;
                      return (
                        <button
                          type="button"
                          key={p.preset_id}
                          data-preset={p.preset_id}
                          aria-pressed={active}
                          className={active ? "active" : ""}
                          onClick={() => onChooseLayout(p)}
                        >
                          {p.name}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </>
            )}

            <div className="pane-title">引导与扩展入口</div>
            <div className="settings-slots-grid">
              <div className="sub-card info-card" data-slot="phase4-landing-relay">
                <strong>账号与 Home 盲中继引导</strong>
                <div className="v2-muted-note">
                  随时重新查看 3 步引导、账号登录、本地/远程 Home 模式与盲中继信任边界。
                </div>
                {onOpenLanding && (
                  <button
                    type="button"
                    className="ghost v2-xs-btn"
                    data-action="appearance-open-landing"
                    onClick={() => onOpenLanding(modalSessionId)}
                  >
                    打开引导向导
                  </button>
                )}
              </div>
            </div>

            <div className="pane-title">本地副本与关于</div>
            <div className="sub-card info-card">
              {updaterState && (
                <>
                  <div className="kv-row">
                    <span>Wovra 版本</span>
                    <span className="kv-value">v{updaterState.currentVersion}</span>
                  </div>
                  <div className="kv-row">
                    <span>桌面运行时</span>
                    <span className="kv-value">Electron {updaterState.electronVersion}</span>
                  </div>
                </>
              )}
              <div className="kv-row">
                <span>本地副本块 / 缺页</span>
                <span className="kv-value">
                  {timeline.blocks.length} / {timeline.stats?.presentBlocks ?? 0} · 缺页{" "}
                  {timeline.stats?.gapCount ?? 0}
                </span>
              </div>
              <button type="button" className="block" onClick={() => void onScrubWal()}>
                清理副本 WAL
              </button>
            </div>
          </div>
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
        aria-label="设置与设备管理中心"
        data-closing={closing ? "true" : "false"}
      >
        <nav className="settings-nav" role="tablist" aria-label="设置分类">
          <div className="settings-nav-title">设置中心</div>
          {SETTINGS_NAV.map((item) => {
            const active = activeTab === item.id;
            const badge =
              item.id === "accounts"
                ? authedCount
                : item.id === "devices"
                  ? m2PendingCount
                  : item.id === "memory"
                    ? pendingProposals
                    : 0;
            return (
              <button
                type="button"
                key={item.id}
                role="tab"
                aria-selected={active}
                data-settings-tab={item.id}
                className={`settings-nav-item ${active ? "active" : ""}`}
                onClick={() => onSelectTab(item.id)}
              >
                <span className="settings-nav-label">
                  <span>{item.label}</span>
                  {badge > 0 && <span className="count-badge">{badge}</span>}
                  {item.id === "fleet" && m3Alert && <span className="count-badge warn">!</span>}
                </span>
                <span className="settings-nav-desc">{item.desc}</span>
              </button>
            );
          })}
        </nav>

        <div className="settings-content">
          <div className="settings-content-head">
            <strong>{SETTINGS_NAV.find((n) => n.id === activeTab)?.label}</strong>
            <div className="settings-head-actions">
              {hasHostApproval && onJumpToHostBar && (
                <button
                  type="button"
                  className="ghost modal-host-jump-btn"
                  data-action="jump-to-hostbar"
                  onClick={onJumpToHostBar}
                >
                  跳至待批准项 (F6)
                </button>
              )}
              <button
                ref={closeBtnRef}
                type="button"
                className="ghost"
                data-action="close-settings"
                aria-label="关闭设置中心"
                onClick={requestClose}
              >
                关闭 (Esc)
              </button>
            </div>
          </div>
          <div className="settings-content-body">{renderContent()}</div>
        </div>
      </div>
    </div>
  );
}
