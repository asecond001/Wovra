import { useEffect, useRef } from "react";
import type { M3FleetStatus } from "../shared/types";
import { Notice, Row, Section } from "./settingsUi";
import "./settings.css";

const POLL_MS = 2_000;

/**
 * What the conversations shared with other devices need from the user when this copy of them may
 * only be read. Also the side panel of a computer that keeps its conversations on another device.
 */
export function FleetPanel({
  fleet,
  fleetError,
  onRefreshFleet,
}: {
  fleet: M3FleetStatus | null;
  fleetError: string | null;
  onRefreshFleet: () => Promise<M3FleetStatus | null>;
  /** App.tsx passes it to every panel. Nothing here has anything to report. */
  onStatus?: (text: string, level: "error" | "notice") => void;
}) {
  const refresh = useRef(onRefreshFleet);
  refresh.current = onRefreshFleet;

  useEffect(() => {
    let stopped = false;
    let timer = 0;
    const tick = async () => {
      // What went wrong arrives as `fleetError`.
      await refresh.current().catch(() => null);
      if (!stopped) timer = window.setTimeout(tick, POLL_MS);
    };
    void tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, []);

  const mode = fleet?.home_mode;
  const readOnly = mode === "restored_read_only" || mode === "sealed";

  return (
    <div className="set set-panel" data-panel="fleet">
      {fleetError && (
        <Notice data-m3="status-error" detail={fleetError}>
          {fleet?.home_scope === "remote"
            ? "连接不上保存对话的设备，正在重试"
            : "暂时无法读取共用对话，正在重试"}
        </Notice>
      )}
      {mode === "restored_read_only" && (
        <Notice data-host="m3-home-mode-alert" data-m3-home-mode={mode}>
          与其他设备共用的对话在这台电脑上只能查看。要继续这些对话，请使用原来的设备。
        </Notice>
      )}
      {mode === "sealed" && (
        <Notice data-host="m3-home-mode-alert" data-m3-home-mode={mode}>
          与其他设备共用的对话已由另一台设备接管，在这台电脑上只能查看。要继续这些对话，请使用那台设备。
        </Notice>
      )}
      {fleet && !readOnly && fleet.home_scope === "remote" && (
        <Section>
          <Row label="对话保存在" data-m3="remote-home">
            <span className="set-value">另一台设备</span>
          </Row>
        </Section>
      )}
    </div>
  );
}
