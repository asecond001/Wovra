import { useImperativeHandle, useRef, useState, type Ref } from "react";
import type { V2RuntimeCatalog, V2Session } from "../shared/types";
import { ComposerMenu } from "./ComposerMenu";
import { effortLabel, Icon, runtimeLabel } from "./conversationParts";
import { canChoose, canUse } from "./runtime";
import type { RuntimeChoice } from "./SessionPanel";

export interface ModelPickerHandle {
  open(): void;
}

/** Model and effort of a conversation in one menu. Only what can be used is offered. */
export function ModelPicker({
  ref,
  catalog,
  session,
  strict,
  locked,
  onSwitch,
  onOpenAccounts,
  onDone,
}: {
  ref?: Ref<ModelPickerHandle>;
  catalog: V2RuntimeCatalog;
  session: V2Session | null;
  strict: boolean;
  locked: boolean;
  onSwitch: (next: RuntimeChoice) => Promise<boolean>;
  onOpenAccounts?: () => void;
  /** After something was chosen, to go on writing. */
  onDone: () => void;
}) {
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const [open, setOpen] = useState(false);
  useImperativeHandle(ref, () => ({
    open: () => {
      if (buttonRef.current?.disabled) return;
      buttonRef.current?.focus();
      setOpen(true);
    },
  }));

  // Nobody has chosen yet: what the record names by default is not what answers.
  const chosen = session !== null && session.runtime_version > 0;
  const current = chosen
    ? (catalog.models.find((m) => m.harness === session.harness && m.model_id === session.model) ?? null)
    : null;
  const engines = catalog.harnesses.filter((h) => h.id !== "acp" || (chosen && h.id === session.harness));
  const groups = engines
    .filter((h) => canChoose(h, strict))
    .map((h) => ({ ...h, models: catalog.models.filter((m) => m.harness === h.id && canUse(catalog, m, strict)) }))
    .filter((g) => g.models.length > 0);
  const signedOut = strict ? [] : engines.filter((h) => h.installed && !h.authenticated && h.id !== "acp");

  const choose = (next: RuntimeChoice) => {
    setOpen(false);
    onDone();
    void onSwitch(next);
  };

  return (
    <div className="cv-menu-anchor" data-runtime-dock="true">
      <button
        ref={buttonRef}
        type="button"
        className="cv-quiet cv-model"
        data-action="model-picker"
        data-harness={chosen ? session.harness : ""}
        data-model={chosen ? (session.model ?? "") : ""}
        data-effort={chosen ? (session.effort ?? "") : ""}
        data-verification={current?.verification}
        aria-haspopup="menu"
        aria-expanded={open}
        disabled={locked}
        onClick={() => setOpen((v) => !v)}
      >
        <span className="cv-ellipsis">{chosen ? runtimeLabel(catalog, session) : "选择模型"}</span>
        <Icon name="chevronDown" />
      </button>
      {open && (
        <ComposerMenu
          anchorRef={buttonRef}
          label="模型和强度"
          align="end"
          onClose={() => setOpen(false)}
          data-model-menu="true"
        >
          {groups.length === 0 && <div className="cv-menu-label">没有可用的模型</div>}
          {groups.map((g) => (
            <div key={g.id} role="group" aria-label={g.display_name} data-model-group={g.id}>
              <div className="cv-menu-label">{g.display_name}</div>
              {g.models.map((m) => {
                const active = m === current;
                return (
                  <button
                    key={m.model_id}
                    type="button"
                    role="menuitemradio"
                    aria-checked={active}
                    className="cv-menu-item"
                    data-model-option={`${m.harness}/${m.model_id}`}
                    onClick={() =>
                      active
                        ? (setOpen(false), onDone())
                        : choose({
                            harness: m.harness,
                            model: m.model_id,
                            ...(m.default_effort ? { effort: m.default_effort } : {}),
                          })
                    }
                  >
                    <span className="cv-ellipsis">{m.display_name}</span>
                    {active && <Icon name="check" />}
                  </button>
                );
              })}
            </div>
          ))}
          {current && current.effort_levels.length > 0 && (
            <div role="group" aria-label="强度" className="cv-menu-section">
              <div className="cv-menu-label">强度</div>
              <div className="cv-efforts">
                {current.effort_levels.map((e) => (
                  <button
                    key={e}
                    type="button"
                    role="menuitemradio"
                    aria-checked={session?.effort === e}
                    className="cv-effort"
                    data-effort-option={e}
                    onClick={() => choose({ harness: current.harness, model: current.model_id, effort: e })}
                  >
                    {effortLabel(e)}
                  </button>
                ))}
              </div>
            </div>
          )}
          {onOpenAccounts && (signedOut.length > 0 || groups.length === 0) && (
            <div className="cv-menu-section">
              {signedOut.map((h) => (
                <button
                  key={h.id}
                  type="button"
                  role="menuitem"
                  className="cv-menu-item"
                  data-login-engine={h.id}
                  onClick={() => {
                    setOpen(false);
                    onOpenAccounts();
                  }}
                >
                  登录 {h.display_name}
                </button>
              ))}
              {signedOut.length === 0 && (
                <button
                  type="button"
                  role="menuitem"
                  className="cv-menu-item"
                  onClick={() => {
                    setOpen(false);
                    onOpenAccounts();
                  }}
                >
                  打开账号设置
                </button>
              )}
            </div>
          )}
        </ComposerMenu>
      )}
    </div>
  );
}
