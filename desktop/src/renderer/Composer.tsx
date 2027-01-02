import {
  useEffect,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type Ref,
} from "react";
import type {
  V2Attachment,
  V2AttachmentKind,
  V2ParsedTeamPlan,
  V2RuntimeCatalog,
  V2Session,
  V2TeamTemplate,
} from "../shared/types";
import { AttachmentBar } from "./AttachmentBar";
import type { PendingAttachmentUpload } from "./attachmentState";
import {
  applyMention,
  buildMentionCandidates,
  detectMentionTrigger,
  parseSlashModelCommand,
  stripSlashModelPrefix,
  type MentionCandidate,
  type MentionTrigger,
} from "./composerMentions";
import { ComposerMenu, placeBeside, type Placement } from "./ComposerMenu";
import { FailureNotice, Icon, Notice, runtimeLabel } from "./conversationParts";
import type { DraftStore } from "./draft";
import { useIme } from "./ime";
import { ModelPicker, type ModelPickerHandle } from "./ModelPicker";
import { canUse } from "./runtime";
import type { RuntimeChoice, WorkMode } from "./SessionPanel";
import { TeamPlanCard } from "./TeamPlanCard";
import { isPlanFor } from "./teamFeatures";
import { canUseTeamMode } from "./teamState";
import { WorktreeBranchPopover } from "./WorktreeBranchPopover";

export interface ComposerHandle {
  chooseModel(): void;
}

export function Composer({
  ref,
  draft,
  sessionMeta,
  catalog,
  strict,
  projectPolicyVersion,
  needsRuntime,
  runtimeError,
  workspaceFiles,
  workMode,
  onWorkModeChange,
  pairedRemote,
  projectId,
  projectName,
  branchName,
  gitEventSeq = 0,
  onWorkspaceChanged,
  onStatus,
  teamTemplates,
  selectedTemplateId,
  onSelectTemplate,
  teamPlanPreview,
  teamPlanLoading,
  teamPlanError,
  teamCreateError,
  teamBusy,
  onOpenTeamDrawer,
  onOpenAccountsSettings,
  onSendTeam,
  onPlanDraftChange,
  modalOpen,
  pendingRetryPrompt,
  onConfirmRetryReplace,
  onDismissRetry,
  followUpText,
  onCancelFollowUp,
  sending,
  switching,
  onStop,
  onSend,
  onSwitchRuntime,
  attachments = [],
  uploadingAttachments = [],
  onPickAttachments,
  onUploadFiles,
  onRemoveAttachment,
  onPreviewAttachment,
}: {
  ref?: Ref<ComposerHandle>;
  draft: DraftStore;
  sessionMeta?: V2Session | null;
  catalog?: V2RuntimeCatalog | null;
  strict: boolean;
  projectPolicyVersion?: number | null;
  needsRuntime: boolean;
  runtimeError: string | null;
  workspaceFiles: string[];
  workMode: WorkMode;
  onWorkModeChange?: (mode: WorkMode) => void;
  pairedRemote: boolean;
  projectId: string | null;
  projectName: string | null;
  branchName: string | null;
  gitEventSeq?: number;
  onWorkspaceChanged?: () => Promise<void> | void;
  onStatus?: (text: string, level: "error" | "notice") => void;
  teamTemplates: V2TeamTemplate[];
  selectedTemplateId: string | null;
  onSelectTemplate?: (templateId: string | null) => void;
  teamPlanPreview: V2ParsedTeamPlan | null;
  teamPlanLoading: boolean;
  teamPlanError: string | null;
  teamCreateError: string | null;
  teamBusy: boolean;
  onOpenTeamDrawer?: (teamId?: string, workerId?: string) => void;
  onOpenAccountsSettings?: () => void;
  onSendTeam?: (goal: string) => Promise<boolean>;
  onPlanDraftChange?: (goal: string) => void;
  modalOpen: boolean;
  pendingRetryPrompt: string | null;
  onConfirmRetryReplace: () => void;
  onDismissRetry: () => void;
  /** The message that is being followed up, or null. */
  followUpText: string | null;
  onCancelFollowUp: () => void;
  sending: boolean;
  switching: boolean;
  /** Stops what is being answered; null while nothing is. */
  onStop: (() => void) | null;
  onSend: () => void;
  onSwitchRuntime?: (next: RuntimeChoice) => Promise<boolean>;
  attachments?: V2Attachment[];
  uploadingAttachments?: PendingAttachmentUpload[];
  onPickAttachments?: (kind: V2AttachmentKind) => void;
  onUploadFiles?: (files: File[]) => void;
  onRemoveAttachment?: (attachmentId: string) => void;
  onPreviewAttachment?: (attachment: V2Attachment) => void;
}) {
  const text = useSyncExternalStore(draft.subscribe, draft.getText);
  const ime = useIme(() => draft.setComposing(false));
  const beforeEdit = useRef<{ value: string; start: number; end: number } | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const boxRef = useRef<HTMLDivElement | null>(null);
  const mentionListRef = useRef<HTMLDivElement | null>(null);
  const pickerRef = useRef<ModelPickerHandle | null>(null);
  const addRef = useRef<HTMLButtonElement | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const templateRef = useRef<HTMLButtonElement | null>(null);
  const [templatesOpen, setTemplatesOpen] = useState(false);
  const template = teamTemplates.find((t) => t.template_id === selectedTemplateId) ?? null;
  // A file is being added from the menu, so models are not offered.
  const [filesOnly, setFilesOnly] = useState(false);
  useImperativeHandle(ref, () => ({
    chooseModel: () => {
      if (workMode === "team") onWorkModeChange?.("auto_code");
      requestAnimationFrame(() => pickerRef.current?.open());
    },
  }));
  const focusInput = () => requestAnimationFrame(() => textareaRef.current?.focus());

  const [cursorPos, setCursorPos] = useState(0);
  const [mentionIdx, setMentionIdx] = useState(0);
  // Tracks whether the user explicitly moved selection in the mention/slash popover (P1 #7).
  const [explicitSelection, setExplicitSelection] = useState(false);
  const [mentionDismissedAt, setMentionDismissedAt] = useState<string | null>(null);

  useEffect(() => () => draft.setComposing(false), [draft]);

  // ⌘⇧M / Ctrl+Shift+M focuses the model switcher ONLY when no modal is open (P1 #9).
  useEffect(() => {
    if (modalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "m") {
        e.preventDefault();
        pickerRef.current?.open();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [modalOpen]);

  const captureSelection = (el: HTMLTextAreaElement) => {
    beforeEdit.current = {
      value: el.value,
      start: el.selectionStart ?? 0,
      end: el.selectionEnd ?? 0,
    };
  };

  const [localError, setLocalError] = useState<string | null>(null);
  useEffect(
    () => setLocalError(null),
    [sessionMeta?.session_id, sessionMeta?.runtime_version, projectPolicyVersion]
  );
  const refusal = localError ?? runtimeError;
  const chosen = (sessionMeta?.runtime_version ?? 0) > 0;
  const engine = catalog?.harnesses.find((h) => h.id === sessionMeta?.harness);
  const needsLogin = chosen && !strict && engine !== undefined && engine.installed && !engine.authenticated;
  const isTeamMode = workMode === "team";
  const teamCapability = useMemo(
    () => canUseTeamMode({ pairedRemote, projectId }),
    [pairedRemote, projectId]
  );
  const locked = switching || sending || (isTeamMode && teamBusy);

  // The text can be ahead of the plan for a moment before the new one is even asked for.
  const planOutdated = teamPlanPreview !== null && !isPlanFor(teamPlanPreview.goal, text);
  const planShown = teamPlanPreview !== null && !planOutdated && !teamPlanLoading && !teamPlanError;

  // Notify parent when draft text changes in Team mode for debounced `v2.team.plan.parse` preflight
  useEffect(() => {
    if (!isTeamMode || !onPlanDraftChange) return;
    onPlanDraftChange(text);
  }, [isTeamMode, text, onPlanDraftChange]);

  const runSwitch = async (next: RuntimeChoice): Promise<boolean> => {
    if (!onSwitchRuntime || locked) return false;
    setLocalError(null);
    return onSwitchRuntime(next);
  };

  const mentionTrigger: MentionTrigger | null = useMemo(() => {
    const t = detectMentionTrigger(text, cursorPos);
    if (!t) return null;
    if (mentionDismissedAt === `${t.start}:${t.query}`) return null;
    return t;
  }, [text, cursorPos, mentionDismissedAt]);

  // Any name can be typed; only those that work now are suggested.
  const aliases = useMemo(
    () =>
      (catalog?.aliases ?? []).filter((a) =>
        catalog?.models.some(
          (m) => m.harness === a.harness && m.model_id === a.model_id && canUse(catalog, m, strict)
        )
      ),
    [catalog, strict]
  );
  const mentionCandidates = useMemo(() => {
    if (!mentionTrigger) return [];
    return buildMentionCandidates(
      mentionTrigger.query,
      filesOnly ? [] : aliases,
      workspaceFiles,
      mentionTrigger.kind
    );
  }, [mentionTrigger, aliases, workspaceFiles, filesOnly]);

  const isMentioning = mentionTrigger !== null;
  useEffect(() => {
    if (!isMentioning) setFilesOnly(false);
  }, [isMentioning]);

  // Clamp mentionIdx whenever candidates shrink so selection never goes out of bounds (P2 #17).
  const safeMentionIdx =
    mentionCandidates.length === 0 ? 0 : Math.min(mentionIdx, mentionCandidates.length - 1);

  useEffect(() => {
    setMentionIdx(0);
    setExplicitSelection(false);
  }, [mentionTrigger?.query, mentionTrigger?.kind]);

  // The input grows with its text, so where the list fits is measured again as it does.
  const [mentionPlace, setMentionPlace] = useState<Placement>({ side: "above", room: 264 });
  const mentionOpen = mentionTrigger !== null && mentionCandidates.length > 0;
  useLayoutEffect(() => {
    const box = boxRef.current;
    if (!mentionOpen || !box) return;
    const fit = () => setMentionPlace(placeBeside(box, 264));
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(box);
    const column = box.closest(".session-col");
    if (column) observer.observe(column);
    return () => observer.disconnect();
  }, [mentionOpen]);

  // Keep the active candidate in view, also when the list changes its size (P2 #17). Only the
  // list itself is scrolled, never what is around it.
  useLayoutEffect(() => {
    const list = mentionListRef.current;
    const active = list?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (!list || !active) return;
    const top = active.offsetTop;
    const bottom = top + active.offsetHeight;
    if (safeMentionIdx === 0) list.scrollTop = 0;
    else if (top < list.scrollTop) list.scrollTop = top;
    else if (bottom > list.scrollTop + list.clientHeight) list.scrollTop = bottom - list.clientHeight;
  }, [safeMentionIdx, mentionTrigger, mentionCandidates, mentionPlace]);

  const acceptMention = async (cand: MentionCandidate | undefined) => {
    if (!mentionTrigger || !cand) return;
    if (mentionTrigger.kind === "slash-model" && cand.alias) {
      if (locked) return;
      const beforeText = draft.getText();
      const ok = await runSwitch({
        alias: cand.alias.alias,
        harness: cand.alias.harness,
        model: cand.alias.model_id,
        ...(cand.alias.effort ? { effort: cand.alias.effort } : {}),
      });
      // P1 #5: Strip ONLY the `/model <token>` command prefix up to trigger end so trailing inline
      // text on line 1 and subsequent lines are preserved intact.
      if (ok && draft.getText() === beforeText) {
        const rest = stripSlashModelPrefix(beforeText, mentionTrigger.end);
        draft.set(rest);
        setCursorPos(0);
      }
      return;
    }
    const applied = applyMention(text, mentionTrigger, cand.insertText);
    draft.set(applied.text);
    setCursorPos(applied.cursor);
    requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (el) {
        el.focus();
        el.setSelectionRange(applied.cursor, applied.cursor);
      }
    });
  };

  const addFile = () => {
    setAddOpen(false);
    const el = textareaRef.current;
    const at = el?.selectionStart ?? text.length;
    const before = text.slice(0, at);
    const insert = before === "" || /[\s(]$/.test(before) ? "@" : " @";
    draft.set(before + insert + text.slice(at));
    setFilesOnly(true);
    setMentionDismissedAt(null);
    setCursorPos(at + insert.length);
    requestAnimationFrame(() => {
      el?.focus();
      el?.setSelectionRange(at + insert.length, at + insert.length);
    });
  };

  const handleSubmit = async () => {
    if (locked) return;
    const slash = parseSlashModelCommand(text, catalog);
    if (slash) {
      if (!slash.query) {
        // Empty `/model`: focus model selector, strip only the `/model` command line and keep restText.
        draft.set(slash.restText);
        setCursorPos(0);
        pickerRef.current?.open();
        return;
      }
      if (slash.matchedModel && onSwitchRuntime) {
        const beforeText = draft.getText();
        const ok = await runSwitch({
          ...(slash.matchedAlias ? { alias: slash.matchedAlias.alias } : {}),
          harness: slash.matchedModel.harness,
          model: slash.matchedModel.model_id,
          ...(slash.matchedModel.effort ? { effort: slash.matchedModel.effort } : {}),
        });
        if (ok && draft.getText() === beforeText) {
          draft.set(slash.restText);
          setCursorPos(0);
        }
        return;
      }
      // Unmatched `/model <unknown>`: keep draft intact and report clear refusal!
      setLocalError(`没有找到模型「${slash.query}」`);
      return;
    }
    if (isTeamMode) {
      if (!teamCapability.allowed) {
        return;
      }
      const goal = text.trim();
      // Nobody starts a plan that is not on screen: it has to belong to the text as it is now.
      if (!goal || !onSendTeam || !planShown) return;
      const ok = await onSendTeam(goal);
      if (ok && draft.getText().trim() === goal) {
        draft.set("");
        setCursorPos(0);
      }
      return;
    }
    if (!needsRuntime) onSend();
  };

  const hasText = text.trim().length > 0;
  const hasAttachments = !isTeamMode && attachments.length > 0;
  const uploadingBusy = uploadingAttachments.length > 0;
  const canSendMessage = hasText || hasAttachments;
  const showStop = onStop !== null && !canSendMessage && !isTeamMode && !locked;
  const canUpload = !isTeamMode && onPickAttachments !== undefined;
  const canAddFile = workspaceFiles.length > 0;
  const canToggleTeam = onWorkModeChange !== undefined && (teamCapability.allowed || isTeamMode);
  const cannotSend = isTeamMode
    ? locked || !planShown || !hasText
    : locked || needsRuntime || uploadingBusy;

  const [boxDropActive, setBoxDropActive] = useState(false);

  const handlePaste = (e: React.ClipboardEvent<HTMLTextAreaElement>) => {
    captureSelection(e.currentTarget);
    if (isTeamMode || !onUploadFiles || locked) return;
    const files: File[] = [];
    if (e.clipboardData.files && e.clipboardData.files.length > 0) {
      for (let i = 0; i < e.clipboardData.files.length; i++) {
        const f = e.clipboardData.files[i];
        if (f) files.push(f);
      }
    } else if (e.clipboardData.items) {
      for (let i = 0; i < e.clipboardData.items.length; i++) {
        const item = e.clipboardData.items[i];
        if (item?.kind === "file") {
          const f = item.getAsFile();
          if (f) files.push(f);
        }
      }
    }
    if (files.length > 0) {
      e.preventDefault();
      onUploadFiles(files);
    }
  };

  return (
    <footer className="cv-composer" data-team-composer-bar={isTeamMode ? "true" : undefined}>
      <div className="cv-composer-inner">
        {isTeamMode && (
          <TeamPlanCard
            unavailable={!teamCapability.allowed}
            onTurnOff={onWorkModeChange && (() => onWorkModeChange("auto_code"))}
            plan={hasText ? teamPlanPreview : null}
            loading={teamPlanLoading || planOutdated}
            error={teamPlanError}
            createError={teamCreateError}
            catalog={catalog ?? null}
            projectName={projectName}
            onRetry={() => {
              onPlanDraftChange?.("");
              requestAnimationFrame(() => onPlanDraftChange?.(draft.getText()));
            }}
            onOpenAccounts={onOpenAccountsSettings}
          />
        )}

        {pendingRetryPrompt !== null && (
          <Notice
            data-retry-confirm="true"
            actions={
              <>
                <button
                  type="button"
                  className="cv-btn"
                  data-action="confirm-retry-replace"
                  onClick={onConfirmRetryReplace}
                >
                  替换
                </button>
                <button
                  type="button"
                  className="cv-btn"
                  data-action="cancel-retry-replace"
                  onClick={onDismissRetry}
                >
                  保留
                </button>
              </>
            }
          >
            要用原来的问题替换输入框里的内容吗？
          </Notice>
        )}
        {!isTeamMode && needsRuntime && (
          <Notice
            role="status"
            data-needs-runtime="true"
            actions={
              <button
                type="button"
                className="cv-btn"
                data-action="choose-model"
                onClick={() => pickerRef.current?.open()}
              >
                选择模型
              </button>
            }
          >
            先选择模型。高敏项目的每条消息都要你批准后才执行。
          </Notice>
        )}
        {refusal ? (
          <FailureNotice
            raw={refusal}
            onLogin={onOpenAccountsSettings}
            onChooseModel={isTeamMode ? undefined : () => pickerRef.current?.open()}
            data-runtime-error="true"
          />
        ) : (
          !isTeamMode &&
          needsLogin && (
            <Notice
              role="status"
              data-needs-login="true"
              actions={
                onOpenAccountsSettings && (
                  <button type="button" className="cv-btn" onClick={onOpenAccountsSettings}>
                    登录
                  </button>
                )
              }
            >
              {engine.display_name} 需要登录
            </Notice>
          )
        )}

        <div
          ref={boxRef}
          className="cv-box"
          data-drop-active={boxDropActive ? "true" : undefined}
          onDragOver={(e) => {
            if (isTeamMode || !onUploadFiles || locked) return;
            if (!e.dataTransfer.types.includes("Files")) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = "copy";
            if (!boxDropActive) setBoxDropActive(true);
          }}
          onDragLeave={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
              setBoxDropActive(false);
            }
          }}
          onDrop={(e) => {
            setBoxDropActive(false);
            if (isTeamMode || !onUploadFiles || locked) return;
            const dropped = Array.from(e.dataTransfer.files ?? []);
            if (dropped.length === 0) return;
            e.preventDefault();
            e.stopPropagation();
            onUploadFiles(dropped);
          }}
        >
          {mentionTrigger && mentionCandidates.length > 0 && (
            <div
              ref={mentionListRef}
              className="cv-mentions motion-popover"
              role="listbox"
              aria-label={mentionTrigger.kind === "slash-model" ? "模型" : filesOnly ? "文件" : "文件和模型"}
              data-mention-popover="true"
              data-side={mentionPlace.side}
              style={{ maxHeight: Math.min(264, mentionPlace.room) }}
            >
              {mentionCandidates.map((cand, idx) => (
                <button
                  type="button"
                  key={cand.id}
                  role="option"
                  tabIndex={-1}
                  aria-selected={idx === safeMentionIdx}
                  className="cv-menu-item"
                  data-mention-kind={cand.kind}
                  // P2 #7: Mouse hover uses CSS `:hover` visual highlight only and NEVER mutates
                  // keyboard-selected `mentionIdx`, so ArrowDown -> hover other -> Enter executes
                  // the keyboard-selected item deterministically.
                  onMouseDown={(e) => {
                    e.preventDefault();
                    void acceptMention(cand);
                  }}
                >
                  <span className="cv-ellipsis">{cand.label}</span>
                  {cand.alias && (
                    <span className="cv-menu-detail">
                      {runtimeLabel(catalog, {
                        harness: cand.alias.harness,
                        model: cand.alias.model_id,
                        effort: cand.alias.effort,
                      })}
                    </span>
                  )}
                </button>
              ))}
            </div>
          )}
          {followUpText !== null && (
            <div className="cv-follow-up">
              <span className="cv-ellipsis">追问：{followUpText}</span>
              <button type="button" className="cv-icon-btn" aria-label="取消追问" title="取消追问" onClick={onCancelFollowUp}>
                <Icon name="close" />
              </button>
            </div>
          )}
          {!isTeamMode && onRemoveAttachment && onPreviewAttachment && (
            <AttachmentBar
              attachments={attachments}
              uploading={uploadingAttachments}
              disabled={locked}
              onRemove={onRemoveAttachment}
              onPreview={onPreviewAttachment}
            />
          )}
          <textarea
            ref={textareaRef}
            aria-label="消息"
            data-input="composer"
            value={text}
            onBeforeInput={(e) => captureSelection(e.currentTarget)}
            onPaste={handlePaste}
            onCut={(e) => captureSelection(e.currentTarget)}
            onSelect={(e) => setCursorPos(e.currentTarget.selectionStart ?? 0)}
            onChange={(e) => {
              const snap = beforeEdit.current;
              beforeEdit.current = null;
              const range =
                snap && snap.value === draft.getText() && snap.start !== snap.end
                  ? { start: snap.start, end: snap.end }
                  : undefined;
              setMentionDismissedAt(null);
              setCursorPos(e.target.selectionStart ?? e.target.value.length);
              draft.set(e.target.value, range);
            }}
            onCompositionStart={(e) => {
              captureSelection(e.currentTarget);
              ime.handlers.onCompositionStart();
              draft.setComposing(true);
            }}
            onCompositionEnd={ime.handlers.onCompositionEnd}
            onKeyDown={(e) => {
              // P1 #8: Unified IME composition guard before ALL keyboard actions!
              if (ime.isComposing(e)) return;

              if (mentionTrigger && mentionCandidates.length > 0) {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setMentionIdx((i) => (i + 1) % mentionCandidates.length);
                  setExplicitSelection(true);
                  return;
                }
                if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setMentionIdx((i) => (i - 1 + mentionCandidates.length) % mentionCandidates.length);
                  setExplicitSelection(true);
                  return;
                }
                if (e.key === "Tab") {
                  e.preventDefault();
                  void acceptMention(mentionCandidates[safeMentionIdx]);
                  return;
                }
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  setMentionDismissedAt(`${mentionTrigger.start}:${mentionTrigger.query}`);
                  return;
                }
                // For `/model`, only let Enter adopt a fuzzy candidate if user explicitly selected it;
                // otherwise let `handleSubmit` perform exact `/model` parsing!
                if (
                  e.key === "Enter" &&
                  !e.shiftKey &&
                  (mentionTrigger.kind === "mention" || explicitSelection)
                ) {
                  e.preventDefault();
                  void acceptMention(mentionCandidates[safeMentionIdx]);
                  return;
                }
              }
              if (!ime.isSubmit(e)) return;
              e.preventDefault();
              void handleSubmit();
            }}
            placeholder="描述任务或提出问题"
            rows={1}
          />
          <div className="cv-bar">
            {(canUpload || canAddFile || canToggleTeam) && (
              <div className="cv-menu-anchor">
                <button
                  ref={addRef}
                  type="button"
                  className="cv-icon-btn"
                  data-action="composer-add"
                  aria-label="添加"
                  title="添加"
                  aria-haspopup="menu"
                  aria-expanded={addOpen}
                  onClick={() => setAddOpen((v) => !v)}
                >
                  <Icon name="plus" />
                </button>
                {addOpen && (
                  <ComposerMenu anchorRef={addRef} label="添加" align="start" onClose={() => setAddOpen(false)}>
                    {canUpload && (
                      <>
                        <button
                          type="button"
                          role="menuitem"
                          className="cv-menu-item"
                          data-action="composer-upload-image"
                          onClick={() => {
                            setAddOpen(false);
                            onPickAttachments?.("image");
                          }}
                        >
                          <Icon name="image" />
                          <span className="cv-ellipsis">上传图片</span>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          className="cv-menu-item"
                          data-action="composer-upload-file"
                          onClick={() => {
                            setAddOpen(false);
                            onPickAttachments?.("any");
                          }}
                        >
                          <Icon name="upload" />
                          <span className="cv-ellipsis">上传文件</span>
                        </button>
                      </>
                    )}
                    {canAddFile && (
                      <button
                        type="button"
                        role="menuitem"
                        className="cv-menu-item"
                        data-action="composer-add-file"
                        onClick={addFile}
                      >
                        <Icon name="file" />
                        <span className="cv-ellipsis">添加文件</span>
                      </button>
                    )}
                    {canToggleTeam && (
                      <button
                        type="button"
                        role="menuitemcheckbox"
                        aria-checked={isTeamMode}
                        className="cv-menu-item"
                        data-work-mode="team"
                        onClick={() => {
                          setAddOpen(false);
                          onWorkModeChange?.(isTeamMode ? "auto_code" : "team");
                          focusInput();
                        }}
                      >
                        <Icon name="team" />
                        <span className="cv-ellipsis">协同</span>
                        <span className="cv-switch" aria-hidden="true" />
                      </button>
                    )}
                  </ComposerMenu>
                )}
              </div>
            )}
            {isTeamMode && onWorkModeChange && (
              <button
                type="button"
                className="cv-chip"
                aria-pressed="true"
                aria-label="关闭协同"
                data-action="team-mode-off"
                onClick={() => {
                  onWorkModeChange("auto_code");
                  focusInput();
                }}
              >
                协同
                <Icon name="close" />
              </button>
            )}
            {isTeamMode && teamCapability.allowed && (teamTemplates.length > 0 || onOpenTeamDrawer) && (
              <div className="cv-menu-anchor" data-team-presets="true">
                <button
                  ref={templateRef}
                  type="button"
                  className="cv-quiet"
                  data-action="team-template-menu"
                  aria-haspopup="menu"
                  aria-expanded={templatesOpen}
                  aria-label={`协同模板：${template?.name ?? "自动"}`}
                  onClick={() => setTemplatesOpen((v) => !v)}
                >
                  <span className="cv-ellipsis">{template?.name ?? "自动"}</span>
                  <Icon name="chevronDown" />
                </button>
                {templatesOpen && (
                  <ComposerMenu
                    anchorRef={templateRef}
                    label="协同模板"
                    align="start"
                    onClose={() => setTemplatesOpen(false)}
                  >
                    {[{ template_id: null, name: "自动" }, ...teamTemplates].map((t) => (
                      <button
                        key={t.template_id ?? ""}
                        type="button"
                        role="menuitemradio"
                        aria-checked={(template?.template_id ?? null) === t.template_id}
                        className="cv-menu-item"
                        data-team-template={t.template_id ?? ""}
                        onClick={() => {
                          setTemplatesOpen(false);
                          onSelectTemplate?.(t.template_id);
                          focusInput();
                        }}
                      >
                        <span className="cv-ellipsis">{t.name}</span>
                        {(template?.template_id ?? null) === t.template_id && <Icon name="check" />}
                      </button>
                    ))}
                    {onOpenTeamDrawer && (
                      <div className="cv-menu-section">
                        <button
                          type="button"
                          role="menuitem"
                          className="cv-menu-item"
                          data-action="composer-manage-templates"
                          onClick={() => {
                            setTemplatesOpen(false);
                            onOpenTeamDrawer();
                          }}
                        >
                          管理模板
                        </button>
                      </div>
                    )}
                  </ComposerMenu>
                )}
              </div>
            )}
            <span className="cv-spring" />
            {showStop ? (
              <button
                type="button"
                className="cv-send"
                data-action="stop-turn"
                aria-label="停止"
                title="停止"
                onClick={onStop}
              >
                <Icon name="stop" />
              </button>
            ) : (
              <button
                type="button"
                className="cv-send"
                data-action="send"
                data-busy={locked ? "true" : undefined}
                aria-label={isTeamMode ? "开始协同" : "发送"}
                title={isTeamMode ? "开始协同" : "发送"}
                aria-disabled={!canSendMessage || uploadingBusy || undefined}
                disabled={cannotSend}
                onClick={() => void handleSubmit()}
              >
                <Icon name="arrowUp" />
              </button>
            )}
          </div>
        </div>

        <div className="cv-context">
          {projectName && (
            <span className="cv-tag" data-composer-project="true">
              <Icon name="folder" />
              <span className="cv-ellipsis">{projectName}</span>
            </span>
          )}
          {branchName && (
            <WorktreeBranchPopover
              projectId={projectId}
              sessionMeta={sessionMeta}
              branchName={branchName}
              disabled={pairedRemote}
              gitEventSeq={gitEventSeq}
              onWorkspaceChanged={onWorkspaceChanged}
              onStatus={onStatus}
            />
          )}
          <span className="cv-spring" />
          {!isTeamMode && catalog && onSwitchRuntime && (
            <ModelPicker
              ref={pickerRef}
              catalog={catalog}
              session={sessionMeta ?? null}
              strict={strict}
              locked={locked}
              onSwitch={runSwitch}
              onOpenAccounts={onOpenAccountsSettings}
              onDone={focusInput}
            />
          )}
        </div>
      </div>
    </footer>
  );
}
