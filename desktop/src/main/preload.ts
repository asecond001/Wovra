import { contextBridge, ipcRenderer } from "electron";
import type { FollowUpInput, SendInput, WovraBridge } from "../shared/types";

// Strict preload: exposes ONLY the fixed wovra-client methods.
// Renderer runs with sandbox=true, contextIsolation=true, nodeIntegration=false.
const api: WovraBridge = Object.freeze({
  ping: () => ipcRenderer.invoke("wovra:ping"),
  page: (session: string, beforeOrd: number | null, limit: number) =>
    ipcRenderer.invoke("wovra:page", session, beforeOrd, limit),
  bubbles: (session: string) => ipcRenderer.invoke("wovra:bubbles", session),
  draft: (session: string) => ipcRenderer.invoke("wovra:draft", session),
  saveDraft: (session: string, text: string | null) =>
    ipcRenderer.invoke("wovra:saveDraft", session, text),
  send: (input: SendInput) => ipcRenderer.invoke("wovra:send", input),
  followUp: (input: FollowUpInput) => ipcRenderer.invoke("wovra:followUp", input),
  cancel: (submitCommandId: string, cancelCommandId: string) =>
    ipcRenderer.invoke("wovra:cancel", submitCommandId, cancelCommandId),
  connected: () => ipcRenderer.invoke("wovra:connected"),
  receive: (frame: Uint8Array, viewportFirstOrd?: number | null) =>
    ipcRenderer.invoke("wovra:receive", frame, viewportFirstOrd ?? null),
  outgoing: (activeSession: string | null, feeds: string[]) =>
    ipcRenderer.invoke("wovra:outgoing", activeSession, feeds),
  setViewport: (session: string, firstVisibleOrd: number | null) =>
    ipcRenderer.invoke("wovra:setViewport", session, firstVisibleOrd),
  scrub: () => ipcRenderer.invoke("wovra:scrub"),
  stats: (session: string) => ipcRenderer.invoke("wovra:stats", session),
});

contextBridge.exposeInMainWorld("wovra", api);
