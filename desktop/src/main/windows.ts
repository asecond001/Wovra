import fs from "node:fs";
import path from "node:path";
import { randomBytes, randomUUID } from "node:crypto";
import {
  app,
  BrowserWindow,
  dialog,
  ipcMain,
  nativeTheme,
  protocol,
  type IpcMainInvokeEvent,
  type WebContents,
} from "electron";

const RENDERER_DIR = path.resolve(__dirname, "../../renderer");
const PRELOAD = path.join(__dirname, "preload.js");
const FLUSH_TIMEOUT_MS = 5_000;

export const WOVRA_SCHEME = "wovra";
export const WOVRA_HOST = "app";
export const ENTRY_URL = `${WOVRA_SCHEME}://${WOVRA_HOST}/index.html`;

const STRICT_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'";

/** Builds the strict CSP header/meta with a per-response 128-bit style nonce (no unsafe-inline). */
function strictCspWithStyleNonce(nonce: string): string {
  return STRICT_CSP.replace("style-src 'self'", `style-src 'self' 'nonce-${nonce}'`);
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".ttf": "font/ttf",
  ".ico": "image/x-icon",
};

/** Registers the custom `wovra://` app scheme before `app.whenReady()`. */
export function registerPrivilegedSchemes(): void {
  protocol.registerSchemesAsPrivileged([
    {
      scheme: WOVRA_SCHEME,
      privileges: {
        standard: true,
        secure: true,
        supportFetchAPI: true,
        corsEnabled: false,
        bypassCSP: false,
      },
    },
  ]);
}

let protocolRegistered = false;

/** Serves packaged renderer assets strictly from `RENDERER_DIR` over `wovra://app/` with strict CSP headers. */
export function registerWovraProtocol(): void {
  if (protocolRegistered) return;
  protocolRegistered = true;
  const rendererRoot = fs.realpathSync(RENDERER_DIR);
  const rootPrefix = rendererRoot.endsWith(path.sep) ? rendererRoot : rendererRoot + path.sep;

  protocol.handle(WOVRA_SCHEME, (request) => {
    const baseHeaders = {
      "Content-Security-Policy": STRICT_CSP,
      "X-Content-Type-Options": "nosniff",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Resource-Policy": "same-origin",
    };
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405, headers: baseHeaders });
    }
    let parsed: URL;
    try {
      parsed = new URL(request.url);
    } catch {
      return new Response("Bad Request", { status: 400, headers: baseHeaders });
    }
    if (parsed.protocol !== `${WOVRA_SCHEME}:` || parsed.hostname !== WOVRA_HOST) {
      return new Response("Forbidden", { status: 403, headers: baseHeaders });
    }
    let relPath: string;
    try {
      relPath = decodeURIComponent(parsed.pathname);
    } catch {
      return new Response("Bad Request", { status: 400, headers: baseHeaders });
    }
    if (relPath.includes("\0") || relPath.includes("\\")) {
      return new Response("Forbidden", { status: 403, headers: baseHeaders });
    }
    if (relPath === "/" || relPath === "") relPath = "/index.html";
    const candidate = path.resolve(rendererRoot, `.${relPath}`);
    if (candidate !== rendererRoot && !candidate.startsWith(rootPrefix)) {
      return new Response("Forbidden", { status: 403, headers: baseHeaders });
    }
    let realTarget: string;
    try {
      realTarget = fs.realpathSync(candidate);
    } catch {
      return new Response("Not Found", { status: 404, headers: baseHeaders });
    }
    if (!realTarget.startsWith(rootPrefix)) {
      return new Response("Forbidden", { status: 403, headers: baseHeaders });
    }
    let stat: fs.Stats;
    try {
      stat = fs.statSync(realTarget);
    } catch {
      return new Response("Not Found", { status: 404, headers: baseHeaders });
    }
    if (!stat.isFile()) {
      return new Response("Not Found", { status: 404, headers: baseHeaders });
    }
    const ext = path.extname(realTarget).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
    if (ext === ".html") {
      // Mint a fresh per-response cryptographic nonce so bundled CM6 / xterm style elements
      // work under strict CSP without ever enabling 'unsafe-inline'.
      const nonce = randomBytes(16).toString("base64");
      const csp = strictCspWithStyleNonce(nonce);
      const html = fs
        .readFileSync(realTarget, "utf8")
        .replace(/style-src 'self'/g, `style-src 'self' 'nonce-${nonce}'`)
        .replace("</head>", `  <meta name="wovra-style-nonce" content="${nonce}" />\n  </head>`);
      return new Response(request.method === "HEAD" ? null : html, {
        status: 200,
        headers: {
          ...baseHeaders,
          "Content-Security-Policy": csp,
          "Content-Type": contentType,
          "Cache-Control": "no-store",
        },
      });
    }
    const body = request.method === "HEAD" ? null : fs.readFileSync(realTarget);
    return new Response(body, {
      status: 200,
      headers: {
        ...baseHeaders,
        "Content-Type": contentType,
        "Cache-Control": "no-store",
      },
    });
  });
}

/** Windows this app created itself, by `webContents.id`. Nothing else may use the bridge. */
const trustedWindows = new Map<number, BrowserWindow>();
const pendingFlushes = new Map<string, (ok: boolean) => void>();
let quitting = false;
let quitCancelledListener: (() => void) | null = null;

/** Broadcasts an event payload to all live trusted workbench windows. */
export function broadcastToTrustedWindows(channel: string, payload: unknown): void {
  for (const win of trustedWindows.values()) {
    if (!win.isDestroyed() && !win.webContents.isDestroyed()) {
      win.webContents.send(channel, payload);
    }
  }
}

/** Registers a callback invoked if a user cancels an in-progress app quit (e.g. update restart). */
export function onQuitCancelled(cb: (() => void) | null): void {
  quitCancelledListener = cb;
}

/** True only for the packaged entry document: exact `wovra://app/index.html`, no query, no fragment. */
function isEntryUrl(url: string): boolean {
  try {
    const u = new URL(url);
    return (
      u.protocol === `${WOVRA_SCHEME}:` &&
      u.hostname === WOVRA_HOST &&
      u.port === "" &&
      u.pathname === "/index.html" &&
      u.search === "" &&
      u.hash === ""
    );
  } catch {
    return false;
  }
}

/** Rejects IPC unless it comes from the main frame of our own window showing our own page. */
export function assertTrustedSender(event: IpcMainInvokeEvent): void {
  const win = trustedWindows.get(event.sender.id);
  const frame = event.senderFrame;
  if (
    !win ||
    win.isDestroyed() ||
    win.webContents !== event.sender ||
    !frame ||
    frame !== win.webContents.mainFrame ||
    !isEntryUrl(frame.url)
  ) {
    throw new Error("ERR_IPC_UNTRUSTED_SENDER: IPC is limited to the Wovra workbench window");
  }
}

function windowOptions(show: boolean): Electron.BrowserWindowConstructorOptions {
  const dark = nativeTheme.shouldUseDarkColors;
  const bg = dark ? "#1f1f1f" : "#ffffff";
  const frameOptions: Partial<Electron.BrowserWindowConstructorOptions> =
    process.platform === "darwin"
      ? {
          titleBarStyle: "hiddenInset",
          trafficLightPosition: { x: 14, y: 13 },
        }
      : process.platform === "win32"
        ? {
            titleBarStyle: "hidden",
            titleBarOverlay: {
              color: bg,
              symbolColor: dark ? "#ececec" : "#1a1a1a",
              height: 40,
            },
          }
        : {};
  return {
    width: 1360,
    height: 860,
    minWidth: 900,
    minHeight: 560,
    show,
    title: "Wovra",
    // Matches the neutral system appearance until the page paints.
    backgroundColor: bg,
    ...frameOptions,
    webPreferences: {
      preload: PRELOAD,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      webviewTag: false,
      allowRunningInsecureContent: false,
    },
  };
}

function harden(wc: WebContents): void {
  const deny = (event: { preventDefault(): void }) => event.preventDefault();
  wc.on("will-navigate", deny);
  wc.on("will-frame-navigate", deny);
  wc.on("will-redirect", deny);
  wc.on("will-attach-webview", deny);
  wc.setWindowOpenHandler(() => ({ action: "deny" }));
  wc.session.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  wc.session.setPermissionCheckHandler(() => false);
}

export function registerFlushHandler(): void {
  ipcMain.handle("wovra:flushDone", (event, token: unknown, ok: unknown) => {
    assertTrustedSender(event);
    if (typeof token !== "string") return;
    pendingFlushes.get(token)?.(ok === true);
  });
}

/** Asks the page to persist unsaved drafts and waits for wovrad's acknowledgement. */
function requestFlush(wc: WebContents): Promise<boolean> {
  const token = randomUUID();
  return new Promise<boolean>((resolve) => {
    const settle = (ok: boolean) => {
      clearTimeout(timer);
      pendingFlushes.delete(token);
      resolve(ok);
    };
    const timer = setTimeout(() => settle(false), FLUSH_TIMEOUT_MS);
    pendingFlushes.set(token, settle);
    wc.send("wovra:flushRequest", token);
  });
}

/**
 * Flushes unsaved drafts across every open workbench window before an in-app update
 * pauses daemon reconnection and shuts down `wovrad`. Any failed flush aborts the update.
 */
export async function flushAllOpenWindows(): Promise<{
  ok: boolean;
  flushedCount: number;
  failedCount: number;
}> {
  const targets = [...trustedWindows.values()].filter(
    (win) => !win.isDestroyed() && !win.webContents.isLoadingMainFrame()
  );
  if (targets.length === 0) {
    return { ok: true, flushedCount: 0, failedCount: 0 };
  }
  const results = await Promise.all(
    targets.map((win) =>
      requestFlush(win.webContents).catch(() => false)
    )
  );
  const flushedCount = results.filter(Boolean).length;
  const failedCount = results.length - flushedCount;
  return { ok: failedCount === 0, flushedCount, failedCount };
}

/**
 * Holds a close until the latest draft is on disk. If the page reports new input between
 * the flush and the unload (`will-prevent-unload`), the close simply goes round again.
 */
function coordinateClose(win: BrowserWindow): void {
  const wc = win.webContents;
  let phase: "open" | "flushing" | "flushed" = "open";
  let rendererAlive = true;

  wc.on("render-process-gone", () => {
    rendererAlive = false;
  });
  win.on("close", (event) => {
    if (phase === "flushed" || !rendererAlive || wc.isLoadingMainFrame()) return;
    event.preventDefault();
    if (phase === "flushing") return;
    phase = "flushing";
    void requestFlush(wc).then(async (ok) => {
      if (win.isDestroyed()) return;
      if (ok) {
        phase = "flushed";
        win.close();
        return;
      }
      const { response } = await dialog.showMessageBox(win, {
        type: "warning",
        message: "草稿尚未保存",
        detail: "未收到保存确认。现在关闭会丢失最近输入的内容。",
        buttons: ["返回编辑", "放弃并关闭"],
        defaultId: 0,
        cancelId: 0,
      });
      if (win.isDestroyed()) return;
      if (response === 1) {
        win.destroy();
      } else {
        phase = "open";
        quitting = false;
        quitCancelledListener?.();
      }
    });
  });
  wc.on("will-prevent-unload", () => {
    if (phase !== "flushed") return; // a reload: stay on the page, the draft is being saved
    phase = "open";
    setImmediate(() => {
      if (!win.isDestroyed()) win.close();
    });
  });
}

export function createWindow(show = true): BrowserWindow {
  const win = new BrowserWindow(windowOptions(show));
  const id = win.webContents.id;
  trustedWindows.set(id, win);
  win.on("closed", () => {
    trustedWindows.delete(id);
    // Holding the close for a flush cancelled the original quit; finish it now.
    if (quitting && trustedWindows.size === 0) app.quit();
  });
  harden(win.webContents);
  coordinateClose(win);
  void win.loadURL(ENTRY_URL);
  return win;
}

/** The real page and preload in a window that was never registered as trusted (E2E only). */
export async function openUnregisteredWindow(): Promise<BrowserWindow> {
  const win = new BrowserWindow(windowOptions(false));
  harden(win.webContents);
  await win.loadURL(ENTRY_URL);
  return win;
}

app.on("before-quit", () => {
  quitting = true;
});

if (process.platform === "win32") {
  nativeTheme.on("updated", () => {
    const dark = nativeTheme.shouldUseDarkColors;
    const color = dark ? "#1f1f1f" : "#ffffff";
    const symbolColor = dark ? "#ececec" : "#1a1a1a";
    for (const win of trustedWindows.values()) {
      if (!win.isDestroyed()) {
        win.setTitleBarOverlay({ color, symbolColor, height: 40 });
      }
    }
  });
}
