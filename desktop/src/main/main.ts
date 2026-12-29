import { app, BrowserWindow, powerMonitor } from "electron";
import { registerIpcHandlers } from "./ipc";
import { disconnect, presence } from "./session";
import { createWindow, registerPrivilegedSchemes, registerWovraProtocol } from "./windows";

// Verification mode exists for development checkouts only, never in a packaged app.
const E2E = process.env.WOVRA_E2E_VERIFY === "1" && !app.isPackaged;

// Must execute before app.whenReady() so `wovra://app/` is a standard secure origin.
registerPrivilegedSchemes();

function installPresenceMonitor(): void {
  powerMonitor.on("lock-screen", () => presence.locked());
  powerMonitor.on("unlock-screen", () => presence.unlocked());
  powerMonitor.on("suspend", () => presence.suspended());
  powerMonitor.on("resume", () => presence.resumed());
  app.on("browser-window-focus", () => presence.focusChanged(true));
  app.on("browser-window-blur", () => {
    // Between two of our windows the focus is gone for a moment only.
    setImmediate(() =>
      presence.focusChanged(BrowserWindow.getAllWindows().some((w) => !w.isDestroyed() && w.isFocused()))
    );
  });
}

function openWorkbench(): void {
  createWindow(true);
  presence.windowOpened();
}

void app.whenReady().then(async () => {
  registerWovraProtocol();
  registerIpcHandlers();
  installPresenceMonitor();
  if (E2E) {
    const { runE2e } = await import("./e2e");
    await runE2e();
    return;
  }

  // The page connects on its first call and shows any daemon or workspace mismatch itself.
  openWorkbench();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) openWorkbench();
  });
});

// Closing all windows quits the Electron UI, while wovrad keeps running independently.
app.on("window-all-closed", () => {
  if (E2E) return;
  void presence.windowsClosed().finally(() => {
    // On macOS a new window may have been opened while wovrad was being told.
    if (BrowserWindow.getAllWindows().length > 0) return;
    disconnect();
    if (process.platform !== "darwin") app.quit();
  });
});
