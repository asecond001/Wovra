import { app, BrowserWindow } from "electron";
import { registerIpcHandlers } from "./ipc";
import { disconnect } from "./session";
import { createWindow } from "./windows";

// Verification mode exists for development checkouts only, never in a packaged app.
const E2E = process.env.WOVRA_E2E_VERIFY === "1" && !app.isPackaged;

void app.whenReady().then(async () => {
  registerIpcHandlers();
  if (E2E) {
    const { runE2e } = await import("./e2e");
    await runE2e();
    return;
  }

  // The page connects on its first call and shows any daemon or workspace mismatch itself.
  createWindow(true);
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow(true);
  });
});

// Closing all windows quits the Electron UI, while wovrad keeps running independently.
app.on("window-all-closed", () => {
  if (E2E) return;
  disconnect();
  if (process.platform !== "darwin") app.quit();
});
