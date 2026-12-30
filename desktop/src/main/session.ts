import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { app, powerMonitor } from "electron";
import {
  connectOrLaunchDaemon,
  DaemonInstanceChangedError,
  LocalIpcError,
  resolveDaemonRoleMode,
  type DaemonLaunchOptions,
  type DaemonSession,
} from "./localIpc";
import * as contract from "./contract";
import { EventStream } from "./eventStream";
import {
  resolveOnboardingInstallKind,
  type OnboardingInstallKind,
} from "./oauthAuthorize";
import { PresenceMonitor } from "./presence";
import { broadcastToTrustedWindows } from "./windows";

const REPO_ROOT = path.resolve(__dirname, "../../../..");
const RETRY_COOLDOWN_MS = 3_000;

/**
 * Replica of one account's workspace, at the path `wovrad` itself uses by default. The name is
 * a digest: IDs are free text and may differ only in case, which macOS/Windows file names ignore.
 */
function replicaPath(base: string, account: string, workspace: string): string {
  const key = createHash("sha256").update(JSON.stringify([account, workspace])).digest("hex");
  return path.join(base, "replicas", key.slice(0, 32), "replica.db");
}

function accountWorkspaceDigest(account: string, workspace: string): string {
  return createHash("sha256").update(`${account}:${workspace}`).digest("hex").slice(0, 16);
}

/** Deterministic Windows Named Pipe path: `\\.\pipe\wovra-<sha256_prefix_16(account + ":" + workspace)>`. */
export function windowsPipePath(account: string, workspace: string): string {
  return `\\\\.\\pipe\\wovra-${accountWorkspaceDigest(account, workspace)}`;
}

/**
 * Authoritative Windows IPC token path written by `wovrad` (`<state_root>/ipc.token`):
 * - When `stateDir` is set: `<stateDir>\ipc.token`
 * - When custom `WOVRA_DB` is set without `stateDir`: `<dirname(dbPath)>\wovra-state\ipc.token`
 * Matches Rust `DaemonState::open` (`state_root`) 100%.
 */
export function windowsAuthoritativeTokenPath(dbPath: string, stateDir: string | null): string {
  const p = path.win32;
  const dir = stateDir ?? p.join(p.dirname(dbPath), "wovra-state");
  return p.join(dir, "ipc.token");
}

/**
 * Candidate Windows IPC token paths, strictly prioritizing `wovrad`'s authoritative
 * `<state_root>/ipc.token` path (both default and custom `WOVRA_DB` layouts).
 */
export function windowsTokenPaths(
  dbPath: string,
  stateDir: string | null
): string[] {
  return [windowsAuthoritativeTokenPath(dbPath, stateDir)];
}

export interface BinaryResolutionInput {
  isPackaged: boolean;
  resourcesPath: string;
  repoRoot?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}

export interface ResolvedBinaryPaths {
  daemonBinary: string;
  cliBinary: string;
  protoPath: string;
}

/**
 * Resolves `wovrad`, `wovra`, and `local.proto` paths across packaged macOS/Windows bundles
 * (`process.resourcesPath/bin/`) and development/E2E checkouts (`target/release/`).
 */
export function resolveBinaryPaths(input: BinaryResolutionInput): ResolvedBinaryPaths {
  const platform = input.platform ?? process.platform;
  const env = input.env ?? process.env;
  const repoRoot = input.repoRoot ?? REPO_ROOT;
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const ext = platform === "win32" ? ".exe" : "";

  const daemonBinary =
    env.WOVRA_DAEMON_BIN ||
    (input.isPackaged
      ? pathMod.join(input.resourcesPath, "bin", `wovrad${ext}`)
      : pathMod.join(repoRoot, "target", "release", `wovrad${ext}`));
  const cliBinary =
    env.WOVRA_CLI_BIN ||
    (input.isPackaged
      ? pathMod.join(input.resourcesPath, "bin", `wovra${ext}`)
      : pathMod.join(repoRoot, "target", "release", `wovra${ext}`));
  const protoPath = input.isPackaged
    ? pathMod.join(input.resourcesPath, "proto", "wovra", "local", "v1", "local.proto")
    : pathMod.join(repoRoot, "crates", "wovrad", "proto", "wovra", "local", "v1", "local.proto");

  return { daemonBinary, cliBinary, protoPath };
}

export function resolveConfig(
  overrides?: {
    platform?: NodeJS.Platform;
    env?: NodeJS.ProcessEnv;
    isPackaged?: boolean;
    resourcesPath?: string;
    homedir?: string;
  }
): DaemonLaunchOptions {
  const platform = overrides?.platform ?? process.platform;
  const env = overrides?.env ?? process.env;
  const isPackaged = overrides?.isPackaged ?? Boolean(app?.isPackaged);
  const resourcesPath = overrides?.resourcesPath ?? process.resourcesPath ?? "";
  const homedir = overrides?.homedir ?? os.homedir();
  const account = env.WOVRA_ACCOUNT || "local";
  const workspace = env.WOVRA_WORKSPACE || "w1";
  const daemonRoleMode = resolveDaemonRoleMode(env);
  const externalDaemon = env.WOVRA_EXTERNAL_DAEMON === "1";
  const bins = resolveBinaryPaths({ isPackaged, resourcesPath, platform, env });

  if (platform === "win32") {
    const p = path.win32;
    const localAppData = env.LOCALAPPDATA || p.join(homedir, "AppData", "Local");
    const base = p.join(localAppData, "Wovra");
    const key = createHash("sha256").update(JSON.stringify([account, workspace])).digest("hex");
    const dbPath = env.WOVRA_DB || p.join(base, "replicas", key.slice(0, 32), "replica.db");
    const stateDir = env.WOVRA_DB ? null : p.join(base, "wovra-state");
    const socketPath = env.WOVRA_SOCKET_PATH || env.WOVRA_SOCKET || windowsPipePath(account, workspace);
    // P1-3: Only explicit `WOVRA_EXTERNAL_DAEMON=1` may override token / token path.
    // Normal mode (both first launch and reconnect to a surviving custom-WOVRA_DB daemon)
    // ALWAYS uses `<state_root>\ipc.token` (`<db_parent>\wovra-state\ipc.token` when WOVRA_DB is set).
    const tokenPaths =
      externalDaemon && env.WOVRA_IPC_TOKEN_PATH
        ? [env.WOVRA_IPC_TOKEN_PATH]
        : windowsTokenPaths(dbPath, stateDir);
    return {
      socketPath,
      dbPath,
      stateDir,
      account,
      workspace,
      daemonRoleMode,
      workspaceDir: env.WOVRA_WORKSPACE_DIR || p.join(base, "workspaces", workspace),
      daemonBinary: bins.daemonBinary,
      protoPath: bins.protoPath,
      externalDaemon,
      authToken: externalDaemon ? env.WOVRA_IPC_TOKEN || null : null,
      authTokenPaths: tokenPaths,
    };
  }

  const base = path.join(homedir, ".wovra");
  return {
    socketPath: env.WOVRA_SOCKET_PATH || env.WOVRA_SOCKET || path.join(base, "wovrad.sock"),
    dbPath: env.WOVRA_DB || replicaPath(base, account, workspace),
    // The device identity is shared by all accounts of this installation.
    stateDir: env.WOVRA_DB ? null : path.join(base, "wovra-state"),
    account,
    workspace,
    daemonRoleMode,
    // Never derived from the launch directory: that would make the same app verify
    // against a different folder depending on where it was started from.
    workspaceDir: env.WOVRA_WORKSPACE_DIR || path.join(base, "workspaces", workspace),
    daemonBinary: bins.daemonBinary,
    protoPath: bins.protoPath,
    externalDaemon,
    authToken: externalDaemon ? env.WOVRA_IPC_TOKEN || null : null,
  };
}

let session: DaemonSession | null = null;
let sessionInstallKind: OnboardingInstallKind | null = null;
let opening: Promise<DaemonSession> | null = null;
let lastFailure: { at: number; err: unknown } | null = null;
let reconnectPaused = false;

/** Whether the user is here. Fed by `main.ts`; tells wovrad over the current connection only. */
export const presence = new PresenceMonitor({
  report: async (update) => {
    await session?.m1.m1Call("v2.presence.update", { ...update }, 2_000);
  },
  screenIsLocked: () => powerMonitor.getSystemIdleState(60) === "locked",
  every: (ms, fn) => {
    const timer = setInterval(fn, ms);
    timer.unref();
    return () => clearInterval(timer);
  },
});

const events = new EventStream({
  subscribe: (instanceId, lastSeq, onEvent, onClose) =>
    withDaemon((s) => s.events.subscribeEvents(instanceId, lastSeq, onEvent, onClose)),
  deliver: (ev) => broadcastToTrustedWindows("wovra:v2:event", ev),
  after: (ms, fn) => {
    const timer = setTimeout(fn, ms);
    timer.unref();
    return () => clearTimeout(timer);
  },
});

/** Breaks the event connection as a network fault would (E2E only). */
export function dropEventConnection(): void {
  session?.events.close();
}

/** Pauses automatic reconnection/spawning of `wovrad` during an in-app update install. */
export function setDaemonReconnectPaused(paused: boolean): void {
  reconnectPaused = paused;
  if (!paused) lastFailure = null;
}

export function isDaemonReconnectPaused(): boolean {
  return reconnectPaused;
}

function openSession(): Promise<DaemonSession> {
  if (reconnectPaused) {
    return Promise.reject(
      new LocalIpcError("ERR_IPC_CLOSED", "daemon reconnection paused for update installation")
    );
  }
  if (session) return Promise.resolve(session);
  if (opening) return opening;
  if (lastFailure && Date.now() - lastFailure.at < RETRY_COOLDOWN_MS) {
    return Promise.reject(lastFailure.err);
  }
  const cfg = resolveConfig();
  // Record fresh-vs-existing install marker BEFORE wovrad launches and seeds `proj-default`.
  sessionInstallKind = resolveOnboardingInstallKind(cfg);
  // Only our own default folder is created; a mistyped explicit one must fail loudly.
  if (!process.env.WOVRA_WORKSPACE_DIR) {
    fs.mkdirSync(cfg.workspaceDir, { recursive: true, mode: 0o700 });
  }
  opening = connectOrLaunchDaemon(cfg)
    .then(
      (s) => {
        if (reconnectPaused) {
          s.close();
          throw new LocalIpcError(
            "ERR_IPC_CLOSED",
            "daemon reconnection paused for update installation"
          );
        }
        session = s;
        lastFailure = null;
        // wovrad starts from "nobody is here", for every connection anew.
        s.m1.onReconnected = () => {
          if (session === s) presence.connected();
        };
        presence.connected();
        events.start();
        return s;
      },
      (err: unknown) => {
        lastFailure = { at: Date.now(), err };
        throw err;
      }
    )
    .finally(() => {
      opening = null;
    });
  return opening;
}

/** Runs one call against the verified daemon, relaunching it if it is no longer there. */
export async function withDaemon<T>(fn: (s: DaemonSession) => Promise<T>): Promise<T> {
  const s = await openSession();
  try {
    return await fn(s);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    // The request never reached a verified connection. Re-open on the next call.
    if ((code === "ECONNREFUSED" || code === "ENOENT" || err instanceof DaemonInstanceChangedError) && session === s) {
      session = null;
      presence.disconnected();
      s.close();
    }
    throw err;
  }
}

/** Drops the sockets. wovrad itself keeps running. */
export function disconnect(): void {
  events.stop();
  presence.disconnected();
  session?.close();
  session = null;
  sessionInstallKind = null;
}

/** Returns the persisted install classification for the active daemon config. */
export function getSessionInstallKind(): OnboardingInstallKind {
  if (sessionInstallKind) return sessionInstallKind;
  const cfg = resolveConfig();
  sessionInstallKind = resolveOnboardingInstallKind(cfg);
  return sessionInstallKind;
}

/**
 * Reports whether the active daemon session belongs to a `wovrad` spawned by THIS Electron
 * process (comparing both live `pid` and startup `daemon_instance_id`). External or reused
 * daemons return `false` so update preflight never pauses them permanently.
 */
export function isCurrentDaemonOwnedByUs(preflight: {
  daemon_pid: number;
  daemon_instance_id: string;
}): boolean {
  const current = session;
  if (!current) return false;
  const pid = current.launchedPid();
  if (pid === null || pid !== preflight.daemon_pid) return false;
  const inst = current.launchedInstanceId();
  if (inst !== null && inst !== preflight.daemon_instance_id) return false;
  return true;
}

/**
 * Gracefully stops a `wovrad` spawned by this app via cross-platform IPC `daemon.shutdown`
 * (verifying `daemon_instance_id` and `pid`) and awaits real child process exit confirmation.
 * Never kills an externally managed or reused daemon, and never reports success unless exit is confirmed.
 */
export async function shutdownLaunchedDaemonViaIpc(
  daemonInstanceId: string,
  daemonPid: number,
  forceWithActiveTasks: boolean,
  timeoutMs = 5_000
): Promise<{
  stopped: boolean;
  pid: number | null;
  wasLaunchedByUs: boolean;
  error?: string;
}> {
  const current = session;
  const pid = current?.launchedPid() ?? null;
  const inst = current?.launchedInstanceId() ?? null;
  const owned =
    current !== null &&
    pid !== null &&
    pid === daemonPid &&
    (inst === null || inst === daemonInstanceId);
  if (!owned) {
    disconnect();
    return { stopped: false, pid: null, wasLaunchedByUs: false };
  }
  try {
    const res = contract.daemonShutdown(
      await current.m1.m1Call("daemon.shutdown", {
        daemon_instance_id: daemonInstanceId,
        force_with_active_tasks: forceWithActiveTasks,
      })
    );
    if (!res.ok || !res.shutting_down) {
      return {
        stopped: false,
        pid,
        wasLaunchedByUs: true,
        error: "ERR_DAEMON_SHUTDOWN_REFUSED: wovrad refused graceful shutdown",
      };
    }
  } catch (err) {
    return {
      stopped: false,
      pid,
      wasLaunchedByUs: true,
      error: String((err as Error)?.message ?? err),
    };
  }
  disconnect();
  const exited = await current.waitForLaunchedExit(timeoutMs);
  if (!exited) {
    return {
      stopped: false,
      pid,
      wasLaunchedByUs: true,
      error: `ERR_DAEMON_SHUTDOWN_TIMEOUT: wovrad (PID ${pid}) did not exit within ${timeoutMs} ms`,
    };
  }
  return { stopped: true, pid, wasLaunchedByUs: true };
}
