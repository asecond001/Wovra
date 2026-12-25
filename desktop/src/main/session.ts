import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  connectOrLaunchDaemon,
  type DaemonLaunchOptions,
  type DaemonSession,
} from "./localIpc";

const REPO_ROOT = path.resolve(__dirname, "../../../..");
const RETRY_COOLDOWN_MS = 3_000;

/**
 * Replica of one account's workspace, at the path `wovrad` itself uses by default. The name is
 * a digest: IDs are free text and may differ only in case, which macOS file names ignore.
 */
function replicaPath(base: string, account: string, workspace: string): string {
  const key = createHash("sha256").update(JSON.stringify([account, workspace])).digest("hex");
  return path.join(base, "replicas", key.slice(0, 32), "replica.db");
}

export function resolveConfig(): DaemonLaunchOptions {
  const base = path.join(os.homedir(), ".wovra");
  const account = process.env.WOVRA_ACCOUNT || "local";
  const workspace = process.env.WOVRA_WORKSPACE || "w1";
  return {
    socketPath: process.env.WOVRA_SOCKET || path.join(base, "wovrad.sock"),
    dbPath: process.env.WOVRA_DB || replicaPath(base, account, workspace),
    // The device identity is shared by all accounts of this installation.
    stateDir: process.env.WOVRA_DB ? null : path.join(base, "wovra-state"),
    account,
    workspace,
    // Never derived from the launch directory: that would make the same app verify
    // against a different folder depending on where it was started from.
    workspaceDir: process.env.WOVRA_WORKSPACE_DIR || path.join(base, "workspaces", workspace),
    daemonBinary: process.env.WOVRA_DAEMON_BIN || path.join(REPO_ROOT, "target/release/wovrad"),
    protoPath: path.join(REPO_ROOT, "crates/wovrad/proto/wovra/local/v1/local.proto"),
  };
}

let session: DaemonSession | null = null;
let opening: Promise<DaemonSession> | null = null;
let lastFailure: { at: number; err: unknown } | null = null;

function openSession(): Promise<DaemonSession> {
  if (session) return Promise.resolve(session);
  if (opening) return opening;
  if (lastFailure && Date.now() - lastFailure.at < RETRY_COOLDOWN_MS) {
    return Promise.reject(lastFailure.err);
  }
  const cfg = resolveConfig();
  // Only our own default folder is created; a mistyped explicit one must fail loudly.
  if (!process.env.WOVRA_WORKSPACE_DIR) {
    fs.mkdirSync(cfg.workspaceDir, { recursive: true, mode: 0o700 });
  }
  opening = connectOrLaunchDaemon(cfg)
    .then(
      (s) => {
        session = s;
        lastFailure = null;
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
    // Refused before anything was sent, so nothing ran; the next call starts afresh.
    if ((code === "ECONNREFUSED" || code === "ENOENT") && session === s) {
      s.close();
      session = null;
    }
    throw err;
  }
}

/** Drops the sockets. wovrad itself keeps running. */
export function disconnect(): void {
  session?.close();
  session = null;
}
