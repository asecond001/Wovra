import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  applyParsedRemoteOffer,
  canManageLocalHomeControls,
  classifyDeviceRevocationBadge,
  deriveAccountScopeKey,
  derivePairingRouteKey,
  deriveSidebarHomePill,
  describeOnboardingError,
  formatRevocationBreakdown,
  formatSecurityCode,
  isPairingPayloadUsable,
  mergeOnboardingProbesOnly,
  parsePairingOfferPayload,
  pickInitialHomeMode,
  planLocalHomeSave,
  shouldAutoShowLanding,
} from "../src/renderer/onboardingState";
import {
  OAuthAuthorizeStore,
  resolveOnboardingInstallKind,
  validateOAuthAuthorizeUrl,
} from "../src/main/oauthAuthorize";
import * as validate from "../src/main/validate";
import type {
  V2DeviceDirectoryEntry,
  V2HomePairingPayload,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2OnboardingStatus,
  V2Project,
  V2Session,
} from "../src/shared/types";

function mockOnboarding(overrides: Partial<V2OnboardingStatus> = {}): V2OnboardingStatus {
  return {
    completed: false,
    current_step: 1,
    auth_mode: "uninitialized",
    mode: null,
    account: null,
    account_service: { configured: false, service: null, methods: [] },
    session_cleanup_pending: false,
    sign_in: null,
    home_mode: null,
    home_activation: { state: "unset" },
    home_modes: [],
    device: {
      device_id: "desk-1",
      display_name: "Test Mac",
      platform: "macos",
      role: "embedded_home",
    },
    ...overrides,
  };
}

function mockHomeStatus(overrides: Partial<V2HomeStatus> = {}): V2HomeStatus {
  return {
    connection_state: "relay_unconfigured",
    error: null,
    home_mode: "local_embedded_home",
    home_activation: { state: "active" },
    daemon_role_mode: "embedded-home",
    lan_access: false,
    autostart: false,
    home: { running: false, lan_ready: false, pending_pairings: [] },
    relay: null,
    remote: null,
    cloud: {
      configured: false,
      operator: null,
      endpoint: null,
      decides_about_tasks: "cloud_operator",
      operator_can_read_content: true,
      operator_holds_device_keys: false,
    },
    ...overrides,
  };
}

const SEED_PROJECT: V2Project = {
  project_id: "proj-default",
  name: "workspace",
  repo_path: "/tmp/workspace",
  default_branch: "main",
  sensitivity: "standard",
  policy_version: 1,
  subscription_mode: "smooth_attended",
  default_harness: "antigravity",
  default_model: null,
  default_effort: null,
  archived: false,
  created_at_ms: 1,
  updated_at_ms: 1,
};

const SEED_SESSION: V2Session = {
  session_id: "main",
  project_id: "proj-default",
  title: "主对话",
  worktree_path: "/tmp/workspace",
  branch_name: "main",
  active_harness: "antigravity",
  active_model: null,
  active_effort: null,
  runtime_version: 1,
  status: "idle",
  archived: false,
  created_at_ms: 1,
  updated_at_ms: 1,
  last_turn_at_ms: null,
};

test("P1 #1: resolveOnboardingInstallKind & shouldAutoShowLanding handle fresh HOME (with proj-default), restart, and upgrade", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wovra-install-kind-"));
  try {
    // 1. Brand-new empty HOME (no dbPath yet) -> persisted as "fresh"
    const freshDb = path.join(tmp, "fresh", "m1.sqlite");
    const freshState = path.join(tmp, "fresh", "state");
    assert.equal(resolveOnboardingInstallKind({ dbPath: freshDb, stateDir: freshState }), "fresh");
    // Simulate wovrad creating dbPath and seeding proj-default right after
    fs.mkdirSync(path.dirname(freshDb), { recursive: true });
    fs.writeFileSync(freshDb, "sqlite-stub");
    // Restart still reads persisted "fresh"
    assert.equal(resolveOnboardingInstallKind({ dbPath: freshDb, stateDir: freshState }), "fresh");

    // Even with seeded proj-default + empty main session, fresh install auto-opens Landing!
    assert.equal(
      shouldAutoShowLanding({
        onboarding: mockOnboarding({ completed: false }),
        projects: [SEED_PROJECT],
        sessions: [SEED_SESSION],
        overview: null,
        pairedRemote: false,
        installKind: "fresh",
      }),
      true
    );
    // Restart before completing still opens Landing
    assert.equal(
      shouldAutoShowLanding({
        onboarding: mockOnboarding({ completed: false, current_step: 2, auth_mode: "offline_local" }),
        projects: [SEED_PROJECT],
        sessions: [SEED_SESSION],
        overview: null,
        pairedRemote: false,
        installKind: "fresh",
      }),
      true
    );
    // Restart after completing goes straight to Workbench
    assert.equal(
      shouldAutoShowLanding({
        onboarding: mockOnboarding({ completed: true }),
        projects: [SEED_PROJECT],
        sessions: [SEED_SESSION],
        overview: null,
        pairedRemote: false,
        installKind: "fresh",
      }),
      false
    );

    // 2. Pre-Phase-4 existing user (dbPath ALREADY existed before onboarding-ui.json) -> "migrated_existing"
    const upgradeDb = path.join(tmp, "upgrade", "m1.sqlite");
    const upgradeState = path.join(tmp, "upgrade", "state");
    fs.mkdirSync(path.dirname(upgradeDb), { recursive: true });
    fs.writeFileSync(upgradeDb, "existing-user-db");
    assert.equal(
      resolveOnboardingInstallKind({ dbPath: upgradeDb, stateDir: upgradeState }),
      "migrated_existing"
    );
    assert.equal(
      shouldAutoShowLanding({
        onboarding: mockOnboarding({ completed: false }),
        projects: [SEED_PROJECT],
        sessions: [SEED_SESSION],
        overview: null,
        pairedRemote: false,
        installKind: "migrated_existing",
      }),
      false
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("P1 #2: OAuth authorize URL validator & per-window one-time store enforce strict origin, path, userinfo, IPv6 loopback, and replay protection", () => {
  // Valid HTTPS matching origin + /v1/auth/authorize
  assert.equal(
    validateOAuthAuthorizeUrl({
      rawUrl: "https://accounts.example.com/v1/auth/authorize?provider=github&state=abc",
      expectedServiceUrl: "https://accounts.example.com",
      allowInsecureLoopback: false,
    }),
    "https://accounts.example.com/v1/auth/authorize?provider=github&state=abc"
  );

  // Valid IPv6 loopback [::1] when allowInsecureLoopback=true
  assert.equal(
    validateOAuthAuthorizeUrl({
      rawUrl: "http://[::1]:8787/v1/auth/authorize?provider=github&state=abc",
      expectedServiceUrl: "http://[::1]:8787",
      allowInsecureLoopback: true,
    }),
    "http://[::1]:8787/v1/auth/authorize?provider=github&state=abc"
  );

  // Rejects arbitrary HTTPS origin mismatch
  assert.throws(
    () =>
      validateOAuthAuthorizeUrl({
        rawUrl: "https://evil.example.com/v1/auth/authorize?state=abc",
        expectedServiceUrl: "https://accounts.example.com",
        allowInsecureLoopback: false,
      }),
    /ERR_AUTH_URL_INVALID/
  );

  // Rejects embedded userinfo
  assert.throws(
    () =>
      validateOAuthAuthorizeUrl({
        rawUrl: "https://user:pass@accounts.example.com/v1/auth/authorize?state=abc",
        expectedServiceUrl: "https://accounts.example.com",
        allowInsecureLoopback: false,
      }),
    /userinfo/i
  );

  // Rejects http://localhost when allowInsecureLoopback is false!
  assert.throws(
    () =>
      validateOAuthAuthorizeUrl({
        rawUrl: "http://localhost:8787/v1/auth/authorize?state=abc",
        expectedServiceUrl: "http://localhost:8787",
        allowInsecureLoopback: false,
      }),
    /loopback/i
  );

  // Rejects wrong path on same origin
  assert.throws(
    () =>
      validateOAuthAuthorizeUrl({
        rawUrl: "https://accounts.example.com/phishing",
        expectedServiceUrl: "https://accounts.example.com",
        allowInsecureLoopback: false,
      }),
    /v1\/auth\/authorize/
  );

  // Per-window one-time store: binds senderId + attemptId + expiry + single-use + invalidation
  const store = new OAuthAuthorizeStore();
  store.record(10, {
    attemptId: "signin-aaa",
    authorizeUrl: "https://accounts.example.com/v1/auth/authorize?state=1",
    expiresAtMs: 50_000,
  });
  // Wrong window rejected
  assert.throws(() => store.consume(11, "signin-aaa", 10_000), /ERR_AUTH_ATTEMPT_INVALID/);
  // Wrong attemptId rejected
  assert.throws(() => store.consume(10, "signin-bbb", 10_000), /ERR_AUTH_ATTEMPT_INVALID/);
  // Valid first open succeeds
  assert.equal(
    store.consume(10, "signin-aaa", 10_000),
    "https://accounts.example.com/v1/auth/authorize?state=1"
  );
  // Replay on second open rejected (one-time consumption)
  assert.throws(() => store.consume(10, "signin-aaa", 10_001), /ERR_AUTH_ATTEMPT_INVALID/);

  // Expired attempt rejected
  store.record(10, {
    attemptId: "signin-exp",
    authorizeUrl: "https://accounts.example.com/v1/auth/authorize?state=2",
    expiresAtMs: 50_000,
  });
  assert.throws(() => store.consume(10, "signin-exp", 50_000), /ERR_AUTH_ATTEMPT_EXPIRED/);

  // InvalidateAll (on skip_local / reset / re-start) clears active attempt
  store.record(10, {
    attemptId: "signin-ccc",
    authorizeUrl: "https://accounts.example.com/v1/auth/authorize?state=3",
    expiresAtMs: 90_000,
  });
  store.invalidateAll();
  assert.throws(() => store.consume(10, "signin-ccc", 10_000), /ERR_AUTH_ATTEMPT_INVALID/);
});

test("P1 #3: planLocalHomeSave prevents reviving old/disabled relays and configures before set_home_mode", () => {
  const withDisabledRelay = mockHomeStatus({
    home_mode: null,
    relay: {
      url: "wss://old-relay.example.com",
      enabled: false,
      own_ca: false,
      allow_insecure_loopback: false,
      home_route_id: null,
      link: null,
      can_read_content: false,
    },
  });

  // 1. Unchanged intent with an already disabled relay MUST NOT silently re-enable it!
  const unchangedPlan = planLocalHomeSave({
    currentHomeStatus: withDisabledRelay,
    lanAccess: false,
    relayIntent: "unchanged",
    relayUrl: "wss://old-relay.example.com",
    relayCaPem: "",
    relayLoopback: false,
    relayAutostart: true,
  });
  assert.equal(unchangedPlan.relayInput, null);

  // 2. Removing an existing enabled relay configures { relay_url: null } BEFORE set_home_mode (0 dials to old relay!)
  const withEnabledRelay = mockHomeStatus({
    home_mode: null,
    autostart: true,
    relay: {
      url: "wss://old-relay.example.com",
      enabled: true,
      own_ca: false,
      allow_insecure_loopback: false,
      home_route_id: "route-1",
      link: null,
      can_read_content: false,
    },
  });
  const removePlan = planLocalHomeSave({
    currentHomeStatus: withEnabledRelay,
    lanAccess: true,
    relayIntent: "remove",
    relayUrl: "",
    relayCaPem: "",
    relayLoopback: false,
    relayAutostart: true,
  });
  assert.equal(removePlan.configureBeforeSetMode, true);
  assert.deepEqual(removePlan.relayInput, { relay_url: null });
  assert.equal(removePlan.rollbackRelayInput?.relay_url, "wss://old-relay.example.com");

  // 3. Disabling an existing enabled relay sends { enabled: false, start_home: false } BEFORE set_home_mode
  const disablePlan = planLocalHomeSave({
    currentHomeStatus: withEnabledRelay,
    lanAccess: false,
    relayIntent: "disable",
    relayUrl: "wss://old-relay.example.com",
    relayCaPem: "",
    relayLoopback: false,
    relayAutostart: true,
  });
  assert.equal(disablePlan.configureBeforeSetMode, true);
  assert.deepEqual(disablePlan.relayInput, { enabled: false, start_home: false });
});

test("P1 #4: parsePairingOfferPayload & applyParsedRemoteOffer match real QrPayloadV2/PairingOffer wire format with full replacement and CA preservation", () => {
  const fpA = "a".repeat(64);
  const fpB = "b".repeat(64);
  const now = 1_700_000_000_000;

  assert.equal(formatSecurityCode(fpA), "AAAA-AAAA-AAAA-AAAA-AAAA");

  // Real PairingOffer v1 with real QrPayloadV2 (`endpoints.sync_addr`, `endpoints.pairing_addr`, `endpoints.relay`)
  const offerA = JSON.stringify({
    v: 1,
    kind: "wovra.pairing_offer",
    account_id: "acc-1",
    home: {
      device_id: "home-alpha",
      display_name: "Alpha Studio",
      platform: "macos",
      role: "embedded_home",
      lan_addrs: ["192.168.1.10:7001"],
    },
    qr: {
      v: 2,
      workspace_id: "ws-1",
      endpoints: {
        pairing_addr: "192.168.1.10:7000",
        sync_addr: "192.168.1.10:7001",
        relay: { relay_url: "wss://relay-a.example.com", home_route_id: "r-a" },
      },
      home_cert_fp: fpA,
      invite_token: "inv-a",
      expires_at_ms: now + 60_000,
      pairing_route_ticket: "ticket-a",
    },
  });
  const parsedA = parsePairingOfferPayload(offerA, now);
  assert.equal(parsedA.ok, true);
  if (parsedA.ok) {
    assert.equal(parsedA.data.target.device_id, "home-alpha");
    assert.equal(parsedA.data.target.lan_addr, "192.168.1.10:7001");
    assert.equal(parsedA.data.target.relay_url, "wss://relay-a.example.com");
    assert.equal(parsedA.data.requiresDeviceId, false);
  }

  // Real bare QrPayloadV2 (no `home`, LAN-only, real `endpoints.sync_addr`)
  const bareQrB = JSON.stringify({
    v: 2,
    workspace_id: "ws-2",
    endpoints: {
      pairing_addr: "10.0.0.8:7000",
      sync_addr: "10.0.0.8:7001",
    },
    home_cert_fp: fpB,
    invite_token: "inv-b",
    expires_at_ms: now + 60_000,
    pairing_route_ticket: null,
  });
  const parsedB = parsePairingOfferPayload(bareQrB, now);
  assert.equal(parsedB.ok, true);
  if (parsedB.ok) {
    assert.equal(parsedB.data.isBareQr, true);
    assert.equal(parsedB.data.requiresDeviceId, true);
    assert.equal(parsedB.data.target.device_id, "");
    assert.equal(parsedB.data.target.lan_addr, "10.0.0.8:7001");
    assert.equal(parsedB.data.target.relay_url, "");

    // Pasting B after saved A MUST NOT inherit A's device_id, relay_url, loopback, or CA!
    const replacedB = applyParsedRemoteOffer(parsedB.data, {
      device_id: "home-alpha",
      display_name: "Alpha Studio",
      home_cert_fp: fpA,
      lan_addr: "192.168.1.10:7001",
      relay_url: "wss://relay-a.example.com",
      allow_insecure_loopback: true,
      relay_ca_pem: "-----BEGIN CERTIFICATE-----\nSAVED\n-----END CERTIFICATE-----",
    });
    assert.equal(replacedB.deviceId, "");
    assert.equal(replacedB.relayUrl, "");
    assert.equal(replacedB.allowInsecureLoopback, false);
    assert.equal(replacedB.relayCaPem, "");
  }

  // Same target (same home_cert_fp + same relay_url) PRESERVES saved CA & loopback!
  if (parsedA.ok) {
    const preservedA = applyParsedRemoteOffer(parsedA.data, {
      device_id: "home-alpha",
      home_cert_fp: fpA,
      lan_addr: "192.168.1.10:7001",
      relay_url: "wss://relay-a.example.com",
      allow_insecure_loopback: true,
      relay_ca_pem: "-----BEGIN CERTIFICATE-----\nSAVED\n-----END CERTIFICATE-----",
    });
    assert.equal(preservedA.allowInsecureLoopback, true);
    assert.equal(
      preservedA.relayCaPem,
      "-----BEGIN CERTIFICATE-----\nSAVED\n-----END CERTIFICATE-----"
    );
  }

  // Expired bare QR is rejected!
  const expiredQr = JSON.stringify({
    v: 2,
    workspace_id: "ws-2",
    endpoints: { pairing_addr: "10.0.0.8:7000", sync_addr: "10.0.0.8:7001" },
    home_cert_fp: fpB,
    invite_token: "inv-exp",
    expires_at_ms: now - 1,
    pairing_route_ticket: null,
  });
  const expiredRes = parsePairingOfferPayload(expiredQr, now);
  assert.equal(expiredRes.ok, false);
  if (!expiredRes.ok) assert.match(expiredRes.error, /过期/);

  // Conflated pairing_route_ticket === invite_token is rejected!
  const conflatedQr = JSON.stringify({
    v: 2,
    workspace_id: "ws-2",
    endpoints: {
      pairing_addr: "10.0.0.8:7000",
      sync_addr: "10.0.0.8:7001",
      relay: { relay_url: "wss://relay.example.com", home_route_id: "r1" },
    },
    home_cert_fp: fpB,
    invite_token: "same-token",
    expires_at_ms: now + 60_000,
    pairing_route_ticket: "same-token",
  });
  assert.equal(parsePairingOfferPayload(conflatedQr, now).ok, false);
});

test("P1 #5 & P1 #6: probe-only merge preserves newer auth/home state; account scope & revocation badges separate Home vs account directory", () => {
  const current = mockOnboarding({
    completed: true,
    auth_mode: "signed_in",
    home_mode: "local_embedded_home",
    account: {
      account_id: "acc-new",
      email: "new@example.com",
      display_name: "New",
      service: { kind: "http", url: "https://acc.example.com" },
      signed_in_at_ms: 2000,
      session: "active",
    },
  });
  const staleProbed = mockOnboarding({
    completed: false,
    auth_mode: "uninitialized",
    home_mode: null,
    account: null,
    providers: [
      {
        provider: "claude",
        display_name: "Claude Code",
        installed: true,
        authenticated: true,
      },
    ],
    import_sources: { count: 5, sources: [] },
  });
  const merged = mergeOnboardingProbesOnly(current, staleProbed);
  assert.equal(merged.completed, true);
  assert.equal(merged.auth_mode, "signed_in");
  assert.equal(merged.account?.account_id, "acc-new");
  assert.equal(merged.providers?.length, 1);
  assert.equal(merged.import_sources?.count, 5);

  // Account scope key changes when login changes
  assert.notEqual(deriveAccountScopeKey(current), deriveAccountScopeKey(staleProbed));

  // Pure account-directory revoked device MUST NOT be marked Home-revoked!
  const dev: V2DeviceDirectoryEntry = {
    device_id: "phone-1",
    display_name: "iPhone",
    platform: "ios",
    role: "ios_companion",
    online: false,
    revoked: true,
  };
  assert.equal(classifyDeviceRevocationBadge(dev, ["account"], null), "account_only_revoked");
  assert.equal(classifyDeviceRevocationBadge(dev, ["home", "account"], null), "home_revoked");
});

test("P2 #9, #10, #11: payload expiry/route invalidation, paired-remote mode gating, and honest sidebar pill states", () => {
  const payload: V2HomePairingPayload = {
    payload: "{}",
    qr_payload: "{}",
    invite_id: "inv-1",
    expires_at_ms: 100_000,
    home_cert_fp: "a".repeat(64),
    security_code: "AAAA-AAAA-AAAA-AAAA-AAAA",
    reach: { lan: true, relay: false, loopback_only: false },
    relay_error: null,
    approve_with: "m2.pairing.approve",
  };
  const routeA = derivePairingRouteKey(mockHomeStatus({ lan_access: false }));
  const routeB = derivePairingRouteKey(mockHomeStatus({ lan_access: true }));
  assert.equal(isPairingPayloadUsable(payload, routeA, routeA, 50_000).usable, true);
  assert.equal(isPairingPayloadUsable(payload, routeA, routeA, 100_000).reason, "expired");
  assert.equal(isPairingPayloadUsable(payload, routeA, routeB, 50_000).reason, "route_changed");

  // P2 #10: paired-remote after reset MUST pick available remote_self_hosted_home, not unavailable local!
  const pairedChoices = [
    { home_mode: "local_embedded_home" as const, recommended: true, available: false },
    { home_mode: "remote_self_hosted_home" as const, recommended: false, available: true },
    { home_mode: "cloud_managed_home" as const, recommended: false, available: false },
  ];
  assert.equal(pickInitialHomeMode(mockOnboarding({ home_mode: null }), pairedChoices), "remote_self_hosted_home");
  assert.equal(
    canManageLocalHomeControls(mockHomeStatus({ daemon_role_mode: "paired-remote" })),
    false
  );
  assert.equal(
    canManageLocalHomeControls(
      mockHomeStatus({ daemon_role_mode: "embedded-home", home_mode: "remote_self_hosted_home" })
    ),
    false
  );

  // P2 #11: null/error homeStatus MUST NOT fall back to green "online"!
  const errPill = deriveSidebarHomePill({
    homeStatus: null,
    homeStatusError: "ERR_IPC_CLOSED",
    onboarding: null,
    fleet: null,
    ping: null,
    connected: true,
    connectionError: null,
  });
  assert.equal(errPill.tone, "warn");
  assert.match(errPill.label, /失败/);

  const loadingPill = deriveSidebarHomePill({
    homeStatus: null,
    homeStatusError: null,
    onboarding: null,
    fleet: null,
    ping: null,
    connected: true,
    connectionError: null,
  });
  assert.equal(loadingPill.tone, "idle");

  // LAN-only remote disconnect MUST NOT say "未配置中继"
  const lanOnlyRemoteErr = deriveSidebarHomePill({
    homeStatus: mockHomeStatus({
      home_mode: "remote_self_hosted_home",
      connection_state: "relay_unconfigured",
      error: "ERR_REMOTE_HOME_NOT_CONNECTED",
      remote: {
        target: {
          device_id: "home-lan",
          home_cert_fp: "c".repeat(64),
          lan_addr: "192.168.1.20:7001",
          relay_url: null,
        },
        routes: { lan: "192.168.1.20:7001", relay: null },
        security_code: "CCCC-CCCC-CCCC-CCCC-CCCC",
        link: { state: "error", route: null, error: "ERR_REMOTE_HOME_NOT_CONNECTED" },
      },
    }),
    onboarding: mockOnboarding({ completed: true }),
    fleet: null,
    ping: null,
    connected: true,
    connectionError: null,
  });
  assert.equal(lanOnlyRemoteErr.tone, "danger");
  assert.match(lanOnlyRemoteErr.label, /局域网断线/);

  // 3-party revocation breakdown sanity
  const partial: V2HomeRevokeDeviceResult = {
    device_id: "dev-phone-1",
    revoked: false,
    complete: false,
    pending: ["home", "relay"],
    home: "pending",
    relay: "pending",
    account: "revoked",
    home_revoked: false,
    account_revoked: true,
    relay_route_revoked: false,
    relay_error: "ERR_RELAY_UNKNOWN",
    relays: [{ relay_url: null }],
  };
  const b1 = formatRevocationBreakdown(partial);
  assert.equal(b1.confirmedRevoked, false);
  assert.equal(b1.unknownRelayCount, 1);
  assert.match(describeOnboardingError("ERR_ACTIVE_TASKS_RUNNING"), /运行中的任务/);
});

test("validate.ts preserves trailing spaces in POSIX project/worktree paths (Phase 3 P2 #2) and enforces Phase 4 bounds", () => {
  const added = validate.v2AddProject({ repo_path: "/tmp/my repo " });
  assert.equal(added.repo_path, "/tmp/my repo ");

  const updated = validate.v2UpdateSession({
    session_id: "sess-1",
    worktree_path: "/tmp/wt dir ",
  });
  assert.equal(updated.worktree_path, "/tmp/wt dir ");

  assert.throws(() => validate.v2AddProject({ repo_path: "   " }));
  assert.throws(() => validate.v2UpdateSession({ session_id: "sess-1", worktree_path: "   " }));

  // Pairing payload ttl_secs enforces wovra-net 10..=120 range
  assert.deepEqual(validate.v2HomePairingPayloadArgs({ ttl_secs: 120, start_home: true }), {
    ttl_secs: 120,
    start_home: true,
  });
  assert.throws(() => validate.v2HomePairingPayloadArgs({ ttl_secs: 180 }));
  assert.throws(() => validate.v2HomePairingPayloadArgs({ ttl_secs: 5 }));

  // Authorize opener ONLY accepts strict attemptId (not arbitrary URLs!)
  assert.equal(validate.v2AuthorizeAttemptId("signin-abcdef12"), "signin-abcdef12");
  assert.throws(() => validate.v2AuthorizeAttemptId("https://evil.example.com/phish"));
});
