import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  applyParsedRemoteOffer,
  buildDirectoryRows,
  canManageLocalHomeControls,
  checkDevicesPageEpoch,
  classifyDeviceRevocationBadge,
  deriveAccountScopeKey,
  deriveDeviceTargetSource,
  deriveSidebarHomePill,
  describeLegacyPendingItem,
  describeOnboardingError,
  deviceRowKey,
  doesRevocationReportMatchDevice,
  extractPageRowSources,
  formatRevocationBreakdown,
  formatSecurityCode,
  isPairingPayloadUsable,
  mergeLegacyPendingRows,
  mergeOnboardingProbesOnly,
  parsePairingOfferPayload,
  pickInitialHomeMode,
  planLocalHomeSave,
  sha256HexBytes,
  shouldAutoShowLanding,
  shouldUpdateRevocationReport,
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

  // P2 #5: monotonic start/invalidation token prevents a late sign_in_start record from resurrecting an old grant or wiping a newer one
  const tOld = store.beginStart();
  const tNew = store.beginStart();
  assert.equal(
    store.record(
      10,
      {
        attemptId: "signin-new",
        authorizeUrl: "https://accounts.example.com/v1/auth/authorize?state=new",
        expiresAtMs: 90_000,
      },
      tNew
    ),
    true
  );
  assert.equal(
    store.record(
      10,
      {
        attemptId: "signin-old",
        authorizeUrl: "https://accounts.example.com/v1/auth/authorize?state=old",
        expiresAtMs: 90_000,
      },
      tOld
    ),
    false
  );
  // Newer grant remained intact!
  assert.equal(
    store.consume(10, "signin-new", 10_000),
    "https://accounts.example.com/v1/auth/authorize?state=new"
  );
  // Late record after reset (`invalidateAll`) is also rejected!
  const tBeforeReset = store.beginStart();
  store.invalidateAll();
  assert.equal(
    store.record(
      10,
      {
        attemptId: "signin-stale-reset",
        authorizeUrl: "https://accounts.example.com/v1/auth/authorize?state=stale",
        expiresAtMs: 90_000,
      },
      tBeforeReset
    ),
    false
  );
});

test("P1 #3: planLocalHomeSave embeds atomic relay patch in set_home_mode even when switching back from remote_self_hosted_home", () => {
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
  assert.equal(unchangedPlan.setModeInput.relay, undefined);

  // 2. Switching back from remote_self_hosted_home while removing old enabled relay embeds relay:{relay_url:null} atomically!
  const fromRemoteWithEnabledRelay = mockHomeStatus({
    home_mode: "remote_self_hosted_home",
    autostart: true,
    relay: {
      url: "wss://old-relay.example.com",
      enabled: true,
      own_ca: true,
      allow_insecure_loopback: false,
      home_route_id: "route-1",
      link: null,
      can_read_content: false,
    },
  });
  const removePlan = planLocalHomeSave({
    currentHomeStatus: fromRemoteWithEnabledRelay,
    lanAccess: true,
    relayIntent: "remove",
    relayUrl: "",
    relayCaPem: "",
    relayLoopback: false,
    relayAutostart: true,
  });
  assert.deepEqual(removePlan.setModeInput, {
    home_mode: "local_embedded_home",
    lan_access: true,
    relay: { relay_url: null },
  });

  // 3. Disabling an existing enabled relay embeds { enabled: false, start_home: false } atomically
  const disablePlan = planLocalHomeSave({
    currentHomeStatus: fromRemoteWithEnabledRelay,
    lanAccess: false,
    relayIntent: "disable",
    relayUrl: "wss://old-relay.example.com",
    relayCaPem: "",
    relayLoopback: false,
    relayAutostart: true,
  });
  assert.deepEqual(disablePlan.setModeInput, {
    home_mode: "local_embedded_home",
    lan_access: false,
    relay: { enabled: false, start_home: false },
  });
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
    assert.equal(parsedB.data.securityCode, "BBBB-BBBB-BBBB-BBBB-BBBB");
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
    assert.equal(replacedB.displayName, "");
    assert.equal(replacedB.relayUrl, "");
    assert.equal(replacedB.allowInsecureLoopback, false);
    assert.equal(replacedB.relayCaPem, "");
  }

  // PairingOffer v1 missing `home` or `home.device_id` is rejected cleanly.
  assert.equal(
    parsePairingOfferPayload(
      JSON.stringify({ v: 1, kind: "wovra.pairing_offer", qr: JSON.parse(bareQrB) }),
      now
    ).ok,
    false
  );
  assert.equal(
    parsePairingOfferPayload(
      JSON.stringify({
        v: 1,
        kind: "wovra.pairing_offer",
        home: { display_name: "No ID", role: "embedded_home" },
        qr: JSON.parse(bareQrB),
      }),
      now
    ).ok,
    false
  );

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

  // P2 #6: invalid ed25519_pubkey and mismatched home_route_id are rejected; matching sha256(pubkey) is accepted!
  const validKeyBytes = new Uint8Array(32).fill(7);
  const validKeyB64Url = Buffer.from(validKeyBytes).toString("base64url");
  const validRouteId = sha256HexBytes(validKeyBytes);
  const mkKeyedOffer = (pubkey: string, routeId: string) =>
    JSON.stringify({
      v: 1,
      kind: "wovra.pairing_offer",
      home: {
        device_id: "home-keyed",
        display_name: "Keyed Home",
        platform: "macos",
        role: "embedded_home",
        ed25519_pubkey: pubkey,
      },
      qr: {
        v: 2,
        workspace_id: "ws-k",
        endpoints: {
          pairing_addr: "192.168.1.5:7000",
          sync_addr: "192.168.1.5:7001",
          relay: { relay_url: "wss://relay.example.com", home_route_id: routeId },
        },
        home_cert_fp: fpA,
        invite_token: "inv-k",
        expires_at_ms: now + 60_000,
        pairing_route_ticket: "ticket-k",
      },
    });
  assert.equal(parsePairingOfferPayload(mkKeyedOffer("not-a-valid-key", validRouteId), now).ok, false);
  assert.equal(parsePairingOfferPayload(mkKeyedOffer(validKeyB64Url, "0".repeat(64)), now).ok, false);
  assert.equal(parsePairingOfferPayload(mkKeyedOffer(validKeyB64Url, validRouteId), now).ok, true);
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

test("P1 #1 (Round 3) & P2 #9, #10, #11: first-page/refresh login_epoch strict check, LAN-only fallback invite preservation, paired-remote gating, and honest sidebar pill", () => {
  // P1 #1 (Round 3): UI displaying Account A MUST reject Page 0 / refresh returning Account B or re-login epoch!
  const onboardingA = mockOnboarding({
    auth_mode: "signed_in",
    login_epoch: "aaaaaaaaaaaaaaaaaaaaaaaa",
    account: {
      account_id: "acc-a",
      email: "a@example.com",
      display_name: "A",
      service: { kind: "http", url: "https://acc.example.com" },
      signed_in_at_ms: 1000,
      session: "active",
      login_epoch: "aaaaaaaaaaaaaaaaaaaaaaaa",
    },
  });
  // Unloaded onboarding (null) is distinguished from explicit signed-out (login_epoch: null)!
  assert.equal(
    checkDevicesPageEpoch({
      onboarding: null,
      pageLoginEpoch: null,
      previousDirectoryEpoch: undefined,
      append: false,
    }).reason,
    "onboarding_unloaded"
  );
  // Signed-out onboarding (login_epoch: null) matches page login_epoch: null
  assert.equal(
    checkDevicesPageEpoch({
      onboarding: mockOnboarding({ auth_mode: "offline_local", login_epoch: null }),
      pageLoginEpoch: null,
      previousDirectoryEpoch: undefined,
      append: false,
    }).ok,
    true
  );
  // UI at Account A + Page 0 returns Account B -> REJECTED!
  assert.equal(
    checkDevicesPageEpoch({
      onboarding: onboardingA,
      pageLoginEpoch: "bbbbbbbbbbbbbbbbbbbbbbbb",
      previousDirectoryEpoch: undefined,
      append: false,
    }).reason,
    "epoch_mismatch"
  );
  // UI at Account A + Page 0 returns signed-out null -> REJECTED!
  assert.equal(
    checkDevicesPageEpoch({
      onboarding: onboardingA,
      pageLoginEpoch: null,
      previousDirectoryEpoch: undefined,
      append: false,
    }).reason,
    "epoch_mismatch"
  );
  // UI at Account A + Page 0 returns matching Account A epoch -> ACCEPTED!
  assert.equal(
    checkDevicesPageEpoch({
      onboarding: onboardingA,
      pageLoginEpoch: "aaaaaaaaaaaaaaaaaaaaaaaa",
      previousDirectoryEpoch: undefined,
      append: false,
    }).ok,
    true
  );

  // P2 #4 (Round 3): LAN-only fallback pairing invite when relay is enabled-but-down MUST stay usable!
  const fpA = "a".repeat(64);
  const liveStatusWithRelayDown = mockHomeStatus({
    connection_state: "lan_ready",
    error: "ERR_RELAY_UNAVAILABLE",
    home: { running: true, lan_ready: true, home_cert_fp: fpA, sync_addr: "192.168.1.2:7001", pending_pairings: [] },
    relay: {
      url: "wss://relay-a.example.com",
      enabled: true,
      own_ca: false,
      allow_insecure_loopback: false,
      home_route_id: "route-a",
      link: { state: "error", last_error: "ERR_RELAY_UNAVAILABLE" },
      can_read_content: false,
    },
  });
  const lanFallbackPayload: V2HomePairingPayload = {
    payload: "{}",
    qr_payload: JSON.stringify({
      v: 2,
      endpoints: {
        pairing_addr: "192.168.1.2:7000",
        sync_addr: "192.168.1.2:7001",
      },
    }),
    invite_id: "inv-lan-fallback",
    expires_at_ms: 170_000,
    home_cert_fp: fpA,
    security_code: "AAAA-AAAA-AAAA-AAAA-AAAA",
    reach: { lan: true, relay: false, loopback_only: false },
    relay_error: "ERR_RELAY_UNAVAILABLE",
    approve_with: "m2.pairing.approve",
  };
  const fallbackCheck = isPairingPayloadUsable(lanFallbackPayload, liveStatusWithRelayDown, 50_000);
  assert.equal(fallbackCheck.usable, true);
  assert.equal(fallbackCheck.remainingSecs, 120);
  // Changing sync_addr or cert fp invalidates the LAN fallback invite
  assert.equal(
    isPairingPayloadUsable(
      lanFallbackPayload,
      mockHomeStatus({
        ...liveStatusWithRelayDown,
        home: { ...liveStatusWithRelayDown.home, sync_addr: "192.168.1.99:7001" },
      }),
      50_000
    ).reason,
    "route_changed"
  );

  // Relay-included payload still strictly checks relay URL, enabled, and home_route_id!
  const relayPayload: V2HomePairingPayload = {
    payload: "{}",
    qr_payload: JSON.stringify({
      v: 2,
      endpoints: {
        pairing_addr: "192.168.1.2:7000",
        sync_addr: "192.168.1.2:7001",
        relay: { relay_url: "wss://relay-a.example.com", home_route_id: "route-a" },
      },
    }),
    invite_id: "inv-1",
    expires_at_ms: 100_000,
    home_cert_fp: fpA,
    security_code: "AAAA-AAAA-AAAA-AAAA-AAAA",
    reach: { lan: true, relay: true, loopback_only: false },
    relay_error: null,
    approve_with: "m2.pairing.approve",
  };
  const liveRouteA = mockHomeStatus({
    home: { running: true, lan_ready: true, home_cert_fp: fpA, sync_addr: "192.168.1.2:7001", pending_pairings: [] },
    relay: {
      url: "wss://relay-a.example.com",
      enabled: true,
      own_ca: false,
      allow_insecure_loopback: false,
      home_route_id: "route-a",
      link: null,
      can_read_content: false,
    },
  });
  const liveRouteB = mockHomeStatus({
    home: { running: true, lan_ready: true, home_cert_fp: fpA, sync_addr: "192.168.1.2:7001", pending_pairings: [] },
    relay: {
      url: "wss://relay-b.example.com",
      enabled: true,
      own_ca: false,
      allow_insecure_loopback: false,
      home_route_id: "route-b",
      link: null,
      can_read_content: false,
    },
  });
  assert.equal(isPairingPayloadUsable(relayPayload, liveRouteA, 50_000).usable, true);
  assert.equal(isPairingPayloadUsable(relayPayload, liveRouteA, 100_000).reason, "expired");
  assert.equal(isPairingPayloadUsable(relayPayload, liveRouteB, 50_000).reason, "route_changed");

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

  // Atomic set_home_mode accepts optional relay patch and revoke_device accepts expected_login_epoch
  assert.deepEqual(
    validate.v2OnboardingSetHomeMode({
      home_mode: "local_embedded_home",
      lan_access: false,
      relay: { relay_url: null },
    }),
    { home_mode: "local_embedded_home", lan_access: false, relay: { relay_url: null } }
  );
  assert.deepEqual(
    validate.v2HomeRevokeDeviceOptions({
      expected_login_epoch: "abcdef0123456789abcdef01",
      expected_device_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }),
    {
      expected_login_epoch: "abcdef0123456789abcdef01",
      expected_device_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }
  );
  assert.deepEqual(
    validate.v2HomeRevokeDeviceOptions({
      expected_login_epoch: null,
      expected_device_key: null,
      target_source: "home",
    }),
    { expected_login_epoch: null, expected_device_key: null, target_source: "home" }
  );
  assert.throws(() => validate.v2HomeRevokeDeviceOptions({ expected_device_key: "" }));
  assert.throws(() => validate.v2HomeRevokeDeviceOptions({ expected_device_key: "   " }));
  assert.throws(() => validate.v2HomeRevokeDeviceOptions({ target_source: "other" }));
  assert.throws(() =>
    validate.v2HomeRevokeDeviceOptions({ expected_device_key: null, target_source: "both" })
  );
});

test("Round 4 P1 #3: per-row device_sources, keyed receipts & badges isolate conflicting keys across same-page, cross-page & refresh", () => {
  const epochA = "aaaaaaaaaaaaaaaaaaaaaaaa";
  const epochB = "bbbbbbbbbbbbbbbbbbbbbbbb";
  const k1 = "K1_HOME_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  const k2 = "K2_ACCT_KEY_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

  const homePhone: V2DeviceDirectoryEntry = {
    device_id: "phone",
    display_name: "Home Phone K1",
    platform: "ios",
    role: "paired_remote",
    online: true,
    ed25519_pubkey: k1,
    revoked: false,
  };
  const acctPhoneActive: V2DeviceDirectoryEntry = {
    device_id: "phone",
    display_name: "Account Phone K2",
    platform: "ios",
    role: "ios_companion",
    online: true,
    ed25519_pubkey: k2,
    revoked: false,
  };
  const acctPhoneRevoked: V2DeviceDirectoryEntry = {
    ...acctPhoneActive,
    revoked: true,
  };

  // 1. Same-page conflict: `device_sources` keeps Home and Account provenance strictly separated!
  const samePage = extractPageRowSources({
    devices: [homePhone, acctPhoneActive],
    known_from: { phone: ["home", "account", "key_conflict"] },
    device_sources: [
      ["home", "key_conflict"],
      ["account", "key_conflict"],
    ],
  });
  assert.deepEqual(samePage[deviceRowKey(homePhone, ["home", "key_conflict"])], [
    "home",
    "key_conflict",
  ]);
  assert.deepEqual(samePage[deviceRowKey(acctPhoneActive, ["account", "key_conflict"])], [
    "account",
    "key_conflict",
  ]);

  // Home phone/K1 revoked receipt -> ONLY K1 is `home_revoked`, active K2 stays `active`!
  const reportK1: V2HomeRevokeDeviceResult = {
    device_id: "phone",
    ed25519_pubkey: k1,
    target_source: "home",
    login_epoch: epochA,
    revoked: true,
    complete: true,
    pending: [],
    home: "revoked",
    relay: "not_used",
    account: "not_listed",
    home_revoked: true,
    account_revoked: false,
    relay_route_revoked: null,
  };
  assert.equal(
    classifyDeviceRevocationBadge(
      homePhone,
      samePage[deviceRowKey(homePhone, ["home", "key_conflict"])],
      reportK1,
      epochA
    ),
    "home_revoked"
  );
  assert.equal(
    classifyDeviceRevocationBadge(
      acctPhoneActive,
      samePage[deviceRowKey(acctPhoneActive, ["account", "key_conflict"])],
      reportK1,
      epochA
    ),
    "active"
  );
  // Wrong login_epoch receipt does NOT match K1!
  assert.equal(
    classifyDeviceRevocationBadge(
      homePhone,
      samePage[deviceRowKey(homePhone, ["home", "key_conflict"])],
      reportK1,
      epochB
    ),
    "active"
  );

  // 2. Account-only revoked K2 with `["account", "key_conflict"]` -> MUST be `account_only_revoked`, NOT `home_revoked`!
  assert.equal(
    classifyDeviceRevocationBadge(
      acctPhoneRevoked,
      samePage[deviceRowKey(acctPhoneRevoked, ["account", "key_conflict"])],
      null,
      epochA
    ),
    "account_only_revoked"
  );
  assert.equal(
    classifyDeviceRevocationBadge(
      homePhone,
      samePage[deviceRowKey(homePhone, ["home", "key_conflict"])],
      null,
      epochA
    ),
    "active"
  );

  // 3. Keyless receipt (missing `ed25519_pubkey`) MUST NOT match either conflicted row!
  const keylessReport: V2HomeRevokeDeviceResult = {
    device_id: "phone",
    login_epoch: epochA,
    revoked: true,
    complete: true,
    pending: [],
    home: "revoked",
    relay: "not_used",
    account: "revoked",
    home_revoked: true,
    account_revoked: true,
    relay_route_revoked: null,
  };
  assert.equal(
    doesRevocationReportMatchDevice(homePhone, ["home", "key_conflict"], keylessReport, epochA),
    false
  );
  assert.equal(
    doesRevocationReportMatchDevice(
      acctPhoneActive,
      ["account", "key_conflict"],
      keylessReport,
      epochA
    ),
    false
  );

  // 4. Cross-page append & full refresh preserve isolated per-row sources
  const page0Sources = extractPageRowSources({
    devices: [homePhone],
    known_from: { phone: ["home", "key_conflict"] },
    device_sources: [["home", "key_conflict"]],
  });
  const page1Sources = extractPageRowSources({
    devices: [acctPhoneRevoked],
    known_from: { phone: ["account", "key_conflict"] },
    device_sources: [["account", "key_conflict"]],
  });
  const appended = { ...page0Sources, ...page1Sources };
  assert.deepEqual(appended[deviceRowKey(homePhone, ["home", "key_conflict"])], [
    "home",
    "key_conflict",
  ]);
  assert.deepEqual(appended[deviceRowKey(acctPhoneRevoked, ["account", "key_conflict"])], [
    "account",
    "key_conflict",
  ]);
  assert.equal(
    classifyDeviceRevocationBadge(
      acctPhoneRevoked,
      appended[deviceRowKey(acctPhoneRevoked, ["account", "key_conflict"])],
      reportK1,
      epochA
    ),
    "account_only_revoked"
  );

  // Refresh replaces previous page sources cleanly
  const refreshed = extractPageRowSources({
    devices: [acctPhoneActive],
    known_from: { phone: ["account"] },
    device_sources: [["account"]],
  });
  assert.equal(refreshed[deviceRowKey(homePhone, ["home", "key_conflict"])], undefined);
  assert.deepEqual(refreshed[deviceRowKey(acctPhoneActive, ["account"])], ["account"]);

  // 5. Push receipt update guard: K1 push must NOT overwrite displayed K2 receipt or cross epochs!
  const reportK2: V2HomeRevokeDeviceResult = {
    ...reportK1,
    ed25519_pubkey: k2,
    target_source: "account",
    revoked: false,
    home: "not_paired",
    account: "revoked",
    home_revoked: false,
    account_revoked: true,
  };
  assert.equal(shouldUpdateRevocationReport(reportK2, reportK1, epochA), false);
  assert.equal(shouldUpdateRevocationReport(reportK2, { ...reportK2, complete: false }, epochA), true);
  assert.equal(shouldUpdateRevocationReport(null, reportK1, epochB), false);
  assert.equal(shouldUpdateRevocationReport(reportK2, keylessReport, epochA), false);

  // 6. Round 5 & 6 P1 #1/#2: Mixed keyless+keyed AND dual-keyless rows stay separated with distinct
  //    rowKeys, targetSource binding, and receipt isolation!
  const homeKeyless: V2DeviceDirectoryEntry = {
    device_id: "phone",
    display_name: "Home Legacy Keyless",
    platform: "ios",
    role: "paired_remote",
    online: true,
    ed25519_pubkey: null,
    revoked: false,
  };
  const acctKeylessActive: V2DeviceDirectoryEntry = {
    device_id: "phone",
    display_name: "Account Keyless Active",
    platform: "ios",
    role: "ios_companion",
    online: true,
    ed25519_pubkey: null,
    revoked: false,
  };
  const acctKeylessRevoked: V2DeviceDirectoryEntry = {
    device_id: "phone",
    display_name: "Account Keyless",
    platform: "ios",
    role: "ios_companion",
    online: false,
    ed25519_pubkey: null,
    revoked: true,
  };

  // Dual-keyless rows produce distinct rowKeys & targetSources ("home" vs "account")!
  const dualRows = buildDirectoryRows({
    devices: [homeKeyless, acctKeylessActive],
    known_from: { phone: ["home", "account", "key_conflict"] },
    device_sources: [
      ["home", "key_conflict"],
      ["account", "key_conflict"],
    ],
  });
  assert.equal(dualRows.length, 2);
  assert.notEqual(dualRows[0].rowKey, dualRows[1].rowKey);
  assert.equal(dualRows[0].targetSource, "home");
  assert.equal(dualRows[1].targetSource, "account");
  assert.equal(deriveDeviceTargetSource(["home", "account"], homeKeyless), "home");
  assert.equal(deriveDeviceTargetSource(["home", "account"], homePhone), "both");

  const reportKeylessHome: V2HomeRevokeDeviceResult = {
    ...reportK1,
    ed25519_pubkey: null,
    target_source: "home",
    revoked: true,
    home: "revoked",
    account: "not_listed",
  };
  assert.equal(
    classifyDeviceRevocationBadge(homeKeyless, dualRows[0].sources, reportKeylessHome, epochA),
    "home_revoked"
  );
  // Dual-keyless Account row MUST stay `active` when Home keyless row is revoked!
  assert.equal(
    classifyDeviceRevocationBadge(acctKeylessActive, dualRows[1].sources, reportKeylessHome, epochA),
    "active"
  );
  assert.equal(
    classifyDeviceRevocationBadge(
      acctPhoneActive,
      ["account", "key_conflict"],
      reportKeylessHome,
      epochA
    ),
    "active"
  );

  // Direction B: Home phone/K1 + Account phone/null (revoked at account only)
  const mixedBPage0 = extractPageRowSources({
    devices: [homePhone],
    known_from: { phone: ["home", "key_conflict"] },
    device_sources: [["home", "key_conflict"]],
  });
  const mixedBPage1 = extractPageRowSources({
    devices: [acctKeylessRevoked],
    known_from: { phone: ["account", "key_conflict"] },
    device_sources: [["account", "key_conflict"]],
  });
  const mixedB = { ...mixedBPage0, ...mixedBPage1 };
  assert.equal(
    classifyDeviceRevocationBadge(
      homePhone,
      mixedB[deviceRowKey(homePhone, ["home", "key_conflict"])],
      reportK1,
      epochA
    ),
    "home_revoked"
  );
  assert.equal(
    classifyDeviceRevocationBadge(
      acctKeylessRevoked,
      mixedB[deviceRowKey(acctKeylessRevoked, ["account", "key_conflict"])],
      reportK1,
      epochA
    ),
    "account_only_revoked"
  );

  // 7. Round 6 P2 #5: Account-only completed revocation (`home=not_paired, account=revoked, complete=true`)
  //    distinguishes clearly from genuinely pending Home revocation while still keeping `confirmedRevoked=false`!
  const acctOnlyBreakdown = formatRevocationBreakdown(reportK2);
  assert.equal(acctOnlyBreakdown.confirmedRevoked, false);
  assert.equal(acctOnlyBreakdown.complete, true);
  assert.equal(acctOnlyBreakdown.statusKind, "account_only_complete");
  assert.match(acctOnlyBreakdown.badgeText, /仅账号目录已吊销.*未配对/);
  assert.doesNotMatch(acctOnlyBreakdown.badgeText, /未完成吊销|等待 Home/);

  const realPendingBreakdown = formatRevocationBreakdown({
    ...reportK2,
    complete: false,
    pending: ["home"],
    home: "pending",
  });
  assert.equal(realPendingBreakdown.confirmedRevoked, false);
  assert.equal(realPendingBreakdown.statusKind, "pending");
  assert.match(realPendingBreakdown.badgeText, /待 Home 确认吊销/);
  assert.match(realPendingBreakdown.statusBarText, /等待 Home 确认/);

  // Round 7 P2 #4: Account-only pending (`home=not_paired, pending=["account"]`) MUST NOT say "等待 Home"!
  const acctPendingBreakdown = formatRevocationBreakdown({
    ...reportK2,
    complete: false,
    pending: ["account"],
    home: "not_paired",
    account: "pending",
    account_revoked: false,
  });
  assert.equal(acctPendingBreakdown.confirmedRevoked, false);
  assert.equal(acctPendingBreakdown.statusKind, "pending");
  assert.match(acctPendingBreakdown.badgeText, /等待账号目录同步/);
  assert.match(acctPendingBreakdown.statusBarText, /等待账号目录同步/);
  assert.doesNotMatch(acctPendingBreakdown.badgeText, /等待 Home|待 Home/);
  assert.doesNotMatch(acctPendingBreakdown.statusBarText, /等待 Home|待 Home/);

  // Round 7 P2 #5: Consumes `pending_relays` (filtering confirmed items and counting unconfirmed
  // historical unknown-URL items even when current `relays` is empty/confirmed)!
  const historicalRelaysBreakdown = formatRevocationBreakdown({
    ...reportK1,
    complete: false,
    pending: ["relay"],
    relay: "pending",
    relay_route_revoked: false,
    relays: [{ relay_url: "wss://relay.example", confirmed_generation: 7 }],
    policy_generation: 7,
    pending_relays: [
      {
        relay_url: "wss://relay.example",
        ticket_id: "t-new",
        revoked_generation: 7,
        confirmed_generation: 7,
      },
      {
        relay_url: null,
        ticket_id: "t-old",
        revoked_generation: 3,
        confirmed_generation: null,
      },
    ],
  });
  assert.equal(historicalRelaysBreakdown.unconfirmedRelayCount, 1);
  assert.equal(historicalRelaysBreakdown.unknownRelayCount, 1);
  const relayRow = historicalRelaysBreakdown.rows.find((r) => r.key === "relay")!;
  assert.match(relayRow.statusText, /1 条未确认.*1 条未知地址旧中继/);

  // Round 9 P2 #1 & #2: Single-side re-confirmation receipt separates scoped result from remaining
  // historical obligations (`legacy_pending`) and never implies all obligations are finished;
  // legacy pending list surfaces BOTH pre-reconfirmation per-source prompts AND post-reconfirmation
  // pending relay tickets, and paginates via `reconfirmation_offset` cleanly!
  const legacyRelayStillPending = {
    device_id: "legacy-both-phone",
    home: "revoked" as const,
    account: "revoked" as const,
    relay: "pending" as const,
    pending: ["relay" as const],
    target_source: "both" as const,
    reconfirmation_required: false,
    pending_relays: [
      {
        relay_url: "wss://legacy-both.example",
        ticket_id: "t-legacy-both",
        revoked_generation: 2,
        confirmed_generation: null,
      },
    ],
    pending_relays_total: 1,
    pending_relays_truncated: false,
  };
  const postReconfReceipt = formatRevocationBreakdown({
    device_id: "legacy-both-phone",
    ed25519_pubkey: null,
    target_source: "account",
    reconfirmation_required: false,
    legacy_pending: [legacyRelayStillPending],
    login_epoch: epochA,
    revoked: false,
    complete: true,
    pending: [],
    home: "not_paired",
    relay: "not_used",
    account: "revoked",
    home_revoked: false,
    account_revoked: true,
    relay_route_revoked: null,
  });
  assert.equal(postReconfReceipt.hasLegacyPending, true);
  assert.equal(postReconfReceipt.legacyPending.length, 1);
  assert.equal(postReconfReceipt.statusKind, "pending");
  assert.match(postReconfReceipt.badgeText, /仍有历史未结义务/);
  assert.doesNotMatch(postReconfReceipt.summaryText, /全部相关方已同步完成/);
  assert.equal(postReconfReceipt.rows.find((r) => r.key === "home")?.step, "not_paired");
  assert.equal(postReconfReceipt.rows.find((r) => r.key === "account")?.step, "revoked");

  const reconfNeededItem = {
    device_id: "legacy-null-phone",
    home: "revoked" as const,
    account: "pending" as const,
    relay: "not_used" as const,
    pending: ["account" as const],
    target_source: null,
    reconfirmation_required: true,
    pending_relays: [],
  };
  const descNeeds = describeLegacyPendingItem(reconfNeededItem);
  assert.equal(descNeeds.needsHomeConfirm, false);
  assert.equal(descNeeds.needsAccountConfirm, true);
  assert.equal(descNeeds.hasPendingRelay, false);
  assert.match(descNeeds.badgeText, /待按来源显式重确认/);

  const descRelayOnly = describeLegacyPendingItem(legacyRelayStillPending);
  assert.equal(descRelayOnly.needsHomeConfirm, false);
  assert.equal(descRelayOnly.needsAccountConfirm, false);
  assert.equal(descRelayOnly.hasPendingRelay, true);
  assert.equal(descRelayOnly.unconfirmedRelayCount, 1);
  assert.match(descRelayOnly.badgeText, /历史中继待办/);
  assert.ok(descRelayOnly.relayTicketLabels.some((l) => l.includes("t-legacy-both")));

  const mergedLegacy = mergeLegacyPendingRows(
    [reconfNeededItem],
    [reconfNeededItem, legacyRelayStillPending]
  );
  assert.equal(mergedLegacy.length, 2);

  // `v2HomeDevicesArgs` accepts bounded `reconfirmation_offset` and rejects invalid inputs
  assert.deepEqual(validate.v2HomeDevicesArgs({ offset: 0, reconfirmation_offset: 64 }), {
    offset: 0,
    reconfirmation_offset: 64,
  });
  assert.throws(() => validate.v2HomeDevicesArgs({ reconfirmation_offset: -1 }));
});
