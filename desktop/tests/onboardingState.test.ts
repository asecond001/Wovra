import assert from "node:assert/strict";
import { test } from "node:test";
import {
  v2AddProject,
  v2AuthorizeUrl,
  v2HomeConfigureRelay,
  v2HomeDevicesArgs,
  v2HomePairingPayloadArgs,
  v2OnboardingSetHomeMode,
  v2OnboardingSignInComplete,
  v2OnboardingSignInStart,
  v2UpdateSession,
} from "../src/main/validate";
import {
  deriveSidebarHomePill,
  describeOnboardingError,
  formatRevocationBreakdown,
  formatSecurityCode,
  parsePairingOfferPayload,
  shouldAutoShowLanding,
} from "../src/renderer/onboardingState";
import type {
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2OnboardingStatus,
  V2Project,
} from "../src/shared/types";

const baseOnboarding = (overrides: Partial<V2OnboardingStatus> = {}): V2OnboardingStatus => ({
  completed: false,
  current_step: 1,
  auth_mode: "uninitialized",
  mode: null,
  account: null,
  account_service: { configured: false, service: null, methods: [] },
  session_cleanup_pending: false,
  sign_in: null,
  home_mode: null,
  home_activation: { state: "not_chosen" },
  home_modes: [],
  device: {
    device_id: "desk-1234",
    display_name: "Test Mac",
    platform: "macos",
    role: "embedded_home",
  },
  ...overrides,
});

const baseHomeStatus = (overrides: Partial<V2HomeStatus> = {}): V2HomeStatus => ({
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
});

test("shouldAutoShowLanding only triggers on fresh install with zero projects and non-paired-remote", () => {
  const proj = { project_id: "p1", name: "Demo", repo_path: "/tmp/demo" } as V2Project;
  assert.equal(shouldAutoShowLanding(baseOnboarding({ completed: false }), [], false), true);
  assert.equal(shouldAutoShowLanding(baseOnboarding({ completed: true }), [], false), false);
  assert.equal(shouldAutoShowLanding(baseOnboarding({ completed: false }), [proj], false), false);
  assert.equal(shouldAutoShowLanding(baseOnboarding({ completed: false }), [], true), false);
  assert.equal(shouldAutoShowLanding(null, [], false), false);
});

test("deriveSidebarHomePill maps relay/LAN/offline/remote/revoked states accurately", () => {
  const relayOk = deriveSidebarHomePill({
    homeStatus: baseHomeStatus({
      connection_state: "relay_connected",
      relay: {
        url: "wss://relay.example",
        enabled: true,
        own_ca: false,
        allow_insecure_loopback: false,
        home_route_id: "r1",
        link: { state: "connected" },
        can_read_content: false,
      },
    }),
    onboarding: baseOnboarding({ auth_mode: "signed_in" }),
    fleet: null,
    ping: null,
    connected: true,
    connectionError: null,
  });
  assert.equal(relayOk.tone, "ok");
  assert.equal(relayOk.label, "本机 Home · 盲中继已连");

  const offline = deriveSidebarHomePill({
    homeStatus: baseHomeStatus({ connection_state: "relay_unconfigured" }),
    onboarding: baseOnboarding({ auth_mode: "offline_local" }),
    fleet: null,
    ping: null,
    connected: true,
    connectionError: null,
  });
  assert.equal(offline.tone, "ok");
  assert.equal(offline.label, "仅本地离线");

  const remoteRevoked = deriveSidebarHomePill({
    homeStatus: baseHomeStatus({
      home_mode: "remote_self_hosted_home",
      home_activation: { state: "revoked" },
      connection_state: "relay_error",
    }),
    onboarding: baseOnboarding(),
    fleet: null,
    ping: null,
    connected: true,
    connectionError: null,
  });
  assert.equal(remoteRevoked.tone, "danger");
  assert.match(remoteRevoked.label, /已吊销/);
});

test("parsePairingOfferPayload decodes PairingOffer JSON and formats exact 20-hex security_code", () => {
  const fp = "ab".repeat(32);
  assert.equal(formatSecurityCode(fp), "ABAB-ABAB-ABAB-ABAB-ABAB");

  const offerJson = JSON.stringify({
    v: 2,
    kind: "wovra.pairing_offer",
    account_id: "acct-1",
    home: {
      device_id: "home-mac-1",
      display_name: "Studio Mac",
      lan_addrs: ["192.168.1.20:7001"],
    },
    qr: {
      home_cert_fp: fp.toUpperCase(),
      invite_id: "inv-99",
      endpoints: {
        lan_sync_addr: "192.168.1.20:7001",
        relay: { relay_url: "wss://relay.example.com" },
      },
    },
  });
  const parsed = parsePairingOfferPayload(offerJson);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.data.target.device_id, "home-mac-1");
    assert.equal(parsed.data.target.display_name, "Studio Mac");
    assert.equal(parsed.data.target.lan_addr, "192.168.1.20:7001");
    assert.equal(parsed.data.target.relay_url, "wss://relay.example.com");
    assert.equal(parsed.data.target.home_cert_fp, fp);
    assert.equal(parsed.data.securityCode, "ABAB-ABAB-ABAB-ABAB-ABAB");
  }

  assert.equal(parsePairingOfferPayload("not-json").ok, false);
  assert.equal(parsePairingOfferPayload(JSON.stringify({ home_cert_fp: "short" })).ok, false);
});

test("formatRevocationBreakdown only marks confirmedRevoked when Home confirms and surfaces unknown relays", () => {
  const partial: V2HomeRevokeDeviceResult = {
    device_id: "ios-1",
    revoked: true,
    complete: false,
    pending: ["relay", "account"],
    home: "revoked",
    relay: "pending",
    account: "pending",
    home_revoked: true,
    account_revoked: false,
    relay_route_revoked: false,
    relay_error: "ERR_RELAY_UNKNOWN",
    account_error: "ERR_ACCOUNT_CHANGED",
    relays: [{ relay_url: null, confirmed_generation: null }],
  };
  const b1 = formatRevocationBreakdown(partial);
  assert.equal(b1.confirmedRevoked, true);
  assert.equal(b1.complete, false);
  assert.equal(b1.unknownRelayCount, 1);
  assert.match(b1.rows[1].statusText, /未知地址旧中继/);

  const notYet: V2HomeRevokeDeviceResult = {
    device_id: "ios-2",
    revoked: false,
    complete: false,
    pending: ["home"],
    home: "pending",
    relay: "not_used",
    account: "revoked",
    home_revoked: false,
    account_revoked: true,
    relay_route_revoked: null,
    home_error: "ERR_ACTIVE_TASKS_RUNNING",
  };
  const b2 = formatRevocationBreakdown(notYet);
  assert.equal(b2.confirmedRevoked, false);
  assert.match(b2.summaryText, /revoked = false/);
  assert.match(describeOnboardingError("ERR_ACTIVE_TASKS_RUNNING: busy"), /运行中的任务/);
  assert.match(describeOnboardingError("ERR_RELAY_UNKNOWN"), /未知|未记录/);
});

test("validate.ts preserves trailing spaces in repo_path/worktree_path (Phase 3 P2 #2) and validates Phase 4 args", () => {
  // Phase 3 P2 #2: preserve legitimate POSIX trailing spaces while rejecting whitespace-only
  const proj = v2AddProject({ repo_path: "/Users/dev/project with trailing space " });
  assert.equal(proj.repo_path, "/Users/dev/project with trailing space ");
  assert.throws(() => v2AddProject({ repo_path: "   " }));

  const sess = v2UpdateSession({
    session_id: "sess-1",
    worktree_path: "/Users/dev/wt-space ",
  });
  assert.equal(sess.worktree_path, "/Users/dev/wt-space ");
  assert.throws(() => v2UpdateSession({ session_id: "sess-1", worktree_path: " \t " }));

  // Phase 4 validators
  assert.deepEqual(v2HomeDevicesArgs({ offset: 20 }), { offset: 20 });
  assert.throws(() => v2HomeDevicesArgs({ offset: -1 }));
  assert.deepEqual(v2HomePairingPayloadArgs({ ttl_secs: 120, start_home: true }), {
    ttl_secs: 120,
    start_home: true,
  });
  assert.throws(() => v2HomePairingPayloadArgs({ ttl_secs: 180 }));
  assert.throws(() => v2HomePairingPayloadArgs({ ttl_secs: 5 }));
  assert.deepEqual(v2HomeConfigureRelay({ relay_url: null }), { relay_url: null });
  assert.equal(
    v2OnboardingSetHomeMode({ home_mode: "local_embedded_home", lan_access: true }).home_mode,
    "local_embedded_home"
  );
  assert.throws(() => v2OnboardingSetHomeMode({ home_mode: "bogus" }));
  assert.equal(
    v2OnboardingSignInStart({ method: "email", email: "user@example.com" }).method,
    "email"
  );
  assert.throws(() => v2OnboardingSignInComplete({}));
  assert.equal(v2AuthorizeUrl("https://auth.example.com/authorize?x=1"), "https://auth.example.com/authorize?x=1");
  assert.throws(() => v2AuthorizeUrl("javascript:alert(1)"));
  assert.throws(() => v2AuthorizeUrl("http://evil.example.com/login"));
});
