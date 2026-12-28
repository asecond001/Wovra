# M7 dual-shell qualification

[ADR-002 D4 and M7](adr-002-unified-core-acp-relay.md#4-d4双壳对称实机重评门禁闭合-p1-6--p1-g--三轮-p1-5) freeze the selection rule. Evaluate Electron and Tauri 2 independently on physical macOS and Windows machines. Each candidate must pass every G1–G5 gate on both operating systems. Select the sole qualifying candidate if only one passes. If neither qualifies, block release. Compare G6 only when both qualify. Dates do not waive security or recovery gates. The [macOS](m4a-contracts-and-probes.md#95-双壳-g5) and [Windows](m4a-contracts-and-probes.md#10-windows-pccolumbula实机探针样本) M4a results are feasibility probes.

## Physical evaluation protocol

Use the same physical host, OS build, architecture, power setting, input devices, display refresh rate, IME, release settings, `wovrad` and adapter versions, workspace data, and workload for both shells on each OS. Reset the test state between candidates and alternate the run order. Capture shell and dependency versions, build hashes, raw samples, and a pass or fail decision for each gate for each shell and OS. For sampled timings and memory, record p50 and p95 using nearest rank and keep the sample counts and measurement window with the traces.

| Gate | Required evidence on both operating systems |
| --- | --- |
| G1 · Chinese IME | With the physical OS IME, exercise composition, candidate selection, Esc, Enter, and Backspace in both the Composer and CodeMirror 6. Confirm candidates display correctly, committed text is preserved, and editing or confirming candidates never accidentally submits work. |
| G2 · Large Diff | Load the same 10 MiB, 100,000-line unified diff with highlighting in CodeMirror 6. Capture open-to-render time, frame timings under an identical scroll sweep, and literal search latency from input through visible results. Record raw samples and p50/p95. Target scroll throughput is at least 55 fps and search p95 is at most 100 ms. Use the same search queries and order in both shells, including repeated matches and no-match queries. |
| G3 · Local interactive PTY | Exercise high throughput, control sequences, resize propagation (`SIGWINCH` on macOS and the ConPTY resize path on Windows), paste safety, and exit and process cleanup. Prove the local authorization boundary and verify that remote ingress rejects implicit shell creation. |
| G4 · Window authorization and recovery | Verify per-window, origin, and workspace authorization, strict CSP, denied arbitrary navigation and new windows, native IPC peer identity, isolation of untrusted previews, subscription recovery with backpressure, and draft CAS conflicts. Close windows and crash/reopen the shell with pending drafts and live sessions. Verify recovery and continued operation of an externally managed Home. |
| G5 · Shell and update security | In release builds, exercise Electron Fuses, renderer sandbox and context isolation, and `utilityProcess`/`MessagePortMain` isolation. For Tauri 2, verify window Capabilities and WebView2 Evergreen installation, offline installation and security patching. For each shell, verify macOS OS signing and notarization, Windows installer signing, cryptographic update-package signatures, metadata integrity, the minimum accepted version, `wovrad`/adapter compatibility, orderly update drain, and interrupted-update rollback. |

An interactive PTY is available only to the trusted local desktop user, under that user's OS permissions and through a trusted local workbench window. A workspace-bound `cwd` selects the starting directory. It provides no filesystem isolation. Hard-ban remote interfaces from starting an implicit shell, including through a fallback or while the remote Home is offline. Test the remote denial separately from successful explicit local PTY launch. Exercise paste and output with inert fixtures and verify that closing the PTY stops the expected process tree.

For G5, try a valid signed update and verify refusal for an unsigned, wrong-signer or altered package, invalid metadata and a version below the supported floor. Exercise `daemon.update.preflight` with active and idle workloads, flush drafts, drain and shut down the owned daemon through `daemon.shutdown`, confirm process exit, and verify external Home survives. Interrupt the update and verify rollback, reconnect and state recovery. Keep packaged evidence for each step. Use the same supported Electron major across the two Electron hosts and resolve the Electron upgrade item from M4a before measuring.

### G6 · Per-OS resource comparison

For each candidate on each OS, record installer bytes, cold and warm startup to an interactive workbench, and memory samples at idle and under the same medium workload. Measure the **full process tree** at every sample, including all attributable WebView2 and Chromium renderer, GPU and utility processes. Use the same OS-specific memory metric and collection method for the two shells on that OS. Fix the sampling cadence and windows before running either candidate. Record WebView runtime prerequisites and additional download, install and disk costs, including the offline path. Report raw startup and memory samples and their p50/p95 separately by OS, shell and workload.

Select Tauri 2 only if all three comparisons hold **separately on macOS and Windows**.

- Tauri 2 installer bytes ≤ 50% of Electron installer bytes.
- Tauri 2 full-process-tree idle p95 memory ≤ 65% of Electron idle p95 memory.
- Tauri 2 full-process-tree medium-load p95 memory ≤ 65% of Electron medium-load p95 memory.

Use the corresponding release installers and match each memory comparison to its own OS and workload. If any comparison fails, select Electron, provided both shells qualified under G1–G5.

## Automated baselines

From the repository root, with `desktop` dependencies installed, run the following commands.

```sh
node desktop/scripts/bench-g2-diff.mjs
node desktop/scripts/verify-g5-shell.mjs
```

The desktop typecheck and build passed. Run `WOVRA_DESKTOP_E2E_ROLES_ONLY=1 desktop/scripts/verify-desktop.sh` against the current `wovrad` build to verify role enforcement separately from the full workbench suite. The role check exercises reuse of a real embedded Home and starts a fresh paired replica with a valid test identity while its Home is offline. The full workbench baseline stopped later at the worker task for a missing combo test and timed out waiting for verification. The pre-change desktop reproduced that failure with the same daemon and replica fixture.

### G2 Node benchmark

Sampled on 2026-12-29 using Node v22.24.0 on an arm64 Apple M5 Pro running macOS 27.3. The fixture contains 10,485,760 bytes, 100,000 lines and 100 files. Its SHA-256 is `55cfb9b17e3e1030edd2ab440d5f4b4d56292b58d77edd3e0d8ac949605510a7`. Add `--write-fixture PATH` to save the exact fixture for the shell runs. The benchmark measures line splitting and file-anchor indexing, a case-sensitive literal scan of all lines, and an 80-line array slice. After five warmups it keeps 20 samples for each operation. Search cycles through the repeated, late, absent and early queries in that order, with expected match counts of 100, 1, 0 and 1. The benchmark reports a failure exit code if its search p95 exceeds 100 ms.

| Operation | p50 (ms) | p95 (ms) |
| --- | ---: | ---: |
| Parse | 3.343209 | 3.525916 |
| Search | 1.854000 | 2.619750 |
| Slice | 0.000791 | 0.001375 |

Raw samples in milliseconds, in collection order and rounded to six decimal places.

```text
parse   3.500250 3.259875 3.370709 3.306417 3.307166 3.288125 3.354875 3.323458 3.249875 3.343209
        3.500833 3.395792 3.272166 3.363500 3.306209 3.283333 3.353709 3.782291 3.525916 3.356583
search  1.468292 1.915250 2.579625 1.820417 1.444084 1.883291 2.580500 1.840625 1.454125 1.841084
        2.593375 1.871625 1.377000 1.877084 2.619750 1.854000 1.417125 1.840125 2.665333 1.913833
slice   0.001333 0.000750 0.000666 0.000958 0.000667 0.001125 0.000500 0.000542 0.000792 0.000708
        0.000875 0.000791 0.000458 0.000958 0.000583 0.000708 0.000833 0.001542 0.001375 0.001375
```

This result establishes a CPU baseline for the fixture. G2 qualification also requires CodeMirror 6 rendering, highlighting, scroll FPS and end-to-end search evidence on both shells and both operating systems.

### G5 Electron audit

The same Mac, with Electron 35.7.5 in the lockfile, reported **8 PASS, 1 WARN, 5 BLOCKED**. The script exits zero when the audit completes. Read `status` and the individual `checks` in the JSON for the result. A local certificate probe measures signing prerequisites only. A packaged test must verify each release signature and the update path.

| Check ID | Status | Observed evidence |
| --- | --- | --- |
| `electron-manifest` | PASS | Electron and updater dependencies, ASAR, hardened runtime, DMG/ZIP and NSIS targets present. |
| `renderer-isolation` | PASS | Sandbox, context isolation, disabled Node integration and web security settings present. |
| `renderer-csp` | PASS | Strict renderer entry policy found. |
| `navigation-refusal` | PASS | Navigation, redirects, webviews and new-window denial installed before entry load. |
| `updater-owned-daemon-drain` | PASS | Preflight, draft flush, owned-daemon drain and confirmed exit, reconnect pause and rollback hooks found in source. |
| `updater-feed-and-digest` | PASS | HTTPS guard and development fixture SHA-512 comparison against feed metadata found. |
| `updater-macos-signature-source` | PASS | Developer ID signature metadata check and production download delegation found. |
| `mac-entitlements-manifest` | PASS | Main and inherited plist match the audited path. Debugger, DYLD and executable-page exceptions were disabled or absent. |
| `mac-entitlement-exceptions` | WARN | `allow-unsigned-executable-memory` and `disable-library-validation` enabled. `allow-jit`, `network.client` and `network.server` were also enabled. |
| `electron-fuse-config` | BLOCKED | No explicit settings for RunAsNode, Node options, Node inspect, embedded ASAR integrity, ASAR-only loading or extra file-protocol privileges. |
| `updater-windows-publisher-config` | BLOCKED | No explicit Windows publisher. Inspect certificate-derived publisher metadata and verify rejection of a mismatched publisher in the signed installer flow. |
| `mac-developer-id` | BLOCKED | Zero valid Developer ID Application identities found in the local keychain. |
| `mac-gatekeeper` | BLOCKED | `spctl --status` reported `assessments disabled`. |
| `windows-signing-certificate` | BLOCKED | Windows signing identity unverified from this Mac. |

## Hardware, credential and time gates

- [ ] Run G1 Chinese IME, G2 CodeMirror 6 Diff rendering and scrolling, G3 local PTY, and G4 authorization and recovery for both shells on a physical Mac and Windows PC. Archive each shell/OS result.
- [ ] Supply a Developer ID Application signing identity and notarization credentials. Enable Gatekeeper on the test Mac and verify both shells' release artifacts. Recheck the two hardened-runtime exceptions on a signed Electron build.
- [ ] Supply a Windows signing certificate with a private key or an approved Windows signing service. Verify the signed installers and update publisher on a physical Windows PC.
- [ ] Complete G5 on both shells and both hosts using signed packages, including the invalid update cases, metadata/version checks, daemon/adapter compatibility, drain and interrupted-update rollback. Test Tauri's WebView2 Evergreen and offline paths.
- [ ] Collect G6 package sizes, runtime costs, cold/warm launch samples and full-process-tree idle/medium-load memory on both machines. Apply the per-OS rule after both candidates qualify.
- [ ] Run a continuous one-week daily-driver soak on the selected desktop shell and iOS with zero P0 interruptions. Archive M7's 100,000-block cold-start, paging and memory samples against the ADR-001 §7.1 budgets.
