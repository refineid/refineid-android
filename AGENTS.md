# refineid-android

Android app and RAPP reader for national electronic identity cards.

## Hard stops (zero exceptions)

- **Worktrees only:** never edit the main checkout or put worktrees
  under `/tmp`; use `../wt/refineid-android-<topic>` ([agent-worktrees.md](doc/process/agent-worktrees.md)).
- **No credential transport:** PIN1, PIN2, PUK, and CAN never travel over
  any network (including RAPP; hosts use protected authentication path).
  Personal card CAN lives only in the Android Keystore-backed
  `PrimedCanStore` ([credential-custody.md](https://github.com/refineid/refineid-core/blob/main/doc/security/credential-custody.md)).
- **Zero credential logging:** never log or format PIN1, PIN2, PUK, CAN,
  candidate lengths, non-digit bytes, or offsets anywhere. Debug error
  sink reports type/case names only (failed RAPP sessions may name the
  paired device label and transport; USB readers by VID/PID only;
  `verifyDebugTraceParameters` enforces signatures). Release builds emit
  no logs, no telemetry, and restrict `INTERNET` to RAPP, in-app browser
  auth, TSA, OCSP/CRL, and EU/Finnish trusted lists.
- **Public repo:** never put credentials, personal data, card/device
  serials, network addresses, APDU dumps, private paths, or private repo
  names in commits, PRs, issues, logs, screenshots, or fixtures. Generate
  test keys/certs ephemerally (`TestCertificates`); never commit static
  CA/key bytes.
- **No gate bypass:** enable hooks once (`Scripts/install-hooks.sh` /
  `Scripts/bootstrap-macos.sh`); never `--no-verify` or weaken checks.

## Product and engineering

- **Product:** in-app browser auth on stock Android + RAPP reader. Terse
  UI, no confirmation dialogs, no recovery buttons, red/orange for errors
  only (`refineid-apple` is the UX reference). Keep Android framework
  types out of protocol logic; disable backup and screen capture on
  sensitive screens.
- **Types, STPA & no backwards compat:** follow `refineid-core`
  [refinement-types.md](https://github.com/refineid/refineid-core/blob/main/doc/architecture/refinement-types.md)
  (no magic numbers), size STPA to the change, and delete replaced
  code/APIs in the same change.
- **Build & toolchain:** run Gradle via `Scripts/gradle.sh` (never bare
  `./gradlew`; see [build-environment.md](doc/process/build-environment.md)).
  Warnings are errors (`./gradlew check`). Rust stays on `stable`;
  `refineid-core` git deps track `main`. ASCII-only in source/fixtures.
  Run `Scripts/audit-dependencies.sh` when changing Gradle/Cargo deps or
  preparing a release.
- **Specs & comments:** verify against primary specs (cite sources);
  hardware claims require real-device observation. Source comments
  describe present behavior only.

## Workflow, review, and install

- **Roles, issues & review:** follow [working-method.md](doc/process/working-method.md)
  (keep byte-identical across the 5 active repos). Only the front agent
  writes to the issue tracker (judgment call, not a reflex; search open
  issues first; discuss ambiguous findings with the owner or file clear
  out-of-scope defects directly). Independent review uses a distinct
  training organization via [.agents/skills/deep-code-review/SKILL.md](.agents/skills/deep-code-review/SKILL.md).
- **Commits & integration:** imperative commits, no attribution trailers,
  `Copyright YEAR Petri Koistinen` on new files (Apache-2.0). Front agent
  runs `Scripts/agent-housekeeping.sh --clean` before/after write tasks,
  opens PRs, and squash-merges once hooks, required review, and any
  hardware acceptance pass.
- **Device install:** after app/UI changes, install the debug build over
  Wi-Fi with `Scripts/install-device.sh` ([test-devices.md](doc/process/test-devices.md)).
