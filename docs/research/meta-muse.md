# Meta Muse: what it can leave on a Mac (research, step 1)

Status: **static findings + one observed run before sign-in** (section 3a). The signed-in state is not observed
yet: in the UK, sign-in stops at an age check (ID photos, a credit card, or linking Instagram/Facebook), which a
throwaway test account can't pass without tying it to a real person. Everything below was read from the
public downloads without installing or running them. Paths named here are paths the code *refers to*; whether and
when they're written, and with what permissions, must be confirmed on a throwaway macOS VM (plan at the end). No
asca checks are proposed until then.

Candidate: `research-meta-muse-local-state` (proposed by Bora, 2026-11-27).

## Sources checked (2026-11-27)

| What | Source |
|---|---|
| Product: Muse runs on a hosted "Muse Secure VM"; app on iOS, Android, Mac, web and WhatsApp | https://ai.meta.com/muse/ ; https://about.fb.com/news/2026/09/introducing-muse-personal-ai-agent/ |
| UK launch 24 Nov 2026; ICO and CMA monitoring | https://www.theguardian.com/technology/2026/nov/24/meta-launches-muse-uk-ai-agent-do-christmas-shopping |
| Mac app download | https://ai.meta.com/muse/download/ ("Download for macOS", a direct DMG from Meta's CDN, not the Mac App Store) |
| Chrome extension "Muse from Meta", ~500,000 users | https://chromewebstore.google.com/detail/muse-from-meta/jnakhhjmpmoohbjgfccbccfoifnmbdjd |
| Computer use on Mac ("Muse can now drive any app on your Mac") | https://www.meta.com/blog/meta-connect-2026-everything-we-announced/ |
| How the extension browses (Muse tab group, Esc to take over) | https://www.meta.com/help/superintelligence/2124746764949121/ |

## Artifacts analysed

| Artifact | Version | sha256 |
|---|---|---|
| `Muse-14.1.dmg` (from the download page above) | app 14.1, build 1124369063 | `af5e2bbc7dda9490bb7ddcf5cbedbb5289281fac9b2f8be0fdb428e56ace6985` |
| Chrome extension CRX (Google's update endpoint) | 2.1.12 (manifest v3) | `f4c2525756ec817ea968f526b60de7e9e3eaf9cace0b2921b5bc65e28e54e482` |

Method: the CRX was unpacked and its manifest and JavaScript read as text. The DMG was opened with 7-Zip on Linux;
`Info.plist`, the provisioning profile, the entitlements in the code signature and the printable strings of the
main binary were read. Nothing was executed.

## 1. Mac app (`Muse.app`)

**Identity**
- Bundle ID `com.meta.endo` (internal name "Endo"; "Hatch" is the web/agent client), version 14.1, team
  `V9WTTPBFK9` (Meta Platforms, Inc.), Developer ID distribution. Requires macOS 15 or later.
- Not sandboxed per the entitlements read (no `com.apple.security.app-sandbox`); keychain access group `V9WTTPBFK9.*`.
  To confirm with `codesign` on the VM.
- Updates itself with Sparkle from `https://www.facebook.com/endo/release/appcast.xml?channel=production`
  (EdDSA-signed appcast). Ships `EndoCrashpadHandler` (crash reporter).
- URL schemes: `hatch://`, `endo-window://`.

**Permission prompts it declares** (`Info.plist` usage strings): Apple Events/Automation ("send messages and emails,
manage notes, organize your inbox"), Calendars (full access), Reminders (full access), Contacts (read and update),
Photos ("syncs your photos and videos"), Desktop, Documents and Downloads folders, network and removable volumes,
microphone, camera, speech recognition, location.

**Computer use** (strings in the binary): needs Accessibility and Screen Recording; "Always allow covers computer
control on this Mac, including app launches, clicks, and keystrokes. It has no time limit." There is a setting
**"Allow computer use while this Mac is locked."** Full Disk Access is mentioned as an option for file access.

**Local paths the code names** (to confirm on the VM):

| Path | What the strings suggest |
|---|---|
| `~/Library/Application Support/com.meta.prototypes.endo.tokens` | token storage (there's also a `.migration` variant; strings mention access/refresh tokens and "Migrated the session to a refresh token") |
| `~/Library/Application Support/Hatch/` and `.../Hatch/recipient-send-receipts` | app data |
| `~/Library/Caches/com.meta.endo/DebugLogs/` | debug logs |
| `~/Library/Caches/com.meta.endo/PrivateScreenRecordings` | screen recordings |
| `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` + host `com.meta.muse.endo` | the app registers itself as the Chrome extension's native host (manifest not bundled, so it's written at run time) |
| `FBAnalyticsUnifiedEventStore.sqlite` | analytics event store |
| a **built-in browser** (Chromium; strings for `--user-data-dir=`, "Chromium Safe Storage") | separate from your Chrome |

**Other apps' data it can read** (strings; each behind a connector or permission):
- **WhatsApp desktop**: a "local WhatsApp connector" reads messages from the installed app's `ChatStorage.sqlite`
  (paths under `~/Library/Containers/net.whatsapp.WhatsApp`, `~/Library/Group Containers/group.net.whatsapp.*`);
  "respects WhatsApp's Advanced Chat Privacy setting".
- **Apple Notes**: reads `~/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite` directly.
- Also named: `~/Library/Application Support/AddressBook`, `CallHistoryDB`, Safari `CloudTabs.db`, and the profile
  folders of Chrome, Chrome Beta/Canary/Dev, Brave, Edge, Arc, Chromium and Firefox.
- **Chrome profile import**: copies Chrome **cookies, history and saved passwords** into the built-in browser. macOS
  shows a Keychain prompt to read Chrome's encryption key; passwords go to a "Secure store"; cookies "overwrite the
  built-in browser's cookies and site data".
- It reads the user TCC database path (`~/Library/Application Support/com.apple.TCC/TCC.db`), likely to check its own
  grants.

**Guardrail visible in the strings:** file tools reject "credential files (keychains, `~/.ssh`, `~/.gnupg`, `~/.aws`,
a password store)".

**Persistence:** uses `SMAppService` and links to Login Items settings, so a login item or background item is likely.
No LaunchAgent plist is bundled.

There are also Windows strings ("computer use on this Windows PC", "Run on startup"), so a Windows build seems to
exist or be planned. Not checked.

## 2. Chrome extension "Muse from Meta" 2.1.12

**Permissions**: `debugger`, `tabs`, `tabGroups`, `webNavigation`, `storage`, `alarms`, `declarativeNetRequest`,
`nativeMessaging`, `sidePanel`, `contextMenus`. Host permissions only for Meta's own hosts (`muse.ai`,
`agent.meta.ai`, `hatch.meta.ai`, `hatch.club`, `hatch.ecto1.ai`, `production.museai.com`), which can also message it
(`externally_connectable`).

What that means:
- **`debugger` is the big one.** With it the extension drives a tab through the Chrome DevTools Protocol, so it
  doesn't need host permissions for the sites it works on. The code uses `Runtime.evaluate` / `callFunctionOn` (run
  JavaScript in the page), `Input.dispatchMouseEvent` / `dispatchKeyEvent` (click and type),
  `Page.startScreencast` (stream the page as images) and `Page.addScriptToEvaluateOnNewDocument`. Chrome shows a
  "started debugging this browser" bar while it's attached.
- **Scope in code:** it attaches to tabs it owns (the Muse tab group / "shared tabs", stored as `muse.sharedTabs`). A
  server-supplied site blocklist is cached in IndexedDB (`muse-blocklist`) and enforced with session
  `declarativeNetRequest` rules. A probe script checks whether passkeys (WebAuthn) are usable on a page.
- **`nativeMessaging` → `com.meta.muse.endo`**, the Mac app. That's the bridge from the desktop app into your real
  Chrome.
- **Local storage:** `chrome.storage.local` keys include `muse.clientId`, `muse.pairing`, `muse.sharedTabs`,
  `muse.status`, `muse.lastMuse` and others. On disk that's the Chrome profile's
  `Local Extension Settings/jnakhhjmpmoohbjgfccbccfoifnmbdjd` (LevelDB). Its session key pair is generated as a
  **non-extractable** X25519 WebCrypto key, which is good practice. Whether any auth token sits in that storage needs
  the VM.

## 3a. Observed before sign-in (macOS 27.2.1 VM on Apple silicon, Muse 14.1 build 1124369063, 29 Nov 2026)

Install, first launch and onboarding up to the age check. Output of `meta-muse-vm-check.sh` (paths, modes, sizes only).

**Signature (confirmed):** Developer ID Application: Meta Platforms, Inc. (V9WTTPBFK9), notarized, hardened runtime.
Entitlements: `com.apple.security.automation.apple-events`, `device.audio-input`, `device.camera`,
`keychain-access-groups`. **No `com.apple.security.app-sandbox`: the app is not sandboxed.**

**Written before any sign-in:**

| Location | What | Mode |
|---|---|---|
| `~/Library/Application Support/com.meta.endo/analytics/FFLogger.sql` (+ 2.3 MB `-wal`) | analytics event database, already 2.3 MB of queued events before sign-in | 0644 |
| `~/Library/Application Support/com.meta.endo/AuthRollout/.../native-auth-user-v1.json` (194 B) and `~/Library/Caches/com.meta.endo/AuthRollout/.../device-v1.json` (2.2 KB) | auth rollout / device state | 0644 |
| `~/Library/Application Support/com.meta.endo/MobileConfigRuntime/`, mobile-config tables and `*.ratelimiter` files | remote feature configuration | 0644 |
| `~/Library/Application Support/Hatch/node-id.txt` (36 B, a UUID-sized device id) and `AvatarCache/` | device identifier | 0644 |
| `~/Library/Application Support/com.meta.prototypes.endo.tokens/` | token store: **folder 0700, only an empty `transaction.lock` before sign-in** | 0700 / 0600 |
| `~/Library/Preferences/com.meta.endo.plist` | **1.2 MB** preferences file before sign-in (contents not yet characterised) | 0600 |
| `~/Library/WebKit/com.meta.endo/WebsiteData/` (LocalStorage, IndexedDB, MediaKeys, ...) and `~/Library/HTTPStorages/com.meta.endo/httpstorages.sqlite` | embedded web views and their cookie store | dirs 0755, salts 0600, `httpstorages.sqlite` 0644 |
| `~/Library/Caches/com.meta.endo/` (Cache.db, Crashpad, empty `DebugLogs/` 0700, MobileConfig) | caches and crash reporter | mostly 0644 |

Note on the 0644 files: they sit under `~/Library`, which macOS creates 0700, so other local users can't reach them
unless the home folder permissions were loosened. (asca already judges reachability this way for transcripts.)

**Not present yet:** `PrivateScreenRecordings/`, the Chrome native-messaging manifest `com.meta.muse.endo.json`
(the extension wasn't paired), keychain items with Meta/Muse names, any login item or LaunchAgent from Muse (the only
new LaunchAgents were Chrome's own updater), listening TCP ports.

**Privacy database (system TCC.db):** entries for `com.meta.endo` exist for **Full Disk Access
(`kTCCServiceSystemPolicyAllFiles`) and Accessibility**, both with `auth_value 0` (not granted). So onboarding asks for
both before sign-in, and they were declined/left off. The user TCC database wasn't readable (Terminal lacked Full Disk
Access).

**Other activity in the same window, not attributed yet:** writes under `~/Library/Caches/ConversationCache` (2 files) and
`~/Library/Application Support/AddressBook` (2 files). These may be macOS's own background activity; the updated
script lists them (section 5c) to check.

**Second run (same VM, 29 Nov 02:35, Terminal given Full Disk Access but not yet relaunched):**
- **Token store still empty** (only `transaction.lock`). The preferences say why tokens wouldn't land there:
  `tokenstorage_migrated_to_keychain` is set, so tokens go to the **Keychain**. With the `keychain-access-groups`
  entitlement that's the data-protection keychain, which `security dump-keychain` can't list. That is the safer design.
- **Preferences file key names** (values not read; sizes are JSON lengths): `endo_has_authenticated` (length 4, i.e.
  `true`: the email sign-in step completed before the age check), **`endo_native_auth_datr`** (26 chars: the name of
  Meta's `datr` browser/device identifier), **`kFBQPLLoggingPolicyLastKnownOwnerFbID`** (an account id for logging),
  `node_id`, several session ids (`endo_analytics_session_id`, `endo_app_run_session_id`, `kFBPreviousAppSessionID`),
  and **previous-run context**: timestamps for display sleep/wake and screen changes, window count, app active,
  `agent_activity`. Sparkle `SUAutomaticallyUpdate` is on. The file is 1.2 MB; the large part isn't in these keys and
  wasn't characterised.
- **`~/Library/Caches/ConversationCache/`** (`.user_id` 16 B, `.cache_version`), created 02:07, the same minute as
  Muse's own `Cache.db`; not namespaced to `com.meta.endo`. Most likely Muse's "conversation cache" (the string is in
  its binary), not confirmed. Mode 0644 under the 0700 `~/Library/Caches`.
- The System Settings > Full Disk Access list shows **Muse.app** (switched off): it asked for Full Disk Access.
- AddressBook, Photos and CloudKit writes in the window are not attributed to Muse (no Contacts/Photos permission
  record was read; the user TCC database needs Terminal to be relaunched after it gets Full Disk Access).
- Still absent: screen recordings, Chrome native-messaging manifest (extension not installed), Muse login items,
  listening ports.

**Tooling note:** the first run's masking hid some path fragments, and steps 5 and 10 needed `python3`/`strings`
(developer tools). The script now uses only built-in tools (`osascript` JavaScript, `grep -a`) and masks only
slash-free token-like strings.

## 3b. Observed after sign-in and use (same VM, 29-30 Nov 2026)

Test account (age-verified), new baseline taken right before sign-in, then: onboarding with every app set to
"Read and interact", one Notes task, one TextEdit computer-use task, Chrome extension paired and one browser task.
`after` run at 30 Nov 01:53. Shapes only; the account id that appears in some file names is written `<account-id>`.

**Permissions granted, and how (macOS privacy log `com.apple.TCC`, VM clock):**

| Time | Event |
|---|---|
| 29 Nov 02:01 | first launch: Full Disk Access and Accessibility requested, recorded as denied |
| 30 Nov 00:16:42 | **Accessibility** ("Device Control and Data Access" in macOS 27) switched on |
| 00:16:46, 00:16:51 | **Screen & System Audio Recording** changed (twice) |
| 00:17:04 | Muse relaunches |
| 00:17:58 | **Full Disk Access** switched on |
| 00:18:04 | Muse relaunches (Muse asked for a restart) |
| 00:29 / 00:42 / 00:43 | three **Automation** (Apple Events) grants: Notes, Mail, Messages |
| 00:46:34 | macOS **Microphone** prompt (dictation step, Fn push-to-talk by default) |

- Three of the strongest macOS permissions were switched on within ~76 seconds in one guided visit to System Settings.
  Muse's own onboarding screen opened System Settings for Full Disk Access; **the tester didn't notice a separate
  request for Accessibility**. macOS doesn't let an app switch these on itself, so the user flipped them during the
  guided flow; the log doesn't record who flipped a switch. The system TCC database afterwards: Accessibility,
  ScreenCapture and SystemPolicyAllFiles all `auth_value 2` (allowed).
- macOS 27's own description of Accessibility: apps with it "can view and send email, edit contacts and photos, monitor
  your keyboard, track websites, record your screen, control any app on your Mac, and more."
- The later Screen Recording prompt asked to **"bypass the system private window picker and directly access your
  screen and audio"**. It has no matching event in the filtered log.

**Muse's own permission layer (UI, screenshots):**
- Per-app list (Mail, Messages, Notes, WhatsApp) with Off / Read only / Read and interact. Only "Read and interact"
  triggered the macOS Automation prompt; Muse adds one generic sentence to every one ("send messages and emails, manage
  notes and organise your inbox"). The footer says Muse "can still access apps outside of this list, which also store
  information on your disk when requested". With Full Disk Access granted, **Off / Read only are Muse's own rules, not
  something macOS enforces** (inference from the grants; not tested by reading a blocked app's data).
- Approval card before each action, naming the machine ("test's Virtual Machine") and showing the exact request
  (`Create "test" in "Default Notes folder"`). App actions offer Allow / Always allow / Deny; computer control only
  "Allow for this task" / Deny. Settings > Computer use: "Computer control: Ask every time", "Keep screen awake while
  working" (off), a "Blocked apps" list. **No "while this Mac is locked" option was on that page in 14.1.**
- Muse runs its own **prompt-injection and execution-risk check** on what it reads back from the Mac. It refused to
  type into TextEdit twice ("failed both checks"), then succeeded with a blank document and a short request.
- Settings sections: Browser, Connectors, Computer use, File system access, Dictation, **Wallet**, **Secure Store**,
  Permissions, Messaging channels, Devices, Data controls, Voice and avatar. Onboarding pushes Gmail and Google
  Calendar (not connected in this test).
- Muse describes itself as having "my own computer, so I can get things done while you're away"; the preferences hold
  `hatch_selected_vm` (UUID-sized) and `gateway_transport` / `last_node_command` run context, and the Mac has a Hatch
  `node-id`. Working reading: **the Mac acts as a "node" that receives commands from Meta's cloud agent through a
  gateway, next to a cloud VM.** Key names only; not confirmed.

**New on disk after sign-in and use:**

| Location | What | Mode |
|---|---|---|
| `~/Library/Caches/com.meta.endo/HatchEmbedDurableCache/chat-main-transcript.json` (20.7 KB) | **chat transcript cached locally, plain JSON file** (contents not read) | 0644 |
| `~/Library/Caches/ConversationCache/hatch-main.json` (9 KB) + `.user_id` | conversation cache (now confirmed as Muse's: `hatch-main`) | 0644 |
| `~/Library/Caches/com.meta.endo/HatchEmbedDurableCache/avatar-*.json`, `~/Library/Application Support/Hatch/AvatarCache/*.mp4` | avatar images and videos | 0644 |
| `~/Library/Application Support/Hatch/computer-control.lock` | computer-use lock (0 B) | 0600 |
| `~/Library/Caches/com.meta.endo/MobileConfig/endo-values-public-*.json` (13 KB), `MobileConfigRuntime/mobileconfig/<account-id>_abra.data/` | remote config, now per account | 0644 |
| `~/Library/Application Support/com.meta.endo/analytics/FFLogger.sql` (110 KB + 1.3 MB `-wal`) | analytics queue (smaller than before sign-in: events were sent) | 0644 |
| `~/Library/Caches/hatch-image-thumbnail-cache/`, `~/Library/Caches/endo-mosaic-cache/` | empty cache folders outside the `com.meta.endo` namespace | 0755 |
| `~/Library/Preferences/com.meta.endo.plist` | **shrank from 1.2 MB to 9 KB**; new keys `endo_first_run_app_access_modes`, `endo_first_run_selected_apps`, `hatch_selected_vm`, `hatch_selected_model`, `endo_connection_recovery_client_id`; `endo_native_auth_datr` and the logging owner id are no longer top-level keys | 0600 |

Still: **no token file** (token folder holds only `transaction.lock`; tokens are in the data-protection Keychain, not
listable from Terminal), **no LaunchAgent / login item**, **no listening port**, no `PrivateScreenRecordings/`, empty
`DebugLogs/`.

**Chrome bridge (written at sign-in, before the extension was installed):**

| Location | What | Mode |
|---|---|---|
| `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.meta.muse.endo.json` (411 B) | native-messaging manifest, `type: stdio`, description "Muse Chrome extension handshake with the Endo app" | 0644 |
| `~/Library/Application Support/Muse/ChromeBridge/host` (195 B) | the executable Chrome launches | 0700 |
| `~/Library/Application Support/Muse/ChromeBridge/chrome-native-host.py` (1.7 KB), `config.json` (346 B) | Python host script and its config (not read) | 0600 |

- The manifest's `allowed_origins` lists **three** extension ids: the public `jnakhhjmpmoohbjgfccbccfoifnmbdjd` and
  two more (`peepoimgofiaeppbeoipiemipdgfofhf`, `caidcaemelnpopmfhimlhcnnhahccjmd`) that the Chrome Web Store shows as
  "not available" (unlisted, internal or retired builds; not identified).
- **The Mac app writes into Chrome's profile on its own at sign-in.** Any of the three extension ids can talk to the
  host.
- Extension installed as **2.1.12**. Its `Local Extension Settings` keys: `hatch.jpg`, `hatch.mp`, `muse.ai`,
  `muse.blocklist.checkedAt`, `muse.clientId`, `muse.inputParity`, `muse.lastMuse`, `muse.sharedTabs`,
  `muse.tabGroupId`, `muse.welcomeSeen`; **no JWT-shaped values**.
- Using it: Chrome showed **"'Muse from Meta' started debugging this browser"** (the `debugger` permission in action),
  opened a "Muse" tab group, and the side panel said "Muse can use this browser". The muse.ai web app also left 3.3 MB
  of IndexedDB in the Chrome profile (0600).

**Other activity in the window, not attributed:** Notes and Mail containers (expected: Muse created a note and macOS
launched Mail when Automation was granted), Safari container (759 files), AddressBook write-ahead log grew to 811 KB.
No Contacts permission record was readable (the user TCC database stayed unreadable even with Full Disk Access for
Terminal).

## 3c. Settings, connectors and the data export (same VM, 30 Nov 2026)

From Bora's screenshots of Muse 14.1's settings and of the Chrome extension, plus the "Export your information"
package (file names, sizes and key names only; no content was copied out of the VM).

**Muse writes first.** At 7:17 the next morning Muse posted, unprompted: "Good morning, Bora — the Notes, TextEdit and
example.com tests all worked, so we're set up. Want to finish the last onboarding step and connect Gmail…", with two
reply buttons. The export shows where it came from (see below).

**A connector Bora didn't add.** Settings → Connectors → Connected listed **OpenTable**. Bora did not connect it and
did not change its permissions, so these are Muse's defaults:

| OpenTable action | Default |
|---|---|
| View reservations, Search restaurants | Allow |
| Book reservations, Modify reservations, Release a temporary reservation hold | Ask |
| **Cancel reservations** | **Allow** |
| Background sync | Allow |

Cancelling is the one irreversible action in the list, and it is the one write action that runs without asking.

**The per-app list is not a boundary, and the app says so.** Settings → File system access shows Full disk access
granted ("Turn off in System Settings"), Mail, Messages and Notes on "Read and interact", WhatsApp "Not installed", an
empty "Blocked folders" list, and the note: *"Muse can still access apps outside of this list which also store
information on your disk when requested."* This matches 3b: with Full Disk Access the Off/Read/Interact list is
enforced by Muse itself, not by macOS.

**Data controls.** "Help improve our AI models" is on by default ("Allow us to use your interactions with Muse to
develop and improve AI at Meta"); Import memory; Export your information; Reset Muse ("Permanently deletes all of your
Muse data, including chat history, files and active tasks").

**Chrome extension details page** (`chrome://extensions/?id=jnakhhjmpmoohbjgfccbccfoifnmbdjd`): version 2.1.12, 7.9 MB,
source Chrome Web Store. Permissions as Chrome words them: "Access the page debugger backend", "Read and change all
your data on all websites", "Communicate with cooperating native applications", "View and manage your tab groups".
Site access is granted automatically to six origins: `agent.meta.ai`, `hatch.club`, `hatch.ecto1.ai`,
`hatch.meta.ai`, `muse.ai`, `production.museai.com` (the `hatch`/`ecto1` names match the internal names in the app).
Not allowed in Incognito; every per-site permission at Chrome's default.

**What "Export your information" returns.** The prompt says it exports "a copy of your chats, files and other
information". The zip (5,187 bytes) held three files:

| Size | File |
|---|---|
| 2,701 | `Conversation with Muse AI_<date>_<id>.txt`: the chat |
| 1,955 | `workspace/your_files/proactive_messages/research/proactive_notification:phase-…:research/run:proactive_notification:…:regular:item:1.md` |
| 10,489 | `manifest.json` |

- The workspace file is the unprompted message: its headings are `# Finish the one setup step left from onboarding —
  connect Gmail, or tell Muse what's on today`, `## Look up`, `## Why this matters`. Muse ran a "research" job of type
  `proactive_notification` on its own and stored the result in a per-user workspace (`your_files`). No matching folder
  was found on the Mac, so the workspace is most likely kept on Meta's side (not proven).
- `manifest.json` keys: `exported_at`, `file_name`, `workspace_files[1]` (`source`, `workspace_path`,
  `bundled_file_path`, `size_bytes`, `unresolved_reason`), `voice_audio[0]`, `voice_audio_inventory_unavailable`
  (false), `mail` (null), `blobs` (null), `turns[22]` (`turn_id`, `role`, `content`, `source`, `created_at`,
  `channels[1]`, `transcript_file`, `resources[0]`).
- Turns: 15 assistant + 7 user, **all** `source: runtime`, `channels: ["main"]`. The proactive message looks exactly
  like an answer; only the workspace file shows Muse started it.
- No voice audio was stored (the inventory was available and empty).
- Not in the export at all: memory, connectors, devices, Secure Store passwords, Wallet, settings.

## 3d. What an uninstall leaves behind (same VM, 30 Nov 2026 15:02 GMT)

Bora signed out, quit Muse, moved it to the Trash, emptied the Trash and removed the Chrome extension from Chrome,
then ran the VM script again (the baseline in /tmp was gone after a restart, so section 3 of the script listed the
last 3 hours) and a few direct `ls` checks.

**Removed:** `/Applications/Muse.app`; the Chrome extension and its storage; the chat transcript caches
(`HatchEmbedDurableCache` gone, 0 `ConversationCache/hatch-*` files); the token (only an empty `transaction.lock`
left in the token folder, and no Keychain item named after Meta/Muse/endo/hatch among 21 readable entries). No
LaunchAgent/LaunchDaemon, user or system, and no listening port.

**Left behind:**

| Item | State after uninstall |
|---|---|
| Privacy grants (system TCC.db) | `kTCCServiceAccessibility`, `kTCCServiceScreenCapture`, `kTCCServiceSystemPolicyAllFiles` for `com.meta.endo` all still `2` (allowed) |
| Chrome native-messaging manifest | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.meta.muse.endo.json` (411 B, 0644), still allowing the 3 extension ids, 2 of them not in the Web Store |
| The bridge it points to | `~/Library/Application Support/Muse/ChromeBridge/` (0700): `host` (195 B, 0700), `chrome-native-host.py` (1,700 B), `config.json` (346 B), all unchanged since sign-in on 29 Nov 23:24 |
| Device identity | `~/Library/Application Support/Hatch/node-id.txt` (36 B) and `~/Library/Caches/com.meta.endo/AuthRollout/com.meta.endo/device-v1.json` (2.2 KB) |
| Analytics | `~/Library/Application Support/com.meta.endo/analytics/FFLogger.sql` + 1.2 MB write-ahead log, written up to sign-out |
| Web data | `~/Library/HTTPStorages/com.meta.endo/httpstorages.sqlite` (cookies), `~/Library/Caches/com.meta.endo/Cache.db`, WebKit data |
| Preferences | `~/Library/Preferences/com.meta.endo.plist`, now 4 KB (was 1.2 MB before sign-out) |

What this means for a user who "deleted Muse":

- **The grants come back with the app.** macOS keys them to `com.meta.endo` and Meta's signing requirement, so another
  app can't take them over, but a reinstall gets Full Disk Access, Accessibility and Screen Recording without a prompt.
  Until someone removes them in System Settings (or `tccutil reset All com.meta.endo`), the Privacy panes still list
  an app that isn't there.
- **Chrome still has a registered bridge to a deleted app.** Any extension with one of the three allowed ids can still
  start `host` through Chrome. With the app gone it probably has nothing to talk to; what `host` does on its own was
  not tested.
- **A reinstall is likely to be the same device to Meta** (`node-id.txt`, `device-v1.json`), which links a new account
  to the old one on this Mac.
- Sign-out did clear the chat caches and the token, and most of the preferences.

Manual cleanup used on the VM:

```bash
tccutil reset All com.meta.endo
rm -f "$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.meta.muse.endo.json"
rm -rf "$HOME/Library/Application Support/Muse" "$HOME/Library/Application Support/com.meta.endo" \
       "$HOME/Library/Application Support/Hatch" "$HOME/Library/Application Support/com.meta.prototypes.endo.tokens" \
       "$HOME/Library/Caches/com.meta.endo" "$HOME/Library/Caches/endo-mosaic-cache" \
       "$HOME/Library/HTTPStorages/com.meta.endo" "$HOME/Library/Preferences/com.meta.endo.plist"
```

What asca already reports on a Mac in this state: `browser.nm-host` (info) and `browser.nm-host-unknown-origins` (low)
for the leftover bridge (the host program still exists, so not `-missing`), and `host.tcc-agent-full-control` (high)
for the three grants. It does not yet say that the app the grants and the bridge belong to is gone (proposal 6 below).

## 3. Questions only a real install can answer

1. Which of the paths above exist after sign-in and one task, with what owner and permissions (0600/0700, or readable
   by other local users)?
2. Is `com.meta.prototypes.endo.tokens` a file or a folder? Plain text, JSON or encrypted? Or are tokens in the
   Keychain (and under which service names)?
3. Is there a local conversation or memory store ("conversation cache" is named), and is it encrypted?
4. What does `PrivateScreenRecordings` hold after a computer-use task, and how long does it stay?
5. The exact native-messaging manifest: which binary it launches and which extension origins it allows.
6. Login and background items registered (`sfltool dumpbtm`), and TCC grants after onboarding.
7. The built-in browser's profile location and whether imported cookies are readable there.
8. Does the extension's LevelDB hold a bearer token after pairing?

## 4. VM test plan (Bora runs, pastes output back; shapes only, never values)

Requirements: macOS **15+** VM (the app requires 15.0), a **test** Meta account, no real payment details, no real
Chrome profile. Run in Terminal; every command prints paths, sizes, permissions or names, not contents.

```bash
# 0. Baseline before installing
touch /tmp/muse-start; sleep 1
ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null > /tmp/muse-launch-before.txt

# 1. Install: open Muse-14.1.dmg, drag Muse to Applications, sign in with the TEST account, grant the prompts
#    it asks for during onboarding, connect ONE test connector, run ONE small task (e.g. "create a note named test").
#    Install the Chrome extension, pair it, run one browser task.

# 2. Signature and sandbox
codesign -dv --verbose=2 /Applications/Muse.app 2>&1 | grep -E 'Identifier|TeamIdentifier|flags|Runtime|Authority' 
codesign -d --entitlements - /Applications/Muse.app 2>/dev/null | grep -E 'sandbox|keychain|automation|disable|allow' 
spctl -a -vv /Applications/Muse.app 2>&1

# 3. Every file written since the baseline under ~/Library (paths, permissions and size only)
find ~/Library -newer /tmp/muse-start \( -ipath '*endo*' -o -ipath '*hatch*' -o -ipath '*muse*' -o -ipath '*com.meta*' \) \
  -exec stat -f '%Sp %Su %z %N' {} \; 2>/dev/null | sed "s#$HOME#~#" | head -300

# 4. The named locations
for p in "Application Support/com.meta.prototypes.endo.tokens" "Application Support/Hatch" \
         "Caches/com.meta.endo/DebugLogs" "Caches/com.meta.endo/PrivateScreenRecordings" \
         "Application Support/Google/Chrome/NativeMessagingHosts/com.meta.muse.endo.json"; do
  echo "== $p"; ls -la@ "$HOME/Library/$p" 2>&1 | sed "s#$HOME#~#" | head -20; done
file ~/Library/Application\ Support/com.meta.prototypes.endo.tokens* 2>/dev/null

# 5. Shape of the token store if it is a file (key names and value lengths only)
python3 - <<'EOF'
import json, os, glob
for p in glob.glob(os.path.expanduser("~/Library/Application Support/com.meta.prototypes.endo.tokens*")):
    if os.path.isfile(p):
        raw = open(p, "rb").read()
        print(p.replace(os.path.expanduser("~"), "~"), len(raw), "bytes")
        try:
            d = json.loads(raw)
            print("  JSON keys:", {k: (type(v).__name__, len(str(v))) for k, v in (d.items() if isinstance(d, dict) else [])})
        except Exception:
            print("  not JSON; printable ratio:", round(sum(32 <= b < 127 for b in raw) / max(1, len(raw)), 2))
EOF

# 6. Native messaging manifest (no secrets in it: binary path + allowed extension origins)
cat ~/Library/Application\ Support/Google/Chrome/NativeMessagingHosts/com.meta.muse.endo.json 2>/dev/null

# 7. Keychain item NAMES only (no -d flag: secrets are not printed)
security dump-keychain ~/Library/Keychains/login.keychain-db 2>/dev/null \
  | grep -E '"(svce|labl)"<blob>=' | grep -i -E 'meta|muse|endo|hatch|chromium' | sort -u

# 8. Login / background items and LaunchAgents
sudo sfltool dumpbtm 2>/dev/null | grep -i -B2 -A8 -E 'meta|muse|endo' | grep -E 'Name|Identifier|URL|Disposition|Type'
ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null > /tmp/muse-launch-after.txt
diff /tmp/muse-launch-before.txt /tmp/muse-launch-after.txt

# 9. Privacy grants (needs Full Disk Access for Terminal)
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "select service, client, auth_value from access where client like '%meta%' or client like '%endo%';" 2>&1
sudo sqlite3 /Library/Application\ Support/com.apple.TCC/TCC.db \
  "select service, client, auth_value from access where client like '%meta%' or client like '%endo%';" 2>&1

# 10. Extension storage on disk (file names, sizes, and key NAMES only)
EXT=~/Library/Application\ Support/Google/Chrome/Default/Local\ Extension\ Settings/jnakhhjmpmoohbjgfccbccfoifnmbdjd
ls -la "$EXT" 2>&1 | sed "s#$HOME#~#"
cat "$EXT"/*.log "$EXT"/*.ldb 2>/dev/null | strings | grep -oE 'muse\.[A-Za-z.]+|hatch\.[A-Za-z.-]+' | sort -u
cat "$EXT"/*.log "$EXT"/*.ldb 2>/dev/null | strings | grep -c -E 'eyJ[A-Za-z0-9_-]{20,}'   # JWT-shaped values: count only

# 11. Listening ports
lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | grep -i -E 'muse|endo|chromium' 
```

Paste the output back with anything that looks like a value (emails, tokens) replaced by `<x>`.

## 5. What could become asca checks (proposals; none built until Bora approves)

Each one comes only from what 3a/3b observed:

1. **Agent transcripts outside the usual places** (`sessions` check): add `~/Library/Caches/com.meta.endo/
   HatchEmbedDurableCache/chat-main-transcript.json` and `~/Library/Caches/ConversationCache/hatch-main.json` to the
   transcript scan, so keys pasted into Muse chats are found like Claude Code / Codex transcripts.
2. **Broad macOS permissions held by an agent app** (TCC check): report when one agent app holds Accessibility +
   Screen Recording + Full Disk Access together (Muse did after onboarding), as one finding rather than three.
3. **Native-messaging bridge inventory**: read `NativeMessagingHosts/*.json` for Chrome/Chromium browsers and report
   the host path, its permissions, and `allowed_origins`, flagging origins that aren't installed and hosts that are
   scripts in user-writable folders. Muse's manifest allows two extension ids not in the store.
4. **Browser extensions with `debugger` + `nativeMessaging`**: inventory installed Chrome extensions and flag that
   permission pair (it lets an extension drive tabs and talk to a local program). Muse's extension has both.
5. **Inventory entry** for Muse itself: app version, Developer ID team `V9WTTPBFK9`, extension version.
6. **Leftovers of an uninstalled agent app** (from 3d; Bora approved the TCC part, built as `host.tcc-orphan-grant`; the nm-host note is not built): `host.tcc-orphan-grant` when Full Disk
   Access, Accessibility or Screen Recording is still granted to a bundle id with no installed app (any app, not only
   Muse), and a note on `browser.nm-host` when the manifest's host belongs to an app that is no longer installed. The
   cleanup commands in 3d would go in the remediation.
