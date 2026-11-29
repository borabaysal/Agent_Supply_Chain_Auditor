#!/bin/bash
# Meta Muse local-footprint check (research only). Run INSIDE the throwaway macOS VM.
#
#   bash meta-muse-vm-check.sh before   # once, BEFORE installing Muse
#   bash meta-muse-vm-check.sh after    # after installing Muse, signing in, one connector, one task
#
# Prints paths, permissions, sizes, key NAMES and counts only - never file contents or secret values.
# Output: ~/Desktop/muse-output.txt (also copied to the UTM shared folder if it is mounted).
# Emails and long token-like strings are masked automatically; still check before sending.
set -u
MODE="${1:-}"
OUT="$HOME/Desktop/muse-output.txt"
SHARE="/Volumes/My Shared Files"
L="$HOME/Library"

mask() { sed -E -e "s#$HOME#~#g" -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/<email>/g' \
               -e 's/[A-Za-z0-9_+=-]{40,}/<x>/g' -e 's/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]+/<jwt>/g'; }
section() { echo; echo "===== $*"; }

if [ "$MODE" = "before" ]; then
  touch /tmp/muse-start
  ls -la "$L/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null > /tmp/muse-launch-before.txt
  echo "Baseline saved ($(date)). Now install Muse, sign in with the TEST account, connect one connector,"
  echo "run one small task, install + pair the Chrome extension, quit Muse and Chrome, then run:"
  echo "    bash $0 after"
  exit 0
fi
if [ "$MODE" != "after" ]; then
  echo "usage: bash $0 before|after"; exit 2
fi
if [ ! -e /tmp/muse-start ]; then
  echo "No baseline found (/tmp is cleared on restart). Results will still be useful, but 'files written since"
  echo "baseline' will use the last 3 hours instead."
  touch -t "$(date -v-3H +%Y%m%d%H%M)" /tmp/muse-start
fi
echo "Running checks; sudo will ask for this Mac user's password twice."

{
section "0. system"
sw_vers; uname -m; date
defaults read /Applications/Muse.app/Contents/Info.plist CFBundleShortVersionString 2>&1
defaults read /Applications/Muse.app/Contents/Info.plist CFBundleVersion 2>&1

section "2. signature and sandbox"
codesign -dv --verbose=2 /Applications/Muse.app 2>&1 | grep -E 'Identifier|TeamIdentifier|flags|Runtime|Authority'
codesign -d --entitlements - /Applications/Muse.app 2>/dev/null | grep -E -i 'sandbox|keychain|automation|disable|allow|device'
spctl -a -vv /Applications/Muse.app 2>&1

section "3. files written since baseline (Muse/Meta-related, paths + perms + size)"
find "$L" -newer /tmp/muse-start \( -ipath '*endo*' -o -ipath '*hatch*' -o -ipath '*muse*' -o -ipath '*com.meta*' \) \
  -exec stat -f '%Sp %Su %z %N' {} \; 2>/dev/null | head -400

section "3b. count of all files written under ~/Library since baseline, by top folder"
find "$L" -newer /tmp/muse-start -type f 2>/dev/null | sed -E "s#^$L/##" | cut -d/ -f1-2 | sort | uniq -c | sort -rn | head -40

section "4. named locations"
for p in "Application Support/com.meta.prototypes.endo.tokens" "Application Support/com.meta.prototypes.endo.tokens.migration" \
         "Application Support/Hatch" "Caches/com.meta.endo" "Caches/com.meta.endo/DebugLogs" \
         "Caches/com.meta.endo/PrivateScreenRecordings" \
         "Application Support/Google/Chrome/NativeMessagingHosts/com.meta.muse.endo.json"; do
  echo "-- $p"; ls -la@ "$L/$p" 2>&1 | head -25
done
file "$L/Application Support/com.meta.prototypes.endo.tokens"* 2>&1

section "5. token store shape (file names, sizes, modes; JSON key names + value lengths only)"
find "$L/Application Support/com.meta.prototypes.endo.tokens"* -type f -exec stat -f '%Sp %z %N' {} \; 2>&1
find "$L/Application Support/com.meta.prototypes.endo.tokens"* -type f -size +0 2>/dev/null | while IFS= read -r f; do
osascript -l JavaScript -e 'function run(a){ObjC.import("Foundation");var d=$.NSData.dataWithContentsOfFile(a[0]);
 if(!d||d.isNil()||d.length==0)return a[0]+": empty";var j=$.NSJSONSerialization.JSONObjectWithDataOptionsError(d,0,null);
 if(!j||j.isNil())return a[0]+": not JSON ("+d.length+" bytes)";var o=ObjC.deepUnwrap(j),r=[];
 for(var k in o){r.push(k+":"+(typeof o[k])+":"+JSON.stringify(o[k]).length)}return a[0]+": "+r.join(", ")}' "$f" 2>&1
done
: <<'UNUSED_PY'

import glob, json, os
for p in glob.glob(os.path.expanduser("~/Library/Application Support/com.meta.prototypes.endo.tokens*")):
    items = [p] if os.path.isfile(p) else [os.path.join(r, f) for r, _, fs in os.walk(p) for f in fs]
    for f in items[:50]:
        raw = open(f, "rb").read()
        print(f.replace(os.path.expanduser("~"), "~"), len(raw), "bytes, mode", oct(os.stat(f).st_mode & 0o777))
        try:
            d = json.loads(raw)
            if isinstance(d, dict):
                print("   JSON keys:", {k: (type(v).__name__, len(str(v))) for k, v in d.items()})
            else:
                print("   JSON", type(d).__name__, len(d))
        except Exception:
            print("   not JSON; printable ratio:", round(sum(32 <= b < 127 for b in raw) / max(1, len(raw)), 2),
                  "; starts with bplist:", raw[:6] == b"bplist")
UNUSED_PY

section "5b. preferences plist: top-level key names + value sizes (no values)"
osascript -l JavaScript -e 'function run(a){ObjC.import("Foundation");var d=$.NSDictionary.dictionaryWithContentsOfFile(a[0]);
 if(!d||d.isNil())return "unreadable";var o=ObjC.deepUnwrap(d),r=[];for(var k in o){var n;try{n=JSON.stringify(o[k]).length}catch(e){n="?"}
 r.push([n,k])}r.sort(function(x,y){return (y[0]|0)-(x[0]|0)});return r.slice(0,60).map(function(x){return x[0]+"  "+x[1]}).join("\n")}' \
 "$L/Preferences/com.meta.endo.plist" 2>&1

section "5c. other folders the app touched (names, sizes, modes only)"
ls -la@ "$L/Caches/ConversationCache" "$L/Application Support/AddressBook" 2>&1 | head -30
find "$L/Caches/ConversationCache" "$L/Application Support/AddressBook" -newer /tmp/muse-start -exec stat -f '%Sp %z %N' {} \; 2>/dev/null | head -20

section "6. native messaging manifest (binary path + allowed extension origins)"
cat "$L/Application Support/Google/Chrome/NativeMessagingHosts/com.meta.muse.endo.json" 2>&1

section "7. keychain item NAMES (no secrets; login keychain only - the data-protection keychain apps with keychain-access-groups use isn't listable from Terminal)"
security dump-keychain "$L/Keychains/login.keychain-db" 2>/dev/null \
  | grep -E '"(svce|labl)"<blob>=' | grep -i -E 'meta|muse|endo|hatch|chromium|facebook' | sort -u

section "8. login / background items and LaunchAgents"
sudo sfltool dumpbtm 2>/dev/null | grep -i -B3 -A10 -E 'meta|muse|endo' | grep -E 'Name|Identifier|URL|Disposition|Type|Developer'
ls -la "$L/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null > /tmp/muse-launch-after.txt
diff /tmp/muse-launch-before.txt /tmp/muse-launch-after.txt 2>&1

section "9. privacy (TCC) grants - user database needs Full Disk Access for Terminal (auth_value 0=denied, 2=allowed)"
sqlite3 "$L/Application Support/com.apple.TCC/TCC.db" \
  "select service, client, auth_value from access where client like '%meta%' or client like '%endo%';" 2>&1
sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
  "select service, client, auth_value from access where client like '%meta%' or client like '%endo%';" 2>&1

section "10. Chrome extension storage (file names, sizes, key NAMES, token-shaped count)"
EXT="$L/Application Support/Google/Chrome/Default/Local Extension Settings/jnakhhjmpmoohbjgfccbccfoifnmbdjd"
ls -la "$EXT" 2>&1
cat "$EXT"/*.log "$EXT"/*.ldb 2>/dev/null | LC_ALL=C grep -a -o -E 'muse\.[A-Za-z.]+|hatch\.[A-Za-z.-]+' | sort -u
echo "JWT-shaped values: $(cat "$EXT"/*.log "$EXT"/*.ldb 2>/dev/null | LC_ALL=C grep -a -o -E 'eyJ[A-Za-z0-9_-]{20,}' | wc -l)"
ls -la "$L/Application Support/Google/Chrome/Default/Extensions/jnakhhjmpmoohbjgfccbccfoifnmbdjd" 2>&1

section "10b. built-in browser profile (folders only)"
find "$L" -maxdepth 4 -type d \( -iname '*chromium*' -o -iname '*browser*' \) -newer /tmp/muse-start 2>/dev/null | head -20

section "11. listening ports"
lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | grep -i -E 'muse|endo|chromium'
echo "(end)"
} 2>&1 | mask > "$OUT"

echo "Done: $OUT ($(wc -l < "$OUT") lines)"
if [ -d "$SHARE" ]; then cp "$OUT" "$SHARE/" && echo "Copied to $SHARE/muse-output.txt (on the MacBook: your shared folder)"; fi
