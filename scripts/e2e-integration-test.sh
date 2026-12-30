#!/usr/bin/env bash
set -euo pipefail

# Enclave Stage 2 Live 3-Process End-to-End Integration Test
# Connects real native binaries over real mode-0600 Unix sockets inside a mode-0700 runtime dir:
#   1. enclave-crypto-bridge (Rust audited crypto/APNs worker)
#   2. enclave-imagent       (Blood single-owner daemon + bsqlite WAL/FTS5 + BlastDoor)
#   3. ui-client             (Blood macOS 27.2 UI client + ENCL v1 display list emitter)
#   4. enclave-glass-host    (Safe Rust ENCL v1 binary decoder + rust-glass contract validator)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

IMAGENT_BIN="${IMAGENT_BIN:-$ROOT_DIR/build/enclave-imagent}"
UI_CLIENT_BIN="${UI_CLIENT_BIN:-$ROOT_DIR/ui-client/build/enclave-ui-client}"
BRIDGE_BIN="${BRIDGE_BIN:-$ROOT_DIR/rust-crypto-bridge/target/release/enclave-crypto-bridge}"
GLASS_HOST_BIN="${GLASS_HOST_BIN:-$ROOT_DIR/enclave-glass-host/target/release/enclave-glass-host}"

for bin in "$IMAGENT_BIN" "$UI_CLIENT_BIN" "$BRIDGE_BIN" "$GLASS_HOST_BIN"; do
    if [[ ! -x "$bin" ]]; then
        echo "ERROR: required binary missing or not executable: $bin" >&2
        exit 1
    fi
done

BASE_TMP="${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}"
mkdir -p "$BASE_TMP"
RUN_DIR="$(mktemp -d "$BASE_TMP/enclave-e2e.XXXXXX")"
chmod 700 "$RUN_DIR"

BRIDGE_PID=""
IMAGENT_PID=""
BRIDGE_REOPEN_PID=""
IMAGENT_REOPEN_PID=""
IDLE_CLIENT_PID=""
BRIDGE_LIVE_PID=""
IMAGENT_LIVE_PID=""

terminate_pid() {
    local pid="$1"
    if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
        return 0
    fi
    kill -TERM "$pid" 2>/dev/null || true
    local i
    for ((i = 0; i < 20; i++)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep 0.05
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

cleanup() {
    local rc=$?
    if [[ "$rc" -ne 0 ]]; then
        echo "--- E2E FAILURE DIAGNOSTICS (rc=$rc) ---" >&2
        for logf in "$RUN_DIR"/bridge*.log "$RUN_DIR"/imagent*.log; do
            if [[ -f "$logf" ]]; then
                echo "=== $(basename "$logf") ===" >&2
                tail -n 30 "$logf" >&2 || true
            fi
        done
    fi
    for pid in "$IDLE_CLIENT_PID" "$IMAGENT_PID" "$BRIDGE_PID" "$IMAGENT_REOPEN_PID" "$BRIDGE_REOPEN_PID" "$IMAGENT_LIVE_PID" "$BRIDGE_LIVE_PID"; do
        terminate_pid "$pid"
    done
    rm -rf "$RUN_DIR"
    exit "$rc"
}
trap cleanup EXIT INT TERM

wait_for_socket() {
    local sock="$1"
    local label="$2"
    local pid="$3"
    local i
    for ((i = 0; i < 100; i++)); do
        if [[ -S "$sock" ]]; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "ERROR: $label exited prematurely before creating $sock" >&2
            return 1
        fi
        sleep 0.05
    done
    echo "ERROR: timed out waiting for $label socket $sock" >&2
    return 1
}

json_obj() {
    python3 -c '
import json, sys
obj = {}
args = sys.argv[1:]
for item in args:
    kind, key, val = item.split(":", 2)
    if kind == "s":
        obj[key] = val
    elif kind == "i":
        obj[key] = int(val)
    elif kind == "b":
        obj[key] = (val == "true")
    elif kind == "j":
        obj[key] = json.loads(val)
    else:
        raise SystemExit(f"unknown kind: {kind}")
print(json.dumps(obj, separators=(",", ":")))
' "$@"
}

json_get() {
    local json="$1"
    local expr="$2"
    python3 -c '
import json, sys
data = json.loads(sys.argv[1])
expr = sys.argv[2]
cur = data
for part in expr.split("."):
    if isinstance(cur, list):
        cur = cur[int(part)]
    else:
        cur = cur[part]
if isinstance(cur, bool):
    print("true" if cur else "false")
elif cur is None:
    print("null")
else:
    print(cur)
' "$json" "$expr"
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local ctx="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        echo "ASSERT FAILED ($ctx): expected substring '$needle' in: $haystack" >&2
        exit 1
    fi
}

assert_mode() {
    local path="$1"
    local expected="$2"
    local label="$3"
    local actual
    actual="$(stat -c '%a' "$path")"
    [[ "$actual" == "$expected" ]] || { echo "Expected mode $expected for $label ($path), got $actual" >&2; exit 1; }
}

echo "=== Phase A: Live 3-Process Loopback E2E Verification ==="
BRIDGE_SOCK="$RUN_DIR/bridge.sock"
IMAGENT_SOCK="$RUN_DIR/imagent.sock"
DB_PATH="$RUN_DIR/imagent.db"
SCENE_BIN="$RUN_DIR/scene_tahoe.encl"
SCENE_JSON="$RUN_DIR/scene_tahoe.json"
SCENE_FLAT_BIN="$RUN_DIR/scene_flat.encl"

"$BRIDGE_BIN" \
    --socket "$BRIDGE_SOCK" \
    --max-connections 1 \
    --local-loopback \
    --self-handle "tel:+15550100000" \
    >"$RUN_DIR/bridge.log" 2>&1 &
BRIDGE_PID=$!
wait_for_socket "$BRIDGE_SOCK" "enclave-crypto-bridge" "$BRIDGE_PID"

"$IMAGENT_BIN" \
    --daemon \
    --bridge-socket "$BRIDGE_SOCK" \
    --db "$DB_PATH" \
    --socket "$IMAGENT_SOCK" \
    --self "tel:+15550100000" \
    >"$RUN_DIR/imagent.log" 2>&1 &
IMAGENT_PID=$!
wait_for_socket "$IMAGENT_SOCK" "enclave-imagent" "$IMAGENT_PID"

# Verify mode-0700 parent dir and mode-0600 sockets
assert_mode "$RUN_DIR" "700" "runtime dir"
assert_mode "$BRIDGE_SOCK" "600" "bridge socket"
assert_mode "$IMAGENT_SOCK" "600" "imagent socket"
echo "[PASS] Sockets bound with 0600 permissions inside 0700 runtime dir"

# 1. Connect & subscribe via ui-client --connect
CONNECT_OUT="$("$UI_CLIENT_BIN" --connect "$IMAGENT_SOCK")"
assert_contains "$CONNECT_OUT" "op=subscribe" "ui-client --connect"
assert_contains "$CONNECT_OUT" "ok=true" "ui-client --connect"
echo "[PASS] ui-client --connect handshake succeeded"

# 2. Check daemon status (WAL + PQ3 + truthful SEP BAA probe field)
STATUS_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"status"}')"
assert_contains "$STATUS_OUT" '"journal_mode":"wal"' "status WAL"
assert_contains "$STATUS_OUT" '"pq3_active":true' "status PQ3"
SEP_BAA_VAL="$(json_get "$STATUS_OUT" "sep_baa_active")"
[[ "$SEP_BAA_VAL" == "true" || "$SEP_BAA_VAL" == "false" ]] || { echo "Expected boolean sep_baa_active, got '$SEP_BAA_VAL'" >&2; exit 1; }
echo "[PASS] imagent connected to enclave-crypto-bridge (WAL + PQ3 active, sep_baa_active=$SEP_BAA_VAL)"

# 2b. H2 Concurrent 2-client multiplexer test: hold one idle client open while a 2nd client completes RPC immediately
IDLE_READY="$RUN_DIR/idle_client.ready"
python3 -c '
import socket, sys, time
sock_path, ready_path = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
s.sendall(b"{\"op\":\"subscribe\",\"role\":\"idle-watcher\"}\n")
resp = s.recv(4096)
assert b"\"ok\":true" in resp, f"unexpected idle subscribe resp: {resp!r}"
with open(ready_path, "w") as f:
    f.write("ready\n")
time.sleep(6)
s.close()
' "$IMAGENT_SOCK" "$IDLE_READY" &
IDLE_CLIENT_PID=$!
for ((i = 0; i < 60; i++)); do
    [[ -f "$IDLE_READY" ]] && break
    sleep 0.05
done
[[ -f "$IDLE_READY" ]] || { echo "Idle concurrent client failed to subscribe" >&2; exit 1; }
CONCURRENT_STATUS="$(timeout 3 "$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"status"}')"
assert_contains "$CONCURRENT_STATUS" '"ok":true' "H2 concurrent 2nd client status"
assert_contains "$CONCURRENT_STATUS" '"journal_mode":"wal"' "H2 concurrent WAL status"
terminate_pid "$IDLE_CLIENT_PID"
IDLE_CLIENT_PID=""
echo "[PASS] H2 concurrent 2-client non-blocking std.sys.Poll multiplexer verified"

# 3. Upsert conversation & send message through all 3 processes
UP_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"upsert_conversation","chat_id":"chat-e2e","display_title":"Alice E2E","participant":"tel:+15550109999","service":"imessage","is_known_sender":true,"pin_order":0}')"
assert_contains "$UP_OUT" '"ok":true' "upsert_conversation"

SEND_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"send_message","guid":"tmp-e2e-1","chat_id":"chat-e2e","text":"Hello Live PQ3 End-to-End!","service":"imessage"}')"
assert_contains "$SEND_OUT" '"ok":true' "send_message"
WIRE_GUID="$(json_get "$SEND_OUT" "guid")"
[[ -n "$WIRE_GUID" && "$WIRE_GUID" != "tmp-e2e-1" ]] || { echo "Expected confirmed wire_guid, got '$WIRE_GUID'" >&2; exit 1; }
echo "[PASS] Message sent through ui-client -> imagent -> crypto-bridge (wire_guid=$WIRE_GUID)"

# 4. Hydrate UI from imagent snapshot, emit ENCL binary + JSON, verify 0600 permissions (H-14) & enclave-glass-host
RENDER_OUT="$("$UI_CLIENT_BIN" --sync-render "$IMAGENT_SOCK" --chat chat-e2e --out-binary "$SCENE_BIN" --out-json "$SCENE_JSON")"
assert_contains "$RENDER_OUT" '"ok":true' "sync-render TahoeGlass"
assert_mode "$SCENE_BIN" "600" "scene binary"
assert_mode "$SCENE_JSON" "600" "scene json"
GLASS_OUT="$("$GLASS_HOST_BIN" "$SCENE_BIN" --expect-min-glass 4 --expect-text "Hello Live PQ3 End-to-End!")"
assert_contains "$GLASS_OUT" '"ok":true' "enclave-glass-host TahoeGlass"
assert_contains "$(cat "$SCENE_JSON")" "Hello Live PQ3 End-to-End!" "JSON scene text"
assert_contains "$(cat "$SCENE_JSON")" '"style":"tahoe_glass"' "JSON scene style"

FLAT_RENDER_OUT="$("$UI_CLIENT_BIN" --sync-render "$IMAGENT_SOCK" --chat chat-e2e --flat --out-binary "$SCENE_FLAT_BIN")"
assert_contains "$FLAT_RENDER_OUT" '"glass_passes":0' "sync-render NativeFlat"
assert_mode "$SCENE_FLAT_BIN" "600" "flat scene binary"
FLAT_GLASS_OUT="$("$GLASS_HOST_BIN" "$SCENE_FLAT_BIN" --expect-flat --expect-text "Hello Live PQ3 End-to-End!")"
assert_contains "$FLAT_GLASS_OUT" '"glass_passes":0' "enclave-glass-host NativeFlat"

# 4b. Negative security checks: H-14 symlink scene target rejected; H-13/M-20 NaN & BiDi ENCL rejected by enclave-glass-host
ln -s "$SCENE_BIN" "$RUN_DIR/symlink_scene.encl"
set +e
SYM_RENDER_OUT="$("$UI_CLIENT_BIN" --sync-render "$IMAGENT_SOCK" --chat chat-e2e --out-binary "$RUN_DIR/symlink_scene.encl")"
SYM_RENDER_RC=$?
set -e
[[ "$SYM_RENDER_RC" -ne 0 ]] || { echo "Expected symlink --out-binary to fail closed, got: $SYM_RENDER_OUT" >&2; exit 1; }
assert_contains "$SYM_RENDER_OUT" '"ok":false' "H-14 symlink target rejected"

BAD_BIDI_ENCL="$RUN_DIR/bad_bidi.encl"
BAD_NAN_ENCL="$RUN_DIR/bad_nan.encl"
python3 -c '
import struct, sys
bidi_path, nan_path = sys.argv[1], sys.argv[2]
# Valid 24-byte ENCL v1 header: magic ENCL, ver=1, flags=1 (dark, flat), viewport=12800x8000 tenths, glass=0, cmds=1
hdr = struct.pack("<4sHHIIII", b"ENCL", 1, 1, 12800, 8000, 0, 1)
# OP_TEXT_RUN (12): opcode(u8), x(f32), y(f32), max_w(f32), font_pt(f32), bold(u8), color_rgba8(u32), len(u16), utf8
txt = "Hello\u202eWorld".encode("utf-8")
cmd_bidi = struct.pack("<BffffBIH", 12, 10.0, 10.0, 100.0, 14.0, 0, 0xFFFFFFFF, len(txt)) + txt
with open(bidi_path, "wb") as f:
    f.write(hdr + cmd_bidi)
# OP_BACKDROP_GRADIENT (1): opcode(u8), x(f32), y(f32), w(f32), h(f32), top(u32), bottom(u32) with NaN coordinate
cmd_nan = struct.pack("<BffffII", 1, float("nan"), 0.0, 10.0, 10.0, 0xFFFFFFFF, 0xFFFFFFFF)
with open(nan_path, "wb") as f:
    f.write(hdr + cmd_nan)
' "$BAD_BIDI_ENCL" "$BAD_NAN_ENCL"
chmod 600 "$BAD_BIDI_ENCL" "$BAD_NAN_ENCL"

set +e
BIDI_ERR="$("$GLASS_HOST_BIN" "$BAD_BIDI_ENCL" 2>&1)"
BIDI_RC=$?
NAN_ERR="$("$GLASS_HOST_BIN" "$BAD_NAN_ENCL" 2>&1)"
NAN_RC=$?
set -e
[[ "$BIDI_RC" -ne 0 ]] || { echo "Expected enclave-glass-host to reject BiDi override in OP_TEXT_RUN" >&2; exit 1; }
assert_contains "$BIDI_ERR" "unsafe control or BiDi" "M-20 BiDi error reason"
[[ "$NAN_RC" -ne 0 ]] || { echo "Expected enclave-glass-host to reject NaN float in OP_BACKDROP_GRADIENT" >&2; exit 1; }
assert_contains "$NAN_ERR" "non-finite f32" "H-13 NaN error reason"
echo "[PASS] ENCL v1 binary/JSON verified (0600 atomic, H-14 symlink guard, H-13/M-20 NaN & BiDi fail-closed)"

# 5. M-13/L-2: keep_audio on a plain text message MUST fail closed with NotAudioMessage and leave delivery/audio untouched
KEEP_PAYLOAD="$(json_obj s:op:keep_audio s:chat_id:chat-e2e "s:guid:$WIRE_GUID")"
set +e
KEEP_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$KEEP_PAYLOAD")"
KEEP_RC=$?
set -e
[[ "$KEEP_RC" -ne 0 ]] || { echo "Expected keep_audio on plain text message to fail closed, got: $KEEP_OUT" >&2; exit 1; }
assert_contains "$KEEP_OUT" '"ok":false' "M-13 keep_audio rejects non-audio"
assert_contains "$KEEP_OUT" 'NotAudioMessage' "M-13 NotAudioMessage error"
SNAP_AFTER_KEEP="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"get_snapshot"}')"
if [[ "$SNAP_AFTER_KEEP" == *'"delivery":"saved"'* ]]; then
    echo "ERROR: M-13 keep_audio on text message mutated delivery to saved: $SNAP_AFTER_KEEP" >&2
    exit 1
fi
assert_contains "$SNAP_AFTER_KEEP" '"has_audio":false' "M-13 no fabricated audio metadata"
assert_contains "$SNAP_AFTER_KEEP" '"audio_kept":false' "M-13 text message audio_kept stays false"
echo "[PASS] M-13 keep_audio fail-closed on non-audio message verified end-to-end"

# 6. Tapbacks: classic + custom emoji + fail-closed missing-descriptor sticker + MMCS-vaulted sticker tapback
TB1_PAYLOAD="$(json_obj s:op:toggle_tapback s:chat_id:chat-e2e "s:guid:$WIRE_GUID" s:reaction:classic:heart)"
TB1_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$TB1_PAYLOAD")"
assert_contains "$TB1_OUT" '"ok":true' "classic tapback"

TB2_PAYLOAD="$(json_obj s:op:toggle_tapback s:chat_id:chat-e2e "s:guid:$WIRE_GUID" s:reaction:emoji:🔥)"
TB2_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$TB2_PAYLOAD")"
assert_contains "$TB2_OUT" '"ok":true' "emoji tapback"

# Negative security check: sticker tapback without vaulted MMCS descriptor MUST fail closed
TB3_BAD_PAYLOAD="$(json_obj s:op:toggle_tapback s:chat_id:chat-e2e "s:guid:$WIRE_GUID" s:reaction:sticker:stk-missing)"
set +e
TB3_BAD="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$TB3_BAD_PAYLOAD")"
TB3_BAD_RC=$?
set -e
[[ "$TB3_BAD_RC" -ne 0 ]] || { echo "Expected missing-descriptor sticker tapback to fail closed, got: $TB3_BAD" >&2; exit 1; }
assert_contains "$TB3_BAD" '"ok":false' "missing sticker descriptor rejected"

# Prepare real MMCS v1 encrypted sticker inside Rust vault (opaque key_handle only; zero raw key over IPC)
MMCS_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"mmcs_upload","plaintext_b64":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=","filename":"aurora-sticker.png","use_v2":false}')"
assert_contains "$MMCS_OUT" '"ok":true' "mmcs_upload"
STK_KEY_HANDLE="$(json_get "$MMCS_OUT" "result.key_handle")"
STK_SIG_HEX="$(json_get "$MMCS_OUT" "result.file_sig_hex")"
STK_SIZE="$(json_get "$MMCS_OUT" "result.ciphertext_size")"
[[ "$STK_KEY_HANDLE" == mmcs-key-* ]] || { echo "Expected opaque mmcs-key-* handle, got '$STK_KEY_HANDLE'" >&2; exit 1; }

STICKER_OBJ="$(json_obj \
    s:attachment_guid:stk-e2e-42 \
    s:filename:aurora-sticker.png \
    s:mime_type:image/png \
    s:mmcs_url:https://p01-content.icloud.com/enclave/stk-e2e-42 \
    "s:mmcs_signature_hex:$STK_SIG_HEX" \
    "s:key_handle:$STK_KEY_HANDLE" \
    "i:file_size:$STK_SIZE")"
TB3_PAYLOAD="$(json_obj s:op:toggle_tapback s:chat_id:chat-e2e "s:guid:$WIRE_GUID" s:reaction:sticker:stk-e2e-42 "j:sticker:$STICKER_OBJ")"
TB3_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$TB3_PAYLOAD")"
assert_contains "$TB3_OUT" '"ok":true' "sticker tapback"
SNAP_TB="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"get_snapshot"}')"
assert_contains "$SNAP_TB" '"tag":"sticker:stk-e2e-42"' "snapshot sticker tapback"
echo "[PASS] Classic, custom emoji, fail-closed sticker guard, and MMCS-vaulted sticker tapbacks verified end-to-end"

# 7. Edit + FTS5 Search + Re-render ENCL verification
EDIT_PAYLOAD="$(json_obj s:op:edit_message s:chat_id:chat-e2e "s:guid:$WIRE_GUID" "s:new_text:Edited Quantum Signal E2E")"
EDIT_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$EDIT_PAYLOAD")"
assert_contains "$EDIT_OUT" '"ok":true' "edit_message"
SEARCH_HIT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"search_messages","query":"Quantum","chat_id":"chat-e2e"}')"
assert_contains "$SEARCH_HIT" '"count":1' "FTS5 hit after edit"
assert_contains "$SEARCH_HIT" "$WIRE_GUID" "FTS5 guid match"
"$UI_CLIENT_BIN" --sync-render "$IMAGENT_SOCK" --chat chat-e2e --out-binary "$SCENE_BIN" >/dev/null
"$GLASS_HOST_BIN" "$SCENE_BIN" --expect-min-glass 4 --expect-text "Edited Quantum Signal E2E" >/dev/null
echo "[PASS] Message edit + FTS5 search + updated ENCL binary render verified"

# 8. Unsend + FTS5 scrub verification
UNSEND_PAYLOAD="$(json_obj s:op:unsend_message s:chat_id:chat-e2e "s:guid:$WIRE_GUID")"
UNSEND_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$UNSEND_PAYLOAD")"
assert_contains "$UNSEND_OUT" '"ok":true' "unsend_message"
SEARCH_AFTER="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"search_messages","query":"Quantum","chat_id":"chat-e2e"}')"
assert_contains "$SEARCH_AFTER" '"count":0' "FTS5 scrubbed after unsend"
echo "[PASS] Unsend + FTS5 content scrub verified"

# 9. Send Later: schedule -> reschedule -> cancel
NOW_S="$(date +%s)"
SL_PAYLOAD="$(json_obj s:op:schedule_send_later s:guid:tmp-sl-1 s:chat_id:chat-e2e "s:text:Scheduled morning ping" s:service:imessage "i:send_at_unix_s:$((NOW_S + 3600))")"
SL_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$SL_PAYLOAD")"
assert_contains "$SL_OUT" '"ok":true' "schedule_send_later"
SL_GUID="$(json_get "$SL_OUT" "guid")"
[[ -n "$SL_GUID" ]] || { echo "Expected confirmed send_later guid" >&2; exit 1; }
SNAP_SL="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"get_snapshot"}')"
assert_contains "$SNAP_SL" '"delivery":"scheduled"' "snapshot scheduled status"
RESCHED_PAYLOAD="$(json_obj s:op:reschedule_send_later s:chat_id:chat-e2e "s:guid:$SL_GUID" "i:new_send_at_unix_s:$((NOW_S + 7200))")"
RESCHED_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$RESCHED_PAYLOAD")"
assert_contains "$RESCHED_OUT" '"ok":true' "reschedule_send_later"
CANCEL_PAYLOAD="$(json_obj s:op:cancel_send_later s:chat_id:chat-e2e "s:guid:$SL_GUID")"
CANCEL_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$CANCEL_PAYLOAD")"
assert_contains "$CANCEL_OUT" '"ok":true' "cancel_send_later"
echo "[PASS] Send Later schedule -> reschedule -> cancel round-tripped end-to-end"

# 10. Focus / StatusKit round-trip (subscribe -> publish -> ingest -> query -> UI snapshot)
SK_SUB="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"statuskit_subscribe","handle_uri":"tel:+15550109999","channel_id":"chan-e2e-focus"}')"
assert_contains "$SK_SUB" '"ok":true' "statuskit_subscribe"
SK_PUB_PAYLOAD="$(json_obj s:op:statuskit_publish s:channel_id:chan-e2e-focus b:is_available:false s:focus_mode_id:com.apple.donotdisturb.mode.default "i:expires_at_unix_s:$((NOW_S + 1800))")"
SK_PUB="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$SK_PUB_PAYLOAD")"
assert_contains "$SK_PUB" '"ok":true' "statuskit_publish"
SK_BPLIST_B64="$(json_get "$SK_PUB" "result.update_bplist_b64")"
[[ -n "$SK_BPLIST_B64" ]] || { echo "Expected encrypted update_bplist_b64" >&2; exit 1; }
SK_ING_PAYLOAD="$(json_obj s:op:statuskit_ingest s:handle_uri:tel:+15550109999 "s:update_bplist_b64:$SK_BPLIST_B64")"
SK_ING="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" "$SK_ING_PAYLOAD")"
assert_contains "$SK_ING" '"ok":true' "statuskit_ingest"
SK_QRY="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"statuskit_query","handle_uri":"tel:+15550109999"}')"
assert_contains "$SK_QRY" '"is_available":false' "statuskit_query"
SNAP_FOCUS="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"get_snapshot"}')"
assert_contains "$SNAP_FOCUS" '"focus_silenced":true' "snapshot focus_silenced"
assert_contains "$SNAP_FOCUS" 'com.apple.donotdisturb.mode.default' "snapshot focus_mode_id"
RENDER_FOCUS="$("$UI_CLIENT_BIN" --sync-render "$IMAGENT_SOCK" --chat chat-e2e)"
assert_contains "$RENDER_FOCUS" '"focus_silenced_chats":1' "sync-render focus_silenced_chats"
echo "[PASS] Focus / StatusKit encrypted publish -> ingest -> query -> UI snapshot verified"

# 11. Contact Key Verification (KT) round-trip (proves real bridge state transition not_verified -> unavailable)
assert_contains "$SNAP_FOCUS" '"key_verification":"not_verified"' "pre-KT snapshot state"
KT_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"verify_contact_key","handle_uri":"tel:+15550109999"}')"
assert_contains "$KT_OUT" '"ok":true' "verify_contact_key"
SNAP_KT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"get_snapshot"}')"
assert_contains "$SNAP_KT" '"key_verification":"unavailable"' "post-KT snapshot state"
echo "[PASS] Contact Key Verification (KT) round-tripped end-to-end (not_verified -> unavailable)"

# 12. Graceful shutdown -> zero leftover sockets, zero zombie processes, durable WAL DB reopen with REAL bridge
SHUT_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK" '{"op":"shutdown"}')"
assert_contains "$SHUT_OUT" '"ok":true' "shutdown rpc"
wait "$IMAGENT_PID"
IMAGENT_PID=""
wait "$BRIDGE_PID"
BRIDGE_PID=""
[[ ! -e "$IMAGENT_SOCK" ]] || { echo "Leftover imagent socket: $IMAGENT_SOCK" >&2; exit 1; }
[[ ! -e "$BRIDGE_SOCK" ]] || { echo "Leftover bridge socket: $BRIDGE_SOCK" >&2; exit 1; }

REOPEN_STATUS="$("$IMAGENT_BIN" --status --db "$DB_PATH" --self "tel:+15550100000")"
assert_contains "$REOPEN_STATUS" '"ok":true' "WAL reopen status"
assert_contains "$REOPEN_STATUS" '"conversations":1' "WAL reopen conversations"
assert_contains "$REOPEN_STATUS" '"messages":2' "WAL reopen messages"

# Restart daemon + REAL enclave-crypto-bridge on the same WAL DB and verify Focus status & FTS5 scrub survived restart
BRIDGE_REOPEN_SOCK="$RUN_DIR/bridge-reopen.sock"
REOPEN_SOCK="$RUN_DIR/imagent-reopen.sock"
"$BRIDGE_BIN" \
    --socket "$BRIDGE_REOPEN_SOCK" \
    --max-connections 1 \
    --local-loopback \
    --self-handle "tel:+15550100000" \
    >"$RUN_DIR/bridge-reopen.log" 2>&1 &
BRIDGE_REOPEN_PID=$!
wait_for_socket "$BRIDGE_REOPEN_SOCK" "enclave-crypto-bridge (WAL reopen)" "$BRIDGE_REOPEN_PID"

"$IMAGENT_BIN" \
    --daemon \
    --bridge-socket "$BRIDGE_REOPEN_SOCK" \
    --db "$DB_PATH" \
    --socket "$REOPEN_SOCK" \
    --self "tel:+15550100000" \
    >"$RUN_DIR/imagent-reopen.log" 2>&1 &
IMAGENT_REOPEN_PID=$!
wait_for_socket "$REOPEN_SOCK" "enclave-imagent (WAL reopen)" "$IMAGENT_REOPEN_PID"
SNAP_REOPEN="$("$UI_CLIENT_BIN" --rpc "$REOPEN_SOCK" '{"op":"get_snapshot"}')"
assert_contains "$SNAP_REOPEN" '"focus_silenced":true' "WAL reopen focus_silenced"
assert_contains "$SNAP_REOPEN" 'com.apple.donotdisturb.mode.default' "WAL reopen focus_mode_id"
SEARCH_REOPEN="$("$UI_CLIENT_BIN" --rpc "$REOPEN_SOCK" '{"op":"search_messages","query":"Quantum","chat_id":"chat-e2e"}')"
assert_contains "$SEARCH_REOPEN" '"count":0' "WAL reopen FTS5 still scrubbed"
"$UI_CLIENT_BIN" --rpc "$REOPEN_SOCK" '{"op":"shutdown"}' >/dev/null
wait "$IMAGENT_REOPEN_PID"
IMAGENT_REOPEN_PID=""
wait "$BRIDGE_REOPEN_PID"
BRIDGE_REOPEN_PID=""
[[ ! -e "$REOPEN_SOCK" ]] || { echo "Leftover reopen imagent socket: $REOPEN_SOCK" >&2; exit 1; }
[[ ! -e "$BRIDGE_REOPEN_SOCK" ]] || { echo "Leftover reopen bridge socket: $BRIDGE_REOPEN_SOCK" >&2; exit 1; }
echo "[PASS] Clean shutdown, zero leftover sockets/zombies, WAL DB + Focus persistence verified across reopen with real bridge"

echo "=== Phase B: LiveRequired Default Fail-Closed & H3 Commit-After-Bridge Verification ==="
BRIDGE_SOCK_LIVE="$RUN_DIR/bridge-live.sock"
IMAGENT_SOCK_LIVE="$RUN_DIR/imagent-live.sock"
DB_PATH_LIVE="$RUN_DIR/imagent-live.db"

# Start enclave-crypto-bridge WITHOUT --local-loopback (default LiveRequired mode!)
"$BRIDGE_BIN" \
    --socket "$BRIDGE_SOCK_LIVE" \
    --max-connections 1 \
    --self-handle "tel:+15550100000" \
    >"$RUN_DIR/bridge-live.log" 2>&1 &
BRIDGE_LIVE_PID=$!
wait_for_socket "$BRIDGE_SOCK_LIVE" "enclave-crypto-bridge (LiveRequired)" "$BRIDGE_LIVE_PID"

"$IMAGENT_BIN" \
    --daemon \
    --bridge-socket "$BRIDGE_SOCK_LIVE" \
    --db "$DB_PATH_LIVE" \
    --socket "$IMAGENT_SOCK_LIVE" \
    --self "tel:+15550100000" \
    >"$RUN_DIR/imagent-live.log" 2>&1 &
IMAGENT_LIVE_PID=$!
wait_for_socket "$IMAGENT_SOCK_LIVE" "enclave-imagent (LiveRequired)" "$IMAGENT_LIVE_PID"

"$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK_LIVE" '{"op":"upsert_conversation","chat_id":"chat-live-failclosed","display_title":"Live Test","participant":"tel:+15550108888","is_known_sender":true}' >/dev/null

set +e
LIVE_SEND_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK_LIVE" '{"op":"send_message","guid":"tmp-live-1","chat_id":"chat-live-failclosed","text":"Must fail closed without APNs","service":"imessage"}')"
LIVE_SEND_RC=$?
set -e

[[ "$LIVE_SEND_RC" -ne 0 ]] || { echo "ERROR: LiveRequired send_message MUST fail closed, got rc=0: $LIVE_SEND_OUT" >&2; exit 1; }
assert_contains "$LIVE_SEND_OUT" '"ok":false' "LiveRequired ok=false"
assert_contains "$LIVE_SEND_OUT" 'not connected' "LiveRequired not connected reason"
assert_contains "$LIVE_SEND_OUT" 'TransportMode::LiveRequired' "LiveRequired mode reason"

# H3: Mutating RPCs MUST fail closed in LiveRequired mode with ZERO unintended local mutation!
NOW_LIVE="$(date +%s)"
SL_LIVE_PAYLOAD="$(json_obj s:op:schedule_send_later s:guid:tmp-live-sl s:chat_id:chat-live-failclosed "s:text:Should not schedule" s:service:imessage "i:send_at_unix_s:$((NOW_LIVE + 3600))")"
for mut_rpc in \
    "$SL_LIVE_PAYLOAD" \
    '{"op":"toggle_tapback","chat_id":"chat-live-failclosed","guid":"tmp-live-1","reaction":"classic:heart"}' \
    '{"op":"edit_message","chat_id":"chat-live-failclosed","guid":"tmp-live-1","new_text":"Should not edit"}' \
    '{"op":"unsend_message","chat_id":"chat-live-failclosed","guid":"tmp-live-1"}' \
    '{"op":"keep_audio","chat_id":"chat-live-failclosed","guid":"tmp-live-1"}'
do
    set +e
    MUT_OUT="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK_LIVE" "$mut_rpc")"
    MUT_RC=$?
    set -e
    [[ "$MUT_RC" -ne 0 ]] || { echo "ERROR: LiveRequired mutating RPC MUST fail closed: $mut_rpc -> $MUT_OUT" >&2; exit 1; }
    assert_contains "$MUT_OUT" '"ok":false' "H3 LiveRequired mutating RPC ok=false"
done

SNAP_LIVE="$("$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK_LIVE" '{"op":"get_snapshot"}')"
assert_contains "$SNAP_LIVE" '"delivery":"failed"' "LiveRequired delivery marked failed"
assert_contains "$SNAP_LIVE" '"text":"Must fail closed without APNs"' "H3 original text untouched"
assert_contains "$SNAP_LIVE" '"is_edited":false' "H3 edit not committed locally"
assert_contains "$SNAP_LIVE" '"is_unsent":false' "H3 unsend not committed locally"
assert_contains "$SNAP_LIVE" '"reactions":[]' "H3 tapback not committed locally"
if [[ "$SNAP_LIVE" == *'"delivery":"scheduled"'* || "$SNAP_LIVE" == *'"delivery":"saved"'* ]]; then
    echo "ERROR: H3 failed mutating RPC leaked local state into snapshot: $SNAP_LIVE" >&2
    exit 1
fi

"$UI_CLIENT_BIN" --rpc "$IMAGENT_SOCK_LIVE" '{"op":"shutdown"}' >/dev/null
wait "$IMAGENT_LIVE_PID"
IMAGENT_LIVE_PID=""
wait "$BRIDGE_LIVE_PID"
BRIDGE_LIVE_PID=""
[[ ! -e "$IMAGENT_SOCK_LIVE" ]] || { echo "Leftover LiveRequired imagent socket" >&2; exit 1; }
[[ ! -e "$BRIDGE_SOCK_LIVE" ]] || { echo "Leftover LiveRequired bridge socket" >&2; exit 1; }
echo "[PASS] LiveRequired default fails closed with zero synthetic confirmation, zero H3 local mutation & clean shutdown"

echo "=== Phase C: C3 Default --daemon Fail-Closed Without Bridge Socket ==="
EMPTY_XDG="$RUN_DIR/empty-xdg"
mkdir -p "$EMPTY_XDG"
chmod 700 "$EMPTY_XDG"
set +e
C3_OUT="$(XDG_RUNTIME_DIR="$EMPTY_XDG" "$IMAGENT_BIN" --daemon --db "$RUN_DIR/c3.db" --socket "$RUN_DIR/c3.sock" 2>&1)"
C3_RC=$?
set -e
[[ "$C3_RC" -ne 0 ]] || { echo "ERROR: --daemon without running bridge MUST fail closed, got rc=0: $C3_OUT" >&2; exit 1; }
assert_contains "$C3_OUT" "bridge socket path validation failed" "C3 fail-closed bridge socket validation error"
[[ ! -e "$RUN_DIR/c3.sock" ]] || { echo "ERROR: C3 failed daemon left behind $RUN_DIR/c3.sock" >&2; exit 1; }
echo "[PASS] C3 default --daemon fails closed when no real bridge is reachable (never silently mocks)"

echo "=== Phase D: Background Service, Windows & Notifications ==="
# DAEMON_BIN_DIR holds all five binaries, enclave-glass-gui included.
BIN_DIR="${DAEMON_BIN_DIR:-$ROOT_DIR/build}" python3 -u "$ROOT_DIR/scripts/e2e-daemon-test.py"

echo "ALL ENCLAVE STAGE 2 E2E INTEGRATION CHECKS PASSED!"
