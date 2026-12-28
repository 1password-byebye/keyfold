#!/usr/bin/env bash
set -euo pipefail

# Build, archive, sign, and upload Keyfold iOS (+ AutoFill extension) to App Store Connect / TestFlight.
#
# Quick start (next time):
#   ./scripts/upload-ios-testflight.sh
#
# Credentials lookup order (highest to lowest):
#   1. Already-exported env vars: ASC_API_KEY_ID, ASC_API_ISSUER_ID, ASC_API_KEY_PATH
#   2. KEYFOLD_ASC_ENV_FILE (if set)
#   3. <repo-root>/.env (and main repo root .env when running inside a git worktree)
#   4. ~/.config/keyfold/appstore-connect.env
#   5. ~/.agents/skills/appstore-connect/env.sh or ~/.codex/skills/appstore-connect/env.sh
#
# Common options:
#   --version <X.Y[.Z]>     Override MARKETING_VERSION (default: from apps/apple/project.yml)
#   --build-number <N>      Override CURRENT_PROJECT_VERSION (default: auto-increment past ASC latest)
#   --skip-core             Skip rebuilding Rust KeyfoldCoreFFI.xcframework
#   --skip-upload           Archive and export IPA locally instead of uploading
#   --wait                  Wait for App Store Connect to finish processing the uploaded build
#   --group <name>          Add processed build to the named TestFlight beta group (implies --wait)
#   --whats-new <text>      Set TestFlight "What to Test" notes after processing (implies --wait)
#   --locale <code|all>     Locale for --whats-new (default: zh-Hans; use "all" for every localization)
#   --verbose               Show full xcodebuild output
#   -h, --help              Show this help

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APPLE_DIR="$ROOT_DIR/apps/apple"
PROJECT="$APPLE_DIR/Keyfold.xcodeproj"
PROJECT_YML="$APPLE_DIR/project.yml"
SCHEME="KeyfoldiOS"
CONFIGURATION="AppStore"
BUNDLE_ID="app.keyfold"
AUTOFILL_BUNDLE_ID="app.keyfold.autofill"

TEAM_ID="${KEYFOLD_APPLE_TEAM_ID:-K92KF5CD2Z}"
APP_PROFILE="${KEYFOLD_IOS_APP_PROFILE:-Keyfold iOS App Store}"
AUTOFILL_PROFILE="${KEYFOLD_IOS_AUTOFILL_PROFILE:-Keyfold AutoFill iOS App Store}"

VERSION_OVERRIDE="${KEYFOLD_VERSION:-}"
BUILD_NUMBER_OVERRIDE="${KEYFOLD_BUILD_NUMBER:-}"
SKIP_CORE="${KEYFOLD_SKIP_CORE:-0}"
SKIP_UPLOAD="${SKIP_UPLOAD:-0}"
WAIT_FOR_PROCESSING="${WAIT_FOR_PROCESSING:-0}"
TF_BETA_GROUP="${TF_BETA_GROUP:-}"
TF_WHATS_NEW="${TF_WHATS_NEW:-}"
TF_LOCALE="${TF_LOCALE:-zh-Hans}"
VERBOSE="${VERBOSE:-0}"
DERIVED_DATA="${DERIVED_DATA_PATH:-$ROOT_DIR/.build/ios-archive-derived-data}"

usage() {
  sed -n '4,26p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 1; }
      VERSION_OVERRIDE="$2"; shift 2 ;;
    --build-number)
      [[ $# -ge 2 ]] || { echo "error: --build-number requires a value" >&2; exit 1; }
      BUILD_NUMBER_OVERRIDE="$2"; shift 2 ;;
    --skip-core)
      SKIP_CORE=1; shift ;;
    --skip-upload)
      SKIP_UPLOAD=1; shift ;;
    --wait)
      WAIT_FOR_PROCESSING=1; shift ;;
    --group)
      [[ $# -ge 2 ]] || { echo "error: --group requires a value" >&2; exit 1; }
      TF_BETA_GROUP="$2"; WAIT_FOR_PROCESSING=1; shift 2 ;;
    --whats-new)
      [[ $# -ge 2 ]] || { echo "error: --whats-new requires a value" >&2; exit 1; }
      TF_WHATS_NEW="$2"; WAIT_FOR_PROCESSING=1; shift 2 ;;
    --locale)
      [[ $# -ge 2 ]] || { echo "error: --locale requires a value" >&2; exit 1; }
      TF_LOCALE="$2"; shift 2 ;;
    --verbose)
      VERBOSE=1; shift ;;
    -h|--help)
      usage 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage 1 ;;
  esac
done

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

expand_tilde() {
  local p="$1"
  case "$p" in
    "~") printf "%s" "$HOME" ;;
    "~/"*) printf "%s/%s" "$HOME" "${p#~/}" ;;
    *) printf "%s" "$p" ;;
  esac
}

load_asc_env() {
  # Preserve already-exported variables so env files never override caller input.
  local pre_key_id="${ASC_API_KEY_ID:-}"
  local pre_issuer_id="${ASC_API_ISSUER_ID:-}"
  local pre_key_path="${ASC_API_KEY_PATH:-}"

  local candidates=()
  if [[ -n "${KEYFOLD_ASC_ENV_FILE:-}" ]]; then
    candidates+=("$(expand_tilde "$KEYFOLD_ASC_ENV_FILE")")
  fi
  candidates+=("$ROOT_DIR/.env")

  # When running inside a git worktree, also check the main repository root `.env`.
  local git_common_dir=""
  if git_common_dir="$(git -C "$ROOT_DIR" rev-parse --git-common-dir 2>/dev/null)"; then
    if [[ "$git_common_dir" != /* ]]; then
      git_common_dir="$ROOT_DIR/$git_common_dir"
    fi
    local main_root
    main_root="$(cd "$git_common_dir/.." 2>/dev/null && pwd || true)"
    if [[ -n "$main_root" && "$main_root" != "$ROOT_DIR" ]]; then
      candidates+=("$main_root/.env")
    fi
  fi

  candidates+=(
    "$HOME/.config/keyfold/appstore-connect.env"
    "$HOME/.agents/skills/appstore-connect/env.sh"
    "$HOME/.codex/skills/appstore-connect/env.sh"
  )

  local loaded_file=""
  if [[ -z "$pre_key_id" || -z "$pre_issuer_id" || -z "$pre_key_path" ]]; then
    local f
    for f in "${candidates[@]}"; do
      if [[ -f "$f" ]]; then
        set -a
        # shellcheck disable=SC1090
        source "$f"
        set +a
        loaded_file="$f"
        break
      fi
    done
  fi

  [[ -n "$pre_key_id" ]] && ASC_API_KEY_ID="$pre_key_id"
  [[ -n "$pre_issuer_id" ]] && ASC_API_ISSUER_ID="$pre_issuer_id"
  [[ -n "$pre_key_path" ]] && ASC_API_KEY_PATH="$pre_key_path"

  if [[ -z "${ASC_API_KEY_PATH:-}" && -n "${ASC_API_KEY_ID:-}" ]]; then
    local default_p8="$HOME/.appstoreconnect/private_keys/AuthKey_${ASC_API_KEY_ID}.p8"
    if [[ -f "$default_p8" ]]; then
      ASC_API_KEY_PATH="$default_p8"
    fi
  fi

  if [[ -n "${ASC_API_KEY_PATH:-}" ]]; then
    ASC_API_KEY_PATH="$(expand_tilde "$ASC_API_KEY_PATH")"
  fi

  export ASC_API_KEY_ID="${ASC_API_KEY_ID:-}"
  export ASC_API_ISSUER_ID="${ASC_API_ISSUER_ID:-}"
  export ASC_API_KEY_PATH="${ASC_API_KEY_PATH:-}"

  if [[ -n "$loaded_file" ]]; then
    log_info "Loaded App Store Connect config from $loaded_file"
  fi
}

has_asc_credentials() {
  [[ -n "${ASC_API_KEY_ID:-}" && "${ASC_API_KEY_ID}" != "YOUR_KEY_ID" ]] && \
  [[ -n "${ASC_API_ISSUER_ID:-}" && "${ASC_API_ISSUER_ID}" != "YOUR_ISSUER_ID" ]] && \
  [[ -n "${ASC_API_KEY_PATH:-}" && -f "${ASC_API_KEY_PATH}" ]]
}

# Pure-stdlib + openssl helper for App Store Connect API calls (no external pip deps).
run_asc_helper() {
  python3 - "$@" <<'PY'
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://api.appstoreconnect.apple.com"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_to_raw_es256(der: bytes) -> bytes:
    # Parse ASN.1 SEQUENCE { INTEGER r, INTEGER s }
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("Invalid DER ECDSA signature")
    idx = 2
    if der[1] & 0x80:
        idx = 2 + (der[1] & 0x7F)
    if der[idx] != 0x02:
        raise ValueError("Expected INTEGER for r")
    r_len = der[idx + 1]
    r = der[idx + 2 : idx + 2 + r_len]
    idx = idx + 2 + r_len
    if der[idx] != 0x02:
        raise ValueError("Expected INTEGER for s")
    s_len = der[idx + 1]
    s = der[idx + 2 : idx + 2 + s_len]
    r = r.lstrip(b"\x00").rjust(32, b"\x00")
    s = s.lstrip(b"\x00").rjust(32, b"\x00")
    if len(r) != 32 or len(s) != 32:
        raise ValueError("Unexpected ES256 integer length")
    return r + s


def make_jwt() -> str:
    key_id = os.environ["ASC_API_KEY_ID"]
    issuer_id = os.environ["ASC_API_ISSUER_ID"]
    key_path = os.environ["ASC_API_KEY_PATH"]
    now = int(time.time())
    header = {"alg": "ES256", "kid": key_id, "typ": "JWT"}
    payload = {"iss": issuer_id, "iat": now, "exp": now + 900, "aud": "appstoreconnect-v1"}
    signing_input = (
        f"{b64url(json.dumps(header, separators=(',', ':')).encode())}."
        f"{b64url(json.dumps(payload, separators=(',', ':')).encode())}"
    ).encode("ascii")
    der_sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=signing_input,
        stderr=subprocess.PIPE,
    )
    raw_sig = der_to_raw_es256(der_sig)
    return f"{signing_input.decode('ascii')}.{b64url(raw_sig)}"


def asc_request(method: str, path: str, body=None):
    url = path if path.startswith("http") else f"{BASE}{path}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {make_jwt()}",
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"ASC API {method} {path} failed ({e.code}): {detail}") from e


def find_app_id(bundle_id: str) -> str:
    q = urllib.parse.urlencode({"filter[bundleId]": bundle_id, "limit": 10})
    resp = asc_request("GET", f"/v1/apps?{q}")
    for app in resp.get("data", []):
        if app.get("attributes", {}).get("bundleId") == bundle_id:
            return app["id"]
    raise RuntimeError(f"App with bundleId '{bundle_id}' not found in App Store Connect")


def parse_ver_tuple(v: str):
    return tuple(int(p) for p in v.split("."))


def cmd_preflight(bundle_id: str, marketing_version: str):
    app_id = find_app_id(bundle_id)

    # Check if an already-live App Store version is >= marketing_version.
    q_ver = urllib.parse.urlencode({"filter[platform]": "IOS", "limit": 50})
    vers = asc_request("GET", f"/v1/apps/{app_id}/appStoreVersions?{q_ver}").get("data", [])
    released_versions = [
        v["attributes"]["versionString"]
        for v in vers
        if v.get("attributes", {}).get("appStoreState")
        in ("READY_FOR_SALE", "PENDING_DEVELOPER_RELEASE", "PROCESSING_FOR_APP_STORE")
    ]
    highest_released = ""
    if released_versions:
        highest_released = max(released_versions, key=parse_ver_tuple)

    # Query highest numeric build number for this marketing version (and overall).
    q_builds = urllib.parse.urlencode({
        "filter[app]": app_id,
        "filter[preReleaseVersion.platform]": "IOS",
        "include": "preReleaseVersion",
        "sort": "-uploadedDate",
        "limit": 50,
    })
    builds_resp = asc_request("GET", f"/v1/builds?{q_builds}")
    pre_map = {
        inc["id"]: inc.get("attributes", {}).get("version", "")
        for inc in builds_resp.get("included", [])
        if inc.get("type") == "preReleaseVersions"
    }

    max_for_version = 0
    max_overall = 0
    for b in builds_resp.get("data", []):
        b_ver_str = str(b.get("attributes", {}).get("version", ""))
        if not b_ver_str.isdigit():
            continue
        b_num = int(b_ver_str)
        if b_num > max_overall:
            max_overall = b_num
        pre_id = b.get("relationships", {}).get("preReleaseVersion", {}).get("data", {}).get("id")
        if pre_map.get(pre_id) == marketing_version and b_num > max_for_version:
            max_for_version = b_num

    print(json.dumps({
        "app_id": app_id,
        "highest_released": highest_released,
        "max_build_for_version": max_for_version,
        "max_build_overall": max_overall,
    }))


def cmd_wait_and_configure(bundle_id: str, marketing_version: str, build_number: str, group_name: str, whats_new: str, locale: str):
    app_id = find_app_id(bundle_id)
    deadline = time.time() + 1800  # up to 30 minutes
    build = None
    last_state = None

    while time.time() < deadline:
        q = urllib.parse.urlencode({
            "filter[app]": app_id,
            "filter[version]": build_number,
            "filter[preReleaseVersion.version]": marketing_version,
            "filter[preReleaseVersion.platform]": "IOS",
            "limit": 10,
        })
        resp = asc_request("GET", f"/v1/builds?{q}")
        items = resp.get("data", [])
        if items:
            build = items[0]
            state = build.get("attributes", {}).get("processingState", "UNKNOWN")
            if state != last_state:
                print(f"[ASC] Build {marketing_version} ({build_number}) id={build['id']} state={state}", flush=True)
                last_state = state
            if state in ("VALID", "INVALID", "FAILED"):
                break
        else:
            upload_state = None
            try:
                uploads = asc_request("GET", f"/v1/apps/{app_id}/buildUploads?limit=10").get("data", [])
                for u in uploads:
                    ua = u.get("attributes", {})
                    if (
                        ua.get("platform") == "IOS"
                        and ua.get("cfBundleShortVersionString") == marketing_version
                        and str(ua.get("cfBundleVersion", "")) == build_number
                    ):
                        st_obj = ua.get("state") or {}
                        upload_state = st_obj.get("state")
                        errs = st_obj.get("errors") or []
                        if upload_state == "FAILED" or errs:
                            raise RuntimeError(f"App Store Connect rejected upload {u['id']}: {json.dumps(st_obj, ensure_ascii=False)}")
                        break
            except RuntimeError:
                raise
            except Exception:
                pass

            label = f"UPLOAD_{upload_state}" if upload_state else "WAITING_APPEAR"
            if last_state != label:
                if upload_state:
                    print(f"[ASC] Build upload {marketing_version} ({build_number}) state={upload_state} ...", flush=True)
                else:
                    print(f"[ASC] Waiting for build {marketing_version} ({build_number}) to appear ...", flush=True)
                last_state = label
        time.sleep(15)

    if not build:
        raise RuntimeError(f"Timed out waiting for build {marketing_version} ({build_number}) to appear on App Store Connect")

    attrs = build.get("attributes", {})
    state = attrs.get("processingState")
    build_id = build["id"]
    uses_encryption = attrs.get("usesNonExemptEncryption")

    if state != "VALID":
        raise RuntimeError(f"Build {build_id} ended in processingState={state}")

    print(f"[ASC] Build VALID: id={build_id}, usesNonExemptEncryption={uses_encryption}", flush=True)
    if uses_encryption is None:
        print("[ASC] Note: Export compliance is not yet set on this build (Missing Compliance in App Store Connect). Complete it in App Store Connect before TestFlight testing.", flush=True)

    if whats_new:
        locs = asc_request("GET", f"/v1/builds/{build_id}/betaBuildLocalizations?limit=50").get("data", [])
        if locale == "all":
            if locs:
                for loc in locs:
                    asc_request("PATCH", f"/v1/betaBuildLocalizations/{loc['id']}", {
                        "data": {"type": "betaBuildLocalizations", "id": loc["id"], "attributes": {"whatsNew": whats_new}}
                    })
            else:
                asc_request("POST", "/v1/betaBuildLocalizations", {
                    "data": {
                        "type": "betaBuildLocalizations",
                        "attributes": {"locale": "zh-Hans", "whatsNew": whats_new},
                        "relationships": {"build": {"data": {"type": "builds", "id": build_id}}},
                    }
                })
        else:
            matched = [l for l in locs if l.get("attributes", {}).get("locale") == locale]
            if matched:
                asc_request("PATCH", f"/v1/betaBuildLocalizations/{matched[0]['id']}", {
                    "data": {"type": "betaBuildLocalizations", "id": matched[0]["id"], "attributes": {"whatsNew": whats_new}}
                })
            else:
                asc_request("POST", "/v1/betaBuildLocalizations", {
                    "data": {
                        "type": "betaBuildLocalizations",
                        "attributes": {"locale": locale, "whatsNew": whats_new},
                        "relationships": {"build": {"data": {"type": "builds", "id": build_id}}},
                    }
                })
        print(f"[ASC] Updated What to Test ({locale})", flush=True)

    if group_name:
        groups = asc_request("GET", f"/v1/apps/{app_id}/betaGroups?limit=50").get("data", [])
        matched = [g for g in groups if g.get("attributes", {}).get("name") == group_name]
        if not matched:
            avail = ", ".join(g.get("attributes", {}).get("name", "") for g in groups) or "(none)"
            raise RuntimeError(f"Beta group '{group_name}' not found. Available groups: {avail}")
        group_id = matched[0]["id"]
        asc_request("POST", f"/v1/betaGroups/{group_id}/relationships/builds", {
            "data": [{"type": "builds", "id": build_id}]
        })
        print(f"[ASC] Added build {build_id} to TestFlight group '{group_name}' ({group_id})", flush=True)


def main():
    cmd = sys.argv[1]
    if cmd == "preflight":
        cmd_preflight(sys.argv[2], sys.argv[3])
    elif cmd == "wait":
        cmd_wait_and_configure(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7])
    else:
        raise SystemExit(f"Unknown helper command: {cmd}")


if __name__ == "__main__":
    main()
PY
}

# ---------------------------------------------------------------------------
# 1. Validate toolchain, signing, and credentials
# ---------------------------------------------------------------------------
log_info "Validating environment ..."

for cmd in xcodebuild python3 openssl plutil security; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    log_error "Required tool not found: $cmd"
    exit 1
  fi
done

if [[ ! -d "$PROJECT" ]]; then
  log_error "Xcode project not found at $PROJECT"
  exit 1
fi

if ! security find-identity -v -p codesigning | grep -q "Apple Distribution"; then
  log_error "No valid 'Apple Distribution' signing identity found in keychain."
  exit 1
fi

load_asc_env

if [[ "$SKIP_UPLOAD" != "1" ]]; then
  if ! has_asc_credentials; then
    log_error "Missing App Store Connect API credentials (ASC_API_KEY_ID, ASC_API_ISSUER_ID, ASC_API_KEY_PATH)."
    log_error "Copy .env.example -> .env (or ~/.config/keyfold/appstore-connect.env) and fill in your API key details."
    exit 1
  fi
fi

# ---------------------------------------------------------------------------
# 2. Resolve version and build number
# ---------------------------------------------------------------------------
BUILD_SETTINGS="$(xcodebuild -showBuildSettings -project "$PROJECT" -scheme "$SCHEME" -configuration "$CONFIGURATION" -sdk iphoneos 2>/dev/null)"
LOCAL_VERSION="$(printf "%s\n" "$BUILD_SETTINGS" | awk -F ' = ' '$1 ~ /^[[:space:]]*MARKETING_VERSION$/ {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit}')"
LOCAL_BUILD="$(printf "%s\n" "$BUILD_SETTINGS" | awk -F ' = ' '$1 ~ /^[[:space:]]*CURRENT_PROJECT_VERSION$/ {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit}')"

MARKETING_VERSION="${VERSION_OVERRIDE:-$LOCAL_VERSION}"
MARKETING_VERSION="${MARKETING_VERSION#v}"
MARKETING_VERSION="${MARKETING_VERSION%%-*}"

if [[ -z "$MARKETING_VERSION" ]]; then
  log_error "Could not determine MARKETING_VERSION"
  exit 1
fi

BUILD_NUMBER="${BUILD_NUMBER_OVERRIDE:-}"

if has_asc_credentials; then
  log_info "Checking App Store Connect status for $BUNDLE_ID ($MARKETING_VERSION) ..."
  if PREFLIGHT_JSON="$(run_asc_helper preflight "$BUNDLE_ID" "$MARKETING_VERSION" 2>&1)"; then
    PARSED="$(python3 - "$PREFLIGHT_JSON" "$MARKETING_VERSION" "$LOCAL_BUILD" <<'PY'
import json, sys
info = json.loads(sys.argv[1])
mv = sys.argv[2]
local_b = int(sys.argv[3]) if sys.argv[3].isdigit() else 1
rel = info.get("highest_released", "")
max_v = int(info.get("max_build_for_version", 0))

def parse(v):
    return tuple(int(p) for p in v.split("."))

blocked = "1" if (rel and parse(mv) <= parse(rel)) else "0"
next_build = max(local_b, max_v + 1) if max_v > 0 else local_b
print(f"{info['app_id']}|{rel}|{max_v}|{next_build}|{blocked}")
PY
)"
    IFS='|' read -r ASC_APP_ID ASC_RELEASED ASC_MAX_BUILD AUTO_BUILD VERSION_BLOCKED <<< "$PARSED"
    log_info "App Store Connect app ID: $ASC_APP_ID (latest build for $MARKETING_VERSION: ${ASC_MAX_BUILD:-0})"

    if [[ "$VERSION_BLOCKED" == "1" ]]; then
      log_error "MARKETING_VERSION $MARKETING_VERSION is not higher than already-released App Store version $ASC_RELEASED."
      log_error "Pass --version <newer> or bump MARKETING_VERSION in apps/apple/project.yml."
      exit 1
    fi

    if [[ -z "$BUILD_NUMBER" ]]; then
      BUILD_NUMBER="$AUTO_BUILD"
    elif [[ "$ASC_MAX_BUILD" -gt 0 && "$BUILD_NUMBER" -le "$ASC_MAX_BUILD" ]]; then
      log_warn "Requested build number $BUILD_NUMBER <= latest ASC build $ASC_MAX_BUILD for $MARKETING_VERSION; App Store Connect may reject duplicate build numbers."
    fi
  else
    log_warn "ASC preflight check failed: $PREFLIGHT_JSON"
    if [[ "$SKIP_UPLOAD" != "1" ]]; then
      exit 1
    fi
  fi
fi

if [[ -z "$BUILD_NUMBER" ]]; then
  BUILD_NUMBER="${LOCAL_BUILD:-1}"
fi

if ! [[ "$BUILD_NUMBER" =~ ^[1-9][0-9]*$ ]]; then
  log_error "BUILD_NUMBER must be a positive integer (got: $BUILD_NUMBER)"
  exit 1
fi

log_ok "Target build: Keyfold iOS v${MARKETING_VERSION} (build ${BUILD_NUMBER})"

# ---------------------------------------------------------------------------
# 3. Ensure Rust Core XCFramework is up to date
# ---------------------------------------------------------------------------
IOS_SLICE="$APPLE_DIR/Frameworks/KeyfoldCoreFFI.xcframework/ios-arm64/libkeyfold_ffi.a"
if [[ "$SKIP_CORE" == "1" ]]; then
  if [[ ! -f "$IOS_SLICE" ]]; then
    log_error "--skip-core specified, but $IOS_SLICE is missing."
    exit 1
  fi
  log_warn "Skipping Rust Core XCFramework rebuild (--skip-core)"
else
  log_info "Rebuilding Rust KeyfoldCoreFFI.xcframework (offline) ..."
  KEYFOLD_CARGO_OFFLINE=1 "$ROOT_DIR/scripts/build-apple-core.sh"
fi

# ---------------------------------------------------------------------------
# 4. Archive KeyfoldiOS (AppStore configuration)
# ---------------------------------------------------------------------------
RUN_STAMP="$(date +%Y%m%d-%H%M%S)"
RUN_DIR="$ROOT_DIR/dist/ios/${RUN_STAMP}-v${MARKETING_VERSION}-b${BUILD_NUMBER}"
ARCHIVE_PATH="$RUN_DIR/KeyfoldiOS.xcarchive"
EXPORT_PATH="$RUN_DIR/export"
EXPORT_PLIST="$RUN_DIR/ExportOptions.plist"
ARCHIVE_LOG="$RUN_DIR/archive.log"
EXPORT_LOG="$RUN_DIR/export.log"

mkdir -p "$RUN_DIR" "$DERIVED_DATA"

log_info "Archiving $SCHEME ($CONFIGURATION) -> ${ARCHIVE_PATH#$ROOT_DIR/} ..."
ARCHIVE_START="$(date +%s)"

ARCHIVE_CMD=(
  xcodebuild
  -project "$PROJECT"
  -scheme "$SCHEME"
  -configuration "$CONFIGURATION"
  -sdk iphoneos
  -destination "generic/platform=iOS"
  -derivedDataPath "$DERIVED_DATA"
  -archivePath "$ARCHIVE_PATH"
  "MARKETING_VERSION=$MARKETING_VERSION"
  "CURRENT_PROJECT_VERSION=$BUILD_NUMBER"
  archive
)

if [[ "$VERBOSE" == "1" ]]; then
  "${ARCHIVE_CMD[@]}" 2>&1 | tee "$ARCHIVE_LOG"
else
  if ! "${ARCHIVE_CMD[@]}" > "$ARCHIVE_LOG" 2>&1; then
    log_error "Archive failed — see ${ARCHIVE_LOG#$ROOT_DIR/}"
    grep -E "error:|ARCHIVE FAILED|fatal error:" "$ARCHIVE_LOG" | tail -n 25 >&2 || tail -n 30 "$ARCHIVE_LOG" >&2
    exit 1
  fi
fi

ARCHIVE_ELAPSED=$(( $(date +%s) - ARCHIVE_START ))
log_ok "Archive succeeded in ${ARCHIVE_ELAPSED}s"

# Verify embedded versions in both main app and AutoFill extension match.
APP_PLIST="$ARCHIVE_PATH/Products/Applications/KeyfoldiOS.app/Info.plist"
EXT_PLIST="$ARCHIVE_PATH/Products/Applications/KeyfoldiOS.app/PlugIns/KeyfoldiOSAutoFill.appex/Info.plist"

for p in "$APP_PLIST" "$EXT_PLIST"; do
  if [[ ! -f "$p" ]]; then
    log_error "Missing Info.plist in archive: $p"
    exit 1
  fi
done

APP_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP_PLIST")"
APP_BLD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP_PLIST")"
EXT_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$EXT_PLIST")"
EXT_BLD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$EXT_PLIST")"

log_info "Verified archive versions: app=${APP_VER} (${APP_BLD}), autofill=${EXT_VER} (${EXT_BLD})"
if [[ "$APP_VER" != "$MARKETING_VERSION" || "$APP_BLD" != "$BUILD_NUMBER" || "$EXT_VER" != "$MARKETING_VERSION" || "$EXT_BLD" != "$BUILD_NUMBER" ]]; then
  log_error "Archived bundle versions do not match requested ${MARKETING_VERSION} (${BUILD_NUMBER})"
  exit 1
fi

# ---------------------------------------------------------------------------
# 5. Export & Upload to App Store Connect / TestFlight
# ---------------------------------------------------------------------------
EXPORT_DEST="upload"
if [[ "$SKIP_UPLOAD" == "1" ]]; then
  EXPORT_DEST="export"
fi

cat > "$EXPORT_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>destination</key>
	<string>${EXPORT_DEST}</string>
	<key>manageAppVersionAndBuildNumber</key>
	<false/>
	<key>method</key>
	<string>app-store-connect</string>
	<key>provisioningProfiles</key>
	<dict>
		<key>${BUNDLE_ID}</key>
		<string>${APP_PROFILE}</string>
		<key>${AUTOFILL_BUNDLE_ID}</key>
		<string>${AUTOFILL_PROFILE}</string>
	</dict>
	<key>signingCertificate</key>
	<string>Apple Distribution</string>
	<key>signingStyle</key>
	<string>manual</string>
	<key>stripSwiftSymbols</key>
	<true/>
	<key>teamID</key>
	<string>${TEAM_ID}</string>
	<key>uploadSymbols</key>
	<true/>
</dict>
</plist>
EOF

EXPORT_CMD=(
  xcodebuild
  -exportArchive
  -archivePath "$ARCHIVE_PATH"
  -exportPath "$EXPORT_PATH"
  -exportOptionsPlist "$EXPORT_PLIST"
)

if [[ "$SKIP_UPLOAD" != "1" ]]; then
  EXPORT_CMD+=(
    -authenticationKeyPath "$ASC_API_KEY_PATH"
    -authenticationKeyID "$ASC_API_KEY_ID"
    -authenticationKeyIssuerID "$ASC_API_ISSUER_ID"
  )
  log_info "Exporting & uploading to App Store Connect (TestFlight) ..."
else
  log_warn "Skipping upload (--skip-upload); exporting IPA locally ..."
fi

EXPORT_START="$(date +%s)"
if [[ "$VERBOSE" == "1" ]]; then
  "${EXPORT_CMD[@]}" 2>&1 | tee "$EXPORT_LOG"
else
  if ! "${EXPORT_CMD[@]}" > "$EXPORT_LOG" 2>&1; then
    log_error "Export/upload failed — see ${EXPORT_LOG#$ROOT_DIR/}"
    grep -E "error:|EXPORT FAILED|UPLOAD FAILED|ITMS-|Error Domain=" "$EXPORT_LOG" | tail -n 30 >&2 || tail -n 40 "$EXPORT_LOG" >&2
    exit 1
  fi
fi

EXPORT_ELAPSED=$(( $(date +%s) - EXPORT_START ))

if [[ "$SKIP_UPLOAD" == "1" ]]; then
  log_ok "Local export succeeded in ${EXPORT_ELAPSED}s -> ${EXPORT_PATH#$ROOT_DIR/}"
  ls -lh "$EXPORT_PATH"
  exit 0
fi

log_ok "Uploaded Keyfold iOS v${MARKETING_VERSION} (build ${BUILD_NUMBER}) to App Store Connect in ${EXPORT_ELAPSED}s"

# ---------------------------------------------------------------------------
# 6. Optional: Wait for processing, set What to Test, add to Beta Group
# ---------------------------------------------------------------------------
if [[ "$WAIT_FOR_PROCESSING" == "1" ]]; then
  log_info "Waiting for App Store Connect to process build ${MARKETING_VERSION} (${BUILD_NUMBER}) ..."
  run_asc_helper wait "$BUNDLE_ID" "$MARKETING_VERSION" "$BUILD_NUMBER" "$TF_BETA_GROUP" "$TF_WHATS_NEW" "$TF_LOCALE"
fi

echo ""
log_ok "Done! Keyfold iOS v${MARKETING_VERSION} (build ${BUILD_NUMBER}) uploaded."
log_info "Logs & archive: ${RUN_DIR#$ROOT_DIR/}"
