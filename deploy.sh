#!/usr/bin/env bash
# Safe zero-interruption deploy / restart for gigbotic-managed-relay.
#
# Flow:
#   1. Acquire exclusive flock (/tmp/gigbotic-managed-relay-deploy.lock).
#   2. Optionally pull latest main (unless --skip-pull).
#   3. Run syntax + unit test gate BEFORE draining so broken code never touches prod.
#   4. Enter drain mode via POST http://127.0.0.1:${UI_PORT}/api/drain (pauses new webhook
#      intake while keeping active Docker containers & egress proxy 100% untouched).
#   5. Wait until activeRuns == 0, queuedRuns == 0, and zero gigbotic-job-* containers exist.
#      (If aborted or timed out, EXIT/INT/TERM trap automatically resumes webhook intake.)
#   6. Restart ONLY PM2 process `gigbotic-managed-relay` and verify HTTP 200 healthy.

set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$APP_DIR"

# Ensure user-local node / pm2 binaries are on PATH even under non-login shells.
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"

APP_NAME="${PM2_APP_NAME:-gigbotic-managed-relay}"
UI_PORT="${UI_PORT:-3450}"
HEALTH_URL="http://127.0.0.1:${UI_PORT}/api/health"
DRAIN_URL="http://127.0.0.1:${UI_PORT}/api/drain"
LOCK_FILE="/tmp/${APP_NAME}-deploy.lock"

SKIP_PULL=0
SKIP_TESTS=0
DRAIN_TIMEOUT_SEC="${DRAIN_TIMEOUT_SEC:-1800}"
POLL_INTERVAL_SEC="${POLL_INTERVAL_SEC:-2}"

usage() {
  cat <<EOF
Usage: ./deploy.sh [options]

Options:
  --skip-pull             Skip 'git pull --ff-only origin main'
  --no-test               Skip pre-drain 'node --test tests/*.test.mjs' gate
  --timeout <seconds>     Max seconds to wait for active jobs to finish (default: ${DRAIN_TIMEOUT_SEC})
  --poll-interval <sec>   Seconds between drain health checks (default: ${POLL_INTERVAL_SEC})
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-pull)
      SKIP_PULL=1
      shift
      ;;
    --no-test)
      SKIP_TESTS=1
      shift
      ;;
    --timeout)
      DRAIN_TIMEOUT_SEC="${2:?Missing value for --timeout}"
      shift 2
      ;;
    --poll-interval)
      POLL_INTERVAL_SEC="${2:?Missing value for --poll-interval}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[deploy] Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    echo "[deploy] Another deploy is already in progress (lock: $LOCK_FILE)." >&2
    exit 1
  fi
fi

if ! command -v node >/dev/null 2>&1; then
  echo "[deploy] ERROR: 'node' not found on PATH ($PATH)." >&2
  exit 1
fi
if ! command -v pm2 >/dev/null 2>&1; then
  echo "[deploy] ERROR: 'pm2' not found on PATH ($PATH)." >&2
  exit 1
fi

if [[ "$SKIP_PULL" -eq 0 ]]; then
  echo "[deploy] Pulling latest origin/main..."
  git pull --ff-only origin main
else
  echo "[deploy] Skipping git pull (--skip-pull)."
fi

COMMIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
echo "[deploy] Target revision: ${COMMIT_SHA}"

echo "[deploy] Running syntax check..."
node --check "$APP_DIR/server.mjs"

if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "[deploy] Running pre-drain test suite..."
  node --test "$APP_DIR"/tests/*.test.mjs
else
  echo "[deploy] Skipping test suite (--no-test)."
fi

count_job_containers() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "0"
    return
  fi
  local out
  if ! out="$(docker ps -q --filter "name=gigbotic-job-" 2>/dev/null)"; then
    echo "0"
    return
  fi
  if [[ -z "$out" ]]; then
    echo "0"
  else
    printf '%s\n' "$out" | wc -l | tr -d ' '
  fi
}

parse_health_fields() {
  node -e '
    let raw = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (c) => { raw += c; });
    process.stdin.on("end", () => {
      try {
        const d = JSON.parse(raw);
        const jobs = Array.isArray(d.activeJobIds) ? d.activeJobIds.map((id) => String(id).replace(/\|/g, "")).join(",") : "";
        process.stdout.write([
          d.ok ? "1" : "0",
          String(d.pid ?? ""),
          d.draining ? "1" : "0",
          String(Number(d.activeRuns ?? 0)),
          String(Number(d.queuedRuns ?? 0)),
          String(Number(d.webhooksConnected ?? 0)),
          String(Number(d.webhooksTotal ?? 0)),
          jobs,
        ].join("|") + "\n");
      } catch {
        process.stdout.write("0||0|-1|-1|0|0|\n");
      }
    });
  '
}

DRAIN_ACTIVE=0
resume_drain_on_abort() {
  if [[ "$DRAIN_ACTIVE" -eq 1 ]]; then
    echo ""
    echo "[deploy] Aborted while draining — resuming webhook intake automatically..." >&2
    curl -fsS --max-time 5 \
      -X POST \
      -H "Content-Type: application/json" \
      -d '{"draining":false,"reason":"deploy-aborted"}' \
      "$DRAIN_URL" >/dev/null 2>&1 || true
    DRAIN_ACTIVE=0
  fi
}
trap resume_drain_on_abort EXIT INT TERM

OLD_PID=""
if INITIAL_HEALTH="$(curl -fsS --max-time 5 "$HEALTH_URL" 2>/dev/null)"; then
  IFS='|' read -r H_OK OLD_PID _H_DRAIN H_ACTIVE H_QUEUED _H_CONN _H_TOT H_JOBS < <(printf '%s' "$INITIAL_HEALTH" | parse_health_fields)
  if [[ "$H_OK" == "1" ]]; then
    echo "[deploy] Current relay PID=${OLD_PID:-unknown} (activeRuns=${H_ACTIVE}, queuedRuns=${H_QUEUED}). Entering drain mode..."
    DRAIN_TMP="$(mktemp)"
    DRAIN_HTTP_CODE="$(curl -sS --max-time 10 \
      -o "$DRAIN_TMP" \
      -w '%{http_code}' \
      -X POST \
      -H "Content-Type: application/json" \
      -d '{"draining":true,"reason":"deploy.sh"}' \
      "$DRAIN_URL")"
    DRAIN_RESP="$(cat "$DRAIN_TMP")"
    rm -f "$DRAIN_TMP"

    if [[ "$DRAIN_HTTP_CODE" == "401" || "$DRAIN_HTTP_CODE" == "404" ]]; then
      DOCKER_ACTIVE="$(count_job_containers)"
      if [[ "$H_ACTIVE" == "0" && "$H_QUEUED" == "0" && "$DOCKER_ACTIVE" == "0" ]]; then
        echo "[deploy] Running relay predates /api/drain (HTTP ${DRAIN_HTTP_CODE}) and is currently idle — proceeding with bootstrap restart."
      else
        echo "[deploy] ERROR: Running relay predates /api/drain (HTTP ${DRAIN_HTTP_CODE}) while jobs are active (activeRuns=${H_ACTIVE}, queuedRuns=${H_QUEUED}, dockerContainers=${DOCKER_ACTIVE}). Refusing to interrupt active jobs." >&2
        exit 1
      fi
    elif [[ "$DRAIN_HTTP_CODE" != "200" ]]; then
      echo "[deploy] ERROR: POST /api/drain returned HTTP ${DRAIN_HTTP_CODE}: ${DRAIN_RESP}" >&2
      exit 1
    else
      DRAIN_ACTIVE=1
      IFS='|' read -r D_OK _D_PID D_DRAINING D_ACTIVE D_QUEUED _D_CONN _D_TOT D_JOBS < <(printf '%s' "$DRAIN_RESP" | parse_health_fields)
      if [[ "$D_OK" != "1" || "$D_DRAINING" != "1" ]]; then
        echo "[deploy] ERROR: Failed to enter drain mode: $DRAIN_RESP" >&2
        exit 1
      fi

      START_TS="$(date +%s)"
      while true; do
        CURR_HEALTH="$(curl -fsS --max-time 5 "$HEALTH_URL")"
        IFS='|' read -r C_OK _C_PID _C_DRAIN C_ACTIVE C_QUEUED _C_CONN _C_TOT C_JOBS < <(printf '%s' "$CURR_HEALTH" | parse_health_fields)
        DOCKER_ACTIVE="$(count_job_containers)"

        if [[ "$C_OK" == "1" && "$C_ACTIVE" == "0" && "$C_QUEUED" == "0" && "$DOCKER_ACTIVE" == "0" ]]; then
          echo "[deploy] Relay is completely idle (activeRuns=0, queuedRuns=0, dockerContainers=0). Safe to restart!"
          break
        fi

        NOW_TS="$(date +%s)"
        ELAPSED="$((NOW_TS - START_TS))"
        if [[ "$ELAPSED" -ge "$DRAIN_TIMEOUT_SEC" ]]; then
          echo "[deploy] ERROR: Timed out after ${ELAPSED}s waiting for running jobs to finish (activeRuns=${C_ACTIVE}, queuedRuns=${C_QUEUED}, dockerContainers=${DOCKER_ACTIVE}, activeJobIds=[${C_JOBS}])." >&2
          exit 1
        fi

        echo "[deploy] Draining... activeRuns=${C_ACTIVE} queuedRuns=${C_QUEUED} dockerContainers=${DOCKER_ACTIVE} activeJobIds=[${C_JOBS}] (${ELAPSED}s/${DRAIN_TIMEOUT_SEC}s)"
        sleep "$POLL_INTERVAL_SEC"
      done
    fi
  fi
else
  echo "[deploy] Relay health endpoint not reachable on port ${UI_PORT}; proceeding directly to PM2 start/restart."
fi

# Clear trap before restarting into a fresh non-draining process.
DRAIN_ACTIVE=0

if pm2 describe "$APP_NAME" >/dev/null 2>&1; then
  echo "[deploy] Restarting PM2 app '${APP_NAME}'..."
  pm2 restart "$APP_NAME" --update-env
else
  echo "[deploy] Starting PM2 app '${APP_NAME}' from ecosystem.config.cjs..."
  pm2 start "$APP_DIR/ecosystem.config.cjs" --update-env
fi
pm2 save >/dev/null 2>&1 || true

echo "[deploy] Waiting for '${APP_NAME}' health verification on ${HEALTH_URL}..."
READY=0
NEW_PID=""
NEW_CONN="0"
NEW_TOT="0"
for _ in $(seq 1 40); do
  if POST_HEALTH="$(curl -fsS --max-time 3 "$HEALTH_URL" 2>/dev/null)"; then
    IFS='|' read -r P_OK NEW_PID P_DRAIN _P_ACT _P_Q NEW_CONN NEW_TOT _P_JOBS < <(printf '%s' "$POST_HEALTH" | parse_health_fields)
    if [[ "$P_OK" == "1" && "$P_DRAIN" == "0" ]]; then
      if [[ -z "$OLD_PID" || "$NEW_PID" != "$OLD_PID" ]]; then
        READY=1
        break
      fi
    fi
  fi
  sleep 0.5
done

if [[ "$READY" -ne 1 ]]; then
  echo "[deploy] ERROR: '${APP_NAME}' did not pass post-restart health check within 20s." >&2
  pm2 logs "$APP_NAME" --lines 30 --nostream >&2 || true
  exit 1
fi

echo "[deploy] SUCCESS: ${APP_NAME} is live on revision ${COMMIT_SHA} (PID ${OLD_PID:-none} -> ${NEW_PID}, draining=false, webhooks=${NEW_CONN}/${NEW_TOT} connected)."
