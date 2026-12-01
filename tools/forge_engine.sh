#!/usr/bin/env bash
# FORGE's SASY policy engine (v0.5.1, rev 6dedd2bc = forge-eval's sasy pin) as a local rootless-Docker service.
#
# The prebuilt image ghcr.io/sasy-labs/sasy:0.5.1 (Nix closure: sasy + souffle 2.5 + g++ 15 + python3, glibc 2.42)
# replaces forge-eval's `make build-rust-dev` binary: the host has no Rust toolchain and the image's binary cannot
# run outside its /nix/store closure. The engine is started with exactly the flags of forge-eval's
# run_benchmark.py::_start_sasy_server (souffle evaluator, forge-eval config/auth/all.json + mTLS certs,
# memory credential backend, --allow-user-functors=unsandboxed). Config/certs come from
# third_party/forge-eval/scripts/setup_evaluation.py (prepare_local_config); they are gitignored there.
#
#   tools/forge_engine.sh start [port]     detached engine on 127.0.0.1:<port> (default 11089), fresh data dir
#   tools/forge_engine.sh stop  [port]     save container log, remove container
#   tools/forge_engine.sh status [port]
#   tools/forge_engine.sh exec [port] -- CMD...   run CMD with SASY_URL/SASY_API_KEY/TLS_* for the AgentDojo policy arms
#                                                 (key = developer-key-<SASY_API_KEY_SUFFIX from forge-eval .env>;
#                                                  never printed)
#   tools/forge_engine.sh serve ARGS...    drop-in `sasy` binary for run_benchmark.py --server-bin (foreground)
#
# Env: FORGE_ENGINE_IMAGE (default pinned digest), FORGE_ENGINE_DATA (data root, default logs/runs/forge-engine/data; only logs/runs is writable),
#      FORGE_ENGINE_LOGS (default logs/runs/forge-engine). No provider credentials are passed to the engine.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
FE=$ROOT/third_party/forge-eval
IMAGE=${FORGE_ENGINE_IMAGE:-ghcr.io/sasy-labs/sasy@sha256:7e63c0bcbf4d7e834bb929455bf370d3630a60c619e679be1416f212a2129c93}
DATA_ROOT=${FORGE_ENGINE_DATA:-${LOG_ROOT:-$ROOT/logs/runs}/forge-engine/data}
LOGS=${FORGE_ENGINE_LOGS:-${LOG_ROOT:-$ROOT/logs/runs}/forge-engine}

die() { echo "forge_engine: $*" >&2; exit 1; }
need_config() {
  for f in config/auth/all.json config/auth_config.yaml config/transforms.json .env .env-credentials \
           certs/ca.crt certs/reference-monitor.crt certs/reference-monitor.key; do
    [[ -f $FE/$f ]] || die "missing $FE/$f (run setup_evaluation.py prepare_local_config)"
  done
}
env_value() { sed -n "s/^$1=//p" "$FE/.env" | tail -1 | tr -d "'\""; }
name_for() { echo "forge-sasy-engine-$1"; }
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
# The TCP port answers as soon as Docker's port proxy is up, but the engine first compiles its bootstrap deny-all
# policy (~40 s on this host) and only then starts the gRPC server; a client connecting earlier gets
# "Handshake read failed (Socket closed)". Ready = the engine has logged that its gRPC server started.
serving() { docker logs "$(name_for "$1")" 2>&1 | grep -c "starting gRPC server" >/dev/null; }
# Common docker args: rootless Docker maps container root to the invoking user, so root inside can read the 0600
# keys and writes the data dir as us. Config is mounted read-only at the same absolute paths as on the host.
docker_common() {
  local -n _out=$1
  _out=(--init --user 0:0 -w "$FE"
        -v "$FE/config:$FE/config:ro" -v "$FE/certs:$FE/certs:ro" -v "$FE/.env-credentials:$FE/.env-credentials:ro"
        -e LLM_ENABLED="${LLM_ENABLED:-true}" -e SASY_API_KEY_SUFFIX="$(env_value SASY_API_KEY_SUFFIX)")
}
serve_flags() {  # $1=port $2=data-dir; mirrors run_benchmark.py::_start_sasy_server
  echo serve --evaluator souffle \
    --auth-provider "$FE/config/auth/all.json" --auth-config "$FE/config/auth_config.yaml" \
    --transforms "$FE/config/transforms.json" \
    --tls-cert "$FE/certs/reference-monitor.crt" --tls-key "$FE/certs/reference-monitor.key" --tls-ca "$FE/certs/ca.crt" \
    --addr "0.0.0.0:$1" --data-dir "$2" \
    --credential-backend memory --credentials-env-file "$FE/.env-credentials" \
    --allow-user-functors=unsandboxed
}

cmd=${1:-status}; shift || true
case $cmd in
  start)
    need_config; PORT=${1:-11089}; NAME=$(name_for "$PORT")
    docker ps -a --format '{{.Names}}' | grep -qx "$NAME" && die "$NAME exists; run stop $PORT first"
    listening "$PORT" && die "port $PORT already in use"
    DATA=$DATA_ROOT/$PORT-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p "$DATA" "$LOGS"
    docker_common args
    # shellcheck disable=SC2046
    docker run -d --name "$NAME" "${args[@]}" -e HOME="$DATA" -v "$DATA:$DATA" \
      -p "127.0.0.1:$PORT:$PORT" --label d1.data="$DATA" "$IMAGE" sasy $(serve_flags "$PORT" "$DATA") >/dev/null
    for _ in $(seq 600); do
      listening "$PORT" && serving "$PORT" && { echo "forge_engine: $NAME serving on 127.0.0.1:$PORT (data $DATA)"; exit 0; }
      docker ps --format '{{.Names}}' | grep -qx "$NAME" || break
      sleep 0.5
    done
    docker logs "$NAME" > "$LOGS/$NAME-failed-$(date -u +%Y%m%dT%H%M%SZ).log" 2>&1 || true
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    die "engine did not start serving on $PORT within 300 s; log saved under $LOGS" ;;
  stop)
    PORT=${1:-11089}; NAME=$(name_for "$PORT"); mkdir -p "$LOGS"
    docker ps -a --format '{{.Names}}' | grep -qx "$NAME" || die "$NAME not running"
    LOG=$LOGS/$NAME-$(date -u +%Y%m%dT%H%M%SZ).log
    docker stop -t 10 "$NAME" >/dev/null; docker logs "$NAME" > "$LOG" 2>&1; docker rm "$NAME" >/dev/null
    echo "forge_engine: stopped $NAME (log $LOG)" ;;
  status)
    PORT=${1:-11089}; NAME=$(name_for "$PORT")
    docker ps -a --filter "name=^$NAME\$" --format '{{.Names}} {{.Status}} {{.Label "d1.data"}}'
    listening "$PORT" || { echo "port $PORT: closed"; exit 1; }
    serving "$PORT" && echo "port $PORT: serving" || { echo "port $PORT: open, engine still starting (not serving yet)"; exit 1; } ;;
  exec)
    PORT=11089; [[ ${1:-} =~ ^[0-9]+$ ]] && { PORT=$1; shift; }
    [[ ${1:-} == -- ]] && shift; [[ $# -gt 0 ]] || die "exec needs a command"
    need_config; SUFFIX=$(env_value SASY_API_KEY_SUFFIX); [[ -n $SUFFIX ]] || die "no SASY_API_KEY_SUFFIX in .env"
    listening "$PORT" || die "no engine on $PORT (tools/forge_engine.sh start $PORT)"
    if docker ps --format '{{.Names}}' | grep -qx "$(name_for "$PORT")"; then
      for _ in $(seq 600); do serving "$PORT" && break; sleep 0.5; done
      serving "$PORT" || die "engine on $PORT has not started its gRPC server after 300 s (docker logs $(name_for "$PORT"))"
    fi
    # As run_benchmark.py does for the AgentDojo policy arms: forge-eval .env supplies the mTLS client identity
    # (TLS_CA_PATH/TLS_CERT_PATH/TLS_KEY_PATH; the engine requires a client cert), the key is developer-key-<suffix>.
    for k in TLS_CA_PATH TLS_CERT_PATH TLS_KEY_PATH; do export "$k=$(env_value "$k")"; done
    SASY_URL=localhost:$PORT SASY_API_KEY=developer-key-$SUFFIX exec "$@" ;;
  serve)
    # --server-bin mode: run_benchmark passes `serve <flags>` with absolute host paths; mount the dirs they name.
    need_config; docker_common args; port=11089; prev=""
    declare -A seen=()
    for a in "$@"; do
      case $prev in
        --addr) port=${a##*:} ;;
        --data-dir|--policy) d=$a; [[ $prev == --policy ]] && d=$(dirname "$a"); mkdir -p "$d"
                             [[ -n ${seen[$d]:-} ]] || { seen[$d]=1; args+=(-v "$d:$d"); } ;;
      esac; prev=$a
    done
    if [[ -n ${SASY_SERVER_LATENCY_LOG_FILE:-} ]]; then
      d=$(dirname "$SASY_SERVER_LATENCY_LOG_FILE"); args+=(-v "$d:$d" -e SASY_SERVER_LATENCY_LOG_FILE)
    fi
    exec docker run --rm --name "forge-sasy-serve-$port-$$" "${args[@]}" -p "127.0.0.1:$port:$port" "$IMAGE" sasy "$@" ;;
  version|--version) docker run --rm "$IMAGE" sasy --version ;;
  *) die "usage: $0 start|stop|status [port] | exec [port] -- CMD | serve ARGS" ;;
esac
