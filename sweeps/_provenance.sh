# Sourced by the sweep scripts. Refuses to start a sweep from a working tree with uncommitted changes, or from a commit
# other than the tag the sweep claims (TAG), so the recorded commit identifies the evaluated code (PROVENANCE.md).
# ALLOW_DIRTY=1 overrides both checks for development runs; the override is recorded in run.jsonl ("dirty": true).
prov_check() {
  local dirty; dirty=$(git status --porcelain --ignore-submodules=dirty 2>/dev/null)
  if [ -n "$dirty" ] && [ -z "${ALLOW_DIRTY:-}" ]; then
    echo "REFUSED: working tree has uncommitted changes (set ALLOW_DIRTY=1 for a development run)"; echo "$dirty" | head -5; return 1
  fi
  if [ -z "${TAG:-}" ]; then
    [ -n "${ALLOW_DIRTY:-}" ] || { echo "REFUSED: set TAG to the checked-out tag"; return 1; }
    TAG=untagged
  elif [ -z "${ALLOW_DIRTY:-}" ]; then
    local tc; tc=$(git rev-parse -q --verify "refs/tags/$TAG^{commit}" 2>/dev/null)
    if [ "$tc" != "$(git rev-parse HEAD)" ]; then
      echo "REFUSED: TAG=$TAG is not checked out (HEAD $(git rev-parse --short HEAD), tag ${tc:0:7})"; return 1
    fi
  fi
  PROV_COMMIT=$(git rev-parse HEAD)
  PROV_DESCRIBE=$(git describe --tags --always --dirty --long 2>/dev/null)
  PROV_DIRTY=$([ -n "$dirty" ] && echo true || echo false)
}
