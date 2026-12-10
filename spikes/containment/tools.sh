# Pinned-tool helpers for the spike's scripts (sourced, not executed).
# Needs PINS (path of pins.json) and optionally PYTHON. Tested by
# tests/test_spike_scripts.py.
# shellcheck shell=bash
PY="${PYTHON:-${PY:-python3}}"

die() { echo "FAIL: $*" >&2; exit 1; }

pin_sha() {  # pin_sha <downloads key>
  "$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["downloads"][sys.argv[2]]["sha256"].removeprefix("sha256:"))' "$PINS" "$1"
}
pin_url() {
  "$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["downloads"][sys.argv[2]]["url"])' "$PINS" "$1"
}

check_sha() {  # check_sha <file> <sha256>
  local got
  got="$(sha256sum "$1" | cut -c1-64)"
  [ "$got" = "$2" ] || die "sha256 of $1 is $got, pinned $2"
}

# tool <name> <downloads key> <existing candidate>: echo a verified binary path.
tool() {
  local name="$1" key="$2" candidate="$3" sha
  sha="$(pin_sha "$key")"
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    if [ "$(sha256sum "$candidate" | cut -c1-64)" = "$sha" ]; then
      echo "$candidate"
      return
    fi
    echo "note: $candidate is not the pinned $name; using the pinned download" >&2
  fi
  local dir
  dir="$(mktemp -d "${TMPDIR:-/tmp}/br-$name-XXXXXX")"
  curl -fsSL -o "$dir/$name.download" "$(pin_url "$key")"
  check_sha "$dir/$name.download" "$sha"
  if [[ "$key" == *.tar.gz ]]; then
    tar -xzf "$dir/$name.download" -C "$dir" "$name"
  else
    mv "$dir/$name.download" "$dir/$name"
  fi
  chmod 0755 "$dir/$name"
  echo "$dir/$name"
}

