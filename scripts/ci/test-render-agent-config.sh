#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RENDERER="$ROOT/scripts/render-agent-config.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

write_template() {
    cat > "$1" <<'EOF'
control_plane:
  enabled: true
  base_url: "https://manage.example.com:18081"
  register_token: ""
EOF
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

template="$WORK/template.yaml"
output="$WORK/config.yaml"
write_template "$template"

url='https://control.example.com:18081/base?a=1&b=2|literal'
token='mrt_token&with|characters'
bash "$RENDERER" "$template" "$output" "$url" "$token"
grep -Fqx "  base_url: \"${url}\"" "$output" || fail "base_url was not replaced"
grep -Fqx "  register_token: \"${token}\"" "$output" || fail "register_token was not replaced"
grep -Fqx '  base_url: "https://manage.example.com:18081"' "$template" || fail "template was modified"

actual="$WORK/actual-config.yaml"
bash "$RENDERER" "$ROOT/etc/config.yaml.example" "$actual" "$url" "$token"
grep -Fqx "  base_url: \"${url}\"" "$actual" || fail "real template base_url was not replaced"
grep -Fqx "  register_token: \"${token}\"" "$actual" || fail "real template register_token was not replaced"

no_values="$WORK/no-values.yaml"
bash "$RENDERER" "$template" "$no_values"
cmp "$template" "$no_values" || fail "empty values should copy the template"

missing_url="$WORK/missing-url.yaml"
cat > "$missing_url" <<'EOF'
control_plane:
  base_url: "https://changed.example.com"
  register_token: ""
EOF
if bash "$RENDERER" "$missing_url" "$output" "https://control.example.com" "token" 2>/dev/null; then
    fail "template drift for base_url was accepted"
fi
[ ! -e "$output" ] || fail "failed render left output behind"

missing_token="$WORK/missing-token.yaml"
cat > "$missing_token" <<'EOF'
control_plane:
  base_url: "https://manage.example.com:18081"
  register_token: "changed"
EOF
if bash "$RENDERER" "$missing_token" "$output" "https://control.example.com" "token" 2>/dev/null; then
    fail "template drift for register_token was accepted"
fi
[ ! -e "$output" ] || fail "failed token render left output behind"

if bash "$RENDERER" "$template" "$output" $'https://bad.example\nnext' '' 2>/dev/null; then
    fail "newline in URL was accepted"
fi
if bash "$RENDERER" "$template" "$output" 'https://bad.example"quote' '' 2>/dev/null; then
    fail "quote in URL was accepted"
fi
if bash "$RENDERER" "$template" "$output" 'https://bad.example/${SECRET}' '' 2>/dev/null; then
    fail "config interpolation syntax was accepted"
fi
[ ! -e "$output" ] || fail "rejected value left output behind"

echo "render-agent-config tests passed"
