#!/bin/bash
# Render the packaged config.yaml from the checked-in example template.
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
    echo "usage: $0 TEMPLATE OUTPUT [CONTROL_PLANE_URL] [CONTROL_PLANE_REGISTER_TOKEN]" >&2
    exit 2
fi

template="$1"
output="$2"
control_plane_url="${3:-}"
register_token="${4:-}"
succeeded=0
output_touched=0

cleanup() {
    if [ "$succeeded" -ne 1 ] && [ "$output_touched" -eq 1 ]; then
        rm -f "$output"
    fi
}
trap cleanup EXIT

if [ ! -f "$template" ]; then
    echo "ERROR: config template not found: $template" >&2
    exit 1
fi

validate_value() {
    local name="$1" value="$2"
    local newline=$'\n' carriage_return=$'\r' tab=$'\t'
    local double_quote="\"" backslash="\\" interpolation="\${"
    if [[ "$value" == *"$newline"* || "$value" == *"$carriage_return"* || "$value" == *"$tab"* ||
          "$value" == *"$double_quote"* || "$value" == *"$backslash"* || "$value" == *"$interpolation"* ]]; then
        echo "ERROR: $name contains characters that cannot be written safely to config.yaml" >&2
        return 1
    fi
}

replace_exact_line() {
    local file="$1" old="$2" new="$3"
    local tmp="${file}.tmp.$$"
    if ! OLD="$old" NEW="$new" awk '
        { if ($0 == ENVIRON["OLD"]) { print ENVIRON["NEW"]; found=1; next } print }
        END { if (!found) exit 42 }
    ' "$file" > "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if ! mv "$tmp" "$file"; then
        rm -f "$tmp"
        return 1
    fi
}

if [ -n "$control_plane_url" ]; then
    validate_value CONTROL_PLANE_URL "$control_plane_url"
fi
if [ -n "$register_token" ]; then
    validate_value CONTROL_PLANE_REGISTER_TOKEN "$register_token"
fi

cp "$template" "$output"
output_touched=1

if [ -n "$control_plane_url" ]; then
    if ! replace_exact_line "$output" \
        '  base_url: "https://manage.example.com:18081"' \
        "  base_url: \"${control_plane_url}\""; then
        echo "ERROR: config template is missing the expected exact base_url line; refusing to emit a package with the example address" >&2
        exit 1
    fi
fi

if [ -n "$register_token" ]; then
    if ! replace_exact_line "$output" \
        '  register_token: ""' \
        "  register_token: \"${register_token}\""; then
        echo "ERROR: config template is missing the expected exact register_token line; refusing to emit a package with an empty token" >&2
        exit 1
    fi
fi

succeeded=1
