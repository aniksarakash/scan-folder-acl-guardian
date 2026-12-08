#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# check-sanitised.sh
#
# This repository documents a real security remediation carried out on a real
# corporate network. Everything published here is a sanitised reconstruction:
# the domain, the server name, the service account, the share path and every
# user name are placeholders. This script is the automated guard that keeps it
# that way.
#
# It deliberately greps for CLASSES of secret rather than for the specific real
# values it is protecting. A checker that hard-codes "never commit ACMECORP"
# has itself committed ACMECORP. Patterns leak nothing.
#
# Exit 0 = clean, 1 = something that looks like production data is tracked.
# ---------------------------------------------------------------------------
set -uo pipefail

SELF='tools/check-sanitised.sh'
fail=0
report() { printf '\n\033[31mFAIL\033[0m  %s\n' "$1"; fail=1; }
pass()   { printf '\033[32mok\033[0m    %s\n' "$1"; }

# Only ever inspect files git actually tracks. Anything ignored is, by
# definition, not being published. The checker excludes itself: its own
# patterns describe the things it is looking for.
mapfile -t scan < <(git ls-files | grep -v "^${SELF}$")
if [ "${#scan[@]}" -eq 0 ]; then
    echo "No tracked files to scan; nothing to check."
    exit 0
fi

# grep -I skips UTF-16 as binary, so those files are scanned as decoded copies.
decoded=$(mktemp -d) || exit 1
trap 'rm -rf "$decoded"' EXIT
for i in "${!scan[@]}"; do
    file="${scan[$i]}"
    case "$(head -c 2 "$file" | od -An -tx1 | tr -d ' \n')" in
        fffe|feff)
            mkdir -p "$decoded/$(dirname "$file")"
            if ! iconv -f UTF-16 -t UTF-8 "$file" > "$decoded/$file"; then
                echo "Cannot decode $file."
                exit 1
            fi
            scan[$i]="$decoded/$file"
            ;;
    esac
done

check() {
    local label="$1" pattern="$2"
    local hits
    hits=$(grep -InE "$pattern" "${scan[@]}" 2>/dev/null || true)
    if [ -n "$hits" ]; then
        report "$label"
        printf '%s\n' "$hits" | head -20
    else
        pass "$label"
    fi
}

# --- 1. Domain SIDs --------------------------------------------------------
# A machine-local SID (S-1-5-18, S-1-5-32-544) is a public constant and fine.
# An S-1-5-21 SID with four sub-authorities identifies a real domain and a real
# account inside it, and is never fine.
check "no domain account SIDs (S-1-5-21-...)" \
      'S-1-5-21-[0-9]{5,}-[0-9]+-[0-9]+-[0-9]+'

# --- 2. Credentials --------------------------------------------------------
check "no assigned password literals" \
      '(password|passwd|pwd|secret|apikey|api_key|token)[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"'[:space:]{$][^"'"'"']{3,}'

check "no PowerShell plaintext credential construction" \
      'ConvertTo-SecureString[[:space:]]+["'"'"'][^"'"'"'$]{4,}'

# --- 3. Real identities ----------------------------------------------------
# The only addresses that may appear are the author's GitHub noreply alias and
# the RFC 2606 reserved example domains. grep -E has no negative lookahead, so
# this matches every address and then subtracts the allowed ones.
emails=$(grep -IohE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' "${scan[@]}" 2>/dev/null \
    | sort -u \
    | grep -vE '@(users\.noreply\.github\.com|example\.(com|org|net)|contoso\.com|localhost)$' \
    || true)
if [ -n "$emails" ]; then
    report "third-party email address(es) in tracked files"
    printf '  %s\n' "$emails"
else
    pass "no third-party email addresses"
fi

# --- 4. Approved placeholders only -----------------------------------------
# Every DOMAIN\user string in the published tree must use the documented
# placeholder domain, a well-known built-in authority, a REPLACE-ME token from
# the scheduled-task template, or one of the deliberately-unresolvable names the
# test suite uses to exercise the "name is not an account" paths.
bad_domains=$(grep -IohE '\b[A-Z][A-Z0-9-]{2,}\\[A-Za-z]' "${scan[@]}" 2>/dev/null \
    | sed -E 's/\\.*$//' \
    | grep -vE '^(CONTOSO|BUILTIN|NT|AUTHORITY|DOMAIN|SERVER|COMPUTERNAME|USERDOMAIN|MYDOMAIN|FILE-SRV01|HOSTNAME|NOSUCH|NOSUCHDOMAIN|REPLACE-ME-[A-Z-]+)$' \
    | sort -u || true)
if [ -n "$bad_domains" ]; then
    report "unexpected NetBIOS domain name(s) in tracked files"
    printf '  %s\n' "$bad_domains"
else
    pass "only placeholder domain names (CONTOSO / BUILTIN / NT AUTHORITY)"
fi

# --- 5. Operational artefacts ----------------------------------------------
artefacts=$(git ls-files | grep -iE '\.(log|png|jpe?g|bmp|evtx|pfx|p12|key|pem)$' || true)
if [ -n "$artefacts" ]; then
    report "operational artefacts are tracked (logs/screenshots/keys)"
    printf '  %s\n' "$artefacts"
else
    pass "no logs, screenshots or key material tracked"
fi

echo
if [ "$fail" -ne 0 ]; then
    echo "Sanitisation check FAILED. Do not push."
    exit 1
fi
echo "Sanitisation check passed over ${#scan[@]} tracked file(s)."
