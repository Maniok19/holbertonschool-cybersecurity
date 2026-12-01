#!/bin/bash
#
# 1-pam_audit.sh - PAM Configuration Audit Script
# Reports on current authentication settings for security assessment
#

set -o pipefail

PAM_DIR="/etc/pam.d"
LOGIN_DEFS="/etc/login.defs"
SSHD_CONFIG="/etc/ssh/sshd_config"

# Colors (disabled if not TTY)
if [ -t 1 ]; then
    RED=$'\033[0;31m'
    GREEN=$'\033[0;32m'
    YELLOW=$'\033[0;33m'
    NC=$'\033[0m'
else
    RED=""; GREEN=""; YELLOW=""; NC=""
fi

echo "=== PAM Configuration Audit ==="
echo

# ---------------------------------------------------------------------------
# Helper: check if a PAM module is present in a file
# ---------------------------------------------------------------------------
module_present() {
    local file="$1" module="$2"
    [ -r "$file" ] && grep -qE "^[^#]*${module}" "$file"
}

# ---------------------------------------------------------------------------
# Audit a single PAM file
# ---------------------------------------------------------------------------
audit_pam_file() {
    local pamfile="$1"
    local fullpath="$PAM_DIR/$pamfile"

    echo "$fullpath:"

    if [ ! -r "$fullpath" ]; then
        echo "  ${RED}[MISSING or unreadable]${NC}"
        echo
        return
    fi

    # Print active (non-comment, non-empty) lines
    local has_content=0
    while IFS= read -r line; do
        # Strip leading whitespace
        local trimmed="${line#"${line%%[![:space:]]*}"}"
        # Skip blank and comments
        [[ -z "$trimmed" || "$trimmed" == \#* ]] && continue
        has_content=1

        # Parse: type control module [args]
        local type control module args
        read -r type control module args <<< "$trimmed"

        # Strip leading path from module
        local modname="${module##*/}"

        case "$modname" in
            pam_unix.so)
                if [[ " $args " == *" nullok "* ]]; then
                    echo "  ${YELLOW}pam_unix.so: Standard password authentication (nullok - EMPTY PASSWORDS ALLOWED)${NC}"
                else
                    echo "  pam_unix.so: Standard password authentication"
                fi
                ;;
            pam_deny.so)
                echo "  pam_deny.so: Fallback deny"
                ;;
            pam_faillock.so)
                echo "  ${GREEN}pam_faillock.so: Account lockout module present${NC}"
                ;;
            pam_tally2.so)
                echo "  pam_tally2.so: Account lockout (legacy) present"
                ;;
            pam_pwquality.so|pam_cracklib.so)
                echo "  ${GREEN}${modname}: Password complexity enforcement${NC} (args: ${args:-none})"
                ;;
            pam_pwhistory.so)
                echo "  ${GREEN}pam_pwhistory.so: Password history enforcement${NC} (args: ${args:-none})"
                ;;
            pam_tacplus.so|pam_google_authenticator.so|pam_u2f.so|pam_oath.so|pam_duo.so)
                echo "  ${GREEN}${modname}: MFA module present${NC}"
                ;;
            pam_sss.so|pam_ldap.so|pam_krb5.so)
                echo "  ${modname}: Network/enterprise auth module"
                ;;
            @include|include|substack)
                echo "  $type $module"
                ;;
            *)
                echo "  $type $control $modname ${args:+($args)}"
                ;;
        esac
    done < "$fullpath"

    [ "$has_content" -eq 0 ] && echo "  ${YELLOW}[no active rules]${NC}"
    echo
}

# ---------------------------------------------------------------------------
# Section: common-auth / common-password / common-account / common-session
# ---------------------------------------------------------------------------
for f in common-auth common-password common-account common-session; do
    audit_pam_file "$f"
done

# ---------------------------------------------------------------------------
# Section: sshd PAM config
# ---------------------------------------------------------------------------
audit_pam_file "sshd"

# ---------------------------------------------------------------------------
# Section: Complexity / history enforcement summary (common-password)
# ---------------------------------------------------------------------------
echo "Complexity enforcement:"
if module_present "$PAM_DIR/common-password" "pam_pwquality.so" || \
   module_present "$PAM_DIR/common-password" "pam_cracklib.so"; then
    echo "  ${GREEN}ENABLED${NC}"
else
    echo "  ${RED}NONE${NC}"
fi

echo "History enforcement:"
if module_present "$PAM_DIR/common-password" "pam_pwhistory.so"; then
    echo "  ${GREEN}ENABLED${NC}"
else
    echo "  ${RED}NONE${NC}"
fi
echo

# ---------------------------------------------------------------------------
# Section: Account lockout
# ---------------------------------------------------------------------------
echo "Account Lockout:"
if module_present "$PAM_DIR/common-auth" "pam_faillock.so" || \
   module_present "$PAM_DIR/common-account" "pam_faillock.so"; then
    echo "  pam_faillock: ${GREEN}CONFIGURED${NC}"
    grep -hE "^[^#]*pam_faillock" "$PAM_DIR"/common-* 2>/dev/null | sed 's/^/    /'
else
    echo "  pam_faillock: ${RED}NOT CONFIGURED${NC}"
fi

if module_present "$PAM_DIR/common-auth" "pam_tally2.so" || \
   module_present "$PAM_DIR/common-account" "pam_tally2.so"; then
    echo "  pam_tally2: ${GREEN}CONFIGURED${NC}"
else
    echo "  pam_tally2: ${RED}NOT CONFIGURED${NC}"
fi
echo

# ---------------------------------------------------------------------------
# Section: Password aging (login.defs)
# ---------------------------------------------------------------------------
echo "Password Aging:"
if [ -r "$LOGIN_DEFS" ]; then
    get_def() {
        local key="$1"
        awk -v k="$key" '$1==k && $1 !~ /^#/ {print $2; found=1} END{if(!found) print ""}' "$LOGIN_DEFS"
    }
    max_days=$(get_def PASS_MAX_DAYS)
    min_days=$(get_def PASS_MIN_DAYS)
    warn_days=$(get_def PASS_WARN_AGE)

    max_days=${max_days:-unset}
    min_days=${min_days:-unset}
    warn_days=${warn_days:-unset}

    # Interpretation
    if [ "$max_days" = "unset" ]; then
        echo "  Default max days: unset (no expiry configured in login.defs)"
    elif [ "$max_days" -ge 99999 ] 2>/dev/null; then
        echo "  Default max days: ${max_days} (effectively disabled)"
    elif [ "$max_days" -gt 365 ] 2>/dev/null; then
        echo "  Default max days: ${max_days} (${YELLOW}exceeds 1 year${NC})"
    else
        echo "  Default max days: ${max_days}"
    fi

    echo "  Default min days: ${min_days}"
    echo "  Default warn days: ${warn_days}"
else
    echo "  ${RED}${LOGIN_DEFS} not readable${NC}"
fi
echo

# ---------------------------------------------------------------------------
# Section: SSH authentication
# ---------------------------------------------------------------------------
echo "SSH Authentication:"
if [ -r "$SSHD_CONFIG" ]; then
    # grab the *effective* (last) setting, ignoring comments
    ssh_get() {
        local key="$1"
        awk -v k="$key" '
            $0 ~ /^[[:space:]]*#/ { next }
            tolower($1)==tolower(k) { val=$2; found=1 }
            END { if(found) print val; else print "" }
        ' "$SSHD_CONFIG"
    }

    pw=$(ssh_get PasswordAuthentication)
    pk=$(ssh_get PubkeyAuthentication)
    # Only shown when explicitly set; sshd defaults vary by version
    cr=$(ssh_get ChallengeResponseAuthentication)
    [ -z "$cr" ] && cr=$(ssh_get KbdInteractiveAuthentication)

    if [ -z "$pw" ]; then
        echo "  PasswordAuthentication: ${YELLOW}not set (default yes on most distros - INSECURE)${NC}"
    elif [ "${pw,,}" = "yes" ]; then
        echo "  PasswordAuthentication: ${RED}${pw} (INSECURE)${NC}"
    else
        echo "  PasswordAuthentication: ${pw}"
    fi

    if [ -z "$pk" ]; then
        echo "  PubkeyAuthentication: ${YELLOW}not set (default yes)${NC}"
    else
        echo "  PubkeyAuthentication: ${pk}"
    fi

    if [ -z "$cr" ]; then
        echo "  ChallengeResponseAuthentication: not set (default no)"
    else
        echo "  ChallengeResponseAuthentication: ${cr}"
    fi
else
    echo "  ${RED}${SSHD_CONFIG} not readable${NC}"
fi
echo

# ---------------------------------------------------------------------------
# Summary / scoring
# ---------------------------------------------------------------------------
weak=0

# Complexity
module_present "$PAM_DIR/common-password" "pam_pwquality.so" || \
module_present "$PAM_DIR/common-password" "pam_cracklib.so" || weak=$((weak+1))

# History
module_present "$PAM_DIR/common-password" "pam_pwhistory.so" || weak=$((weak+1))

# Lockout
module_present "$PAM_DIR/common-auth" "pam_faillock.so" || \
module_present "$PAM_DIR/common-account" "pam_faillock.so" || \
module_present "$PAM_DIR/common-auth" "pam_tally2.so" || weak=$((weak+1))

# Password aging
if [ -r "$LOGIN_DEFS" ]; then
    pmax=$(awk '$1=="PASS_MAX_DAYS" && $1 !~ /^#/ {print $2}' "$LOGIN_DEFS")
    if [ -z "$pmax" ] || { [ "$pmax" -ge 99999 ] 2>/dev/null; }; then
        weak=$((weak+1))
    fi
fi

# SSH password auth
if [ -r "$SSHD_CONFIG" ]; then
    spw=$(awk '$0 !~ /^[[:space:]]*#/ && tolower($1)=="passwordauthentication"{v=tolower($2)} END{print v}' "$SSHD_CONFIG")
    if [ -z "$spw" ] || [ "$spw" = "yes" ]; then
        weak=$((weak+1))
    fi
fi

if [ "$weak" -eq 0 ]; then
    echo "Summary: Identity controls are ${GREEN}STRONG${NC}"
elif [ "$weak" -le 2 ]; then
    echo "Summary: Identity controls are ${YELLOW}MODERATE${NC} (${weak} issue(s))"
else
    echo "Summary: Identity controls are ${RED}WEAK${NC} (${weak} issue(s))"
fi
