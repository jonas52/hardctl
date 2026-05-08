#!/usr/bin/env bash
# =============================================================================
#  HARDCTL v4.0 — Linux Server Hardening Tool
#  Distributions : Rocky Linux, RHEL, Fedora, Ubuntu, Debian
#  Références    : CIS Benchmark, NIST SP 800-123, ANSSI Linux
# =============================================================================
#  Usage: bash hardctl.sh [OPTIONS]
#    -p, --profile PROFILE  cis1|cis2|nist|minimal|server|db|all
#    -m, --module  MODULE   ssh|network|auth|system|kernel|audit|files|crypto|services|scan
#    -c, --check            Audit uniquement — vérification réelle de l'état
#    -f, --fix              Corriger uniquement les points en échec (après --check)
#    -y, --yes              Pas de confirmation interactive
#    -r, --report FORMAT    Rapport : txt|html|json|all
#    -o, --output DIR       Répertoire de sortie (défaut: /var/log/hardctl)
#    -v, --verbose          Afficher les commandes exécutées
#    -h, --help             Afficher cette aide
# =============================================================================

set -uo pipefail
IFS=$'\n\t'

# ─── Couleurs ──────────────────────────────────────────────────────────────────
if [ -t 1 ] && command -v tput &>/dev/null && tput colors &>/dev/null; then
  RED=$(tput setaf 1)   GRN=$(tput setaf 2)   YLW=$(tput setaf 3)
  BLU=$(tput setaf 4)   MAG=$(tput setaf 5)   CYN=$(tput setaf 6)
  BOLD=$(tput bold)     DIM=$(tput dim)        RST=$(tput sgr0)
  RED_BG=$(tput setab 1); GRN_BG=$(tput setab 2); YLW_BG=$(tput setab 3)
else
  RED='' GRN='' YLW='' BLU='' MAG='' CYN=''
  BOLD='' DIM='' RST='' RED_BG='' GRN_BG='' YLW_BG=''
fi

# ─── Globals ───────────────────────────────────────────────────────────────────
VERSION="4.0"
LOGDIR="/var/log/hardctl"
TS=$(date +%Y%m%d-%H%M%S)
LOGFILE="${LOGDIR}/hardctl-${TS}.log"
BACKUP_DIR="${LOGDIR}/backups"
RESULTS_FILE="${LOGDIR}/results-${TS}.tsv"

OPT_PROFILE="cis1"
OPT_CHECK_ONLY=false
OPT_FIX=false
OPT_MODULE=""
OPT_YES=false
OPT_REPORT=""
OPT_VERBOSE=false

PASS=0; FAIL=0; WARN=0; SKIP=0; ALREADY=0; TOTAL=0
START_TIME=$(date +%s)

# ─── Init ──────────────────────────────────────────────────────────────────────
mkdir -p "$LOGDIR" "$BACKUP_DIR" 2>/dev/null || true
> "$RESULTS_FILE" 2>/dev/null || true

# ─── Logging ───────────────────────────────────────────────────────────────────
log()  { echo "$(date '+%H:%M:%S') $*" >> "$LOGFILE"; }

ok() {
  echo "${GRN}  [✓] PASS${RST}  $1"
  log "[PASS]  $1"
  PASS=$((PASS+1)); TOTAL=$((TOTAL+1))
  echo -e "${2:-ok}\tPASS\t$1\t${3:-}\t${4:-}\t${5:-}" >> "$RESULTS_FILE"
}
fail() {
  echo "${RED}  [✗] FAIL${RST}  $1"
  [ -n "${6:-}" ] && echo "       ${DIM}↳ ${6}${RST}"
  log "[FAIL]  $1"
  FAIL=$((FAIL+1)); TOTAL=$((TOTAL+1))
  echo -e "${2:-fail}\tFAIL\t$1\t${3:-}\t${4:-}\t${5:-}" >> "$RESULTS_FILE"
}
warn() {
  echo "${YLW}  [!] WARN${RST}  $1"
  log "[WARN]  $1"
  WARN=$((WARN+1)); TOTAL=$((TOTAL+1))
  echo -e "${2:-warn}\tWARN\t$1\t${3:-}\t${4:-}\t${5:-}" >> "$RESULTS_FILE"
}
done_() {
  echo "${CYN}  [=] DONE${RST}  $1 ${DIM}(déjà appliqué)${RST}"
  log "[DONE]  $1"
  ALREADY=$((ALREADY+1)); TOTAL=$((TOTAL+1))
  echo -e "${2:-done}\tDONE\t$1\t${3:-}\t${4:-}\t${5:-}" >> "$RESULTS_FILE"
}
skip() { echo "${DIM}  [-] SKIP  $1${RST}"; log "[SKIP]  $1"; SKIP=$((SKIP+1)); }
info() { echo "${CYN}  [i]${RST}       $1"; log "[INFO]  $1"; }
step() { echo; echo "${BOLD}${BLU}══ $1 ══${RST}"; log ""; log "=== $1 ==="; }
verb() { $OPT_VERBOSE && echo "${DIM}         \$ $1${RST}" || true; }

backup() {
  local f="$1"
  [ -f "$f" ] && cp -p "$f" "${BACKUP_DIR}/$(basename "$f").${TS}.bak" 2>/dev/null || true
}

# ─── Détection distro ─────────────────────────────────────────────────────────
detect_distro() {
  if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_NAME="${PRETTY_NAME:-unknown}"
    DISTRO_VERSION="${VERSION_ID:-0}"
  else
    DISTRO_ID="unknown"; DISTRO_NAME="Unknown"; DISTRO_VERSION="0"
  fi
  case "$DISTRO_ID" in
    rocky|rhel|ol|centos) PKG="dnf"; FAMILY="rhel"; FIREWALL="firewalld"; MAC="selinux" ;;
    fedora)               PKG="dnf"; FAMILY="rhel"; FIREWALL="firewalld"; MAC="selinux" ;;
    ubuntu)               PKG="apt"; FAMILY="debian"; FIREWALL="ufw";     MAC="apparmor" ;;
    debian)               PKG="apt"; FAMILY="debian"; FIREWALL="ufw";     MAC="apparmor" ;;
    *)
      echo "${RED}Distribution non supportée: $DISTRO_ID${RST}"
      echo "Supportées: Rocky Linux, RHEL, Fedora, Ubuntu, Debian"
      exit 1 ;;
  esac
}

# ─── Bannière ─────────────────────────────────────────────────────────────────
banner() {
  clear
  echo "${BOLD}${CYN}"
  echo "  ██╗  ██╗ █████╗ ██████╗ ██████╗  ██████╗████████╗██╗     "
  echo "  ██║  ██║██╔══██╗██╔══██╗██╔══██╗██╔════╝╚══██╔══╝██║     "
  echo "  ███████║███████║██████╔╝██║  ██║██║        ██║   ██║     "
  echo "  ██╔══██║██╔══██║██╔══██╗██║  ██║██║        ██║   ██║     "
  echo "  ██║  ██║██║  ██║██║  ██║██████╔╝╚██████╗   ██║   ███████╗"
  echo "  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚═════╝   ╚═╝   ╚══════╝${RST}"
  echo
  echo "  ${BOLD}Linux Server Hardening Tool v${VERSION}${RST}  ${DIM}CIS · NIST SP 800-123 · ANSSI${RST}"
  echo "  ${DIM}────────────────────────────────────────────────────────────────${RST}"
  printf "  ${YLW}%-14s${RST}: ${BOLD}%s${RST}\n" "Distribution" "$DISTRO_NAME"
  printf "  ${YLW}%-14s${RST}: ${BOLD}%s (%s)${RST}\n" "Famille" "$FAMILY" "$PKG"
  printf "  ${YLW}%-14s${RST}: ${BOLD}%s${RST}\n" "Pare-feu" "$FIREWALL"
  printf "  ${YLW}%-14s${RST}: ${BOLD}%s${RST}\n" "Contrôle MAC" "$MAC"
  printf "  ${YLW}%-14s${RST}: ${BOLD}%s${RST}\n" "Profil" "$OPT_PROFILE"
  local mode
  if $OPT_CHECK_ONLY; then   mode="${YLW}AUDIT (lecture seule)${RST}"
  elif $OPT_FIX;       then  mode="${MAG}FIX (correction auto)${RST}"
  else                        mode="${GRN}APPLICATION${RST}"
  fi
  printf "  ${YLW}%-14s${RST}: %b\n" "Mode" "$mode"
  printf "  ${YLW}%-14s${RST}: ${BOLD}%s${RST}\n" "Log" "$LOGFILE"
  echo "  ${DIM}────────────────────────────────────────────────────────────────${RST}"
  echo
}

confirm() {
  $OPT_YES && return 0
  echo -n "  ${YLW}⚠  Continuer ? [o/N]${RST} "
  read -r ans
  [[ "$ans" =~ ^[oOyY]$ ]] || { echo "Annulé."; exit 0; }
}

# ─── check_rule ───────────────────────────────────────────────────────────────
# check_rule ID SEV CAT CIS "Description" "cmd_verify" "cmd_fix"
# cmd_verify : retourne 0 si la règle est déjà appliquée, 1 sinon
check_rule() {
  local id="$1" sev="$2" cat="$3" cis="$4" desc="$5" verify_cmd="$6" fix_cmd="$7"
  TOTAL=$((TOTAL+1))
  verb "VERIFY: $verify_cmd"

  local already_ok=false
  if eval "$verify_cmd" >> "$LOGFILE" 2>&1; then
    already_ok=true
  fi

  if $OPT_CHECK_ONLY; then
    if $already_ok; then
      done_ "$desc [CIS $cis]" "$id" "$cat" "$sev" "$cis"
    else
      fail  "$desc [CIS $cis]" "$id" "$cat" "$sev" "$cis" "Non appliqué — relancer avec -f pour corriger"
    fi
    return 0
  fi

  if $OPT_FIX && $already_ok; then
    skip "$desc — déjà OK"
    TOTAL=$((TOTAL-1)); SKIP=$((SKIP+1))
    return 0
  fi

  if $already_ok && ! $OPT_FIX; then
    done_ "$desc [CIS $cis]" "$id" "$cat" "$sev" "$cis"
    PASS=$((PASS-1)); ALREADY=$((ALREADY+1))
    return 0
  fi

  verb "FIX: $fix_cmd"
  if eval "$fix_cmd" >> "$LOGFILE" 2>&1; then
    ok "$desc [CIS $cis]" "$id" "$cat" "$sev" "$cis"
  else
    fail "$desc [CIS $cis]" "$id" "$cat" "$sev" "$cis" "Erreur — voir $LOGFILE"
  fi
}

# =============================================================================
# MODULES
# =============================================================================

module_ssh() {
  step "SSH — Sécurisation du démon SSH"
  local cfg="/etc/ssh/sshd_config"
  backup "$cfg"

  check_rule "ssh-root" "critical" "SSH" "5.2.2" \
    "Login root SSH désactivé" \
    "sshd -T 2>/dev/null | grep -qi '^permitrootlogin no'" \
    "sed -i 's/#PermitRootLogin.*/PermitRootLogin no/' $cfg
     sed -i 's/^PermitRootLogin yes/PermitRootLogin no/' $cfg
     grep -q 'PermitRootLogin no' $cfg || echo 'PermitRootLogin no' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-nopasswd" "high" "SSH" "5.2.4" \
    "Authentification par mot de passe SSH désactivée" \
    "sshd -T 2>/dev/null | grep -qi '^passwordauthentication no'" \
    "sed -i 's/#PasswordAuthentication.*/PasswordAuthentication no/' $cfg
     sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' $cfg
     grep -q 'PasswordAuthentication no' $cfg || echo 'PasswordAuthentication no' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-maxauth" "high" "SSH" "5.2.5" \
    "MaxAuthTries <= 4" \
    "sshd -T 2>/dev/null | awk '/^maxauthtries/{if(\$2+0<=4)exit 0; exit 1}'" \
    "sed -i 's/#MaxAuthTries.*/MaxAuthTries 3/' $cfg
     sed -i 's/^MaxAuthTries [0-9]*/MaxAuthTries 3/' $cfg
     grep -q 'MaxAuthTries' $cfg || echo 'MaxAuthTries 3' >> $cfg
     sed -i 's/#LoginGraceTime.*/LoginGraceTime 30/' $cfg
     grep -q 'LoginGraceTime' $cfg || echo 'LoginGraceTime 30' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-x11" "medium" "SSH" "5.2.6" \
    "X11 Forwarding désactivé" \
    "sshd -T 2>/dev/null | grep -qi '^x11forwarding no'" \
    "sed -i 's/X11Forwarding yes/X11Forwarding no/' $cfg
     grep -q 'X11Forwarding no' $cfg || echo 'X11Forwarding no' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-timeout" "medium" "SSH" "5.2.5" \
    "Timeout de session SSH configuré (ClientAliveInterval)" \
    "sshd -T 2>/dev/null | grep -qi '^clientaliveinterval [1-9]'" \
    "grep -q 'ClientAliveInterval' $cfg || echo 'ClientAliveInterval 300' >> $cfg
     grep -q 'ClientAliveCountMax' $cfg || echo 'ClientAliveCountMax 0' >> $cfg
     grep -q 'MaxSessions' $cfg || echo 'MaxSessions 4' >> $cfg
     grep -q 'MaxStartups' $cfg || echo 'MaxStartups 10:30:60' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-ciphers" "medium" "SSH" "5.2.7" \
    "Algorithmes SSH modernes uniquement" \
    "sshd -T 2>/dev/null | grep -qi '^ciphers.*aes256-gcm'" \
    "grep -q '^Ciphers' $cfg || echo 'Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr' >> $cfg
     grep -q '^MACs' $cfg || echo 'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com' >> $cfg
     grep -q '^KexAlgorithms' $cfg || echo 'KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-banner" "low" "SSH" "5.2.8" \
    "Bannière légale SSH configurée" \
    "sshd -T 2>/dev/null | grep -qi '^banner /etc/issue'" \
    "printf '*%.0s' {1..75} > /etc/issue.net
     echo >> /etc/issue.net
     echo ' SYSTEME SECURISE — ACCES RESERVE AUX PERSONNES AUTORISEES' >> /etc/issue.net
     printf '*%.0s' {1..75} >> /etc/issue.net
     sed -i 's|#Banner.*|Banner /etc/issue.net|' $cfg
     grep -q '^Banner' $cfg || echo 'Banner /etc/issue.net' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-emptypass" "critical" "SSH" "5.2.9" \
    "PermitEmptyPasswords désactivé" \
    "sshd -T 2>/dev/null | grep -qi '^permitemptypasswords no'" \
    "grep -q 'PermitEmptyPasswords no' $cfg || echo 'PermitEmptyPasswords no' >> $cfg
     grep -q 'AllowAgentForwarding no' $cfg || echo 'AllowAgentForwarding no' >> $cfg
     grep -q 'PermitUserEnvironment no' $cfg || echo 'PermitUserEnvironment no' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"

  check_rule "ssh-pubkey" "high" "SSH" "5.2.4" \
    "PubkeyAuthentication activé" \
    "sshd -T 2>/dev/null | grep -qi '^pubkeyauthentication yes'" \
    "sed -i 's/#PubkeyAuthentication.*/PubkeyAuthentication yes/' $cfg
     grep -q 'PubkeyAuthentication yes' $cfg || echo 'PubkeyAuthentication yes' >> $cfg
     sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true)"
}

module_network() {
  step "RÉSEAU — Pare-feu et protection réseau"

  if [ "$FIREWALL" = "firewalld" ]; then
    check_rule "fw-active" "critical" "Réseau" "3.1.1" \
      "Firewalld actif et activé au démarrage" \
      "systemctl is-active --quiet firewalld && systemctl is-enabled --quiet firewalld" \
      "$PKG install -y firewalld >/dev/null 2>&1
       systemctl enable --now firewalld
       firewall-cmd --set-default-zone=drop --quiet
       firewall-cmd --add-service=ssh --permanent --quiet
       firewall-cmd --reload --quiet"
  else
    check_rule "fw-active" "critical" "Réseau" "3.1.1" \
      "UFW actif et configuré" \
      "ufw status 2>/dev/null | grep -q 'Status: active'" \
      "$PKG install -y ufw >/dev/null 2>&1
       ufw --force reset >/dev/null
       ufw default deny incoming >/dev/null
       ufw default allow outgoing >/dev/null
       ufw allow ssh >/dev/null
       ufw logging on >/dev/null
       ufw --force enable >/dev/null"
  fi

  check_rule "fail2ban" "high" "Réseau" "3.1.2" \
    "fail2ban installé et actif" \
    "systemctl is-active --quiet fail2ban" \
    "if [ '$FAMILY' = 'rhel' ]; then $PKG install -y epel-release >/dev/null 2>&1; fi
     $PKG install -y fail2ban >/dev/null 2>&1
     cat > /etc/fail2ban/jail.local << 'EOF'
[DEFAULT]
bantime  = 3600
findtime = 600
maxretry = 3
[sshd]
enabled = true
EOF
     systemctl enable --now fail2ban"

  check_rule "net-noforward" "high" "Réseau" "3.2.1" \
    "IP forwarding désactivé" \
    "sysctl net.ipv4.ip_forward 2>/dev/null | grep -q '= 0'" \
    "cat > /etc/sysctl.d/60-no-forwarding.conf << 'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.forwarding = 0
net.ipv6.conf.all.forwarding = 0
EOF
     sysctl -p /etc/sysctl.d/60-no-forwarding.conf >/dev/null 2>&1"

  check_rule "net-noredirect" "high" "Réseau" "3.2.2" \
    "Redirections ICMP désactivées" \
    "sysctl net.ipv4.conf.all.accept_redirects 2>/dev/null | grep -q '= 0'" \
    "cat > /etc/sysctl.d/61-network-hardening.conf << 'EOF'
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
EOF
     sysctl --system >/dev/null 2>&1"

  check_rule "net-syncookies" "medium" "Réseau" "3.2.3" \
    "SYN cookies TCP activés" \
    "sysctl net.ipv4.tcp_syncookies 2>/dev/null | grep -q '= 1'" \
    "echo 'net.ipv4.tcp_syncookies = 1' > /etc/sysctl.d/62-syncookies.conf
     sysctl -p /etc/sysctl.d/62-syncookies.conf >/dev/null 2>&1"

  check_rule "net-notelnet" "critical" "Réseau" "2.1.1" \
    "Telnet absent/désactivé" \
    "! systemctl is-active --quiet telnet.socket 2>/dev/null && ! command -v telnetd &>/dev/null" \
    "systemctl stop telnet.socket 2>/dev/null || true
     systemctl mask telnet.socket 2>/dev/null || true
     if [ '$PKG' = 'dnf' ]; then $PKG remove -y telnet telnet-server 2>/dev/null || true
     else $PKG remove -y telnet telnetd 2>/dev/null || true; fi"

  check_rule "net-rpfilter" "medium" "Réseau" "3.2.4" \
    "Reverse path filtering activé" \
    "sysctl net.ipv4.conf.all.rp_filter 2>/dev/null | grep -q '= 1'" \
    "echo 'net.ipv4.conf.all.rp_filter = 1' >> /etc/sysctl.d/61-network-hardening.conf
     echo 'net.ipv4.conf.default.rp_filter = 1' >> /etc/sysctl.d/61-network-hardening.conf
     sysctl --system >/dev/null 2>&1"
}

module_auth() {
  step "AUTHENTIFICATION — Politique PAM et comptes"

  check_rule "auth-pwquality" "critical" "Auth" "5.3.1" \
    "Mots de passe forts (minlen>=14, 4 classes de caractères)" \
    "grep -qE '^minlen\s*=\s*(1[4-9]|[2-9][0-9])' /etc/security/pwquality.conf 2>/dev/null" \
    "if [ '$FAMILY' = 'rhel' ]; then $PKG install -y libpwquality >/dev/null 2>&1
     else $PKG install -y libpam-pwquality >/dev/null 2>&1; fi
     cat > /etc/security/pwquality.conf << 'EOF'
minlen       = 14
minclass     = 4
maxrepeat    = 2
reject_username = 1
dictcheck    = 1
EOF"

  check_rule "auth-passmax" "high" "Auth" "5.3.2" \
    "Expiration des mots de passe <= 90 jours" \
    "awk '/^PASS_MAX_DAYS/{if(\$2+0<=90 && \$2+0>0)exit 0; exit 1}' /etc/login.defs" \
    "backup /etc/login.defs
     sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs
     sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t7/' /etc/login.defs
     sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE\t14/' /etc/login.defs"

  if [ "$FAMILY" = "rhel" ]; then
    check_rule "auth-faillock" "high" "Auth" "5.3.3" \
      "Verrouillage après 5 échecs d'authentification (faillock)" \
      "grep -qE '^deny\s*=\s*[1-5]$' /etc/security/faillock.conf 2>/dev/null" \
      "cat > /etc/security/faillock.conf << 'EOF'
deny         = 5
fail_interval = 900
unlock_time  = 900
audit
EOF"
  else
    check_rule "auth-faillock" "high" "Auth" "5.3.3" \
      "Verrouillage après 5 échecs (pam_tally2/faillock)" \
      "grep -qE 'pam_tally2|pam_faillock' /etc/pam.d/common-auth 2>/dev/null" \
      "if ! grep -q 'pam_tally2\|pam_faillock' /etc/pam.d/common-auth 2>/dev/null; then
         backup /etc/pam.d/common-auth
         sed -i '/pam_unix.so/i auth required pam_tally2.so deny=5 audit onerr=fail unlock_time=900' /etc/pam.d/common-auth
       fi"
  fi

  check_rule "auth-nopasswd" "critical" "Auth" "5.4.1" \
    "Aucune entrée NOPASSWD dans sudoers" \
    "! grep -rq 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null" \
    "echo '--- Entrées NOPASSWD détectées (correction manuelle requise) ---'
     grep -rn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true
     echo '--- Fin ---'"

  check_rule "auth-su-wheel" "high" "Auth" "5.4.2" \
    "Commande su restreinte au groupe wheel" \
    "grep -q 'pam_wheel' /etc/pam.d/su 2>/dev/null" \
    "backup /etc/pam.d/su
     grep -q 'pam_wheel.so' /etc/pam.d/su || echo 'auth required pam_wheel.so use_uid' >> /etc/pam.d/su"

  check_rule "auth-uid0" "critical" "Auth" "5.1.3" \
    "Seul root possède l'UID 0" \
    "[ \"\$(awk -F: '(\$3==0){c++}END{print c}' /etc/passwd)\" = '1' ]" \
    "awk -F: '(\$3==0 && \$1!=\"root\"){print \"ALERTE UID0: \"\$1}' /etc/passwd"

  check_rule "auth-noemptypass" "critical" "Auth" "5.1.1" \
    "Aucun compte sans mot de passe" \
    "! awk -F: '(\$2==\"\"||\$2==\"!!\"){print}' /etc/shadow 2>/dev/null | grep -q ." \
    "awk -F: '(\$2==\"\"||\$2==\"!!\"){print \$1}' /etc/shadow 2>/dev/null | \
     while read -r u; do [ \"\$u\" != 'root' ] && passwd -l \"\$u\" && echo \"Verrouillé: \$u\"; done"

  check_rule "auth-shadow-hash" "high" "Auth" "5.3.4" \
    "Aucun mot de passe hashé en MD5 (\$1\$)" \
    "! awk -F: '(\$2~/^\\\$1\\\$/){print}' /etc/shadow 2>/dev/null | grep -q ." \
    "awk -F: '(\$2~/^\\\$1\\\$/){print \"MD5 détecté pour: \"\$1}' /etc/shadow 2>/dev/null || true"
}

module_system() {
  step "SYSTÈME — Durcissement système"

  if [ "$FAMILY" = "rhel" ]; then
    check_rule "sys-updates" "critical" "Système" "1.1.1" \
      "Mises à jour automatiques de sécurité (dnf-automatic)" \
      "systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null" \
      "$PKG install -y dnf-automatic >/dev/null 2>&1
       sed -i 's/apply_updates = no/apply_updates = yes/' /etc/dnf/automatic.conf
       sed -i 's/upgrade_type = default/upgrade_type = security/' /etc/dnf/automatic.conf
       systemctl enable --now dnf-automatic.timer"
  else
    check_rule "sys-updates" "critical" "Système" "1.1.1" \
      "Mises à jour automatiques de sécurité (unattended-upgrades)" \
      "[ -f /etc/apt/apt.conf.d/20auto-upgrades ] && grep -q 'Unattended-Upgrade.*1' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null" \
      "DEBIAN_FRONTEND=noninteractive $PKG install -y unattended-upgrades >/dev/null 2>&1
       cat > /etc/apt/apt.conf.d/20auto-upgrades << 'EOF'
APT::Periodic::Update-Package-Lists \"1\";
APT::Periodic::Unattended-Upgrade \"1\";
APT::Periodic::AutocleanInterval \"7\";
EOF"
  fi

  if [ "$MAC" = "selinux" ]; then
    check_rule "sys-mac" "critical" "Système" "1.2.1" \
      "SELinux en mode Enforcing" \
      "getenforce 2>/dev/null | grep -qi 'enforcing'" \
      "sed -i 's/SELINUX=permissive/SELINUX=enforcing/' /etc/selinux/config
       sed -i 's/SELINUX=disabled/SELINUX=enforcing/' /etc/selinux/config
       setenforce 1 2>/dev/null || echo 'Redémarrage requis pour SELinux'"
  else
    check_rule "sys-mac" "critical" "Système" "1.2.1" \
      "AppArmor actif et profils en enforce" \
      "systemctl is-active --quiet apparmor 2>/dev/null && aa-status 2>/dev/null | grep -q 'profiles in enforce mode'" \
      "$PKG install -y apparmor apparmor-utils >/dev/null 2>&1
       systemctl enable --now apparmor
       aa-enforce /etc/apparmor.d/* 2>/dev/null || true"
  fi

  check_rule "sys-umask" "medium" "Système" "1.3.1" \
    "Umask 027 ou plus restrictif configuré" \
    "grep -qE '^umask\s+(0?27|0?77)' /etc/profile.d/hardctl-umask.sh 2>/dev/null || \
     grep -qE '^umask\s+(0?27|0?77)' /etc/profile /etc/bashrc 2>/dev/null" \
    "for f in /etc/profile /etc/bashrc /etc/bash.bashrc; do
       [ -f \"\$f\" ] && backup \"\$f\" && sed -i 's/umask 022/umask 027/g' \"\$f\"
     done
     echo 'umask 027' > /etc/profile.d/hardctl-umask.sh
     chmod 644 /etc/profile.d/hardctl-umask.sh"

  check_rule "sys-coredump" "high" "Système" "1.4.1" \
    "Core dumps désactivés" \
    "grep -q '\* hard core 0' /etc/security/limits.conf 2>/dev/null && \
     sysctl fs.suid_dumpable 2>/dev/null | grep -q '= 0'" \
    "grep -q '\* hard core 0' /etc/security/limits.conf || echo '* hard core 0' >> /etc/security/limits.conf
     cat > /etc/sysctl.d/64-coredump.conf << 'EOF'
fs.suid_dumpable = 0
kernel.core_pattern = |/bin/false
EOF
     sysctl -p /etc/sysctl.d/64-coredump.conf >/dev/null 2>&1
     mkdir -p /etc/systemd/coredump.conf.d
     printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/disable.conf"

  check_rule "sys-cron" "medium" "Système" "1.5.1" \
    "Accès cron restreint (cron.allow présent, cron.deny absent)" \
    "[ -f /etc/cron.allow ] && ! [ -f /etc/cron.deny ]" \
    "echo 'root' > /etc/cron.allow; chmod 600 /etc/cron.allow
     rm -f /etc/cron.deny 2>/dev/null || true
     for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
       [ -d \"\$d\" ] && chmod 700 \"\$d\"
     done
     [ -f /etc/crontab ] && chmod 600 /etc/crontab"

  check_rule "sys-perms" "high" "Système" "6.1.1" \
    "/etc/passwd (644) et /etc/shadow (640) correctement protégés" \
    "[ \"\$(stat -c %a /etc/passwd 2>/dev/null)\" = '644' ] && \
     [ \"\$(stat -c %a /etc/shadow 2>/dev/null)\" = '640' ]" \
    "chmod 644 /etc/passwd; chown root:root /etc/passwd
     chmod 640 /etc/shadow; chown root:shadow /etc/shadow 2>/dev/null || chown root:root /etc/shadow
     chmod 644 /etc/group; chown root:root /etc/group"

  check_rule "sys-ntp" "medium" "Système" "2.2.1" \
    "Synchronisation NTP active (chrony/ntp)" \
    "systemctl is-active --quiet chronyd 2>/dev/null || systemctl is-active --quiet chrony 2>/dev/null || \
     systemctl is-active --quiet ntp 2>/dev/null || systemctl is-active --quiet ntpd 2>/dev/null" \
    "$PKG install -y chrony >/dev/null 2>&1
     systemctl enable --now chronyd 2>/dev/null || systemctl enable --now chrony 2>/dev/null"
}

module_kernel() {
  step "KERNEL — Paramètres noyau sécurisés"

  check_rule "kern-aslr" "high" "Kernel" "3.4.1" \
    "ASLR activé (randomize_va_space=2)" \
    "sysctl kernel.randomize_va_space 2>/dev/null | grep -q '= 2'" \
    "cat > /etc/sysctl.d/99-hardctl-kernel.conf << 'EOF'
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1
kernel.perf_event_paranoid = 3
kernel.sysrq = 0
fs.suid_dumpable = 0
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
dev.tty.ldisc_autoload = 0
EOF
     sysctl --system >/dev/null 2>&1"

  check_rule "kern-dmesg" "high" "Kernel" "3.4.2" \
    "Accès dmesg restreint (dmesg_restrict=1)" \
    "sysctl kernel.dmesg_restrict 2>/dev/null | grep -q '= 1'" \
    "echo 'kernel.dmesg_restrict = 1' >> /etc/sysctl.d/99-hardctl-kernel.conf
     sysctl -p /etc/sysctl.d/99-hardctl-kernel.conf >/dev/null 2>&1"

  check_rule "kern-bpf" "medium" "Kernel" "3.4.3" \
    "BPF non-privilégié désactivé" \
    "sysctl kernel.unprivileged_bpf_disabled 2>/dev/null | grep -q '= 1'" \
    "echo 'kernel.unprivileged_bpf_disabled = 1' >> /etc/sysctl.d/99-hardctl-kernel.conf
     sysctl --system >/dev/null 2>&1"

  check_rule "kern-modules" "high" "Kernel" "3.4.4" \
    "Modules réseau dangereux blacklistés (dccp, sctp, rds, tipc)" \
    "grep -q 'install dccp /bin/true' /etc/modprobe.d/hardctl-blacklist.conf 2>/dev/null" \
    "cat > /etc/modprobe.d/hardctl-blacklist.conf << 'EOF'
install dccp /bin/true
install sctp /bin/true
install rds /bin/true
install tipc /bin/true
install n-hdlc /bin/true
install ax25 /bin/true
install netrom /bin/true
install x25 /bin/true
install cramfs /bin/true
install freevxfs /bin/true
install hfs /bin/true
install hfsplus /bin/true
install udf /bin/true
install firewire-core /bin/true
install usb-storage /bin/true
EOF"

  check_rule "kern-ptrace" "medium" "Kernel" "3.4.5" \
    "ptrace restreint (yama.ptrace_scope >= 1)" \
    "sysctl kernel.yama.ptrace_scope 2>/dev/null | grep -qE '= [123]'" \
    "echo 'kernel.yama.ptrace_scope = 1' >> /etc/sysctl.d/99-hardctl-kernel.conf
     sysctl --system >/dev/null 2>&1"
}

module_audit() {
  step "AUDIT — Journalisation système"

  check_rule "aud-auditd" "high" "Audit" "4.1.1" \
    "auditd installé et actif" \
    "systemctl is-active --quiet auditd" \
    "if [ '$FAMILY' = 'rhel' ]; then $PKG install -y audit audit-libs >/dev/null 2>&1
     else $PKG install -y auditd audispd-plugins >/dev/null 2>&1; fi
     systemctl enable --now auditd"

  check_rule "aud-rules" "high" "Audit" "4.1.2" \
    "Règles d'audit CIS (identity, sudo, modules, perm_mod)" \
    "auditctl -l 2>/dev/null | grep -q 'identity' || grep -q 'identity' /etc/audit/rules.d/*.rules 2>/dev/null" \
    "cat > /etc/audit/rules.d/hardctl.rules << 'EOF'
-D
-b 8192
-f 1
-w /etc/passwd   -p wa -k identity
-w /etc/shadow   -p wa -k identity
-w /etc/group    -p wa -k identity
-w /etc/sudoers  -p wa -k sudo_changes
-w /etc/sudoers.d -p wa -k sudo_changes
-w /var/log/lastlog -p wa -k logins
-a always,exit -F path=/usr/bin/sudo  -F perm=x -F auid>=1000 -F auid!=unset -k sudo_log
-a always,exit -F path=/usr/bin/su    -F perm=x -F auid>=1000 -F auid!=unset -k su_log
-a always,exit -F path=/usr/bin/passwd -F perm=x -F auid>=1000 -k passwd_change
-a always,exit -F path=/usr/sbin/useradd -F perm=x -F auid>=1000 -k user_mgmt
-a always,exit -F path=/usr/sbin/userdel -F perm=x -F auid>=1000 -k user_mgmt
-w /sbin/insmod   -p x -k modules
-w /sbin/rmmod    -p x -k modules
-w /sbin/modprobe -p x -k modules
-w /etc/ssh/sshd_config -p wa -k sshd_config
-a always,exit -F arch=b64 -S chmod -S fchmod -F auid>=1000 -k perm_mod
-a always,exit -F arch=b64 -S unlink -S rename -F auid>=1000 -F auid!=unset -k delete
EOF
     augenrules --load >/dev/null 2>&1 || true
     systemctl restart auditd"

  check_rule "aud-retention" "medium" "Audit" "4.1.3" \
    "Rétention des logs d'audit >= 100MB configurée" \
    "grep -qE '^max_log_file\s*=\s*[5-9][0-9]$|^max_log_file\s*=\s*[1-9][0-9]{2,}' /etc/audit/auditd.conf 2>/dev/null" \
    "backup /etc/audit/auditd.conf
     sed -i 's/^max_log_file\s*=.*/max_log_file = 100/' /etc/audit/auditd.conf
     sed -i 's/^max_log_file_action\s*=.*/max_log_file_action = keep_logs/' /etc/audit/auditd.conf
     sed -i 's/^num_logs\s*=.*/num_logs = 10/' /etc/audit/auditd.conf
     sed -i 's/^space_left_action\s*=.*/space_left_action = SYSLOG/' /etc/audit/auditd.conf
     systemctl restart auditd"

  check_rule "aud-journald" "medium" "Audit" "4.3.1" \
    "journald persistant activé (/var/log/journal)" \
    "[ -d /var/log/journal ] && grep -q 'Storage=persistent' /etc/systemd/journald.conf 2>/dev/null" \
    "mkdir -p /var/log/journal
     backup /etc/systemd/journald.conf
     sed -i 's/#Storage=auto/Storage=persistent/' /etc/systemd/journald.conf
     sed -i 's/#SystemMaxUse=/SystemMaxUse=500M/' /etc/systemd/journald.conf
     systemctl restart systemd-journald"
}

module_files() {
  step "FICHIERS — Permissions et système de fichiers"

  check_rule "file-tmp" "medium" "Fichiers" "1.1.2" \
    "/tmp monté avec noexec, nosuid, nodev" \
    "mount 2>/dev/null | grep -E '\s/tmp\s' | grep -q 'noexec'" \
    "cat > /etc/systemd/system/tmp.mount << 'EOF'
[Unit]
Description=Temporary Directory (/tmp)
ConditionPathIsSymbolicLink=!/tmp
DefaultDependencies=no
Before=local-fs.target
[Mount]
What=tmpfs
Where=/tmp
Type=tmpfs
Options=mode=1777,strictatime,noexec,nodev,nosuid,size=512m
[Install]
WantedBy=local-fs.target
EOF
     systemctl daemon-reload
     systemctl enable --now tmp.mount 2>/dev/null || true"

  check_rule "file-sticky" "medium" "Fichiers" "1.1.21" \
    "Sticky bit sur /tmp" \
    "[ \"\$(stat -c %a /tmp 2>/dev/null | head -c1)\" = '1' ]" \
    "chmod 1777 /tmp /var/tmp 2>/dev/null || true"

  check_rule "file-home-perms" "medium" "Fichiers" "6.2.7" \
    "Répertoires home non lisibles par tous les autres" \
    "! find /home -maxdepth 1 -mindepth 1 -type d -perm -0005 2>/dev/null | grep -q ." \
    "for dir in \$(awk -F: '(\$3>=1000&&\$7!~/nologin/){print \$6}' /etc/passwd); do
       [ -d \"\$dir\" ] && chmod go-rwx \"\$dir\" 2>/dev/null || true
     done"

  # SUID scan — exclure containers/overlay
  info "Scan des fichiers SUID/SGID (hors containers) :"
  local suid_files suid_count
  suid_files=$(find / -xdev -type f \( -perm -4000 -o -perm -2000 \) \
    ! -path "*/containerd/*" ! -path "*/docker/*" ! -path "*/podman/*" \
    ! -path "*/overlay/*" ! -path "*/overlayfs/*" 2>/dev/null || true)
  suid_count=$(printf '%s' "$suid_files" | grep -c . 2>/dev/null || echo 0)
  TOTAL=$((TOTAL+1))
  if [ "$suid_count" -gt 25 ]; then
    warn "Nombreux fichiers SUID/SGID: $suid_count (vérification manuelle)" "file-suid" "Fichiers" "medium" "6.1.11"
    printf '%s\n' "$suid_files" | head -10 | while IFS= read -r f; do echo "       ${DIM}$f${RST}"; done
    echo "       ${DIM}Voir $LOGFILE pour la liste complète${RST}"
    printf '%s\n' "$suid_files" >> "$LOGFILE"
  else
    ok "Fichiers SUID/SGID: $suid_count (normal)" "file-suid" "Fichiers" "medium" "6.1.11"
  fi

  # Fichiers orphelins
  local orphan_count
  orphan_count=$(find / -xdev \( -nouser -o -nogroup \) \
    ! -path "*/containerd/*" ! -path "*/overlay/*" 2>/dev/null | wc -l || echo 0)
  TOTAL=$((TOTAL+1))
  if [ "$orphan_count" -gt 0 ]; then
    warn "Fichiers sans propriétaire: $orphan_count" "file-orphan" "Fichiers" "medium" "6.1.12"
    if ! $OPT_CHECK_ONLY; then
      find / -xdev \( -nouser -o -nogroup \) ! -path "*/containerd/*" ! -path "*/overlay/*" \
        -exec chown root:root {} + 2>/dev/null || true
    fi
  else
    ok "Aucun fichier orphelin" "file-orphan" "Fichiers" "medium" "6.1.12"
  fi
}

module_crypto() {
  step "CRYPTOGRAPHIE — Politique TLS et chiffrement"

  if command -v update-crypto-policies &>/dev/null; then
    check_rule "crypto-policy" "high" "Crypto" "7.1.1" \
      "Politique cryptographique système >= DEFAULT (pas LEGACY)" \
      "update-crypto-policies --show 2>/dev/null | grep -qvE '^LEGACY$'" \
      "update-crypto-policies --set DEFAULT:NO-SHA1 2>/dev/null || update-crypto-policies --set DEFAULT"
  fi

  check_rule "crypto-tls12" "high" "Crypto" "7.1.2" \
    "TLS minimum 1.2 dans la configuration OpenSSL" \
    "grep -qE 'MinProtocol\s*=\s*TLSv1\.[23]' /etc/ssl/openssl.cnf 2>/dev/null" \
    "backup /etc/ssl/openssl.cnf
     if [ -f /etc/ssl/openssl.cnf ]; then
       grep -q 'MinProtocol' /etc/ssl/openssl.cnf || \
       printf '\n[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = ECDHE+AESGCM:ECDHE+CHACHA20:!RC4:!3DES:!MD5\n' >> /etc/ssl/openssl.cnf
     fi"
}

module_services() {
  step "SERVICES — Minimisation de la surface d'attaque"

  check_rule "svc-ftp" "high" "Services" "2.1.2" \
    "FTP non sécurisé absent/désactivé" \
    "! systemctl is-active --quiet vsftpd 2>/dev/null && ! systemctl is-active --quiet proftpd 2>/dev/null" \
    "for s in vsftpd proftpd; do
       systemctl stop \$s 2>/dev/null || true
       systemctl mask \$s 2>/dev/null || true
     done
     if [ '$PKG' = 'dnf' ]; then $PKG remove -y vsftpd ftp 2>/dev/null || true
     else $PKG remove -y vsftpd ftp proftpd 2>/dev/null || true; fi"

  check_rule "svc-rsh" "critical" "Services" "2.1.3" \
    "Services r-commands (rsh/rlogin/rexec) absents" \
    "! command -v rshd &>/dev/null && ! command -v rlogind &>/dev/null" \
    "if [ '$PKG' = 'dnf' ]; then $PKG remove -y rsh rsh-server 2>/dev/null || true
     else $PKG remove -y rsh-client rsh-server 2>/dev/null || true; fi"

  check_rule "svc-cups" "low" "Services" "2.1.4" \
    "CUPS (serveur d'impression) désactivé" \
    "! systemctl is-active --quiet cups 2>/dev/null" \
    "systemctl stop cups 2>/dev/null || true
     systemctl disable cups 2>/dev/null || true
     systemctl mask cups 2>/dev/null || true"

  check_rule "svc-avahi" "low" "Services" "2.1.5" \
    "Avahi-daemon (mDNS) désactivé" \
    "! systemctl is-active --quiet avahi-daemon 2>/dev/null" \
    "systemctl stop avahi-daemon 2>/dev/null || true
     systemctl disable avahi-daemon 2>/dev/null || true
     systemctl mask avahi-daemon 2>/dev/null || true"

  check_rule "svc-sftp" "medium" "Services" "2.2.1" \
    "Sous-système SFTP configuré (remplace FTP)" \
    "grep -q 'Subsystem.*sftp' /etc/ssh/sshd_config 2>/dev/null" \
    "grep -q 'Subsystem sftp' /etc/ssh/sshd_config || \
     echo 'Subsystem sftp /usr/lib/openssh/sftp-server' >> /etc/ssh/sshd_config"
}

# ─── MODULE: SCAN ─────────────────────────────────────────────────────────────
module_scan() {
  step "SCAN — Analyse de la surface d'attaque"

  # Ports ouverts
  info "Ports TCP/UDP en écoute :"
  local DANGEROUS_PORTS="21 23 25 53 69 110 111 135 137 138 139 143 161 512 513 514 2049"
  echo
  if command -v ss &>/dev/null; then
    ss -tlnup 2>/dev/null | tail -n +2 | while IFS= read -r line; do
      local port; port=$(echo "$line" | grep -oE ':[0-9]+\s' | head -1 | tr -d ': ')
      local is_dangerous=false
      for dp in $DANGEROUS_PORTS; do [ "$port" = "$dp" ] && is_dangerous=true && break; done
      if $is_dangerous; then
        echo "    ${RED}[RISQUE]${RST} $line"
      else
        echo "    ${DIM}[OK   ]  $line${RST}"
      fi
    done
  else
    info "ss non disponible — installer iproute2"
  fi

  # Mises à jour de sécurité disponibles
  echo
  info "Vérification des mises à jour disponibles :"
  TOTAL=$((TOTAL+1))
  if [ "$FAMILY" = "debian" ]; then
    apt-get update -qq 2>/dev/null || true
    local pending; pending=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst' || echo 0)
    local sec_pending; sec_pending=$(apt-get -s upgrade 2>/dev/null | grep -c 'security' || echo 0)
    if [ "$pending" -gt 0 ]; then
      warn "$pending mise(s) à jour disponible(s) dont ~$sec_pending de sécurité" "scan-updates" "Scan" "high" ""
      apt-get -s upgrade 2>/dev/null | grep '^Inst' | grep -i security | head -10 | \
        while IFS= read -r l; do echo "       ${YLW}$l${RST}"; done
    else
      ok "Système à jour" "scan-updates" "Scan" "high" ""
    fi
  elif [ "$FAMILY" = "rhel" ]; then
    local sec_count; sec_count=$(dnf check-update --security -q 2>/dev/null | grep -cE '^[A-Za-z0-9]' || echo 0)
    if [ "$sec_count" -gt 0 ]; then
      warn "$sec_count mise(s) à jour de sécurité disponible(s)" "scan-updates" "Scan" "high" ""
    else
      ok "Aucune mise à jour de sécurité en attente" "scan-updates" "Scan" "high" ""
    fi
  fi

  # Services en échec
  echo
  info "Services systemd en échec :"
  local failed
  failed=$(systemctl list-units --state=failed --no-legend 2>/dev/null || true)
  local failed_count; failed_count=$(echo "$failed" | grep -c . 2>/dev/null || echo 0)
  if [ "$failed_count" -gt 0 ]; then
    TOTAL=$((TOTAL+1))
    warn "$failed_count service(s) en échec" "scan-svc-fail" "Scan" "medium" ""
    echo "$failed" | while IFS= read -r line; do echo "    ${RED}$line${RST}"; done
  else
    echo "    ${DIM}Aucun service en échec${RST}"
  fi

  # Comptes avec shell interactif
  echo
  info "Comptes utilisateurs avec shell interactif :"
  awk -F: '($7 !~ /nologin|false/ && $3 >= 1000){
    printf "    %-20s UID=%-6s Shell=%s\n", $1, $3, $7
  }' /etc/passwd

  # Comptes système avec shell valide (hors root)
  local sys_shell_users
  sys_shell_users=$(awk -F: '($7 !~ /nologin|false|halt|sync|shutdown/ && $3 < 1000 && $3 > 0){print $1}' /etc/passwd | head -5 || true)
  if [ -n "$sys_shell_users" ]; then
    echo
    TOTAL=$((TOTAL+1))
    warn "Comptes système avec shell valide: $sys_shell_users" "scan-sysshells" "Scan" "medium" ""
  fi

  # Crontabs utilisateurs
  echo
  info "Tâches cron non-root :"
  local found_cron=false
  for user in $(awk -F: '($3>=1000){print $1}' /etc/passwd 2>/dev/null); do
    local tab; tab=$(crontab -l -u "$user" 2>/dev/null | grep -v '^#' | grep -v '^$' || true)
    if [ -n "$tab" ]; then
      echo "    ${YLW}[$user]${RST}"
      echo "$tab" | while IFS= read -r line; do echo "      $line"; done
      found_cron=true
    fi
  done
  $found_cron || echo "    ${DIM}Aucune tâche cron utilisateur${RST}"

  # Connexions ESTABLISHED
  echo
  info "Connexions TCP établies :"
  ss -tnp state established 2>/dev/null | tail -n +2 | head -20 | \
    while IFS= read -r line; do echo "    ${DIM}$line${RST}"; done || true

  # Dernières connexions
  echo
  info "10 dernières connexions (last) :"
  last -n 10 2>/dev/null | head -10 | while IFS= read -r line; do echo "    ${DIM}$line${RST}"; done || true

  # Tentatives échouées
  echo
  info "Tentatives SSH échouées récentes :"
  local auth_log=""
  [ -f /var/log/auth.log ] && auth_log="/var/log/auth.log"
  [ -f /var/log/secure ]   && auth_log="/var/log/secure"
  if [ -n "$auth_log" ]; then
    local fail_count; fail_count=$(grep -c 'Failed password' "$auth_log" 2>/dev/null || echo 0)
    if [ "$fail_count" -gt 0 ]; then
      echo "    ${YLW}$fail_count tentative(s) échouée(s) dans $auth_log${RST}"
      grep 'Failed password' "$auth_log" 2>/dev/null | tail -5 | \
        while IFS= read -r line; do echo "    ${DIM}$line${RST}"; done
    else
      echo "    ${DIM}Aucune tentative échouée récente${RST}"
    fi
  fi

  # IPs bannies par fail2ban
  if systemctl is-active --quiet fail2ban 2>/dev/null; then
    echo
    info "IPs actuellement bannies par fail2ban :"
    fail2ban-client status sshd 2>/dev/null | grep 'Banned IP' | \
      while IFS= read -r line; do echo "    ${RED}$line${RST}"; done || \
      echo "    ${DIM}Aucune IP bannie${RST}"
  fi
}

# ─── GÉNÉRATION DE RAPPORT ────────────────────────────────────────────────────
generate_report() {
  local fmt="$1"
  local ts_human; ts_human=$(date '+%Y-%m-%d %H:%M:%S')
  local score=0; [ $TOTAL -gt 0 ] && score=$(( (PASS+ALREADY)*100 / TOTAL ))

  # TXT
  if [[ "$fmt" == *"txt"* ]] || [[ "$fmt" == "all" ]]; then
    local f="${LOGDIR}/report-${TS}.txt"
    {
      echo "HARDCTL v${VERSION} — Rapport de conformité"
      echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
      echo "Date        : $ts_human"
      echo "Système     : $DISTRO_NAME"
      echo "Profil      : $OPT_PROFILE"
      echo "Score       : ${score}%"
      echo ""
      printf "%-12s %d\n" "PASS:"   $((PASS+ALREADY))
      printf "%-12s %d\n" "FAIL:"   "$FAIL"
      printf "%-12s %d\n" "WARN:"   "$WARN"
      printf "%-12s %d\n" "SKIP:"   "$SKIP"
      printf "%-12s %d\n" "TOTAL:"  "$TOTAL"
      echo ""
      echo "DÉTAIL"
      echo "──────"
      [ -f "$RESULTS_FILE" ] && while IFS=$'\t' read -r id status desc cat sev cis; do
        printf "[%-4s] %-10s %-12s CIS %-8s %s\n" "$status" "$sev" "$cat" "$cis" "$desc"
      done < "$RESULTS_FILE"
    } > "$f"
    echo "  ${GRN}Rapport TXT :${RST} $f"
  fi

  # JSON
  if [[ "$fmt" == *"json"* ]] || [[ "$fmt" == "all" ]]; then
    local f="${LOGDIR}/report-${TS}.json"
    {
      echo "{"
      echo "  \"hardctl_version\": \"${VERSION}\","
      echo "  \"timestamp\": \"${ts_human}\","
      echo "  \"system\": \"${DISTRO_NAME}\","
      echo "  \"profile\": \"${OPT_PROFILE}\","
      echo "  \"score\": ${score},"
      echo "  \"summary\": {\"pass\": $((PASS+ALREADY)), \"fail\": $FAIL, \"warn\": $WARN, \"skip\": $SKIP, \"total\": $TOTAL},"
      echo "  \"rules\": ["
      if [ -f "$RESULTS_FILE" ]; then
        local first=true
        while IFS=$'\t' read -r id status desc cat sev cis; do
          $first || echo "    ,"
          first=false
          printf '    {"id":"%s","status":"%s","desc":"%s","category":"%s","severity":"%s","cis":"%s"}\n' \
            "$id" "$status" "$desc" "$cat" "$sev" "$cis"
        done < "$RESULTS_FILE"
      fi
      echo "  ]"
      echo "}"
    } > "$f"
    echo "  ${GRN}Rapport JSON :${RST} $f"
  fi

  # HTML
  if [[ "$fmt" == *"html"* ]] || [[ "$fmt" == "all" ]]; then
    local f="${LOGDIR}/report-${TS}.html"
    local sc_color="#22c55e"
    [ "$score" -lt 80 ] && sc_color="#f59e0b"
    [ "$score" -lt 50 ] && sc_color="#ef4444"
    {
      cat << HTMLEOF
<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8">
<title>HARDCTL v${VERSION} — Rapport ${ts_human}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Courier New',monospace;background:#0d1117;color:#c9d1d9;padding:2rem;font-size:14px}
h1{font-size:1.8rem;color:#58a6ff;letter-spacing:.05em;margin-bottom:.3rem}
.sub{color:#8b949e;font-size:.85rem;margin-bottom:2rem}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.75rem;margin-bottom:2rem}
.card{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:.85rem 1rem}
.card-lbl{font-size:.7rem;color:#8b949e;text-transform:uppercase;letter-spacing:.05em;margin-bottom:.3rem}
.card-val{font-size:1.1rem;font-weight:bold}
.score{font-size:2.2rem;font-weight:bold;color:${sc_color}}
.stats{display:flex;gap:.75rem;margin-bottom:1.5rem;flex-wrap:wrap}
.stat{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:.6rem 1.2rem;text-align:center}
.sn{font-size:1.6rem;font-weight:bold}.sl{font-size:.7rem;color:#8b949e;text-transform:uppercase}
.pass-c{color:#3fb950}.fail-c{color:#f85149}.warn-c{color:#d29922}.skip-c{color:#8b949e}.done-c{color:#58a6ff}
table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:6px;overflow:hidden}
th{background:#0d1117;padding:.6rem .9rem;text-align:left;font-size:.7rem;color:#8b949e;text-transform:uppercase;border-bottom:1px solid #30363d}
td{padding:.55rem .9rem;border-bottom:1px solid #21262d;font-size:.82rem}
tr:last-child td{border-bottom:none}
tr:hover td{background:#1c2128}
.badge{padding:.15rem .5rem;border-radius:4px;font-size:.7rem;font-weight:bold;font-family:monospace}
.b-PASS,.b-DONE{background:#0d4429;color:#3fb950}
.b-FAIL{background:#4d1919;color:#f85149}
.b-WARN{background:#4d3800;color:#d29922}
.b-SKIP{background:#21262d;color:#8b949e}
.b-critical{background:#4d1919;color:#f85149}
.b-high{background:#4d2e00;color:#d29922}
.b-medium{background:#0c2d6b;color:#79c0ff}
.b-low{background:#0d2e1a;color:#3fb950}
.footer{margin-top:1.5rem;color:#30363d;font-size:.75rem;text-align:right}
</style></head><body>
<h1>&#9876; HARDCTL v${VERSION}</h1>
<div class="sub">Linux Server Hardening Report &nbsp;·&nbsp; ${ts_human} &nbsp;·&nbsp; ${DISTRO_NAME}</div>
<div class="meta">
<div class="card"><div class="card-lbl">Score de sécurité</div><div class="score">${score}%</div></div>
<div class="card"><div class="card-lbl">Profil</div><div class="card-val">${OPT_PROFILE}</div></div>
<div class="card"><div class="card-lbl">Règles vérifiées</div><div class="card-val">${TOTAL}</div></div>
<div class="card"><div class="card-lbl">Distribution</div><div class="card-val" style="font-size:.9rem">${DISTRO_NAME}</div></div>
</div>
<div class="stats">
<div class="stat"><div class="sn pass-c">$((PASS+ALREADY))</div><div class="sl">PASS</div></div>
<div class="stat"><div class="sn fail-c">$FAIL</div><div class="sl">FAIL</div></div>
<div class="stat"><div class="sn warn-c">$WARN</div><div class="sl">WARN</div></div>
<div class="stat"><div class="sn skip-c">$SKIP</div><div class="sl">SKIP</div></div>
</div>
<table>
<tr><th>Statut</th><th>Sévérité</th><th>Catégorie</th><th>CIS ID</th><th>Règle</th></tr>
HTMLEOF
      [ -f "$RESULTS_FILE" ] && while IFS=$'\t' read -r id status desc cat sev cis; do
        echo "<tr><td><span class='badge b-${status}'>${status}</span></td>"
        echo "<td><span class='badge b-${sev}'>${sev}</span></td>"
        echo "<td>${cat}</td><td>${cis}</td><td>${desc}</td></tr>"
      done < "$RESULTS_FILE"
      echo "</table>"
      echo "<div class='footer'>Généré par HARDCTL v${VERSION} &nbsp;·&nbsp; Log: ${LOGFILE}</div>"
      echo "</body></html>"
    } > "$f"
    echo "  ${GRN}Rapport HTML :${RST} $f"
  fi
}

# ─── RÉSUMÉ FINAL ─────────────────────────────────────────────────────────────
print_summary() {
  local elapsed=$(( $(date +%s) - START_TIME ))
  local score=0; [ $TOTAL -gt 0 ] && score=$(( (PASS+ALREADY)*100 / TOTAL ))

  echo
  echo "${BOLD}${CYN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RST}"
  if $OPT_CHECK_ONLY; then   echo "${BOLD}  RÉSUMÉ DE L'AUDIT${RST}"
  elif $OPT_FIX;       then  echo "${BOLD}  RÉSUMÉ DE LA CORRECTION${RST}"
  else                        echo "${BOLD}  RÉSUMÉ DU DURCISSEMENT${RST}"
  fi
  echo "${BOLD}${CYN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RST}"
  echo
  printf "  ${CYN}%-24s${RST} ${BOLD}%d${RST}\n"  "Déjà appliqué [=]:"  "$ALREADY"
  printf "  ${GRN}%-24s${RST} ${BOLD}%d${RST}\n"  "Appliqué/OK   [✓]:"  "$PASS"
  printf "  ${RED}%-24s${RST} ${BOLD}%d${RST}\n"  "Échec         [✗]:"  "$FAIL"
  printf "  ${YLW}%-24s${RST} ${BOLD}%d${RST}\n"  "Attention     [!]:"  "$WARN"
  printf "  ${DIM}%-24s${RST} ${BOLD}%d${RST}\n"  "Ignoré        [-]:"  "$SKIP"
  echo "  ${DIM}──────────────────────────────${RST}"
  printf "  %-24s ${BOLD}%d${RST}\n"               "Total:"              "$TOTAL"
  printf "  %-24s ${BOLD}%d%%${RST}\n"             "Score:"              "$score"
  printf "  %-24s ${BOLD}%ds${RST}\n"              "Durée:"              "$elapsed"
  echo
  echo "  ${YLW}Log    :${RST} $LOGFILE"
  echo "  ${YLW}Backups:${RST} $BACKUP_DIR/"
  echo

  if $OPT_CHECK_ONLY && [ "$FAIL" -gt 0 ]; then
    echo "  ${YLW}  ⚠  $FAIL règle(s) non appliquée(s)${RST}"
    echo "  ${DIM}  Pour corriger: sudo bash $0 -p $OPT_PROFILE -f -y${RST}"
  elif [ "$score" -ge 80 ]; then
    echo "  ${GRN_BG}${BOLD}  ✓  Score ${score}% — Serveur bien durci  ${RST}"
  elif [ "$score" -ge 50 ]; then
    echo "  ${YLW_BG}${BOLD}  ⚠  Score ${score}% — Durcissement partiel  ${RST}"
  else
    echo "  ${RED_BG}${BOLD}  ✗  Score ${score}% — Intervention requise  ${RST}"
  fi

  echo
  echo "  ${DIM}Recommandations :${RST}"
  echo "  ${DIM}  1. Tester SSH dans un terminal séparé avant de fermer cette session${RST}"
  echo "  ${DIM}  2. Redémarrer pour activer tous les paramètres kernel${RST}"
  echo "  ${DIM}  3. Vérifier que vos services applicatifs sont toujours opérationnels${RST}"

  if [ -n "$OPT_REPORT" ]; then
    echo
    echo "  ${BOLD}Génération des rapports...${RST}"
    generate_report "$OPT_REPORT"
  fi
  echo
}

# ─── AIDE ─────────────────────────────────────────────────────────────────────
usage() {
  cat << EOF
${BOLD}HARDCTL v${VERSION} — Linux Server Hardening Tool${RST}

${BOLD}Usage:${RST}  sudo bash $0 [OPTIONS]

${BOLD}Modes:${RST}
  (aucun)              Appliquer le durcissement complet
  -c, --check          Auditer l'état réel sans modifier (✓ déjà OK / ✗ manquant)
  -f, --fix            Corriger uniquement les règles non appliquées

${BOLD}Options:${RST}
  -p, --profile PROFIL  ${DIM}cis1 (défaut) | cis2 | nist | minimal | server | db | all${RST}
  -m, --module MODULE   ${DIM}ssh | network | auth | system | kernel | audit | files | crypto | services | scan${RST}
  -r, --report FORMAT   ${DIM}txt | json | html | all${RST}
  -o, --output DIR      ${DIM}Répertoire de sortie (défaut: /var/log/hardctl)${RST}
  -y, --yes             ${DIM}Pas de confirmation interactive${RST}
  -v, --verbose         ${DIM}Afficher les commandes exécutées${RST}
  -h, --help            ${DIM}Cette aide${RST}

${BOLD}Flux de travail recommandé :${RST}
  ${DIM}1.${RST} sudo bash $0 -c -r html     ${DIM}# Audit + rapport HTML${RST}
  ${DIM}2.${RST} sudo bash $0 -f -y          ${DIM}# Corriger les FAIL${RST}
  ${DIM}3.${RST} sudo bash $0 -c -r json     ${DIM}# Vérifier le résultat${RST}

${BOLD}Exemples:${RST}
  sudo bash $0 -c                       # Audit seul
  sudo bash $0 -c -r all                # Audit + rapports TXT/JSON/HTML
  sudo bash $0 -f -y                    # Auto-fix silencieux
  sudo bash $0 -p cis2 -r all -y        # CIS Level 2 complet
  sudo bash $0 -m scan -r html          # Scan surface d'attaque
  sudo bash $0 -m ssh -c -v             # Audit SSH verbose
  sudo bash $0 -p minimal -f -r json    # Fix minimal + rapport JSON

${BOLD}Distributions supportées:${RST}
  Rocky Linux, RHEL, CentOS, Fedora, Ubuntu, Debian

${BOLD}Sorties:${RST}
  Log    : /var/log/hardctl/hardctl-YYYYMMDD-HHMMSS.log
  Backups: /var/log/hardctl/backups/
  Rapport: /var/log/hardctl/report-YYYYMMDD-HHMMSS.{txt,json,html}
EOF
}

# ─── PARSER ARGUMENTS ─────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--profile) OPT_PROFILE="$2"; shift 2 ;;
    -m|--module)  OPT_MODULE="$2";  shift 2 ;;
    -c|--check)   OPT_CHECK_ONLY=true; shift ;;
    -f|--fix)     OPT_FIX=true; shift ;;
    -y|--yes)     OPT_YES=true; shift ;;
    -r|--report)  OPT_REPORT="$2"; shift 2 ;;
    -o|--output)  LOGDIR="$2"; LOGFILE="${LOGDIR}/hardctl-${TS}.log"
                  BACKUP_DIR="${LOGDIR}/backups"; RESULTS_FILE="${LOGDIR}/results-${TS}.tsv"
                  shift 2 ;;
    -v|--verbose) OPT_VERBOSE=true; shift ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "Option inconnue: $1"; usage; exit 1 ;;
  esac
done

$OPT_FIX && OPT_CHECK_ONLY=false || true

# ─── VÉRIFICATION ROOT ────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
  echo "${RED}${BOLD}Erreur: exécuter en root${RST}"
  echo "  sudo bash $0 $*"
  exit 1
fi

mkdir -p "$LOGDIR" "$BACKUP_DIR" 2>/dev/null || true

# ─── MAIN ─────────────────────────────────────────────────────────────────────
detect_distro
banner

$OPT_CHECK_ONLY && echo "  ${YLW}${BOLD}⚠  MODE AUDIT — vérification réelle de l'état, aucune modification${RST}"
$OPT_FIX        && echo "  ${MAG}${BOLD}⚙  MODE FIX — uniquement les règles manquantes seront appliquées${RST}"
echo "  Backups dans ${BOLD}${BACKUP_DIR}/${RST}"
echo
confirm

log "=== HARDCTL v${VERSION} — $(date) — $DISTRO_NAME — profil: $OPT_PROFILE ==="

run_module() {
  case "$1" in
    ssh)      module_ssh ;;
    network)  module_network ;;
    auth)     module_auth ;;
    system)   module_system ;;
    kernel)   module_kernel ;;
    audit)    module_audit ;;
    files)    module_files ;;
    crypto)   module_crypto ;;
    services) module_services ;;
    scan)     module_scan ;;
    *) echo "${RED}Module inconnu: $1${RST}"; exit 1 ;;
  esac
}

if [ -n "$OPT_MODULE" ]; then
  run_module "$OPT_MODULE"
else
  case "$OPT_PROFILE" in
    minimal) for m in ssh auth kernel; do run_module "$m"; done ;;
    cis1)    for m in ssh network auth system audit files kernel; do run_module "$m"; done ;;
    cis2|nist|all) for m in ssh network auth system kernel audit files crypto services; do run_module "$m"; done ;;
    server)  for m in ssh network auth system kernel audit crypto services; do run_module "$m"; done ;;
    db)      for m in ssh network auth system kernel audit files; do run_module "$m"; done ;;
    *) echo "${RED}Profil inconnu: $OPT_PROFILE${RST}"; usage; exit 1 ;;
  esac
fi

print_summary
log "=== HARDCTL terminé — $(date) — Score: $([ $TOTAL -gt 0 ] && echo $(( (PASS+ALREADY)*100/TOTAL )) || echo 0)% ==="
