# HARDCTL — Linux Server Hardening Tool

```
  ██╗  ██╗ █████╗ ██████╗ ██████╗  ██████╗████████╗██╗     
  ██║  ██║██╔══██╗██╔══██╗██╔══██╗██╔════╝╚══██╔══╝██║     
  ███████║███████║██████╔╝██║  ██║██║        ██║   ██║     
  ██╔══██║██╔══██║██╔══██╗██║  ██║██║        ██║   ██║     
  ██║  ██║██║  ██║██║  ██║██████╔╝╚██████╗   ██║   ███████╗
  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚═════╝   ╚═╝   ╚══════╝
```

**v4.0** · GPL-2.0 · CIS Benchmark · NIST SP 800-123 · ANSSI Linux

Outil de durcissement Linux en bash pur. Audite l'état réel de votre serveur, corrige les failles de sécurité, génère des rapports HTML/JSON/TXT — sans aucune dépendance externe.

---

## Distributions supportées

| Distribution | Gestionnaire | Pare-feu | Contrôle d'accès |
|---|---|---|---|
| Rocky Linux | dnf | firewalld | SELinux |
| Red Hat Enterprise Linux | dnf | firewalld | SELinux |
| Fedora | dnf | firewalld | SELinux |
| Ubuntu | apt | ufw | AppArmor |
| Debian | apt | ufw | AppArmor |

---

## Installation

```bash
# Télécharger le script
curl -fsSL https://raw.githubusercontent.com/yourname/hardctl/main/hardctl.sh -o hardctl.sh

# Premier audit recommandé (aucune modification)
sudo bash hardctl.sh -c -r html
```

---

## Utilisation

```
Usage: sudo bash hardctl.sh [OPTIONS]

Modes:
  (aucun)     Appliquer le durcissement complet
  -c, --check Auditer l'état réel sans modifier (✓ déjà OK / ✗ manquant)
  -f, --fix   Corriger uniquement les règles non appliquées

Options:
  -p, --profile PROFIL   cis1 (défaut) | cis2 | nist | minimal | server | db | all
  -m, --module MODULE    ssh | network | auth | system | kernel | audit | files | crypto | services | scan
  -r, --report FORMAT    txt | json | html | all
  -o, --output DIR       Répertoire de sortie (défaut: /var/log/hardctl)
  -y, --yes              Pas de confirmation interactive
  -v, --verbose          Afficher les commandes exécutées
  -h, --help             Afficher l'aide
```

### Workflow recommandé

```bash
# 1. Auditer l'état actuel — aucune modification
sudo bash hardctl.sh -c -r html

# 2. Corriger uniquement les règles en FAIL
sudo bash hardctl.sh -f -y

# 3. Re-auditer pour vérifier le résultat
sudo bash hardctl.sh -c -r json

# 4. Scanner la surface d'attaque
sudo bash hardctl.sh -m scan -r html
```

---

## Modes d'exécution

### Mode Audit (`-c`)
Vérifie l'état réel de chaque règle sans toucher au système. Chaque règle dispose d'une commande de vérification dédiée (`sshd -T`, `sysctl`, `stat`, `grep`...) — contrairement aux outils qui supposent que rien n'est appliqué.

```
  [=] DONE  Login root SSH désactivé [CIS 5.2.2]     ← déjà appliqué
  [✓] PASS  fail2ban installé et actif [CIS 3.1.2]   ← appliqué maintenant
  [✗] FAIL  MaxAuthTries <= 4 [CIS 5.2.5]            ← manquant
  [!] WARN  Entrées NOPASSWD dans sudoers             ← action manuelle requise
```

### Mode Fix (`-f`)
Applique uniquement les règles en FAIL. Les règles déjà correctes sont ignorées (`SKIP`). Conçu pour les correctifs chirurgicaux en production.

### Mode Application (défaut)
Applique l'ensemble du profil sélectionné. Les règles déjà actives affichent `[=] DONE`, les autres sont appliquées.

---

## Modules

| Module | Règles | Description |
|---|---|---|
| `ssh` | 9 | Démon SSH : root, mot de passe, algorithmes, bannière |
| `network` | 7 | Firewall, fail2ban, sysctl réseau, telnet |
| `auth` | 8 | PAM, expiration mots de passe, lockout, sudoers |
| `system` | 7 | MAJ auto, SELinux/AppArmor, umask, core dumps |
| `kernel` | 5 | ASLR, dmesg_restrict, BPF, modules blacklistés |
| `audit` | 4 | auditd, règles CIS, journald persistant |
| `files` | 5 | /tmp, sticky bit, permissions home, SUID scan |
| `crypto` | 2 | Politique crypto, TLS 1.2 minimum |
| `services` | 5 | FTP, r-commands, CUPS, Avahi, SFTP |
| `scan` | — | Ports, CVE, connexions, fail2ban, crontabs |

### Module `scan` — Surface d'attaque

Le module scan n'applique aucune modification. Il analyse :

- **Ports TCP/UDP en écoute** — avec signalement des ports dangereux (21, 23, 25, 111, 512–514, 2049...)
- **Mises à jour de sécurité** — `apt-get -s upgrade` ou `dnf check-update --security`
- **Services systemd en échec** — `systemctl list-units --state=failed`
- **Comptes à risque** — shell interactif sur comptes système, comptes cron non-root
- **Connexions TCP établies** — via `ss -tnp state established`
- **Tentatives SSH échouées** — lecture de `/var/log/auth.log` ou `/var/log/secure`
- **IPs bannies par fail2ban** — si fail2ban est actif

---

## Profils de sécurité

| Profil | Modules inclus | Description |
|---|---|---|
| `cis1` | ssh network auth system audit files kernel | CIS Benchmark Level 1 (défaut, recommandé) |
| `cis2` | + crypto services | CIS Benchmark Level 2 (durcissement maximal) |
| `nist` | + crypto services | NIST SP 800-123 |
| `minimal` | ssh auth kernel | Uniquement les règles Critical |
| `server` | ssh network auth system kernel audit crypto services | Serveur web/applicatif |
| `db` | ssh network auth system kernel audit files | Serveur base de données |
| `all` | tous | Tous les modules |

---

## Rapports

Tous les rapports sont générés dans `/var/log/hardctl/` avec horodatage.

```bash
# Générer tous les formats d'un coup
sudo bash hardctl.sh -c -r all

# Formats disponibles
-r html   # Rapport dark-theme autonome, envoyable par email
-r json   # Format machine, compatible SIEM / Elasticsearch / CI-CD
-r txt    # Texte brut, versionnable dans Git
```

### Contenu des rapports

- Score de sécurité pondéré (Critical = 10pts, High = 6pts, Medium = 3pts, Low = 1pt)
- Résumé : PASS / FAIL / WARN / SKIP / TOTAL
- Détail de chaque règle : statut, sévérité, catégorie, référence CIS, description
- Distribution, profil, horodatage

---

## Références CIS Benchmark

| Règle | Référence CIS |
|---|---|
| PermitRootLogin no | CIS 5.2.2 |
| PasswordAuthentication no | CIS 5.2.4 |
| MaxAuthTries / LoginGraceTime | CIS 5.2.5 |
| X11Forwarding no | CIS 5.2.6 |
| Algorithmes SSH modernes | CIS 5.2.7 |
| Bannière SSH | CIS 5.2.8 |
| PermitEmptyPasswords no | CIS 5.2.9 |
| Firewall actif | CIS 3.1.1 |
| IP forwarding off | CIS 3.2.1 |
| Redirections ICMP off | CIS 3.2.2 |
| SYN cookies | CIS 3.2.3 |
| Telnet absent | CIS 2.1.1 |
| pwquality (minlen=14) | CIS 5.3.1 |
| Expiration mots de passe | CIS 5.3.2 |
| Lockout après 5 échecs | CIS 5.3.3 |
| NOPASSWD sudoers absent | CIS 5.4.1 |
| su restreint au groupe wheel | CIS 5.4.2 |
| UID 0 = root uniquement | CIS 5.1.3 |
| Mises à jour automatiques | CIS 1.1.1 |
| SELinux / AppArmor enforcing | CIS 1.2.1 |
| umask 027 | CIS 1.3.1 |
| Core dumps désactivés | CIS 1.4.1 |
| cron.allow | CIS 1.5.1 |
| Permissions /etc/shadow (640) | CIS 6.1.1 |
| ASLR (randomize_va_space=2) | CIS 3.4.1 |
| dmesg_restrict=1 | CIS 3.4.2 |
| auditd + règles identité/sudo | CIS 4.1.1–4.1.3 |
| journald persistant | CIS 4.3.1 |
| /tmp noexec/nosuid/nodev | CIS 1.1.2 |
| Sticky bit sur /tmp | CIS 1.1.21 |
| FTP désactivé | CIS 2.1.2 |
| r-commands supprimés | CIS 2.1.3 |

---

## Fichiers générés

```
/var/log/hardctl/
├── hardctl-YYYYMMDD-HHMMSS.log      Log complet d'exécution
├── results-YYYYMMDD-HHMMSS.tsv      Résultats bruts (tsv)
├── report-YYYYMMDD-HHMMSS.html      Rapport HTML dark-theme
├── report-YYYYMMDD-HHMMSS.json      Rapport JSON
├── report-YYYYMMDD-HHMMSS.txt       Rapport texte
└── backups/
    ├── sshd_config.HHMMSS.bak       Backup avant modification
    ├── login.defs.HHMMSS.bak
    └── ...
```

---

## Exemples

```bash
# Audit SSH uniquement, mode verbeux
sudo bash hardctl.sh -m ssh -c -v

# CIS Level 2 complet + tous les rapports, sans confirmation
sudo bash hardctl.sh -p cis2 -r all -y

# Profil minimal (critical seulement) + rapport JSON
sudo bash hardctl.sh -p minimal -f -r json

# Scan de la surface d'attaque
sudo bash hardctl.sh -m scan -r html

# Rapport dans un répertoire personnalisé
sudo bash hardctl.sh -c -r html -o /tmp/audit
```

---

## Sécurité et précautions

> **Important** : Testez toujours dans un environnement non-production avant d'appliquer sur un serveur critique.

1. **Ouvrir un second terminal SSH** avant d'exécuter le module SSH — en cas de problème de configuration, vous gardez accès au serveur.
2. **Redémarrer après l'exécution** — certains paramètres kernel (SELinux, sysctl) nécessitent un redémarrage.
3. **Vérifier les services applicatifs** — certaines règles (comme l'umask ou les permissions /tmp) peuvent affecter des applications en cours d'exécution.
4. **Les backups sont dans** `/var/log/hardctl/backups/` — utilisez-les pour restaurer si nécessaire.

---

## Licence

GPL-2.0 — Voir [LICENSE](LICENSE)

---

## Références

- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks/)
- [NIST SP 800-123 — Guide to General Server Security](https://csrc.nist.gov/publications/detail/sp/800-123/final)
- [ANSSI — Recommandations de sécurité relatives à un système GNU/Linux](https://www.ssi.gouv.fr/guide/recommandations-de-securite-relatives-a-un-systeme-gnulinux/)
