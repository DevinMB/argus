#!/bin/sh
# Runs Argus as the non-root argus user (UID/GID 10001).
#
# New installs using compose.yml start directly as 10001:10001 and skip the
# privilege-drop block below. Existing installs whose /data volume was created
# by an earlier root-running release start as UID 0, migrate ownership of the
# data directory to 10001:10001 once, and exec as 10001:10001.
set -eu

if [ "$(id -u)" -eq 0 ]; then
  db="${ARGUS_DB:-/data/argus.db}"
  dir="$(dirname "$db")"
  if [ "$dir" != "/tmp" ] && [ "$dir" != "/" ]; then
    mkdir -p "$dir"
    chown -R 10001:10001 "$dir"
    chmod 0700 "$dir"
  fi
  if [ -n "${ARGUS_KEY:-}" ] && [ -e "$ARGUS_KEY" ]; then
    chown 10001:10001 "$ARGUS_KEY"
  fi
  # Preserve only CAP_NET_RAW as an ambient capability when available so ICMP
  # ping checks still work on hosts where ping_group_range excludes UID 10001
  # (such as nested Docker inside unprivileged LXC), while dropping all others.
  if setpriv --reuid=10001 --regid=10001 --clear-groups \
      --inh-caps=-all,+net_raw --ambient-caps=-all,+net_raw -- true 2>/dev/null; then
    exec setpriv --reuid=10001 --regid=10001 --clear-groups \
      --inh-caps=-all,+net_raw --ambient-caps=-all,+net_raw -- "$@"
  fi
  exec setpriv --reuid=10001 --regid=10001 --clear-groups -- "$@"
fi

exec "$@"
