#!/bin/sh
set -eu

root=$1
release_id=$2
release="$root/releases/$release_id"
previous=$(readlink -f "$root/current" 2>/dev/null || true)

mkdir -p "$release" "$HOME/.config/systemd/user" "$HOME/.local/state/kira"
install -m 0644 "$release/deploy/kira-dashboard.service" "$HOME/.config/systemd/user/kira-dashboard.service"
ln -sfn "$release" "$root/current.next"
mv -Tf "$root/current.next" "$root/current"

systemctl --user daemon-reload
if ! systemctl --user enable --now kira-dashboard.service; then
    if [ -n "$previous" ]; then
        ln -sfn "$previous" "$root/current.rollback"
        mv -Tf "$root/current.rollback" "$root/current"
        systemctl --user restart kira-dashboard.service || true
    fi
    exit 1
fi

attempt=0
until /usr/bin/python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8765/api/health", timeout=2)' >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 20 ]; then
        if [ -n "$previous" ]; then
            ln -sfn "$previous" "$root/current.rollback"
            mv -Tf "$root/current.rollback" "$root/current"
            systemctl --user restart kira-dashboard.service || true
        else
            systemctl --user stop kira-dashboard.service || true
        fi
        echo "KIRA health check failed; previous release restored when available" >&2
        exit 1
    fi
    sleep 1
done

rm -f "$HOME/kira-release-$release_id.tar.gz"
echo "KIRA release $release_id deployed and healthy on loopback"
