package updater

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func writeWatchdog(cfg Config, backupDir, stagingDir string, manifest Manifest, window time.Duration) (string, error) {
	if window < 10*time.Second {
		return "", fmt.Errorf("activation window must be at least 10s")
	}
	confirmed := filepath.Join(cfg.StateDir, "activation-confirmed")
	rollbackComplete := filepath.Join(cfg.StateDir, "rollback-complete")
	_ = os.Remove(confirmed)
	_ = os.Remove(rollbackComplete)
	scriptPath := filepath.Join(cfg.StateDir, "upgrade-watchdog.sh")
	template := `#!/bin/sh
set -eu
backup_dir=@BACKUP_DIR@
staging_dir=@STAGING_DIR@
confirmed_marker=@CONFIRMED@
rollback_marker=@ROLLBACK_COMPLETE@

restore_file() {
  backup="$1"
  absent="$2"
  target="$3"
  mode="$4"
  if [ -f "$backup" ]; then
    tmp="$target.argus-rollback"
    cp "$backup" "$tmp"
    chmod "$mode" "$tmp"
    mv -f "$tmp" "$target"
  elif [ -f "$absent" ] && [ -f "$target" ]; then
    unlink "$target"
  fi
}

cleanup_files() {
  for file in \
    "$staging_dir/argus-agent" \
    "$staging_dir/argus-agent.service" \
    "$staging_dir/tri.local_ca.crt" \
    "$backup_dir/agent.bak" "$backup_dir/agent.absent" \
    "$backup_dir/unit.bak" "$backup_dir/unit.absent" \
    "$backup_dir/ca.bak" "$backup_dir/ca.absent"; do
    unlink "$file" 2>/dev/null || true
  done
  rmdir "$staging_dir" 2>/dev/null || true
  rmdir "$backup_dir" 2>/dev/null || true
}

rollback() {
  systemctl stop argus-agent.service >/dev/null 2>&1 || true
  restore_file "$backup_dir/agent.bak" "$backup_dir/agent.absent" @BINARY_TARGET@ 755
  restore_file "$backup_dir/unit.bak" "$backup_dir/unit.absent" @UNIT_TARGET@ 644
  restore_file "$backup_dir/ca.bak" "$backup_dir/ca.absent" @CA_TARGET@ 644
  cleanup_files
  if command -v update-ca-trust >/dev/null 2>&1; then
    update-ca-trust extract || true
  fi
  systemctl daemon-reload || true
  printf 'rollback\n' > "$rollback_marker"
  systemctl restart argus-agent.service || true
  exit 0
}

require_staged() {
  file="$1"
  digest="$2"
  if [ ! -f "$file" ] || [ -L "$file" ]; then
    return 1
  fi
  actual="$(sha256sum "$file" | awk '{print $1}')"
  [ "$actual" = "$digest" ]
}

backup_target() {
  target="$1"
  name="$2"
  if [ -L "$target" ] || { [ -e "$target" ] && [ ! -f "$target" ]; }; then
    return 1
  fi
  if [ -f "$target" ]; then
    cp "$target" "$backup_dir/$name.bak"
  else
    printf 'absent\n' > "$backup_dir/$name.absent"
  fi
}

install_atomic() {
  source="$1"
  target="$2"
  mode="$3"
  if [ -L "$target" ] || { [ -e "$target" ] && [ ! -f "$target" ]; }; then
    return 1
  fi
  tmp="$target.argus-update"
  cp "$source" "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$target"
}

sleep 1
if ! require_staged "$staging_dir/argus-agent" @AGENT_DIGEST@ ||
   ! require_staged "$staging_dir/argus-agent.service" @SERVICE_DIGEST@ ||
   ! require_staged "$staging_dir/tri.local_ca.crt" @CA_DIGEST@; then
  cleanup_files
  printf 'rollback\n' > "$rollback_marker"
  exit 1
fi

mkdir -m 700 "$backup_dir"
if ! backup_target @BINARY_TARGET@ agent ||
   ! backup_target @UNIT_TARGET@ unit ||
   ! backup_target @CA_TARGET@ ca ||
   ! install_atomic "$staging_dir/argus-agent" @BINARY_TARGET@ 755 ||
   ! install_atomic "$staging_dir/argus-agent.service" @UNIT_TARGET@ 644 ||
   ! install_atomic "$staging_dir/tri.local_ca.crt" @CA_TARGET@ 644; then
  rollback
fi

if command -v update-ca-trust >/dev/null 2>&1; then
  update-ca-trust extract || true
fi
systemctl daemon-reload || true
systemctl restart argus-agent.service || true

deadline=$(( $(date +%s) + @SECONDS@ ))
while [ ! -f "$confirmed_marker" ]; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    rollback
  fi
  sleep 1
done

unlink "$confirmed_marker" 2>/dev/null || true
cleanup_files
exit 0
`
	replacer := strings.NewReplacer(
		"@BACKUP_DIR@", shellQuote(backupDir),
		"@STAGING_DIR@", shellQuote(stagingDir),
		"@CONFIRMED@", shellQuote(confirmed),
		"@ROLLBACK_COMPLETE@", shellQuote(rollbackComplete),
		"@BINARY_TARGET@", shellQuote(cfg.BinaryPath),
		"@UNIT_TARGET@", shellQuote(cfg.UnitPath),
		"@CA_TARGET@", shellQuote(cfg.CAPath),
		"@AGENT_DIGEST@", shellQuote(manifest.AgentSHA256),
		"@SERVICE_DIGEST@", shellQuote(manifest.ServiceSHA256),
		"@CA_DIGEST@", shellQuote(manifest.CASHA256),
		"@SECONDS@", strconv.Itoa(int(window/time.Second)),
	)
	text := replacer.Replace(template)
	if err := os.WriteFile(scriptPath, []byte(text), 0o700); err != nil {
		return "", fmt.Errorf("write upgrade watchdog: %w", err)
	}
	if err := os.Chmod(scriptPath, 0o700); err != nil {
		return "", err
	}
	if err := syncDir(cfg.StateDir); err != nil {
		return "", err
	}
	return scriptPath, nil
}

func spawnWatchdogWithSystemd(ctx context.Context, script string, window time.Duration) error {
	var token [8]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	unit := "argus-agent-upgrade-" + hex.EncodeToString(token[:])
	timeout := window + time.Minute
	args := []string{
		"--quiet", "--no-block", "--collect",
		"--unit=" + unit,
		"--property=Type=oneshot",
		"--property=TimeoutStartSec=" + strconv.Itoa(int(timeout/time.Second)),
		"/bin/sh", script,
	}
	cmd := exec.CommandContext(ctx, "/bin/systemd-run", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("schedule upgrade watchdog: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}
