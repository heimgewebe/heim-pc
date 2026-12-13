#!/usr/bin/env bash
# Called only by the fixed NixOS system service. Data flows directly from
# the existing unprivileged SSH identity into the encrypted Restic repository.
set -euo pipefail
export LC_ALL=C

# The unit requires the external filesystem. Never initialize a repository.
test -f "${RESTIC_REPOSITORY:?}/config"
source_command=(env -i "PATH=$PATH" HOME=/root runuser -u alex -- ssh
    -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no
    -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3
    commonserver)

source_revision() {
    "${source_command[@]}" 'sudo -n git -C /opt/familiengewebe rev-parse HEAD'
}

revision="$(source_revision)"
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]
# One native invocation ID groups the two independently restorable snapshots.
# It is not a new identity, token or authority.
batch="${INVOCATION_ID:?}"
[[ "$batch" =~ ^[0-9a-f]{32}$ ]]

backup_stream() {
    local category="$1" filename="$2" command="$3"
    restic backup --retry-lock=30m --stdin-from-command --stdin-filename "$filename" \
        --host commonserver --tag "$category" --tag "revision:$revision" \
        --tag "invocation:$batch" -- "${source_command[@]}" "$command"
}

backup_stream familiengewebe-postgres familiengewebe.dump \
    'sudo -n docker compose --project-directory /opt/familiengewebe -p familiengewebe --env-file /etc/familiengewebe/runtime.env exec -T db pg_dump -U familiengewebe -Fc --no-owner --no-acl familiengewebe'
# Do not call a mixed-release pair complete.
[[ "$(source_revision)" == "$revision" ]]
# One configuration archive, serialized with local enrollment and deployment.
# Before enrollment the optional map does not exist; keep the old backup intact.
# Once enrolled, an incomplete or unsafe ntfy configuration is a backup failure.
recovery_command=$(cat <<'RECOVERY'
sudo -n flock -s -w 60 /run/lock/familiengewebe-deploy.lock bash -ec '
cd /
paths=(etc/familiengewebe/runtime.env etc/familiengewebe/briefing-member
       etc/familiengewebe/briefing-ntfy-topic etc/systemd/system/familiengewebe-tailnet.service
       var/lib/familiengewebe-tailnet var/lib/private/familiengewebe-tailnet)
map=etc/familiengewebe/changes-recipients.json
if [[ -e "$map" || -L "$map" ]]; then
    ntfy_paths=("$map" etc/ntfy/server.yml
                etc/apt/sources.list.d/ntfy.list etc/apt/keyrings/ntfy.gpg)
    for path in "${ntfy_paths[@]}"; do
        [[ -f "$path" && ! -L "$path" && -O "$path" ]]
    done
    [[ "$(stat -c %a "$map")" == 600 && -G "$map" ]]
    [[ "$(stat -c %a etc/ntfy/server.yml)" == 640 ]]
    paths+=("${ntfy_paths[@]}")
fi
exec tar -C / -cf - -- "${paths[@]}"
'
RECOVERY
)
backup_stream familiengewebe-recovery-config familiengewebe-recovery.tar "$recovery_command"
[[ "$(source_revision)" == "$revision" ]]
printf 'Familiengewebe backup pair completed: revision=%s invocation=%s\n' "$revision" "$batch"

# Keep the entire off-host group, including partial runs. The local host's
# retention selector never owns these snapshots. Report pressure without
# suppressing the backup or manufacturing a failure after a successful pair.
if usage="$(df --output=pcent -- "$RESTIC_REPOSITORY")"; then
    used="${usage##*$'\n'}"
    used="${used//[[:space:]%]/}"
    if [[ "$used" =~ ^[0-9]+$ ]] && (( 10#$used >= 90 )); then
        printf '<4>Familiengewebe backup volume %s%% full. Review capacity, preserve snapshot pairs.\n' "$used" >&2
    fi
else
    printf '<4>Familiengewebe backup volume usage unavailable.\n' >&2
fi
