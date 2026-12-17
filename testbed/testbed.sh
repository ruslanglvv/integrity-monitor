#!/usr/bin/env bash
# Driver for the integrity-monitor testbed. Wraps docker compose with the few
# admin steps the demo needs: generate a signing key on the offline station,
# create and sign the first baseline, then approve later changes.
#
#   ./testbed.sh up          build, generate secrets/keys, start the testbed, install baseline
#   ./testbed.sh attack      run every attack scenario from the attacker host
#   ./testbed.sh approve      re-scan and sign a new baseline (accept current state)
#   ./testbed.sh console     open the dashboard URL
#   ./testbed.sh logs        follow the agent log on the target
#   ./testbed.sh shell <svc> open a shell in a container (target|attacker|admin|console)
#   ./testbed.sh down        stop and remove everything, including volumes
set -euo pipefail

cd "$(dirname "$0")"
ENV_FILE=.env
COMPOSE=(docker compose --env-file "$ENV_FILE")

# imon runs on the offline admin container, which has the private key volume
# but no network. IMON_KEY_PASSPHRASE comes from .env.
admin()  { "${COMPOSE[@]}" run --rm -T admin "$@"; }
target() { "${COMPOSE[@]}" exec -T target "$@"; }

ensure_env() {
  if [[ ! -f $ENV_FILE ]]; then
    echo "Generating testbed secrets in $ENV_FILE"
    {
      echo "IMON_WEBHOOK_SECRET=$(openssl rand -hex 32)"
      echo "IMON_KEY_PASSPHRASE=$(openssl rand -hex 16)"
    } > "$ENV_FILE"
  fi
}

cmd_up() {
  ensure_env
  echo "Building images..."
  "${COMPOSE[@]}" --profile tools build
  echo "Starting console, target and attacker..."
  "${COMPOSE[@]}" up -d console target attacker

  if ! admin test -f /keys/admin.key 2>/dev/null; then
    echo "Generating the signing key on the offline admin station..."
    admin imon keygen --out /keys --name admin
  fi

  echo "Creating and signing the first baseline (seq 1)..."
  # Real-world flow: the proposal is built ON THE MONITORED HOST (so it reflects
  # that host's real files), then carried to the offline admin station to be
  # reviewed and signed. The shared state volume is the "courier" here.
  admin cp -f /keys/admin.pub /var/lib/imon/admin.pub
  target imon propose --policy /etc/imon/policy.json --out /var/lib/imon/proposal.json
  admin imon sign /var/lib/imon/proposal.json --key /keys/admin.key --out /var/lib/imon/baseline.json --yes
  target rm -f /var/lib/imon/proposal.json

  # Establish a short version history (seq 1 -> seq 2) representing one approved
  # change after provisioning, so the agent starts at seq 2 and the rollback
  # scenario has an older signed version to attack.
  target imon propose --baseline /var/lib/imon/baseline.json --pubkey /var/lib/imon/admin.pub --out /var/lib/imon/proposal.json --note "provisioning checkpoint"
  admin imon sign /var/lib/imon/proposal.json --key /keys/admin.key --out /var/lib/imon/baseline.json --yes
  target rm -f /var/lib/imon/proposal.json
  echo
  echo "Testbed is up. The agent starts automatically once the baseline is in place."
  echo "  Dashboard:  http://localhost:8080"
  echo "  Attack:     ./testbed.sh attack"
}

cmd_attack() {
  "${COMPOSE[@]}" exec -T -e PACE="${PACE:-6}" attacker sh /scenarios/run-all.sh
}

cmd_approve() {
  # Accept the current on-disk state as the new trusted baseline. In a real
  # deployment the proposal would be produced on the host and carried to the
  # admin for review; here the admin station re-scans over the shared volume.
  local note=${1:-"approved via testbed.sh"}
  target imon propose --baseline /var/lib/imon/baseline.json --pubkey /var/lib/imon/admin.pub --out /var/lib/imon/proposal.json --note "$note"
  admin imon sign /var/lib/imon/proposal.json --key /keys/admin.key --out /var/lib/imon/baseline.json --yes
  target rm -f /var/lib/imon/proposal.json
  echo "New baseline signed and installed. The agent will pick it up and report the approved changes."
}

cmd_verify() {
  # Verify against the admin's own copy of the public key, so this still works
  # even after an attacker deletes the trust anchor on the host. A chain
  # "problem" here after an attack is expected: it shows the rollback.
  echo "Baseline signature chain (from the admin's key):"
  admin imon verify --baseline /var/lib/imon/baseline.json --pubkey /keys/admin.pub || true
  echo
  echo "Agent-side alert log (hash chain):"
  target imon verify-log /var/log/imon/alerts.jsonl
}

case "${1:-}" in
  up)       cmd_up ;;
  attack)   cmd_attack ;;
  approve)  shift; cmd_approve "${1:-approved via testbed.sh}" ;;
  verify)   cmd_verify ;;
  console)  echo "http://localhost:8080"; command -v open >/dev/null && open http://localhost:8080 || true ;;
  logs)     "${COMPOSE[@]}" exec target tail -f /var/log/imon/agent.log ;;
  shell)    "${COMPOSE[@]}" exec "${2:-target}" bash 2>/dev/null || "${COMPOSE[@]}" exec "${2:-target}" sh ;;
  ps)       "${COMPOSE[@]}" ps ;;
  down)     "${COMPOSE[@]}" --profile tools down -v ;;
  *)
    grep -E '^#( |$)' "$0" | sed -E 's/^# ?//' | sed -n '1,20p'
    exit 1 ;;
esac
