#!/usr/bin/env bash
# Build the testbed, run both benchmarks, and leave results in ./results.
# Usage: ./run_all.sh [RUNS]   (default 50)
set -euo pipefail
cd "$(dirname "$0")"
RUNS="${1:-50}"
docker compose build
docker compose up -d rp keycloak mailpit aitm-rp aitm-kc
echo "Waiting for Keycloak..."
for i in $(seq 1 90); do
  if curl -fsS -H 'Host: kc.localhost:8080' http://127.0.0.1:8080/realms/regional/.well-known/openid-configuration >/dev/null 2>&1; then break; fi
  sleep 2
done
mkdir -p results
docker compose run --rm bench bench.py --runs "$RUNS" --out /results
docker compose run --rm bench keycloak_flow.py --runs "$((RUNS < 30 ? RUNS : 30))" --out /results
docker compose run --rm bench crypto_micro.py --out /results
docker compose run --rm bench make_tables.py --in /results
echo "Done. See results/results.md, results/keycloak_results.json and results/paper_tables.tex"
