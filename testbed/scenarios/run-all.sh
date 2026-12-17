#!/bin/sh
# Runs every scenario in order, from the attacker container.
set -e
DIR="$(dirname "$0")"
for scenario in "$DIR"/0*.sh; do
  sh "$scenario"
done
printf '\n\033[1;32mAll scenarios complete. Open the console at http://localhost:8080\033[0m\n'
