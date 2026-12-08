#!/bin/bash
# Throwaway probe for #694
set -u
cargo build --example vol_probe ${FUSER_FEATURES:+--features $FUSER_FEATURES}
bin=target/debug/examples/vol_probe
{
  echo "## /.vol probe (${FUSER_FEATURES:-fskit})"
  echo '```'
  $bin other getattr 1
  for n in 1 4; do
    for op in statfs getattr lookup opendir; do
      $bin self $op $n
    done
  done
  echo '```'
} 2>&1 | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
mount | grep -i -E "macfuse|nfs" || true
