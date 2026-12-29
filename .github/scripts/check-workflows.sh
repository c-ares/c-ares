#!/usr/bin/env bash
# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT
#
# Guards the "All Checks" aggregator in ci.yml.  "All Checks" only gates the
# jobs listed in its needs, so a workflow that runs on pull requests on its
# own, or a reusable workflow that ci.yml never calls, or a ci.yml job left out
# of the needs list, would silently not gate merges.  Fail on any of those.
#
# Usage: check-workflows.sh [workflow-dir]   (default .github/workflows)
# Requires mikefarah yq v4 (preinstalled on GitHub-hosted runners).

set -euo pipefail

dir="${1:-.github/workflows}"
ci="${dir}/ci.yml"

# Standalone workflows allowed to trigger on pull requests themselves, because
# they are not checks (e.g. they need write permissions ci.yml must not have).
allow_pr=(dependabot-automerge.yml)

# The aggregator job in ci.yml, and ci.yml jobs deliberately not gated by it.
aggregator="all-checks"
nongating=(coveralls)

errors=0
fail() {
  echo "::error file=$1::$2"
  errors=$((errors + 1))
}

in_list() {
  local needle="$1" item
  shift
  for item in "$@"; do
    [ "${item}" = "${needle}" ] && return 0
  done
  return 1
}

# Event names a workflow triggers on, for every form "on:" can take
# (a string, a list, or a map).
triggers() {
  yq '.on | ((select(tag == "!!map") | keys | .[]),
             (select(tag == "!!seq") | .[]),
             select(tag == "!!str"))' "$1"
}

if [ ! -f "${ci}" ]; then
  fail "${ci}" "ci.yml not found"
  exit 1
fi

# Local reusable workflows ci.yml calls, by file name.
called=()
while IFS= read -r u; do
  [ -n "${u}" ] && called+=("${u##*/}")
done < <(yq '.jobs[].uses // "" | select(test("^\./\.github/workflows/"))' "${ci}")

for f in "${dir}"/*.yml "${dir}"/*.yaml; do
  [ -f "${f}" ] || continue
  base="${f##*/}"
  [ "${base}" = "ci.yml" ] && continue
  ev=$(triggers "${f}")

  if grep -qxE 'pull_request|pull_request_target|merge_group' <<<"${ev}" &&
     ! in_list "${base}" ${allow_pr[@]+"${allow_pr[@]}"}; then
    fail "${f}" "${base} runs on pull requests by itself, so \"All Checks\" does not gate it.  Make it 'on: workflow_call:' and call it from ci.yml (or allowlist it in $0 if it is not a check)."
  fi

  if grep -qx 'workflow_call' <<<"${ev}" &&
     ! in_list "${base}" ${called[@]+"${called[@]}"}; then
    fail "${f}" "${base} is a reusable workflow but ci.yml does not call it."
  fi
done

needs=$(yq ".jobs.\"${aggregator}\".needs | (select(tag == \"!!seq\") | .[]), select(tag == \"!!str\")" "${ci}")
if [ -z "${needs}" ]; then
  fail "${ci}" "ci.yml has no '${aggregator}' job with needs."
fi
while IFS= read -r job; do
  [ "${job}" = "${aggregator}" ] && continue
  in_list "${job}" ${nongating[@]+"${nongating[@]}"} && continue
  if ! grep -qxF "${job}" <<<"${needs}"; then
    fail "${ci}" "ci.yml job '${job}' is missing from '${aggregator}' needs, so it does not gate merges."
  fi
done < <(yq '.jobs | keys | .[]' "${ci}")

if [ "${errors}" -ne 0 ]; then
  echo "${errors} workflow gating problem(s) found"
  exit 1
fi
echo "All PR checks are gated by \"All Checks\" in ci.yml"
