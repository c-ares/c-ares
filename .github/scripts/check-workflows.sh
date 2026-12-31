#!/usr/bin/env bash
# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT
#
# Guards the "All Checks" aggregator in ci.yml.  "All Checks" only gates the
# jobs listed in its needs, so a workflow that runs on pull requests on its
# own, or a reusable workflow that ci.yml never calls, or a ci.yml job left out
# of the needs list, would silently not gate merges.  Neither would an
# "All Checks" job that is renamed (the ruleset requires that name) or that
# lacks 'if: always()' (a skipped required check counts as passing).  Fail on
# any of those, and on a ci.yml job that does not wait for the prechecks job
# (a lint failure should start no builds).
#
# Usage: check-workflows.sh [workflow-dir]   (default .github/workflows)
# Requires mikefarah yq v4 (preinstalled on GitHub-hosted runners).

set -euo pipefail

# Other yq implementations (e.g. the Python one) take different arguments.
if ! yqver=$(yq --version 2>&1) ||
   ! grep -qE 'mikefarah/yq.* v?4\.' <<<"${yqver}"; then
  echo "::error::$0 requires mikefarah yq v4 (https://github.com/mikefarah/yq), found: ${yqver:-none}"
  exit 1
fi

dir="${1:-.github/workflows}"
ci="${dir}/ci.yml"

# Standalone workflows allowed to trigger on pull requests themselves, because
# they are not checks (e.g. they need write permissions ci.yml must not have).
allow_pr=(dependabot-automerge.yml)

# The aggregator job in ci.yml, the light-checks job every other job waits
# for, and ci.yml jobs deliberately not gated by the aggregator (which also
# need not wait for prechecks).
aggregator="all-checks"
prechecks="prechecks"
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

# Jobs a ci.yml job needs ("needs:" is a string or a list).  The outer
# parentheses matter: without them yq applies the string branch to the
# whole document, so a string "needs:" yields nothing.
needs_of() {
  yq ".jobs.\"$1\".needs | ((select(tag == \"!!seq\") | .[]), select(tag == \"!!str\"))" "${ci}"
}

if [ ! -f "${ci}" ]; then
  fail "${ci}" "ci.yml not found"
  exit 1
fi

# yq output is captured into variables before iterating, so a yq failure
# trips errexit (it would not inside '< <(...)').

# Local reusable workflows ci.yml calls, by file name.
uses=$(yq '.jobs[].uses // "" | select(test("^\./\.github/workflows/"))' "${ci}")
called=()
while IFS= read -r u; do
  [ -n "${u}" ] && called+=("${u##*/}")
done <<<"${uses}"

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

# The aggregator itself: the name is the required status context, always()
# makes it run (and fail) when a dependency failed or the run was cancelled,
# and it must not hold a full runner.
agg_name=$(yq ".jobs.\"${aggregator}\".name // \"\"" "${ci}")
agg_if=$(yq ".jobs.\"${aggregator}\".if // \"\"" "${ci}")
agg_runs_on=$(yq ".jobs.\"${aggregator}\".\"runs-on\" // \"\"" "${ci}")
agg_if="${agg_if//[[:space:]]/}"
[ "${agg_if}" = "\${{always()}}" ] && agg_if="always()"
if [ "${agg_name}" != "All Checks" ]; then
  fail "${ci}" "ci.yml job '${aggregator}' must be named \"All Checks\" (the required status check), not \"${agg_name}\"."
fi
if [ "${agg_if}" != "always()" ]; then
  fail "${ci}" "ci.yml job '${aggregator}' must have 'if: always()', or it is skipped (and passes) when a needed job fails or the run is cancelled."
fi
if [ "${agg_runs_on}" != "ubuntu-slim" ]; then
  fail "${ci}" "ci.yml job '${aggregator}' must run on ubuntu-slim, not '${agg_runs_on}'."
fi

needs=$(needs_of "${aggregator}")
if [ -z "${needs}" ]; then
  fail "${ci}" "ci.yml has no '${aggregator}' job with needs."
fi
jobs=$(yq '.jobs | keys | .[]' "${ci}")
if ! grep -qxF "${prechecks}" <<<"${jobs}"; then
  fail "${ci}" "ci.yml has no '${prechecks}' job."
fi
while IFS= read -r job; do
  [ "${job}" = "${aggregator}" ] && continue
  in_list "${job}" ${nongating[@]+"${nongating[@]}"} && continue
  if ! grep -qxF "${job}" <<<"${needs}"; then
    fail "${ci}" "ci.yml job '${job}' is missing from '${aggregator}' needs, so it does not gate merges."
  fi
  [ "${job}" = "${prechecks}" ] && continue
  job_needs=$(needs_of "${job}")
  if ! grep -qxF "${prechecks}" <<<"${job_needs}"; then
    fail "${ci}" "ci.yml job '${job}' must have 'needs: ${prechecks}', so a lint failure starts no builds."
  fi
done <<<"${jobs}"

if [ "${errors}" -ne 0 ]; then
  echo "${errors} workflow gating problem(s) found"
  exit 1
fi
echo "All PR checks are gated by \"All Checks\" in ci.yml"
