#!/bin/bash
# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT
#
# Run ./arestest (from the current directory) with the given arguments,
# split into parallel gtest shards.  Used by ci/test.sh and ci/distcheck.sh.
#
# Environment:
#   TEST_SHARDS    Number of concurrent shards.  Defaults to the CPU count.
#                  TEST_SHARDS=1 runs a single arestest process exactly as
#                  before sharding was added.
#   TEST_WRAP      Command to wrap arestest in (e.g. valgrind).  Takes
#                  precedence over TEST_DEBUGGER.
#   TEST_DEBUGGER  "gdb" or "lldb" to run arestest under a debugger so a
#                  crash prints a backtrace; anything else runs it directly.
#
# Each shard is a separate arestest process given GTEST_TOTAL_SHARDS and
# GTEST_SHARD_INDEX, so together the shards run exactly the tests a single
# process would.  Each shard writes its own log; the logs are printed in
# shard order once all shards finish, and the script fails if any shard did.
set -e -x -o pipefail

if [ -z "$TEST_SHARDS" ] ; then
  TEST_SHARDS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo "${NUMBER_OF_PROCESSORS:-1}")
  case "$TEST_SHARDS" in
    ''|*[!0-9]*|0) TEST_SHARDS=1 ;;
  esac
fi
case "$TEST_SHARDS" in
  ''|*[!0-9]*|0)
    echo "TEST_SHARDS must be a positive integer, got '${TEST_SHARDS}'" >&2
    exit 1
    ;;
esac

# Run one arestest process.  $1 is the file the lldb output is captured in,
# the remaining arguments are passed to arestest.
run_arestest() {
  lldb_output="$1"
  shift
  if [ "$TEST_WRAP" != "" ] ; then
    $TEST_WRAP ./arestest "$@"
  elif [ "$TEST_DEBUGGER" = "gdb" ] ; then
    gdb --batch --batch-silent --return-child-result -ex "handle SIGPIPE nostop noprint pass" -ex "run" -ex "thread apply all bt" -ex "quit" --args ./arestest "$@"
  elif [ "$TEST_DEBUGGER" = "lldb" ] ; then
    # LLDB won't return the exit code of the child process, so we need to extract it from the test output and verify it.
    lldb --batch -o "settings set target.process.extra-startup-command 'process handle SIGPIPE -n true -p true -s false'" -o "process launch --shell-expand-args 0" -k "thread backtrace all" -k "quit 1" -- ./arestest "$@" 2>&1 | tee "${lldb_output}"
    exit_code=$(grep "Process [0-9]* exited with status = [0-9]* (.*)" "${lldb_output}" | sed 's/.* = \([0-9]*\).*/\1/')
    echo "Test Exit Code: ${exit_code}"
    if [ "${exit_code}" != "0" ] ; then
      return 1
    fi
  else
    ./arestest "$@"
  fi
}

if [ "$TEST_SHARDS" = "1" ] ; then
  run_arestest test_output.txt "$@"
  exit 0
fi

pids=""
i=0
while [ "$i" -lt "$TEST_SHARDS" ] ; do
  rm -f "arestest_shard_${i}.log" "arestest_shard_${i}_lldb.txt"
  # set -e applies inside the backgrounded subshell, so its exit status is
  # that of the failed command.
  (
    export GTEST_TOTAL_SHARDS="$TEST_SHARDS"
    export GTEST_SHARD_INDEX="$i"
    run_arestest "arestest_shard_${i}_lldb.txt" "$@"
  ) > "arestest_shard_${i}.log" 2>&1 &
  pids="$pids $!"
  i=$((i + 1))
done

failed=""
i=0
for pid in $pids ; do
  rc=0
  wait "$pid" || rc=$?
  echo "===== arestest shard ${i}/${TEST_SHARDS} (exit status ${rc}) ====="
  cat "arestest_shard_${i}.log"
  echo "===== end of arestest shard ${i}/${TEST_SHARDS} ====="
  if [ "$rc" != "0" ] ; then
    failed="$failed $i"
  fi
  i=$((i + 1))
done

if [ "$failed" != "" ] ; then
  echo "arestest failed in shard(s):${failed} of ${TEST_SHARDS}" >&2
  exit 1
fi
