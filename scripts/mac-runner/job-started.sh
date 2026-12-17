#!/bin/bash
# Runs on the self-hosted macOS runner before every job (the runner's
# ACTIONS_RUNNER_HOOK_JOB_STARTED). A failing hook fails the job before any
# of its steps run.
#
# The repository is public: a pull request from a fork runs with the
# workflow files of the pull request, so it could ask for this runner
# (runs-on: self-hosted). This check lives on the Mac, outside any checkout,
# where no pull request can change it. It accepts only release builds of
# this repository: release.yml at a v* tag, started by a tag push or by a
# maintainer (workflow_dispatch needs write access).
set -u
repo="zencefilefendi/gedik"
ok=1
[ "${GITHUB_REPOSITORY:-}" = "$repo" ] || ok=0
case "${GITHUB_EVENT_NAME:-}" in push|workflow_dispatch) ;; *) ok=0 ;; esac
case "${GITHUB_REF:-}" in refs/tags/v*) ;; *) ok=0 ;; esac
case "${GITHUB_WORKFLOW_REF:-}" in "$repo/.github/workflows/release.yml@refs/tags/v"*) ;; *) ok=0 ;; esac
echo "gedik runner guard: repo=${GITHUB_REPOSITORY:-?} event=${GITHUB_EVENT_NAME:-?} ref=${GITHUB_REF:-?} workflow=${GITHUB_WORKFLOW_REF:-?}"
if [ "$ok" != 1 ]; then
  echo "::error::This self-hosted runner only builds Gedik releases (release.yml at a v* tag). Refusing this job."
  exit 1
fi
echo "gedik runner guard: release build accepted"
