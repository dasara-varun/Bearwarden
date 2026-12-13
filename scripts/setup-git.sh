#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Install the repository's local Git configuration and hooks after cloning.
# This changes .git/config only; it never touches your global identity.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

git config --local init.defaultBranch main
git config --local core.hooksPath "$root/.githooks"
git config --local commit.template "$root/.gitmessage"
git config --local format.signOff true
git config --local user.useConfigOnly true

git config --local pull.rebase true
git config --local rebase.autoStash true
git config --local rebase.updateRefs true
git config --local fetch.prune true
git config --local push.autoSetupRemote true
git config --local merge.conflictStyle zdiff3
git config --local merge.ff only

git config --local diff.algorithm histogram
git config --local diff.renames copies
git config --local diff.colorMoved zebra
git config --local rerere.enabled true
git config --local color.ui auto
git config --local log.date iso
git config --local branch.sort -committerdate
git config --local tag.sort version:refname
git config --local core.autocrlf input

git config --local alias.st "status --short --branch"
git config --local alias.lg "log --graph --oneline --decorate --all"
git config --local alias.last "log -1 --stat"
git config --local alias.unstage "restore --staged --"
git config --local alias.undo "reset --soft HEAD~1"
git config --local alias.savepoint "!scripts/savepoint.sh"
git config --local alias.check "!scripts/dev-check.sh"

chmod +x "$root"/.githooks/* "$root"/scripts/*.sh

printf 'Local Git configuration and hooks installed.\n'
if ! git config --get user.name >/dev/null || ! git config --get user.email >/dev/null; then
	printf '\nSet your identity before committing:\n'
	printf '  git config user.name  "Your Name"\n'
	printf '  git config user.email "you@example.com"\n'
fi
