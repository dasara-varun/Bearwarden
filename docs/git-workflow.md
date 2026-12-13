# Git and GitHub workflow

This document is the day-to-day contract for working on Bearwarden. The goal is
simple: `main` is always usable, every change is small enough to review, and no
work sits uncommitted for long.

## Principles

1. **`main` is releasable.** Never leave known-broken code on `main`.
2. **Commit in small, coherent steps.** One change, one reason, one commit.
3. **Feature work happens on short-lived branches.** Merge early, delete the
   branch, move on.
4. **Every commit is signed off** under the Developer Certificate of Origin.
5. **Secrets never enter Git.** The pre-commit hook blocks obvious key material;
   it is a safety net, not permission to be careless.
6. **Rewrite only local history.** Once a branch is shared, fix forward.

## One-time setup

After cloning, install the local configuration and hooks:

```bash
./scripts/setup-git.sh
git config user.name  "Your Name"
git config user.email "you@example.com"
```

`setup-git.sh` changes `.git/config` only. It never touches your global Git
identity. It installs:

- `.githooks/` as `core.hooksPath`
- automatic DCO sign-off (`format.signOff`)
- rebase-on-pull with autostash
- `zdiff3` conflict style and `rerere`
- the aliases below

| Alias | Command |
|---|---|
| `git st` | `status --short --branch` |
| `git lg` | graph log of all branches |
| `git last` | last commit with stats |
| `git unstage <path>` | remove a path from the index |
| `git undo` | undo the last commit, keep its changes staged |
| `git check` | full local gate |
| `git savepoint "msg"` | stage, check, and commit everything |

## The frequent-commit loop

Use `savepoint` at every natural checkpoint:

```bash
git savepoint "feat(core): add WASM bindings"
```

It does exactly four things:

1. `git add -A`
2. runs `scripts/dev-check.sh` (fmt, clippy, tests)
3. refuses to commit if any check fails
4. commits with `-s`, so the DCO trailer is present

Commit when:

- a logical change is complete and the tree builds;
- you are about to switch tasks, branches, or tools;
- you are about to attempt a risky refactor (commit first, then refactor);
- you are ending a work session;
- a test starts passing after a fix.

Do **not** commit:

- generated output (`target/`, `data/`, build artefacts);
- `.env` files, tokens, private keys, or real vault data;
- code you know is broken just to make the tree clean; use a WIP commit on a
  feature branch or `git stash` instead.

WIP commits on a feature branch are fine. Squash them before merging:

```bash
git rebase -i main
```

## Branches

`main` is the stable branch. Everything else is short-lived.

| Prefix | Use |
|---|---|
| `feat/` | a user-visible capability |
| `fix/` | a bug fix |
| `docs/` | documentation only |
| `test/` | test-only changes |
| `refactor/` | no behavior change |
| `perf/` | performance work |
| `security/` | security hardening, handled carefully |
| `chore/` | tooling, dependencies, repository maintenance |
| `ci/` | CI and release automation |
| `release/` | release preparation, when needed |

Use kebab-case after the prefix: `feat/wasm-bindings`, `fix/cli-crash`.

### Lifecycle

```bash
git switch main
# once a remote exists: git pull --rebase
git switch -c feat/wasm-bindings

# work, then checkpoint often
git savepoint "feat(wasm): expose account unlock to JavaScript"
git savepoint "test(wasm): cover wrong-password unlock"

# keep up to date if main moved
git fetch origin
git rebase origin/main

# finish
scripts/dev-check.sh
git switch main
git merge --ff-only feat/wasm-bindings
git branch -d feat/wasm-bindings
```

`merge.ff = only` is set locally, so unrelated histories or diverged branches
cannot be merged by accident. Rebase the feature branch instead. Use
`git merge --no-ff` explicitly only when a merge commit is genuinely useful.

If a branch is abandoned:

```bash
git branch -D feat/abandoned
```

## Commits

Format:

```
<type>(<scope>): <subject>

Why this change is needed. What behavior changes. Any trade-offs.

BREAKING CHANGE: describe the break, if any.
Signed-off-by: Your Name <you@example.com>
```

- Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`,
  `chore`, `security`.
- Scope is optional and lower case: `core`, `cli`, `web`, `server`, `deploy`,
  `docs`, `ci`.
- Subject is imperative, lower case, no trailing period, at most 72 characters.
- Body explains **why**, not a restatement of the diff.
- Add `!` after the type/scope for a breaking change and repeat it in a
  `BREAKING CHANGE:` footer.

Examples:

```
feat(core): add ML-KEM decapsulation failure tests
fix(cli): write vault files atomically
docs(security): document the 90-day disclosure window
refactor(hybrid): bind HKDF info to the KEM ciphertext
```

Merge, revert, `fixup!`, and `squash!` subjects are exempt from the subject
rule.

## Hooks

Hooks live in `.githooks/` and are versioned with the code.

| Hook | Runs | Checks |
|---|---|---|
| `pre-commit` | every commit | staged file size, generated/data paths, conflict markers, obvious secrets, `cargo fmt` |
| `commit-msg` | every commit | Conventional Commits subject and DCO sign-off |
| `pre-push` | every push | full `scripts/dev-check.sh` |
| `pre-rebase` | every rebase | refuses to rewrite `main` |

Bypass only in a real emergency:

```bash
git commit --no-verify -m "fix: urgent hotfix"
BEARWARDEN_SKIP_PREPUSH=1 git push
```

If you bypass, the next commit or push must pass the full gate, and CI still
runs it. Never merge with hooks bypassed and checks failing.

## Keeping history clean

- Amend only unpushed commits: `git commit --amend --no-edit -s`.
- Rebase local feature branches freely: `git rebase -i main`.
- Never rebase or force-push `main`.
- Use `git revert <commit>` to undo something already on `main`.
- `git reflog` is the recovery tool if a rebase goes wrong.
- Use `git stash push -m "..."` for temporary work; do not leave it there for
  days.

## Releases and tags

Use annotated, signed-off tags for milestones:

```bash
git switch main
git pull --rebase
scripts/dev-check.sh
git tag -a v0.1.0-alpha.1 -m "First working slice: core, CLI, spec, UI prototype"
git push origin main --follow-tags
```

Tags are immutable once published. If a release is wrong, publish the next
version; do not move the tag.

Update `CHANGELOG.md` before tagging into a stable release. Pre-release tags may
point at the `Unreleased` section's current state.

## GitHub repository settings

When the repository is pushed, configure these once:

### Branch protection for `main`

- Require a pull request before merging.
- Require status checks to pass: `fmt, clippy, test`, `DCO sign-off`, and
  `Conventional title`.
- Require branches to be up to date before merging.
- Require conversation resolution.
- Require linear history.
- Do not allow force pushes or deletions.
- Apply the rules to administrators as well.

### Merge strategy

Use **Squash and merge** for pull requests, with the PR title following the same
Conventional Commits format. That keeps `main` linear and readable. Delete head
branches automatically.

### Security and automation

- Enable Dependabot alerts and security updates (config is in
  `.github/dependabot.yml`).
- Enable secret scanning and push protection.
- Enable private vulnerability reporting.
- Set default workflow permissions to read-only.
- Protect release tags (`v*`).
- Enable the DCO workflow; no CLA bot is needed.

### Remote setup (when available)

Until the GitHub repository exists, `main` is mirrored to a local bare
repository named `backup`. It is an off-repo copy, not a substitute for GitHub.

```bash
# current temporary mirror (already configured)
git remote -v                       # backup -> ~/.local/share/bearwarden/git-backup.git
git push backup main --tags
```

When the GitHub repository is ready:

```bash
git remote add origin git@github.com:<owner>/bearwarden.git
git push -u origin main
git push origin --tags
git remote remove backup            # optional, once GitHub is the source of truth
```

If the placeholder identity was used for the early commits and you want your
real name on them, amend before the first push:

```bash
git rebase -i --root                # mark the commits you want to rewrite
git commit --amend --reset-author --no-edit
```

Only rewrite history that has never been pushed to GitHub. After the first real
push, fix forward.

Then open pull requests from feature branches, even when working alone. The PR
is the review record, the CI gate, and the changelog input at once.

## Quick recovery

| Situation | Command |
|---|---|
| Undo last commit, keep changes | `git undo` |
| Unstage a file | `git unstage path/to/file` |
| Discard unstaged changes to a file | `git restore path/to/file` |
| See what changed | `git diff` / `git diff --staged` |
| Find a lost commit | `git reflog` |
| Recover a deleted branch | `git switch -c <name> <sha>` |
| Temporarily shelve work | `git stash push -m "reason"` |
| Return shelved work | `git stash pop` |

When in doubt, commit to a new branch before trying anything destructive:

```bash
git switch -c rescue/$(date +%Y%m%d-%H%M)
```
