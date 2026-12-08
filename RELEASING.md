# Releasing zero-indexer

This is the playbook for a zero-indexer release. Do the steps below on cut day, in order.

> [!IMPORTANT]
> Versions are `vX.Y.Z` tags. One tag covers the whole repository. In every command below, replace `vX.Y.Z` with the new version (for example `v0.1.0`).

## 1. Cut the changelog

Notes collect under `## Unreleased` in `CHANGELOG.md`. Land the cut through one pull request on a `release-prep-vX.Y.Z` branch.

1. Rename `## Unreleased` to `## vX.Y.Z - YYYY-MM-DD`.
2. Add a new empty `## Unreleased` above it.
3. Open the pull request and merge it.

```sh
git switch main && git pull
git switch -c release-prep-vX.Y.Z
# edit CHANGELOG.md
git commit -am "chore(release): cut vX.Y.Z"
git push -u origin HEAD
gh pr create --draft --base main --title "chore(release): cut vX.Y.Z" --fill
```

## 2. Pin the release commit

The release is the merge commit of the prep pull request. Later commits on `main` are not part of it. GitHub dispatches a workflow on a branch or tag name, so push a `release-vX.Y.Z` branch at that commit.

The chain stops when the lookup comes back empty. This matters because `git push origin ":ref"` with an empty SHA deletes the remote branch.

```sh
git fetch origin
SHA=$(gh pr list --state merged --head release-prep-vX.Y.Z --json mergeCommit --jq '.[0].mergeCommit.oid')
test -n "$SHA" &&
git log -1 --oneline "$SHA" &&
git push origin "${SHA}:refs/heads/release-vX.Y.Z"
```

Delete `release-vX.Y.Z` after the release is out.

## 3. Check the builds

A red reproduce run blocks no merge, so check both builds for the release commit. For each workflow, the script reads the push paths from the workflow file at `$SHA`. It finds the last commit at or before `$SHA` that touches those paths, and looks for a green run that proves that commit:

- A green `push` run on that commit counts.
- A green `workflow_dispatch` run on `$SHA` also counts. Use it when a later push cancelled the push run.

```sh
.github/scripts/release.sh check-reproduce "$SHA"
```

Both lines must say `ok`. On `STOP`, dispatch that workflow on `release-vX.Y.Z`. When it passes, run the check again.

```sh
.github/scripts/release.sh dispatch zero-indexer-hub-reproduce.yml release-vX.Y.Z   # or the shim one
```

## 4. Tag and release

The release body has two sections:

- `## Changes` holds one summary line and a link to the version's section of `CHANGELOG.md` at the tag.
- `## Reproducible-build pins` holds the two `EXPECTED_SHA256` values.

A live enclave's hash is in the `PROVENANCE` file on the operator's deploy tag (for example `deploy-1`).

The commands write `${SHA}` with braces. In zsh, `$SHA:h` and `$SHA:s` are modifiers, so `"$SHA:hub/..."` breaks.

```sh
hub=$(git show "${SHA}:hub/deploy/EXPECTED_SHA256")
shim=$(git show "${SHA}:shim/deploy/EXPECTED_SHA256")
heading=$(git show "${SHA}:CHANGELOG.md" | awk -v h="## vX.Y.Z " 'index($0, h) == 1 {print substr($0, 4); exit}')
# GitHub's heading anchor: lower case, punctuation other than - and _ removed, spaces as -.
anchor=$(printf '%s' "$heading" | tr '[:upper:]' '[:lower:]' | tr -dc 'a-z0-9 _-' | tr ' ' '-')
cat > notes.md <<EOF
## Changes

SUMMARY See [vX.Y.Z in CHANGELOG.md](https://github.com/ShieldedLabs/zero-indexer/blob/vX.Y.Z/CHANGELOG.md#${anchor}).

## Reproducible-build pins

These are the reproducible-build pins at [vX.Y.Z](https://github.com/ShieldedLabs/zero-indexer/tree/vX.Y.Z) (\`${SHA}\`).

- Hub \`${hub}\` ([EXPECTED_SHA256](https://github.com/ShieldedLabs/zero-indexer/blob/${SHA}/hub/deploy/EXPECTED_SHA256))
- Shim \`${shim}\` ([EXPECTED_SHA256](https://github.com/ShieldedLabs/zero-indexer/blob/${SHA}/shim/deploy/EXPECTED_SHA256))

A live enclave runs the hash in \`PROVENANCE\` on its operator's deploy tag. Check that file to see what a given endpoint runs.
EOF
```

Edit `notes.md` and replace `SUMMARY` with one sentence, for example the number of changes and of security fixes. Then tag `$SHA` and create the release. The chain stops at the first command that fails. The first four commands fail in these conditions:

- A pin or the `vX.Y.Z` section is missing at `$SHA`.
- `SUMMARY` is still in `notes.md`.

```sh
test -n "$hub" &&
test -n "$shim" &&
test -n "$heading" &&
! grep -q SUMMARY notes.md &&
git tag -a vX.Y.Z "$SHA" -m "zero-indexer vX.Y.Z" &&
git push origin vX.Y.Z &&
gh release create vX.Y.Z --verify-tag --title "zero-indexer vX.Y.Z" --notes-file notes.md
```

## 5. Announce

**Forum and X.** Post the release on the [Zcash Community Forum](https://forum.zcashcommunity.com/) and on X. Add one sentence on rollout order and on any new flags that operators must set. Point readers at the [hub operator guide](hub/deploy/caution/OPERATORS.md) and the [shim operator guide](shim/deploy/caution/OPERATORS.md).

**Dashboard.** Notify the [indexer dashboard](https://zecblock.com/network/attestations) maintainers. Send them the tag, the commit and both `EXPECTED_SHA256` values at that commit.
