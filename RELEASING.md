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

The `reproduce-hub` and `reproduce-shim` checks on a pull request build its merge with `main` as `main` was then. `main` can move before the merge, so check both builds for the release commit. For each workflow, the script reads the push paths from the workflow file at `$SHA`. It finds the last commit at or before `$SHA` that touches those paths, and looks for a green run that proves that commit:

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

The release body has three sections:

- `## Summary` holds one summary line and a link to the version's section of `CHANGELOG.md` at the tag.
- `## Upgrade notes` holds what operators must do when they upgrade.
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
## Summary

SUMMARY See [vX.Y.Z in CHANGELOG.md](https://github.com/ShieldedLabs/zero-indexer/blob/vX.Y.Z/CHANGELOG.md#${anchor}).

## Upgrade notes

UPGRADE_NOTES

## Reproducible-build pins

These are the reproducible-build pins at [vX.Y.Z](https://github.com/ShieldedLabs/zero-indexer/tree/vX.Y.Z) (\`${SHA}\`).

- Hub \`${hub}\` ([EXPECTED_SHA256](https://github.com/ShieldedLabs/zero-indexer/blob/${SHA}/hub/deploy/EXPECTED_SHA256))
- Shim \`${shim}\` ([EXPECTED_SHA256](https://github.com/ShieldedLabs/zero-indexer/blob/${SHA}/shim/deploy/EXPECTED_SHA256))

A live enclave runs the hash in \`PROVENANCE\` on its operator's deploy tag. Check that file to see what a given endpoint runs.
EOF
```

Edit `notes.md`. Replace `SUMMARY` with one sentence, for example the number of changes and of security fixes. Replace `UPGRADE_NOTES` with the notes for operators. Then tag `$SHA` and create the release. The chain stops at the first command that fails. The first four commands fail in these conditions:

- A pin or the `vX.Y.Z` section is missing at `$SHA`.
- `SUMMARY` or `UPGRADE_NOTES` is still in `notes.md`.

```sh
test -n "$hub" &&
test -n "$shim" &&
test -n "$heading" &&
! grep -qE 'SUMMARY|UPGRADE_NOTES' notes.md &&
git tag -a vX.Y.Z "$SHA" -m "zero-indexer vX.Y.Z" &&
git push origin vX.Y.Z &&
gh release create vX.Y.Z --verify-tag --title "zero-indexer vX.Y.Z" --notes-file notes.md
```

## 5. Deploy

Deploy in this order:

1. The indexer of the hub, if the release needs a newer version.
2. The hub. Then tell the shim operators that the hub is ready.
3. The shims, one operator at a time.

## 6. Announce

Announce in this order: the blog, the forum, X, then the chats.

**Forum and X.** Post the release on the [Zcash Community Forum](https://forum.zcashcommunity.com/) and on X. Add one sentence on rollout order and on any new flags that operators must set. Point readers at the [hub operator guide](hub/deploy/caution/OPERATORS.md) and the [shim operator guide](shim/deploy/caution/OPERATORS.md).

**Dashboard.** Notify the [indexer dashboard](https://zecblock.com/network/attestations) maintainers. Send them the tag, the commit and both `EXPECTED_SHA256` values at that commit.

## 7. Each shim deploy

Before every shim deploy, check the halt height of the node behind the shim, and check the Caution credits.

Do these steps after every shim deploy: a release rollout, a redeploy, or a new operator. They get the shim verified and listed for wallet users.

Sync through a shim is ordinary lightwalletd. Orchard sends go to the hub.

**ZecBlock.** Each redeploy changes the build hash. Until ZecBlock repins it, the shim reads `failed` with release `mismatch` on the [attestation page](https://zecblock.com/network/attestations).

1. On deploy day, open a pull request to [Kenbak/zecblock](https://github.com/Kenbak/zecblock) that pins the new build inputs from the shim's live `/attestation` manifest. Example: [Kenbak/zecblock#570](https://github.com/Kenbak/zecblock/pull/570).
2. The ZecBlock maintainer merges it, then runs the reproduction build that sets the new baseline.
3. Before you announce the shim, check that it reads `verified reproduced_match`:

```sh
curl -s https://api.zecblock.com/v1/network/attestations |
  jq -r '.data.endpoints[] | select(.hostname == "<tls-domain>") | "\(.status) \(.latest.release)"'
```

**hosh.** [hosh](https://hosh.zec.rocks) is a public monitor of light-wallet servers. The Zingo apps read their server list from its JSON (`https://hosh.zec.rocks/api/v0/zec.json`). Ask zec.rocks, the operator of hosh, to list the shim.

**Wallet server lists.** Offer each wallet with a built-in server list a pull request titled "Consider adding `<tls-domain>`". First read three things in the wallet's repository:

- How the wallet uses the list. Many wallets feed it into automatic selection, failover, or submission to every listed server. Keep the shim out of those paths where the list format allows.
- The transaction expiry. The supported minimum is 120 blocks (`MIN_WALLET_EXPIRY` in `hub/src/batcher.rs`). The hub refuses a send that expires before its next flush plus the mining margin (`expiry_too_tight`). Offer the list pull request only after a wallet with a shorter expiry ships a fix.
- The contribution rules. For example, ZODL needs a linked issue for every pull request.

Submission to every listed server also sends the transaction to ordinary indexers, so the shim adds nothing there.

Wallets with a built-in list, read 2026-12-18:

| Wallet | List use | Expiry (blocks) |
|---|---|---|
| Zingo mobile, Zingo PC | built-in list only when hosh is empty; Zingo PC auto-selection can pick from it | 120 |
| ZODL Android | Public automatic mode picks from the list | 120 |
| ZODL iOS | Automatic mode submits each send to every listed server, so add the shim to the picker only | 120 |
| Vizor | Automatic mode uses a fixed allowlist; manual failover walks the whole list | tip + 121 |
| Unstoppable Android, iOS | Auto-Select, on by default, picks from the whole list | SDK default, not checked |
| Zipher | manual pick; failover uses a separate list | 120 |
| Cake | auto-switching uses only nodes with `isEnabledForAutoSwitching` | 120 |
| Noir | its own zero-indexer registry, which reaches installs through Noir's registry service | 5; [noir-wallet#305](https://github.com/NoirWallet/noir-wallet/pull/305) (open) raises it to 120 |
