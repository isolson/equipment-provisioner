# Branching & Deployment Contract

## Bootstrap note (2026-06-11) — one-time exception

`production` was pinned at `cfddf15` (`isolson/tachyon-fake-upload-bug`, PR #82), which was the tree actually deployed on the host at pin time. Because PRs squash-merge, `cfddf15` will never be an ancestor of `main`, so the **first** promotion after #82 merges must be a one-time non-fast-forward reset:

```bash
git push --force-with-lease=refs/heads/production origin main:production
```

After that, the fast-forward-only rule applies, and a branch-protection rule blocking force pushes should be added to `production` (deferred until then for exactly this reason).
