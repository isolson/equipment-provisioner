# Branching & Deployment Contract

## The production contract

- Production deploys run from a checkout of `production` (keep a dedicated worktree: `git worktree add ../network-provisioner-production production`).
- `production` moves **only by fast-forward** from `main`, and only after the smoke checklist below passes on the host. Promotion:

  ```bash
  git push origin main:production   # rejected automatically if not a fast-forward
  ```

- Hardware-testing a feature branch is fine — deploy it with `./scripts/deploy.sh --allow-branch` (the flag leaves a record in shell history, and `.deployed-rev` records the branch). Re-deploy from `production` when testing is done.
- Never merge `main` into `production` or commit directly to it.
