# Repository rulesets

These two files are the rules GitHub enforces on this repository, kept here
so that they are reviewed like code and can be restored. GitHub does not read
them from the repository: a change here takes effect only when it is also
made under Settings > Rules > Rulesets (which can import these files), or
through the API:

```sh
gh api -X PUT repos/mycollablab/ngmym/rulesets/<id> --input .github/rulesets/main.json
```

`gh api repos/mycollablab/ngmym/rulesets` lists the ids.

## main.json: the default branch

Nobody can bypass it, administrators included.

- No direct pushes: every change arrives through a pull request. No approval
  is required, so a maintainer working alone can merge their own.
- Before a merge, these must have passed on the pull request: both `ci` build
  jobs (x86-64 and arm64), `govulncheck`, `npm-audit`, and CodeQL with no
  security finding of severity high or above (and no error-level finding).
- History stays linear (squash or rebase merges), and the branch can be
  neither force-pushed nor deleted.

The required check names are the job names in `.github/workflows/ci.yml` and
`security.yml`. Renaming a job there, or changing the runner in the `ci`
matrix, changes the name: update `main.json` and the ruleset in the same
pull request, or nothing can be merged afterwards.

## release-tags.json: tags named v*

A release tag, once pushed, cannot be moved or deleted, so a published
version always means the same commit. New tags can still be pushed. The
rolling `edge` tag is deliberately not covered: the release workflow replaces
it on every commit.
