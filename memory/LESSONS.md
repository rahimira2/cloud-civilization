# Collective Lessons

Lessons learned by the Cloud Civilization across its repairs.

- [2026-12-20] (epalmans-helpwanted) On Windows, `node --test test/` fails with MODULE_NOT_FOUND; use `node --test` so Node auto-discovers the test files.
- [2026-12-20] (epalmans-helpwanted) Python subprocess on Windows cannot execute `npm` as a bare string without `shell=True`.
- [2026-12-20] (epalmans-helpwanted) Never `git checkout -B` an existing civilization branch; it resets completed commits. Check whether the branch exists and plain-checkout it.
- [2026-12-20] (epalmans-helpwanted) Re-running the Builder on an already-committed branch yields `no_changes`; preserve the existing patch path in the build report.
- [2026-12-20] (general) `graphify extract --code-only --no-cluster` builds a structural graph without any LLM API key.
- [2026-12-20] (general) The human gate is mandatory: the Orchestrator stops at `awaiting_human_approval` and never pushes upstream.
- [2026-12-20] (frozzare-helpwanted) Adding go.mod while a legacy govendor vendor/ (no modules.txt) exists triggers 'inconsistent vendoring'; delete vendor/ (or run go mod vendor) as part of the module migration.
- [2026-12-20] (laurandarius-Issues-Hunt) CRA 2 / webpack 4 on Node 17+ fails with ERR_OSSL_EVP_UNSUPPORTED: build with NODE_OPTIONS=--openssl-legacy-provider. Use 'react-scripts test --no-watch' so npm test exits non-interactively, and install with --package-lock=false --legacy-peer-deps because the 2019 lockfile pins darwin-only fsevents.
- [2026-12-20] (frozzare-helpwanted) Two upstream repos named helpwanted cannot both be forked under the same personal account; set a distinct fork_name in the Work Order (helpwanted-epalmans, helpwanted-frozzare) and keep fork names explicit for deterministic publishing.
- [2026-12-20] (laurandarius-Issues-Hunt) Fork PR workflows on upstream repos wait for maintainer approval; to verify CI on GitHub Actions without touching upstream, open a temporary draft PR from the repair branch to master inside the fork (same owner runs immediately), watch the run, then close the draft PR.
- [2026-12-20] (ShinNoNoir-twitterwebsearch) Reviewer prototype now auto-detects Python unittest suites under tests/ (python -m unittest discover -s tests -q); before this, unittest-only Python targets were reviewed with tests skipped.
- [2026-12-20] (m0nt4ld0-crucigrama) react-to-print v3 requires contentRef (the v2 content callback is ignored and logs 'did not receive a contentRef'); print copies also need the CSS color variables on the cloned node, and Tailwind must be imported through Vite instead of the production CDN script.
- [2026-12-20] (ddo-fast) When a JS target's Work Order adds devDependencies and CI uses npm ci, include the regenerated package-lock.json in the Work Order files; otherwise npm ci fails on lockfile drift.
- [2026-12-20] (ShinNoNoir-twitterwebsearch) Adding pyproject.toml makes the Reviewer prefer pytest -q; check for unittest suites under tests/ before falling back to pyproject-based pytest detection.
- [2026-12-20] (ShinNoNoir-twitterwebsearch) ubuntu-latest is Ubuntu 26.04 where actions/setup-python cannot find Python 3.9; pin the 3.9 matrix entry to ubuntu-22.04 and verify CI in a temporary fork draft PR.
- [2026-12-20] (ddo-fast) For fork PRs, upstream workflows wait for maintainer approval; create a temporary draft PR inside the fork to trigger pull_request CI, record the run URL, then close it.
