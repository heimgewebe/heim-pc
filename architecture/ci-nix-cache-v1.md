# CI-only signed Nix cache v1 — retired experiment

Decision: 2026-12-06. Scope: repository-local CI integration for issue #167.
The historical publisher and detailed experimental trust protocol remain in
Git history. The production NixOS trust contract is unchanged.

## Why stop

The experiment's original acceptance rule required independent cold/warm runs
for the same derivations, a successful signed Main-only publication, verified
substitution and material wall-clock reduction. Otherwise remove the CI-only
cache configuration rather than expand infrastructure.

Observed evidence:

- Fifteen consecutive publisher workflow runs through run 47682583141 were
  skipped; the repository opt-in variable was absent.
- The old publisher selected Ollama 0.32.3 and llama.cpp 9190. The current
  evaluated physical-gate graph instead contained Ollama 0.40.17 and
  llama.cpp 1.0.0.
- The regular live-system merge-group baseline runs 47647629710 and
  47639972625 took about 20 minutes. The inspected job 146076158320 in
  run 47647629710 showed zero detected custom-cache copies, and no build
  or substitution messages for those two target packages.
- This is not a measured zero benefit for every possible manual full-matrix
  run. It is insufficient evidence to justify operating a separate publisher
  and additional trust domain. A costly new trial of the obsolete targets
  would not answer the current workload question.

## Remaining behavior

Keep all existing live-system, storage, ISO, agent-zone, VM, trust/lifecycle,
signature rejection and positive-control gates. Keep native Nix substitution,
signature enforcement, fallback, existing build limits and CI job identities.
Remove the dormant custom publisher, custom consumer key and endpoint,
protocol-readiness probe, and stale version-specific dry-run diagnostic.
No change to the production NixOS trust contract.

This decision does not delete remote cache data, revoke remote keys, remove
credentials, or claim no other service consumes that endpoint. Any subsequent
remote retirement requires separate consumer and ownership evidence.

## Reconsideration

Only reopen the experiment if current measured CI traces identify an expensive
repeated derivation that cannot efficiently use the existing native cache.
Compare paired exact-workload runs and account for publisher time, network,
storage, credentials and maintenance. Restore historical code selectively from
Git only where the measured benefit justifies it.
