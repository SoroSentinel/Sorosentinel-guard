# Standard targets shared by all SoroSentinel repos (docs/project_structure.md §2.2).
# Thin wrapper over pnpm; native commands stay usable.

PNPM ?= pnpm

.PHONY: deps fmt lint test test-contract gen fixtures-check schemas-check pin-schemas replay replay-smoke bench verify extension playground package package-check

deps:
	$(PNPM) install --frozen-lockfile

# TODO: no formatter chosen yet (adding one needs dependency approval).
fmt:
	@echo "fmt: no formatter configured"

lint:
	$(PNPM) -r typecheck

test:
	$(PNPM) -r test

# Intel's pinned vectors (canonical keys, snapshot signing, wording render) must pass.
test-contract: schemas-check
	cd packages/core && $(PNPM) exec vitest run test/contract

# Pinned Intel files match their recorded checksums (offline; no hand edits).
schemas-check:
	cd intel-schemas && shasum -a 256 -c SHA256SUMS
	@grep -q "^tag $(INTEL_SCHEMAS_TAG)$$" intel-schemas/PINNED || { echo "intel-schemas is not pinned at $(INTEL_SCHEMAS_TAG); run make pin-schemas"; exit 1; }

# Re-pin Intel's schemas, vectors and blocklist at a tag (needs network).
INTEL_SCHEMAS_TAG ?= v0.1.0-next.0
pin-schemas:
	scripts/pin-intel-schemas.sh $(INTEL_SCHEMAS_TAG)

# Regenerates fixtures (tx, auth entries, the offline replay sample).
gen:
	cd packages/core && node scripts/gen-fixtures.ts && node scripts/gen-replay-sample.ts

# Fails if committed fixtures differ from what the generator produces.
fixtures-check: gen
	git diff --exit-code -- fixtures
	@test -z "$$(git ls-files --others --exclude-standard -- fixtures)" || { echo "untracked fixtures:"; git ls-files --others --exclude-standard -- fixtures; exit 1; }

# Experiment E2: make replay FILE=txs.jsonl [MAX_RATE=0.02]. Prints aggregates only.
MAX_RATE ?= 0.02
replay:
	@test -n "$(FILE)" || { echo "usage: make replay FILE=<txs.jsonl> [MAX_RATE=0.02] [ANALYZE_AS_OF=<ISO time>]"; exit 2; }
	cd packages/core && node scripts/replay.ts "$(abspath $(FILE))" --max-unanalyzable-rate $(MAX_RATE) $(if $(ANALYZE_AS_OF),--as-of $(ANALYZE_AS_OF))

# S2 phase 1 smoke: the committed 200-transaction sample, decoded and analyzed
# offline. Fails above the PRD's 2% unanalyzable threshold.
replay-smoke:
	cd packages/core && node scripts/replay.ts ../../fixtures/replay/smoke-200.jsonl --max-unanalyzable-rate 0.02

# PRD §7 latency: make bench [N=200] [RPC=https://endpoint]. The RPC path is opt-in
# because it egresses to the endpoint; without it only the local path is measured.
N ?= 200
bench:
	cd packages/core && node scripts/bench.ts --n $(N) $(if $(RPC),--rpc "$(RPC)",)

verify: lint test test-contract fixtures-check extension

# Manifest V3 extension: typecheck, bundle, tests, and the checks the bundler
# makes on its own output (no eval, no remote code, strict CSP).
extension:
	cd packages/extension && $(PNPM) run typecheck && $(PNPM) run build && $(PNPM) run test

# Builds the web playground into packages/playground/dist (deployed to GitHub Pages).
playground:
	cd packages/playground && node scripts/build.mjs

# Builds the publishable `sorosentinel` npm package into packages/cli/dist.
package:
	cd packages/cli && node scripts/build.mjs

# Packs and installs that package in an empty folder, then runs its binaries (needs network once).
package-check: package
	cd packages/cli && node scripts/pack-smoke.mjs
