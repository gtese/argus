.PHONY: check test

check:
	bash scripts/check-layout.sh

test:
	@set -eu; \
	for module in contracts server agent deploy/tools; do \
		if find "$$module" -type f -name '*.go' -not -path '*/vendor/*' | grep -q .; then \
			(cd "$$module" && go test ./...); \
		else \
			echo "SKIP $$module: no Go packages yet"; \
		fi; \
	done
