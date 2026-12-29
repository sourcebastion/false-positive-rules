UPSTREAM := https://raw.githubusercontent.com/betterleaks/betterleaks/v1.10.1/config/betterleaks.toml
SHA256 := 3489c5044d3a6e5abfd17a381e9de188b6f4fdee49f7f44bae89e2f8932464fa

.PHONY: all test verify test-rfc test-candidates
all: build/openclaw.toml build/home-assistant.toml

build/upstream.toml:
	mkdir -p build
	curl -fsSL "$(UPSTREAM)" -o "$@.tmp"
	mv "$@.tmp" "$@"

verify: build/upstream.toml
	printf '%s  %s\n' "$(SHA256)" "$<" | shasum -a 256 -c -

# Betterleaks replaces inherited filters. Append to the verified originals
# instead, generating one independent profile per project.
build/%.toml: betterleaks/%.patch verify
	patch -s -f -o "$@.tmp" build/upstream.toml < "$<"
	mv "$@.tmp" "$@"

test-rfc: build/rfc-curl.toml
	python3 tests/rfc_curl.py

test-candidates: all build/rfc-curl.toml
	python3 tests/candidates.py --profiles

test: all test-rfc test-candidates
	python3 tests/check.py
