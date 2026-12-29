# False Positive Rules

Opt-in translation filters for Gitleaks 8.30.1 and Betterleaks 1.10.1.
Use a profile only if the scanned project uses the corresponding translation
format. No translation directory or detector is disabled.

**AI-managed and updated.** SourceBastion uses AI agents to curate the
catalog, document the evidence and propose updates. Maintainers review changes
before release; published profiles include reproducible checks.

## False-positive rule catalog

These are the rules shipped in this project. Each applies only when you choose
the corresponding [opt-in configuration](#use).

| Rule | Supported scanner | Detector | What it filters |
| --- | --- | --- | --- |
| **FP-001 · OpenClaw** | [Gitleaks 8.30.1](gitleaks/openclaw.toml), [Betterleaks 1.10.1](betterleaks/openclaw.patch) | `generic-api-key` | Historical translation-memory cache digests in `ui/src/i18n/.i18n/<locale>.tm.jsonl` |
| **FP-005a · Home Assistant** | [Betterleaks 1.10.1](betterleaks/home-assistant.patch) | `generic-password` | A specific password display-label reference in `homeassistant/components/<domain>/strings.json` |

The cache rule checks the field, path and digest shape, not the digest's
provenance. A real credential in an indistinguishable field could be hidden.
The reference rule does not suppress other labels or environment variables.
Neither profile is intended as a global default.

### Under evaluation

**RFC curl examples (Betterleaks 1.10.1).** `make test-rfc` builds and tests
an [experimental filter](betterleaks/rfc-curl.patch) for four published
authorization examples. It is separate from the released profiles and
`make all`. See [scope and limitations](CANDIDATES.md#rfc-curl-examples).

See the [candidate patterns and upstream discussions](CANDIDATES.md) for
reproductions on both pinned scanners. These examples are for review only.
They do not change the profiles above.

## Use

From a checkout of this project, set `TARGET` to the absolute path of
the project you want to scan. Use **one** command appropriate to its format.
Keep this checkout outside the target.

```sh
# Gitleaks: historical OpenClaw translation memory
gitleaks dir "$TARGET" --redact --config "$PWD/gitleaks/openclaw.toml"
```

For Betterleaks, run `make all` first (Make, curl, shasum and patch).
This downloads the [v1.10.1 upstream rules](https://github.com/betterleaks/betterleaks/blob/v1.10.1/config/betterleaks.toml)
and verifies their SHA-256 before applying each patch independently.
For an offline build, put that exact file at `build/upstream.toml` first.
Betterleaks replaces an inherited rule filter when overridden, so each patch
appends a condition to the pinned original instead. No runtime wrapper is needed.

```sh
# Betterleaks: historical OpenClaw translation memory
betterleaks dir "$TARGET" --redact --config "$PWD/build/openclaw.toml"

# Betterleaks: Home Assistant translation references
betterleaks dir "$TARGET" --redact --config "$PWD/build/home-assistant.toml"
```

These commands select a complete configuration. If you already use custom
rules, review and merge the individual change into your configuration instead
of replacing it. To roll back, restore your previous config selection and
rescan. Updating either scanner requires requalification.

## Test

Install the pinned executables on `PATH` and use Python 3.11 or newer.
Run `make test` for the complete prerelease suite. The test generates
synthetic data in a temporary directory and compares each profile to its
scanner's default findings. It requires the baseline to detect the controls,
then verifies that only the intended match disappears, including when an API
key shares the cache line. No live validation is requested.

| Rule | Scanner | Expected removals | Expected retained |
| --- | --- | ---: | ---: |
| FP-001 OpenClaw | Gitleaks | 1 | 14 |
| FP-001 OpenClaw | Betterleaks | 1 | 29 |
| FP-005a Home Assistant | Betterleaks | 1 | 29 |
| Experimental RFC curl | Betterleaks | 4 | 44 |

`make test-candidates` checks each of the 17 test-only regexes against
30 examples and 17 contrasting inputs. Each must match only its intended
example. Both scanners run on the examples, then again with adjacent
controls. Each profile must preserve the exact default findings on both
runs. These fixtures test specific behavior; they cannot estimate accuracy
across repositories. No candidate regex is installed by these targets.

## Field measurements

These are scoped comparisons, not estimates for arbitrary repositories.
To reproduce, check out the public revision separately and scan the indicated
paths at their original relative locations under the scan root. Compare the
commands above with the same commands without `--config`, using a clean
environment and no project config. Count distinct file, line, rule and value
tuples within each scan. Keep only aggregate counts.

| Revision and scope | Gitleaks | Betterleaks |
| --- | ---: | ---: |
| [OpenClaw 2817f41](https://github.com/openclaw/openclaw/tree/2817f41e55620754265645ab79d9e107d823ee8d), `ui/src/i18n/.i18n/ca.tm.jsonl` | 13,306 → 11 | 13,302 → 15 |
| [OpenClaw a7e429e](https://github.com/openclaw/openclaw/tree/a7e429ef38c3d454f9a3b9af0b87034a34eed118), same file | 0 → 0 | 0 → 0 |
| [Home Assistant a426ed1](https://github.com/home-assistant/core/tree/a426ed1bb3c488a53f43ad27ebdd8b0f93de16f4), 1,185 component `strings.json` files | No profile needed | 998 → 424 |

The [historical generator](https://github.com/openclaw/openclaw/blob/2817f41e55620754265645ab79d9e107d823ee8d/scripts/control-ui-i18n.ts#L193-L204)
reproduced the removed OpenClaw keys. The [Home Assistant catalogue](https://github.com/home-assistant/core/blob/a426ed1bb3c488a53f43ad27ebdd8b0f93de16f4/homeassistant/strings.json)
resolves the matched reference to a UI label. In a separate 209-case
seeded evaluation, all expected files remained detected for each profile.
That evaluation is not included in the synthetic smoke test.

## Contributing

Propose one narrow change with a public source reference, pinned scanner
version, aggregate before/after counts, and synthetic examples of both what
to remove and what must remain. Do not submit credentials, raw reports or
private project data. Verify unrelated rules and existing filters survive.

Original contributions are [MIT licensed](LICENSE). Downloaded upstream
rules remain subject to their upstream licence; generated files are not
distributed here.
