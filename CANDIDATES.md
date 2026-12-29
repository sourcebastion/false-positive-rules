# Candidate false-positive patterns

First pass, 29 December 2026. These are synthetic reproductions of public
reports. **No candidate is enabled.** The [published profiles](README.md#false-positive-rule-catalog)
are the only filters shipped here.

Run `python3 tests/candidates.py` from this checkout with Gitleaks 8.30.1
and Betterleaks 1.10.1 on `PATH`. The test uses the default scanners, no
live validation, and a temporary directory. Each cell names the detector
that flagged the sample. A dash means only that this sample produced no
finding. Results do not estimate precision or prevalence.

| Benign sample and source | Gitleaks | Betterleaks | Disposition |
| --- | --- | --- | --- |
| [AWS CDK asset object name](https://github.com/betterleaks/betterleaks/issues/340) | generic-api-key | generic-api-key | Prioritize. Verify the object name against the [asset ID](https://aws.amazon.com/blogs/devops/building-apps-with-aws-cdk/) in the manifest. |
| [Rust Cargo dependency names](https://github.com/gitleaks/gitleaks/pull/2451) | generic-api-key | generic-api-key | Prioritize. Require actual [dependency list](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html) membership. Keep registry and Git URLs in scope. |
| [Instructional bearer token](https://github.com/betterleaks/betterleaks/pull/539) | curl-auth-header | curl-auth-header | Investigate exact, documented placeholders only. The same sample in a plain assignment behaves differently. |
| [Tokenizer file digest](https://github.com/NandhaKishorM/laya/issues/961) | generic-api-key | generic-api-key | Require provenance for the generating tool and an independently matching file digest. |
| [Pascal type declaration](https://github.com/betterleaks/betterleaks/issues/556) | — | generic-password | Track [upstream](https://github.com/betterleaks/betterleaks/pull/574); distinguish declarations from assignments. |
| [Delphi form component](https://github.com/betterleaks/betterleaks/issues/556) | — | generic-password | Same discussion, separate form syntax. Check component declarations only. |
| [npm dependency version](https://github.com/betterleaks/betterleaks/pull/558) | — | generic-password | Upstream merged a fix after 1.10.1. Retest the intended release before maintaining a local exception. |
| [Swift type annotation](https://github.com/gitleaks/gitleaks/pull/2183) | generic-api-key | — | Track upstream. No local Betterleaks change indicated. |
| [Vue binding name](https://github.com/gitleaks/gitleaks/pull/2406) | generic-api-key | — | Track upstream; preserve the attribute value. |
| [PHP model names](https://github.com/gitleaks/gitleaks/issues/2384) | generic-api-key | — | Avoid general exclusions for identifier-shaped strings. |
| [Translation catalog message ID](https://github.com/mellowmarshall/marscode/issues/626) | generic-api-key | — | Separate from OpenClaw cache values. This sample is a JSON property name. |
| [.NET assembly public key token](https://github.com/gitleaks/gitleaks/issues/1052) | — | — | No reproduction on this assembly reference. |
| [Instructional API key assignment](https://github.com/AgentSecOps/SecOpsAgentKit/blob/49182029a702a4a4d0f82e3f7f9df58acdff9159/skills/devsecops/secrets-gitleaks/references/false_positives.md) | — | — | No reproduction on this template value. |
| HTTP Basic tutorial using encoded `username:password` | curl-auth-header | curl-auth-header | Review only. A default password can be operational. |
| HTTP Bearer tutorial with `REPLACE_WITH_YOUR_ACCESS_TOKEN` | curl-auth-header | curl-auth-header | Additional variant of the existing bearer placeholder case. |
| MongoDB tutorial with `REPLACE_WITH_YOUR_PASSWORD` | — | mongodb-connection-string | Evaluate with the next case as a single family. |
| MongoDB tutorial with `YOUR_DATABASE_PASSWORD_HERE` | — | mongodb-connection-string | Retain alerts for literal credentials, including examples copied into application configuration. |

The HTTP Basic, Bearer replacement and two MongoDB examples are original synthetic cases inspired by the
[GitHub supported generic pattern categories](https://docs.github.com/en/enterprise-cloud@latest/code-security/reference/secret-security/supported-secret-scanning-patterns#supported-generic-patterns)
([source snapshot](https://github.com/github/docs/blob/4810584fb4e8cbac9a162cda0bdcad0b35de0dea/content/code-security/reference/secret-security/supported-secret-scanning-patterns.md)).
GitHub lists HTTP Basic and Bearer headers at medium precision and MongoDB
connection strings at high precision. Those ratings describe GitHub's detectors.
We tested only the two scanners in the table. The expressions in our tests are
our own and do not establish how GitHub would handle the examples.

### Context checks inspired by GitGuardian

The [FAQ](https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/frequently_asked_questions#false-positive)
distinguishes a value that was never a secret from a credential that has
expired or been revoked. The [validator reference](https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/validation)
describes assignment, surrounding context and placeholder checks. We used
those ideas to design three examples. We did not run GitGuardian or use its
internal expressions.

| Synthetic context | Gitleaks | Betterleaks | Disposition |
| --- | --- | --- | --- |
| Sign-in instruction under a `password` translation key | — | generic-password | Verify the message catalog and use as display text. A sentence could also be a passphrase. |
| JSON Pointer in a field-to-schema map | — | generic-password | Check the consuming format and confirm the pointer resolves to a schema before classifying. |
| Repeated hexadecimal sequence in an API key example | generic-api-key | — | Review only. A predictable or default value can still grant access. |

The example filenames and regex matches alone establish none of these
interpretations outside the synthetic fixtures.

## References that look like passwords

These five synthetic JSON strings under `password` triggered Betterleaks
1.10.1 `generic-password` only. The linked sources document the syntax.
An application could use any of these strings as a literal password, so
verify how the application reads the field before proposing an exclusion.

| Pattern | Example | What to check |
| --- | --- | --- |
| [Azure Key Vault reference](https://learn.microsoft.com/en-us/azure/app-service/app-service-key-vault-references) | `@Microsoft.KeyVault(SecretUri=https://example.vault.azure.net/secrets/database-password/)` | Start here: check the complete wrapper and an App Service setting that resolves it. |
| [1Password reference](https://developer.1password.com/docs/cli/secret-reference-syntax/) | `op://Engineering/Database/password` | Confirm the template uses secret injection. |
| [Google Secret Manager version](https://docs.cloud.google.com/secret-manager/docs/access-secret-version) | `projects/123456789012/secrets/payments-db/versions/latest` | Confirm the field expects a resource name. |
| [Docker secret mount](https://docs.docker.com/engine/swarm/secrets/) | `/run/secrets/postgres_password` | Verify the application reads a file at this path. |
| [Terraform variable](https://developer.hashicorp.com/terraform/language/expressions/references) | `var.database_admin_password` | Hold: neither scanner flagged the unquoted expression in `main.tf`. |

The test scans each JSON example alone, then adds a synthetic API key
on the same line and checks both scanners report that key. This establishes
baseline behavior. These reference examples have no exclusion regexes.

## Metadata mistaken for API keys

Both pinned defaults report `generic-api-key` for these examples. The
test-only expressions check the field as well as the value and reject the
same value under `api_key`. Both scanners must also detect a synthetic API
key beside each example.

| Lead | Synthetic example | Limit |
| --- | --- | --- |
| [Document storage names in BC government schemas](https://github.com/bcgov/business-schemas/blob/023ea1710128fb77fd931c993f2b5cbf0ca258bb/.gitleaks.toml) | `"documentKey":"7f71e68e-3545-4a3c-a793-37db25853aad.pdf"` | Verify the application treats this as an object name. A filename could itself grant access. Never ignore UUIDs or PDF files globally. |
| [Terraform algorithm selection](https://github.com/gitleaks/gitleaks/issues/1053) | `key_algorithm = "EC_secp384r1"` | Verify the resource schema defines this as an algorithm choice. Keep private key material and arbitrary assignments visible. |

## Go module checksum in a saved diff

[TruffleHog #4631](https://github.com/trufflesecurity/trufflehog/issues/4631)
reports Go checksum fragments under a different detector. A
[public Betterleaks configuration](https://github.com/devantler-tech/platform/blob/28794fbfb297472f1a8bc7e7050a6d3a18227420/.betterleaks.toml)
identifies the saved diff case. We tested a synthetic module path ending in
`secret`, a version and an `h1:` checksum-shaped value.

| Default directory scan | Gitleaks | Betterleaks |
| --- | --- | --- |
| Entry in `go.sum` | — | — |
| Same entry prefixed with `+` in `module.diff` | generic-api-key | generic-api-key |

The [native file case](https://github.com/gitleaks/gitleaks/issues/1369)
already produces no alert. Only the saved diff is a candidate. The probe
checks the whole synthetic addition line; both engines must detect an API
key on the next line. Verify the patch target and [module checksum](https://go.dev/ref/mod#go-sum-files)
before classifying a real finding. A diff marker or Base64 shape alone
is insufficient. This test exercises files on disk, not Git history.

## RFC curl examples

`make test-rfc` compares the Betterleaks 1.10.1 default with an independent
experimental `curl-auth-header` filter. The [fixtures](tests/rfc_curl.py)
place published header values in synthetic one-line Markdown curl examples:

| Published header | Required HTTPS destination | Examples |
| --- | --- | --- |
| [RFC 7617 Basic](https://www.rfc-editor.org/rfc/rfc7617) | `example.com/` | Aladdin and the UTF-8 example |
| [RFC 6749 Basic](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3) | `server.example.com/token` | OAuth client authentication |
| [RFC 6750 Bearer](https://www.rfc-editor.org/rfc/rfc6750#section-2.1) | `server.example.com/resource` | Bearer token |

The rule requires the entire command line, including the literal value,
header scheme, host and path in a `.md` file. The test requires four removals
and preserves changed tokens, scripts, lookalike hosts, extra arguments and
nearby synthetic credentials. An intentional detection test using exactly
the same Markdown line would also be hidden. Keep the default for such files.
No commands from the examples are executed.

[IANA reserves example.com](https://www.iana.org/help/example-domains).
`exmaple.com` is a different name. Neither spelling alone proves a credential
is harmless. The AWS `EXAMPLE` pair already produced no alert in our offline
check. Keep the [Azure Storage emulator key](https://learn.microsoft.com/en-us/azure/storage/common/storage-configure-connection-string)
visible: it can authenticate locally. The RFC access token in a JSON response
or URL query remains outside this rule.

## Reviewing the regexes

[The test file](tests/candidates.py) includes original context expressions
for selected cases. Each recognizes the synthetic example and rejects
a contrasting input. They operate on known fixture text; a scanner may expose
only part of that text. Never use these as global allowlists. A matching
shape cannot establish that an arbitrary value is safe.

Before promoting a candidate, reproduce it on a pinned, appropriately licensed
public example. Compare the candidate with the scanner default on identical
inputs. Require detection of every seeded credential, including credentials
beside benign text and in the same file format. Check unrelated rules and
user configurations. Document residual risks, obtain independent review and
update the catalog in the same change.

## Search notes

Searched public Gitleaks and Betterleaks issues and pull requests for
`false positive`, `generic-api-key`, `generic-password` and `allowlist`,
then compared reports with downstream project discussions. Reviewed
[detect-secrets heuristics](https://github.com/Yelp/detect-secrets/blob/master/detect_secrets/filters/heuristic.py)
for related categories. Whole directories, generic UUIDs, Base64 text and
words like “test” are insufficient evidence. No third-party rule pack or
restricted benchmark data was imported.
