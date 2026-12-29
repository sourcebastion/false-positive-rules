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

## Reviewing the regexes

[The test file](tests/candidates.py) includes original context expressions
for the Betterleaks cases. Each recognizes the synthetic example and rejects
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
