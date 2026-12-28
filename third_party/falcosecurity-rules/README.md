# Falco rules attribution and modification notice

Upstream-derived portions: **Copyright (C) The Falco Authors.**

Upstream: <https://github.com/falcosecurity/rules>

License: Apache License, Version 2.0; the full text is in [LICENSE](LICENSE).

**Modified by the SIB project:** the rules, macros, lists, output messages,
metadata, and local tuning differ from upstream. This is a notice of
modification under Apache-2.0 section 4(b), not an unmodified upstream release.
The **exact source revision is unknown**. No copyright year is asserted because
the actual source revision has not been established.

## Scope and remaining uncertainty

[`detection/config/rules/falco_rules.yaml`](../../detection/config/rules/falco_rules.yaml)
contains 15 rules, 12 macros, and 5 lists at the time of this notice. Its existing
upstream credit is preserved. The file mixes upstream-corresponding material,
SIB adaptations, and potentially SIB-original additions; the historical record
does not identify the origin of each individual entry. The Falco Authors'
attribution applies to upstream-derived portions, **not** to SIB-original work.
No existing SIB attribution or license grant is replaced.

Comparison of the initial SIB file against all rules YAML files (including
maturity/deprecated files where present) at 20 `falco-rules-*` tags found:

- No complete rule entry equal to an upstream parsed YAML entry. This does not
  establish that the rules were independently authored.
- Five identical rule names, with modified bodies: `Write below etc`,
  `Write below binary dir`, `Read sensitive file untrusted`,
  `Terminal shell in container`, and `System procs network activity`.
- Four initially identical macro entries across multiple releases:
  `spawned_process`, `container`, `never_true`, and
  `user_known_write_below_etc_activities`. SIB later customized the last macro.
- Other macros/lists share names or expressions but are not identical entries.
  The remaining rules cannot be classified as copied or original from names
  alone. In particular, the existing 15-rule credit is not a verified count of
  verbatim upstream rules.

[`custom_rules.yaml`](../../detection/config/rules/custom_rules.yaml) also
customizes the upstream-named `user_known_read_sensitive_files_activities`
extension point. Its body is not an exact upstream match; sharing an interface
name does not establish that its implementation was copied. The other current
rule packs and example rules had no matching entry names in this comparison;
that alone is not proof of independent authorship. The incubating and sandbox
files are comment-only placeholders.

## Comparison reference — NOT the established source

A representative matching comparison release is **`falco-rules-3.2.0`**, commit
**`b6ad37371923b28d4db399cf11bd4817f923c286`**, particularly
[`rules/falco_rules.yaml`](https://github.com/falcosecurity/rules/blob/b6ad37371923b28d4db399cf11bd4817f923c286/rules/falco_rules.yaml).
Several other releases match the same macros, so this is not evidence that SIB
was imported from this release. Its header says `Copyright (C) 2023 The Falco
Authors.`; that year is **not** asserted as the year of SIB's unidentified source.

The [LICENSE](LICENSE) here is copied byte-for-byte from that commit's
[`LICENSE`](https://github.com/falcosecurity/rules/blob/b6ad37371923b28d4db399cf11bd4817f923c286/LICENSE).
The license text is identical across all 20 compared tags apart from a final
newline added in `falco-rules-5.1.0` and `falco-rules-5.2.0`. The comparison
reference has no separate NOTICE file. SIB has no root NOTICE file; this document
holds the third-party attribution without changing SIB's root Apache-2.0 license.
The license's appendix remains verbatim, including its illustrative placeholders.

## Earliest reachable SIB evidence

Full-history, all-ref `git log --follow` and a pickaxe search for
`Terminal shell in container` identify the first occurrence as
[`292a1f1ecd8e3fd16b006a16eb34d748e41878a3`](https://github.com/matijazezelj/sib/commit/292a1f1ecd8e3fd16b006a16eb34d748e41878a3),
the initial release on 2026-01-02. The rules first appear at their current path;
no earlier imported filename or rename is recorded. The file names the upstream
repository URL but no tag, SHA, or upstream file path. The commit message names
Falco **0.39.2**, also pinned by `detection/compose.yaml`; that is an engine image
version, not proof of a rules source revision. There is no Dockerfile in that
initial tree. GitHub's commit-associated pull-request lookup returned no PR.
Neither the commit message nor those source files resolve the provenance gap.
