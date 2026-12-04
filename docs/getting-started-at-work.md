# Getting started at work

> 日本語版: [getting-started-at-work.ja.md](ja/getting-started-at-work.ja.md)

A practical path for using SKOS inside a company: review the MCP servers your team's AI
tools use **before** you roll them out, and keep doing it in CI.

SKOS is an assessment *support* tool. It does not prove anything is secure; it finds
evidence, checks it against rules, says what it could not determine, and hands the decision
to a person (see the [security disclaimer](../README.md#security-disclaimer--scope)).

Installing SKOS and downloading the packs (steps 1 and 2) need the network. After that, the
scan and the assessment run **offline** as long as the LLM layer stays off:
`SKOS_LLM_PROVIDER` defaults to `none`. Check that neither your environment nor a `.env` file
sets it to an external provider (`anthropic`, `openai`); if one does, assessment data is sent
to that provider.

## 1. Install (Python 3.12+)

```bash
python3 -m venv .venv
.venv/bin/pip install security-knowledge-os
.venv/bin/skos --help
```

## 2. Install the rule packs for MCP review

The MCP and capability-combination rules ship as signed **Update Packs** in
[kagioneko/skos-packs](https://github.com/kagioneko/skos-packs/releases).
Download them, verify, then install:

```bash
# with the GitHub CLI (or download the .zip files from the releases page)
gh release download mcp-2026.10.0      -R kagioneko/skos-packs -D packs
gh release download capgraph-2026.10.0 -R kagioneko/skos-packs -D packs

.venv/bin/skos pack verify packs/mcp-2026.10.0.zip        # -> OK ... trust=signed
.venv/bin/skos pack install packs/mcp-2026.10.0.zip
.venv/bin/skos pack install packs/capgraph-2026.10.0.zip
.venv/bin/skos pack list
```

Packs are installed under `~/.local/share/skos`. `skos pack rollback` / `skos pack remove`
undo an installation.

## 3. Scan an MCP configuration

Point `skos scan mcp` at the MCP configuration your AI client uses
(`.mcp.json`, `claude_desktop_config.json`, ...). It writes **one assessment input per server**
and, with `--assess`, assesses each one:

```bash
.venv/bin/skos scan mcp path/to/.mcp.json --out skos_inputs --assess --client claude-code
```

Example output (a sample config with a filesystem server and a GitHub server whose token is
written directly in the config):

```
filesystem  skos_inputs/filesystem.yaml  (8 unknown)  -> CONDITIONAL  [capability=UNKNOWN, exposure=UNKNOWN, impact=UNKNOWN, defense=WARN]
github      skos_inputs/github.yaml      (6 unknown)  -> FAIL         [capability=-, exposure=UNKNOWN, impact=FAIL, defense=WARN]
(agent)     skos_inputs/_agent.yaml      (3 unknown)  -> UNKNOWN      [combinations=UNKNOWN]
```

- `--client claude-code` counts the client's built-in tools toward the agent's capabilities.
  Without `--client`, SKOS does not claim any capability is absent.
- Running the scan again **overwrites** the files in `--out`. Do not edit them in place (see step 4).
- Secret **values** from the config are not copied into the generated files (the scan only
  records facts such as `secrets_in_config: true`). Still treat the generated files as
  internal: they describe your setup.

## 4. Fill in what the config cannot show, then reassess

Each generated YAML lists facts it could not see as `null`
(for example `auth_required`, `token_scope`, `per_call_approval`). Copy the file to a separate
folder first, because a later scan overwrites `skos_inputs`. Answer what you know in the copy,
then assess it:

```bash
mkdir -p skos_answers
cp skos_inputs/*.yaml skos_answers/
# edit the copies, then assess each one, for example:
.venv/bin/skos assess skos_answers/github.yaml --only-pack mcp
.venv/bin/skos assess skos_answers/_agent.yaml --only-pack capgraph   # the whole agent
```

Keep `skos_answers/` in a private repository so the answers are reviewed and kept.

The report shows each finding and why. Many findings start as `UNKNOWN`, which means
"not enough evidence", not "safe". Filling in facts turns them into `PASS`, `WARN` or `FAIL`.

How to read the results:

| Result | Meaning |
|---|---|
| `FAIL` | A rule matched with the evidence given. Fix it or get an explicit, recorded risk acceptance. |
| `WARN` | A weaker issue or missing defence. Review it. |
| `UNKNOWN` | Not enough evidence. Answer the `null` facts. |
| `CONDITIONAL` | No `FAIL`, but at least one `WARN`. Review those warnings; whether to use it, including any open `UNKNOWN`, is still a person's decision. |
| `PASS` | No major issue **within the assessed scope and evidence**. Not a security guarantee. |

`human_review_required: True` means a named person must decide; SKOS never approves a
deployment by itself.

## 5. Put it in CI

`--strict` makes `FAIL` change the exit code, so a pipeline can stop before a risky MCP
configuration is merged. Install and verify the packs in the CI job (step 2) and use the same
`--client` as in step 3:

Commit the generated `skos_inputs/` next to `skos_answers/` (both in a private repository).
The scan output is deterministic: with the same SKOS version and the same options, a diff means
the facts SKOS records have changed. Pin the SKOS version in CI
(`pip install security-knowledge-os==<version>`) so that an upgrade shows up as its own change
to review.

```bash
set -euo pipefail   # stop at the first failing command

# Without the packs the scan prints "not assessed" and exits 0, so check them first.
packs=$(.venv/bin/skos pack list)
grep -qE '^\s+mcp\s.*signed'      <<<"$packs" || { echo "mcp pack missing"; exit 1; }
grep -qE '^\s+capgraph\s.*signed' <<<"$packs" || { echo "capgraph pack missing"; exit 1; }

.venv/bin/skos scan mcp .mcp.json --out skos_inputs --assess --client claude-code --strict
# exit 0 = no FAIL (UNKNOWN and CONDITIONAL still exit 0)
#      1 = a server or the whole agent FAILs, or an assessment did not complete (e.g. POLICY_BLOCKED)
#      2 = usage/input error (e.g. the config file does not exist)

# A changed, added or removed server must be reviewed: re-answer, then commit both folders.
git diff --exit-code -- skos_inputs

# Every generated input, including the whole agent (_agent.yaml), needs an answered copy.
for g in skos_inputs/*.yaml; do
  n=$(basename "$g")
  [ -f "skos_answers/$n" ] || { echo "no answers for $n"; exit 1; }
done

# Assess the answers with the same rules the scan uses. `assess --strict` also stops on
# CONDITIONAL and UNKNOWN (exit 1) and on POLICY_BLOCKED (exit 3).
for f in skos_answers/*.yaml; do
  if [ "$(basename "$f")" = _agent.yaml ]; then pack=capgraph; else pack=mcp; fi
  .venv/bin/skos assess "$f" --only-pack "$pack" --strict
done
```

`git diff` does not see a new, untracked file; the loop that requires an answer file for every
generated input catches new servers.

The diff only shows changes in the facts SKOS records. Some configuration changes leave the
generated files unchanged (for example, adding a second directory to a filesystem server whose
scope is already unknown), so keep changes to the MCP configuration itself under normal code
review as well.

Without `--strict` both commands exit 0 even when something FAILs, so always pass `--strict`
in CI. Exit 0 means "no FAIL in what was assessed", not "safe".

Use `skos assess FILE --json` if you want to keep machine-readable reports.

## 6. Add your company's own rules

Company-specific rules can be shipped as your own Update Pack (built with `skos pack build`,
signed, and installed the same way). The format is described in
[pack-schema.md](pack-schema.md). Keep such packs in a private repository; they describe your
internal policy.

## Checklist before rolling out

- [ ] Packs verified (`skos pack verify` shows `trust=signed`) before installing.
- [ ] Generated inputs and reports stored where internal configuration documents belong.
- [ ] Every `FAIL` either fixed or accepted by a named owner, in writing.
- [ ] `UNKNOWN` items answered, or recorded as open questions.
- [ ] Reviewed against your company's security and AI-use policies; SKOS supports that review but does not replace it.
