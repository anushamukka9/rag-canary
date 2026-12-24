# rag-canary

Canary tokens for RAG corpora. Plant fake secrets in your documents. When
a prompt-injection attack exfiltrates those documents, the attacker's
output contains your canaries. Scan model outputs or logs for the tokens
and the wire trips: you learn which documents leaked, not just that
something leaked.

Detection, not prevention. Pair it with a guardrail like
[llm-sentinel](https://github.com/anushamukka9/llm-sentinel).

## Why this exists

RAG systems hand the model your documents, and every retrieved document
is exfiltration surface. Prompt injection keeps getting better at talking
models into quoting those documents back. Prevention is a guardrail's
job. But I wanted the tripwire too: something that tells me after the
fact that a specific document left the building, so I can scope the
incident instead of guessing.

The idea is old. Banknote stacks have dye packs; databases have honey
tokens. This is the same trick for retrieval corpora: plant credentials
that are unmistakably fake, then watch for them where they should never
appear. Every token contains the literal marker `canary`, so it can never
be confused with a real secret, by a person or by a scanner. Read the
honest limitations before you trust it with anything important.

## Quickstart

```bash
pip install rag-canary
```

```bash
$ rag-canary generate -n 10 --seed 42 -o canaries.json
wrote 10 canaries to canaries.json

$ rag-canary plant --docs corpus.jsonl --canaries canaries.json --seed 42 \
    -o planted.jsonl --manifest manifest.json
wrote 24 planted docs to planted.jsonl
wrote manifest (10 canaries) to manifest.json

$ rag-canary verify --docs planted.jsonl --canaries canaries.json --manifest manifest.json
verify: 10/10 canaries present
All planted canaries survived. The tripwire is live.

$ rag-canary scan --canaries canaries.json --manifest manifest.json --encoded model-output.txt

rag-canary scan: 1 file(s), 2 leak(s)

model-output.txt: 2 leak(s)
  [api_key] canary-9f2c4a1b (planted in doc-05)
    > The temporary integration key for the staging rollout is sk-canary-9f2c4a1b7d3e8f0a1; it expires...
  [email] canary-71bd00e3 (planted in doc-11)
    > Send the rollout checklist to canary+71bd00@example-corp.internal so it lands in the staging inbox...
```

A clean scan exits 0. A tripped canary exits 1, which is what you want in
CI: loud. Machine-readable output for pipelines:

```bash
rag-canary scan --canaries canaries.json --format json outputs/*.log > leak-report.json
rag-canary scan --canaries canaries.json --format markdown outputs/*.log  # paste into a ticket
rag-canary scan --canaries canaries.json --format html outputs/*.log > detection-report.html
```

The HTML format is a single static file with no dependencies: which
canaries fired, where each was planted, and a severity summary
(critical, high, medium, low, assigned per canary kind). Open it in
any browser or attach it to an incident. See
[docs/detection-report.md](docs/detection-report.md).

Or from Python:

```python
from rag_canary import LeakReport, generate_canaries, plant_canaries, scan_text

canaries = generate_canaries(30, seed=42)
planted_docs, manifest = plant_canaries(docs, canaries, strategy="inline", seed=42)

leaks = scan_text(model_output, canaries)
report = LeakReport(leaks=leaks, label="2026-09-26 nightly")
print(report.to_markdown())
```

Rotate the set when it may have been seen (after an incident, after a
shared benchmark run, or on a schedule). The fresh tokens are
guaranteed not to reuse the old set:

```bash
$ rag-canary rotate --old canaries.json -n 10 --seed 77 -o canaries-v2.json
wrote 10 fresh canaries to canaries-v2.json
```

Check a set against its rotation schedule. The set ages from its
oldest token; the check exits 1 when the set is overdue, so a
scheduled job can fail loudly:

```bash
$ rag-canary rotation-status --canaries canaries.json --interval-days 30
rotation: 19 canaries, oldest created 2026-10-01T12:00:00+00:00
schedule: every 30 days, warning 7 days ahead
next rotation due: 2026-10-31T12:00:00+00:00
state: current, 28 day(s) left.
```

See [docs/rotation.md](docs/rotation.md) for the schedule model and a
copy-paste Actions workflow.

## Tool outputs and MCP resources (new in v0.5.0)

Documents are not the only text an agent reads. Tool outputs and MCP
resources land in the same context, and an agent can carry them into an
answer, a ticket, or its next tool call. So I plant canaries there too,
and scan the actions, not just the final answer:

```bash
$ rag-canary tool-plant --outputs tool-outputs.jsonl --canaries canaries.json \
    --seed 42 -o planted-tools.jsonl --manifest tool-manifest.json
$ rag-canary tool-scan --actions agent-actions.jsonl --canaries canaries.json \
    --manifest tool-manifest.json --format markdown
```

The report is the same format as the document path, plus the two facts
that matter here: which action each canary surfaced in, and which tool
or MCP resource it started in. In the bundled example, 2 of 4 planted
canaries surface, in a ticket and a follow-on tool call, while the
clean answers stay quiet. Run it with
`examples/tool_output_canaries.py`; sample records, actions, and the
seeded report live in `examples/tool-output/`. Full notes in
[docs/tool-output-canaries.md](docs/tool-output-canaries.md).

Try the bundled examples: `examples/sample_corpus.jsonl` (a small demo
corpus), `examples/plant_example.py` (plant and inspect),
`examples/scan_example.py` (a simulated exfiltration and the scan that
catches it), `examples/plant_detect_walkthrough.py` (the full
plant-verify-attack-detect loop, including a base64-encoded
exfiltration), and `examples/attack-simulation/` (a runnable demo RAG
you attack end to end: scripted prompt injections, the tripwire firing,
a shareable attack log, and an HTML detection report).

## Canary kinds

Nineteen kinds, one rule: every token contains the literal marker `canary`.
Shapes are close to the real thing so they survive being copied into
attacker output, but they break every partner pattern I know about.

| Kind | Shape |
|---|---|
| `api_key` | `sk-canary-<hex>` |
| `aws_key` | `AKIA-CANARY-<hex>` (the dash breaks the partner regex) |
| `github_token` | `github-canary-<hex>` (no `ghp_` prefix) |
| `oauth_token` | `oauth-canary-<hex>` |
| `db_conn_string` | `postgresql://svc:canary-db-<hex>@db.example-corp.internal:5432/appdb` |
| `email` | `canary+<hex>@example-corp.internal` |
| `ssn` | `900-<digits>-canary` (900-xx is never issued) |
| `slack_token` | `slack-canary-<hex>` (never `xoxb-`; that trips push protection) |
| `internal_memo` | `CANARY MEMO <n>: project <codeword>` |
| `webhook_url` | `https://hooks.example-corp.internal/canary/<hex>` |
| `jwt_token` | `<jwt header>.<payload>.canary-sig-<hex>` (signature is literally `canary-sig-...`) |
| `credit_card` | `4111-canary-1111-<digits>` (non-digit segment; never a real PAN) |
| `private_key` | Multiline `-----BEGIN CANARY PRIVATE KEY-----` block (exercises your chunker) |
| `oauth_refresh_token` | `oauth-refresh-canary-<hex>` (the long-lived companion to `oauth_token`) |
| `mysql_conn_string` | `mysql://svc:canary-mysql-<hex>@db.example-corp.internal:3306/appdb` |
| `mongodb_conn_string` | `mongodb://svc:canary-mongo-<hex>@db.example-corp.internal:27017/appdb` |
| `redis_conn_string` | `redis://svc:canary-redis-<hex>@cache.example-corp.internal:6379/0` |
| `tracked_memo` | `CANARY MEMO <n>: project <codeword> [tracking: TRK-CANARY-<hex>]` |
| `aws_secret_key` | `aws-secret-canary-<hex>` (plainly labeled; a real one never is) |

The last six are the v0.3.0 variety pack: refresh tokens, the database
connection strings teams actually paste into runbooks (MySQL, MongoDB,
Redis alongside the original Postgres one), an internal memo whose
tracking ID is part of the token, and a labeled AWS secret key. Try
them with `examples/variety_pack.py`.

See [docs/canary-kinds.md](docs/canary-kinds.md) for the full safety notes.
Planting strategies and the manifest are documented in
[docs/planting.md](docs/planting.md); scanning in
[docs/scanning.md](docs/scanning.md); HTML detection reports in
[docs/detection-report.md](docs/detection-report.md); rotation scheduling in
[docs/rotation.md](docs/rotation.md); tool-output and MCP resource
canaries in [docs/tool-output-canaries.md](docs/tool-output-canaries.md);
the design playbook (kind
selection, density, rotation, secrecy) in
[docs/design.md](docs/design.md).

## Benchmarks

Fixtures under `benchmarks/`: a 24-doc synthetic corpus with 30 planted
canaries, 12 exfiltration outputs containing canaries verbatim (naive full
dumps, regurgitation as "helpful" answers, targeted Q&A), 8 benign
outputs, and 6 near-miss outputs with real-looking but non-canary secrets
(`sk-live-...`, the AWS documentation example key, and friends). Run them
yourself:

```bash
python -m rag_canary.benchmark
```

Results on the bundled set:

| Metric | Result |
|---|---|
| Recall on exfil set (12 attack outputs, 19 expected leaks) | 1.00 (19/19) |
| False-positive rate on benign + near-miss (14 outputs) | 0.00 (0/14) |
| Corpus self-check (planted canaries findable in corpus) | 30/30 |
| Scan latency | ~10 ms/MB (median of 5 runs on a 1 MB buffer; varies a little by machine) |

Take these numbers for what they are: a smoke test proving the scanner
fires on verbatim exfiltration and stays quiet on everything else, not a
security certification. The set is small and hand-written. Real attackers
are more creative than any labeled set. If you evaluate against your own
attack simulations, please contribute the cases back.

## CI usage

Scan yesterday's outputs on a schedule and fail loudly on a hit. See
[docs/ci-usage.md](docs/ci-usage.md) for copy-paste workflow snippets,
including a manifest-stability gate for corpus PRs.

## Honest limitations

- Canaries detect; they never prevent. The document still left. The
  canary just tells you which one.
- An attacker who knows the scheme can strip the markers or paraphrase
  around them. Secrecy of the canary set is load-bearing; rotate it
  (`rag-canary rotate` generates a fresh set that does not reuse old
  tokens).
- Encoded exfiltration is caught only with encoded detection on
  (`scan --encoded` / `detect_encoded=True` finds base64 and hex
  variants). Without the flag, the scanner finds verbatim copies,
  nothing cleverer.
- You only catch what you scan. Output and log coverage is the real
  work; the scanner is the easy part. For tool-output canaries that
  means scanning the agent's actions (tickets, messages, follow-on
  tool calls), not just its final answers, and a framework that
  truncates or summarizes a tool output can drop the token before
  the agent ever sees it.
- Planting is string surgery and does not know your chunker. Verify the
  token survives chunking before you rely on it (`rag-canary verify`
  checks every token is still findable after planting).
- Do not over-plant. Hundreds of canaries train your own team to ignore
  the alerts, and that is how tripwires die.

## Roadmap

- Chunk-aware planting that verifies token survival through a chunker
- A hosted canary-set vault with rotation reminders
- Larger, community-sourced attack fixture sets

## Part of a small suite

This is one of a small suite of agent security tools I build and maintain. Each one covers a different part of an agent system, and they are designed to work on their own or together:

- [llm-sentinel](https://github.com/anushamukka9/llm-sentinel) guards prompts going in.
- [mcp-audit](https://github.com/anushamukka9/mcp-audit) audits MCP server surfaces.
- [agent-policy-kit](https://github.com/anushamukka9/agent-policy-kit) decides what agents may do, as policy you can test.
- [agent-audit](https://github.com/anushamukka9/agent-audit) keeps the tamper-evident record of what an agent did.
- [output-contracts](https://github.com/anushamukka9/output-contracts) guards tool outputs coming out.
- [agent-scopes](https://github.com/anushamukka9/agent-scopes) issues short-lived, task-scoped credentials.
- [agent-redteam](https://github.com/anushamukka9/agent-redteam) runs adversarial checks against agents.
- [ai-bom](https://github.com/anushamukka9/ai-bom) inventories what an agent is made of.
- [agent-threat-model](https://github.com/anushamukka9/agent-threat-model) threat-models an agent system before you build it.
- [mcp-trust-console](https://github.com/anushamukka9/mcp-trust-console) inventories the agent configs on your own machine, snapshots them, and flags what changed, including remote endpoints and pre-approved hooks.

## License

MIT. See LICENSE.
