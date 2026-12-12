# Live demo notes

## Before the session

Open the project folder:

```bash
cd ~/ai-devsecops-fdp
```

Open the backup reports and leave both tabs open:

```bash
open aws/evidence/app/report.html aws/evidence/app_secure/report.html
```

Make the terminal font large. Then turn Wi-Fi off if you want to prove the demo runs offline.

## The demo

Press Enter at each stage. Always keep `--ai cached`.

### 1. Run the vulnerable app (expect BLOCKED)

```bash
.venv/bin/python -m pipeline.run --target app --offline --ai cached --step
```

Expect 24 findings, 16 release-blocking (9 P0, 7 P1), 2 of 17 controls passing.

Say: "Scanners find. AI ranks and explains. Policy decides."

### 2. Open the report

```bash
open out/app/report.html
```

Show: the BLOCKED result, the SQL injection finding, the compliance results.

### 3. Show the code fixes (press q to leave each one)

Secrets (lines 18-20) and SQL injection (line 36):

```bash
git diff --no-index app/app.py app_secure/app.py
```

Privileged container:

```bash
git diff --no-index app/k8s/deployment.yaml app_secure/k8s/deployment.yaml
```

### 4. Run the fixed app (expect PASSED)

```bash
.venv/bin/python -m pipeline.run --target app_secure --offline --ai cached --step
```

Expect 0 findings and 17 of 17 controls passing.

The three attackers still show. Say: "Those come from the traffic logs, not the code."

### 5. Show the release rules

```bash
cat policy.yaml
```

## If something goes wrong

| Problem | What to do |
|---|---|
| The saved AI answer fails | Run with `--ai rules` (below). It shows 18 blocking, not 16. |
| The pipeline will not run at all | Use the two backup report tabs. |
| The numbers look different | A run without `--ai cached` replaced the saved answer. Restore it (below). |

Run without AI:

```bash
.venv/bin/python -m pipeline.run --target app --offline --ai rules --step
```

Restore the saved AI answer and vulnerability data:

```bash
git checkout -- samples/ai_triage_app.json samples/pip_audit_app.json
```

## Four lines to remember

1. Scanners find. AI ranks and explains. Policy decides.
2. AI advises, the policy decides, and people stay accountable.
3. An alert is a question, not a verdict.
4. Passing the checks is not the same as being secure.
