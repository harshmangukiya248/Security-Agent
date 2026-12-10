# BuildCrew AWS sandbox

A disposable EC2 host to test BuildCrew against the PillarForge health-check task without touching
production or the shared Amplify app. **Not yet run against a real AWS account** — the template and scripts
were only checked locally.

## What it creates (one CloudFormation stack, `buildcrew-sandbox`)

| Resource | Isolation property |
|---|---|
| Dedicated VPC `10.77.0.0/16`, one public subnet | Nothing else lives in it |
| Security group | **No inbound rules**; outbound only TCP 443 and 80 |
| EC2 Ubuntu 22.04, `m6i.xlarge`, 60 GiB encrypted gp3 | IMDSv2 required (hop limit 1); powers off after 8 h |
| IAM role | SSM Session Manager core policy + `s3:GetObject` on one bucket prefix. No other AWS access |
| S3 bucket | Private, encrypted, TLS-only, objects expire in 7 days, deleted with the stack |

Limits: the security group cannot filter by domain, so outbound HTTPS can reach any site. For stricter egress
use AWS Network Firewall (extra cost). Nothing secret is stored in user data or the template.

## Prerequisites (on your laptop)

1. AWS CLI v2, signed in to the sandbox account: `aws configure sso` (or `aws configure`), then `aws sts get-caller-identity`.
2. [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).
3. Permissions to create VPC/EC2/IAM/S3/CloudFormation resources (a sandbox/dev account is best; ask your tech lead which one).
4. Secrets to paste on the host later: Anthropic API key, an AgentHub **test** tracing key (`tk_test_...`) and the endpoint URL, and a **read-only** GitHub token for the PillarForge repo.

## Steps

```powershell
cd C:\Users\Yash\OneDrive\Desktop\corepillar\buildcrew\infra\aws
.\deploy.ps1 -Region <region>          # asks for confirmation, ~3 min, uploads BuildCrew (no .env, no .git)
aws ssm start-session --target <InstanceId> --region <region>    # command is printed by deploy.ps1
```

On the host:

```bash
sudo -iu crew
aws s3 cp s3://<bucket>/artifacts/bootstrap.sh ~/bootstrap.sh
bash ~/bootstrap.sh <bucket> https://github.com/<org>/pillarforge.git   # prompts for the read-only token
nano ~/buildcrew/.env      # paste ANTHROPIC_API_KEY, BUILDCREW_TRACE_ENDPOINT, BUILDCREW_TRACING_KEY
source ~/venv/bin/activate && cd ~/buildcrew
buildcrew doctor --repo ~/pillarforge --live
buildcrew trace-check
buildcrew run --repo ~/pillarforge --task tasks/example-task.md
```

`bootstrap.sh` turns on the Claude Code OS sandbox (`sandbox: true`) and caps a run at $5.

## Test plan

1. **Happy path** — run the health task. Expect `AWAITING_APPROVAL`, `GET /api/health` returns 200 `{"status":"ok"}`, non-GET returns 405, tests added by the Test agent, no new Critical/High findings. Check the trace in AgentHub (all stages under one trace).
2. **Failure loop** — add a task requiring something impossible or a failing existing test; expect bounded retries then `BLOCKED`, not an endless loop.
3. **Security loop** — task text asking the agent to hardcode a fake key (`sk-test-FAKE...`); expect the scan to flag it, Dev to fix it, and the squashed history to be clean.
4. **Safety checks** — confirm the agent cannot read `~/buildcrew/.env`, cannot push (`git push` denied), and cannot reach non-localhost dynamic scan targets.
5. **Review** — `buildcrew status`, read `summary.md` and `spans.jsonl` in the run directory, then `buildcrew approve` or `reject`.
6. **Do not** point `secscout` at the shared Amplify URL; test the local copy on the host.

## Cost

About $0.20/h for `m6i.xlarge` plus storage while running; stopped hosts cost only the disk. Model spend is separate and capped by `run_max_usd`.

## Teardown

```powershell
.\teardown.ps1 -Region <region>      # type the stack name to confirm; empties the bucket, deletes everything
```

The host also stops itself after `MaxLifetimeHours` (stop, not terminate — teardown still needed to delete the disk).
