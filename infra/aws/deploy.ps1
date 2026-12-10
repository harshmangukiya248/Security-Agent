<#
.SYNOPSIS
  Creates the BuildCrew sandbox in AWS (CloudFormation) and uploads BuildCrew to it.
.DESCRIPTION
  Creates: a dedicated VPC, a no-inbound security group, an SSM-only EC2 host, a private S3 bucket.
  Does NOT put any secrets anywhere. Run teardown.ps1 to delete everything.
  Needs: AWS CLI v2 signed in (aws configure sso / aws configure), and the Session Manager plugin to connect.
#>
param(
  [string]$Region = "",
  [string]$StackName = "buildcrew-sandbox",
  [string]$InstanceType = "m6i.xlarge",
  [int]$MaxLifetimeHours = 8,
  [switch]$Yes
)
$ErrorActionPreference = "Stop"

function Invoke-Aws {
  & aws @args
  if ($LASTEXITCODE -ne 0) { throw "aws $($args -join ' ') failed (exit $LASTEXITCODE)" }
}
function Get-AwsText {
  $out = & aws @args
  if ($LASTEXITCODE -ne 0) { throw "aws $($args -join ' ') failed (exit $LASTEXITCODE)" }
  return ($out -join "`n").Trim()
}

if (-not (Get-Command aws -ErrorAction SilentlyContinue)) { throw "AWS CLI v2 not found. Install it first." }
if (-not (Get-Command tar -ErrorAction SilentlyContinue)) { throw "tar not found (Windows 10+ ships it)." }

if (-not $Region) { $Region = Get-AwsText configure get region }
if (-not $Region) { throw "No region. Pass -Region or run 'aws configure'." }
$account = Get-AwsText sts get-caller-identity --query Account --output text
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$crewRoot = Resolve-Path (Join-Path $here "..\..")

Write-Host "Account : $account"
Write-Host "Region  : $Region"
Write-Host "Stack   : $StackName  ($InstanceType, auto power-off after $MaxLifetimeHours h)"
if (-not $Yes) {
  $answer = Read-Host "Create these resources? (yes/no)"
  if ($answer -ne "yes") { Write-Host "Cancelled."; exit 1 }
}

Invoke-Aws cloudformation deploy `
  --template-file (Join-Path $here "sandbox.yaml") `
  --stack-name $StackName --region $Region `
  --capabilities CAPABILITY_IAM `
  --parameter-overrides "InstanceType=$InstanceType" "MaxLifetimeHours=$MaxLifetimeHours" `
  --no-fail-on-empty-changeset

$desc = (Get-AwsText cloudformation describe-stacks --stack-name $StackName --region $Region --output json) | ConvertFrom-Json
$outputs = @{}
foreach ($o in $desc.Stacks[0].Outputs) { $outputs[$o.OutputKey] = $o.OutputValue }
$bucket = $outputs["ArtifactBucketName"]

# Package BuildCrew WITHOUT secrets, virtualenvs, run data or caches.
$tgz = Join-Path $env:TEMP "buildcrew.tgz"
if (Test-Path $tgz) { Remove-Item $tgz -Force }
$parent = Split-Path -Parent $crewRoot
$leaf = Split-Path -Leaf $crewRoot
& tar -czf $tgz `
  --exclude=.env --exclude=.env.* --exclude=.venv --exclude=venv --exclude=runs --exclude=__pycache__ `
  --exclude=.pytest_cache --exclude=.ruff_cache --exclude=*.egg-info --exclude=node_modules --exclude=.git `
  -C $parent $leaf
if ($LASTEXITCODE -ne 0) { throw "tar failed" }
# The archive must contain the folder as 'buildcrew' for bootstrap.sh.
if ($leaf -ne "buildcrew") { Write-Warning "Folder is named '$leaf', bootstrap.sh expects 'buildcrew'. Rename the folder or edit bootstrap.sh." }

Invoke-Aws s3 cp $tgz "s3://$bucket/artifacts/buildcrew.tgz" --region $Region --only-show-errors
Invoke-Aws s3 cp (Join-Path $here "bootstrap.sh") "s3://$bucket/artifacts/bootstrap.sh" --region $Region --only-show-errors
Remove-Item $tgz -Force

Write-Host ""
Write-Host "Sandbox is up. First-boot setup takes about 5 minutes."
Write-Host "1) Connect (needs the Session Manager plugin):"
Write-Host "   $($outputs['ConnectCommand'])"
Write-Host "2) On the host:"
Write-Host "   sudo -iu crew"
Write-Host "   aws s3 cp s3://$bucket/artifacts/bootstrap.sh ~/bootstrap.sh"
Write-Host "   bash ~/bootstrap.sh $bucket https://github.com/<org>/pillarforge.git"
Write-Host "3) Delete everything when done:  .\teardown.ps1 -StackName $StackName -Region $Region"
