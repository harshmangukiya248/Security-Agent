<#
.SYNOPSIS
  Deletes the BuildCrew sandbox: empties the artifact bucket, then deletes the CloudFormation stack
  (instance, disk, VPC, role, bucket). Anything on the host is destroyed with it.
#>
param(
  [string]$Region = "",
  [string]$StackName = "buildcrew-sandbox",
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

if (-not $Region) { $Region = Get-AwsText configure get region }
if (-not $Region) { throw "No region. Pass -Region or run 'aws configure'." }
$account = Get-AwsText sts get-caller-identity --query Account --output text
Write-Host "This will DELETE stack '$StackName' in account $account, region $Region (instance, disk, VPC, bucket)."
if (-not $Yes) {
  $answer = Read-Host "Type the stack name to confirm"
  if ($answer -ne $StackName) { Write-Host "Cancelled."; exit 1 }
}

$desc = (Get-AwsText cloudformation describe-stacks --stack-name $StackName --region $Region --output json) | ConvertFrom-Json
$bucket = ($desc.Stacks[0].Outputs | Where-Object { $_.OutputKey -eq "ArtifactBucketName" }).OutputValue
if ($bucket) { Invoke-Aws s3 rm "s3://$bucket" --recursive --region $Region --only-show-errors }

Invoke-Aws cloudformation delete-stack --stack-name $StackName --region $Region
Write-Host "Waiting for deletion..."
Invoke-Aws cloudformation wait stack-delete-complete --stack-name $StackName --region $Region
Write-Host "Deleted."
