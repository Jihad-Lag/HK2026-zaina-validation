param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Arguments
)

$ErrorActionPreference = 'Stop'
python "$PSScriptRoot\validate.py" @Arguments
exit $LASTEXITCODE
