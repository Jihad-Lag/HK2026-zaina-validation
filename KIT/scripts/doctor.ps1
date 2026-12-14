param([string]$PythonCommand = 'python')
$ErrorActionPreference = 'Stop'
& $PythonCommand (Join-Path $PSScriptRoot 'doctor.py')
if ($LASTEXITCODE -ne 0) { throw "Diagnostic échoué avec le code $LASTEXITCODE" }

