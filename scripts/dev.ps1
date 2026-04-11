param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
$fallbackPython = Get-Command python -ErrorAction SilentlyContinue
$npmCommand = Get-Command npm.cmd -ErrorAction SilentlyContinue

if (Test-Path $venvPython) {
    $pythonPath = $venvPython
} elseif ($fallbackPython) {
    $pythonPath = $fallbackPython.Source
} else {
    throw "Python was not found. Create the virtual environment or install Python."
}

if (-not $npmCommand) {
    throw "npm.cmd was not found. Install Node.js so the frontend can start."
}

$runner = Join-Path $PSScriptRoot "dev_runner.py"

if ($DryRun) {
    Write-Host "Backend command: $pythonPath app.py"
    Write-Host "Frontend command: $($npmCommand.Source) run dev"
    Write-Host "Launcher command: $pythonPath $runner --python `"$pythonPath`" --npm `"$($npmCommand.Source)`""
    exit 0
}

& $pythonPath $runner --python $pythonPath --npm $npmCommand.Source
