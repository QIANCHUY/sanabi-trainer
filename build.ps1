$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw '找不到 .NET Framework 4.x 编译器 csc.exe' }

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$out = Join-Path $dist '闪避刺客修改器.exe'
$cscArgs = @(
    '/nologo',
    '/target:winexe',
    '/platform:x64',
    '/optimize+',
    ('/win32icon:' + (Join-Path $root 'src\app.ico')),
    ('/win32manifest:' + (Join-Path $root 'src\app.manifest')),
    ('/out:' + $out),
    '/r:System.dll',
    '/r:System.Core.dll',
    '/r:System.Drawing.dll',
    '/r:System.Windows.Forms.dll',
    (Join-Path $root 'src\SanabiTrainer.cs'),
    (Join-Path $root 'src\AssemblyInfo.cs')
)
& $csc @cscArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host ('已生成: ' + $out)
