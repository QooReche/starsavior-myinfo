# 스타세이비어 내 정보 추출 도구 (설치 불필요: Windows 10/11 기본 기능만 사용)
#  - 캡처: Windows 내장 pktmon (게임 서버와의 통신을 "듣기만" 합니다. 게임·통신을 변경하지 않습니다)
#  - 해독: 이 파일에 내장된 코드(Windows PowerShell 의 기본 컴파일러 사용)
# 결과: 내정보.json (닉네임·UID·로그인 정보는 담기지 않습니다). 캡처 파일은 작업 후 자동 삭제됩니다(해독에 실패한 경우만 원인 분석용으로 남깁니다).
param(
    [string]$Out = '',
    [string]$Pcap = '',        # 이미 만든 캡처 파일을 해독만 할 때
    [string]$StopFile = '',    # 자동화용(이 파일이 생기면 캡처 종료)
    [int]$Port = 0,            # 0 = 자동(클라 서버 목록의 9300~9400, 10 단위 포트만 받고 해독기가 서버 흐름을 고름). 서버 포트는 업데이트로 바뀐 적이 있음(9340 -> 9390)
    [string]$Page = 'https://qooreche.github.io/starsavior-party-navigator/',   # 끝나면 이 사이트를 열고 데이터를 넘김
    [switch]$NoOpen
)
$ErrorActionPreference = 'Stop'
$BuildLabel = '27623727'
$auto = [bool]$StopFile

function Say([string]$m, [string]$c = 'White') { Write-Host $m -ForegroundColor $c }
function Pause-End { if (-not $auto) { Write-Host ''; [void](Read-Host '엔터를 누르면 창이 닫힙니다') } }
$diag = New-Object System.Collections.Generic.List[string]
function DiagAdd([string]$m) { [void]$diag.Add($m) }

# CommandLineToArgvW / C runtime quoting: double backslashes before a quote or closing quote.
function Quote-WindowsArg([string]$Value) {
    '"' + [regex]::Replace([regex]::Replace($Value, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1') + '"'
}
function Validate-Inputs {
    if ($Port -lt 0 -or $Port -gt 65535) { throw '포트는 0~65535여야 합니다.' }
    if (-not $Out) { $script:Out = Join-Path ([Environment]::GetFolderPath('Desktop')) '내정보.json' }
    if ($Out.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0 -or $Out -match '[\x00-\x1f]' -or $Out -match '[\\/]$') { throw '저장 파일 경로가 올바르지 않습니다.' }
    $script:Out = [IO.Path]::GetFullPath($Out)
    if ([IO.Path]::GetFileName($Out).IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) { throw '저장 파일 이름이 올바르지 않습니다.' }
    if ($Page) {
        $uri = $null
        if ($Page -match '[\x00-\x20"<>\\]' -or -not [Uri]::TryCreate($Page, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin @('http', 'https') -or $uri.UserInfo -or $uri.Fragment) { throw '사이트 주소는 사용자 정보·해시가 없는 http/https 주소여야 합니다.' }
        $script:Page = $uri.AbsoluteUri
    }
}
function Get-ShortPath([string]$Path) {
    try {
        $fs = New-Object -ComObject Scripting.FileSystemObject
        try { return $fs.GetFolder($Path).ShortPath } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($fs) }
    } catch { return $null }
}
function Normalize-IP([string]$Value) {
    $ip = $null; $v = ($Value.Trim('[', ']') -split '%', 2)[0]
    if ([Net.IPAddress]::TryParse($v, [ref]$ip)) {
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        return ([BitConverter]::ToString($ip.GetAddressBytes()))
    }
    return $null
}
$script:IpAliases = @{}
function Mask-Diag([string]$t) {
    $roots = @(@($env:TEMP, '%TEMP%'), @([Environment]::GetFolderPath('Desktop'), '%DESKTOP%'), @($env:OneDrive, '%OneDrive%'), @($env:OneDriveCommercial, '%OneDrive%'), @($env:USERPROFILE, '%USERPROFILE%'))
    $paths = @()
    foreach ($pair in $roots) {
        if ($pair[0]) {
            $paths += ,$pair
            $short = Get-ShortPath $pair[0]
            if ($short) { $paths += ,@($short, $pair[1]) }
        }
    }
    foreach ($pair in ($paths | Sort-Object { $_[0].Length } -Descending)) {
        $pat = '(?<![\w\\/])' + ([regex]::Escape($pair[0].TrimEnd('\', '/')) -replace '\\\\', '[\\/]') + '(?=[\\/]|$|[\s"''),;])'
        $replacement = $pair[1]
        $t = [regex]::Replace($t, $pat, [Text.RegularExpressions.MatchEvaluator]{ param($m) $replacement }, 'IgnoreCase')
    }
    # Only complete path components, never a username embedded in arbitrary text.
    $names = @($env:USERNAME, $(if ($env:USERPROFILE) { Split-Path $env:USERPROFILE -Leaf }))
    $shortHome = Get-ShortPath $env:USERPROFILE
    if ($shortHome) { $names += Split-Path $shortHome -Leaf }
    foreach ($name in $names) {
        if ($name) { $t = [regex]::Replace($t, '(?<=[\\/])' + [regex]::Escape($name) + '(?=[\\/]|$|["''])', '%USERNAME%', 'IgnoreCase') }
    }
    $local = @{}
    try {
        foreach ($ni in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            foreach ($ua in $ni.GetIPProperties().UnicastAddresses) { $local[(Normalize-IP $ua.Address.ToString())] = $true }
        }
    } catch { }
    foreach ($addr in @('127.0.0.1', '::1') + @($script:ExtraLocalAddresses)) { if ($addr) { $local[(Normalize-IP $addr)] = $true } }
    # Whole candidates are parsed before replacement, so IPv6 compression/case/scope cannot leak or partially match.
    $pattern = '(?<![\w:.])(?:(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]+(?:%[\w.-]+)?)(?![\w:.])'
    return [regex]::Replace($t, $pattern, [Text.RegularExpressions.MatchEvaluator]{
        param($m)
        $candidate = $m.Value; $portSuffix = ''
        if ($candidate -match '^(\d+\.\d+\.\d+\.\d+)(:\d+)$') { $candidate = $Matches[1]; $portSuffix = $Matches[2] }
        $key = Normalize-IP $candidate
        if (-not $key) { return $m.Value }
        if ($local.ContainsKey($key)) { return '(내 PC IP)' + $portSuffix }
        if (-not $script:IpAliases.ContainsKey($key)) { $script:IpAliases[$key] = '(상대 IP ' + ($script:IpAliases.Count + 1) + ')' }
        return $script:IpAliases[$key] + $portSuffix
    })
}
function Remove-CaptureFile([string]$Path) {
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        try { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop; DiagAdd ('capture-deleted: ' + $Path) }
        catch {
            DiagAdd ('capture-delete-failed: ' + $Path + ' ' + $_.Exception.GetType().Name)
            Say ('캡처 삭제 실패: ' + $Path + ' (계정 정보가 있으니 보내지 말 것)') 'Yellow'
        }
    }
}
function Clear-ExpiredCaptures([string]$Directory) {
    if (-not (Test-Path -LiteralPath $Directory)) { return }
    try {
        Get-ChildItem -LiteralPath $Directory -File -ErrorAction Stop | Where-Object {
            $_.Name -match '^cap(?:-[0-9a-f-]+)?\.(pcapng|etl)$' -and $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddHours(-24)
        } | ForEach-Object { Remove-CaptureFile $_.FullName }
    } catch { DiagAdd ('capture-expiry-failed: ' + $_.Exception.GetType().Name) }
}
function Cleanup-Capture {
    if ($script:CaptureActive) {
        [void](Pkt stop); [void](Pkt filter remove); $script:CaptureActive = $false
    }
    if (-not $Pcap) {
        Remove-CaptureFile $etl
        if (-not $keepCap) { Remove-CaptureFile $pcapPath }
    }
}
function Preserve-Capture {
    if (-not $Pcap -and $pcapPath -and (Test-Path -LiteralPath $pcapPath)) {
        $script:keepCap = $true
        Say ('[참고] 통신 기록 보존: ' + $pcapPath) 'Yellow'
        Say '계정 정보가 있으니 보내지 말 것. 24시간이 지난 뒤 다음 실행 시작 때 삭제합니다.' 'Yellow'
        DiagAdd ('capture-preserved (do not send; expires after 24h at next run): ' + $pcapPath)
    }
}
function Write-Diagnostic([string]$Message, [string]$Desktop = [Environment]::GetFolderPath('Desktop'), [string]$Fallback = $env:TEMP) {
    foreach ($dir in @($Desktop, $Fallback)) {
        try {
            $dp = Join-Path $dir '내정보_진단.txt'
            $hdr = @('스타세이비어 내 정보 추출 진단 (원시 통신·게임 데이터 없음, PC 사용자 경로·주소 가림)', ('build ' + $BuildLabel + ', ' + (Get-Date -Format 's')), ('OS ' + [Environment]::OSVersion.VersionString + ', PS ' + $PSVersionTable.PSVersion), ('오류: ' + $Message), '')
            [IO.File]::WriteAllText($dp, (Mask-Diag (($hdr + $diag.ToArray()) -join "`r`n")), (New-Object Text.UTF8Encoding($true)))
            return $dp
        } catch { DiagAdd ('diagnostic-save-failed: ' + $dir + ' ' + $_.Exception.GetType().Name) }
    }
    return $null
}
function Fail([string]$m) {
    Cleanup-Capture
    Say ('[오류] ' + $m) 'Red'
    $dp = Write-Diagnostic $m
    if ($dp) {
        Say ('진단 파일 내용을 아카라이브 원글 댓글로 남겨 주세요: ' + $dp) 'Yellow'
        Say '원글: https://arca.live/b/starsavior/186845178' 'Yellow'
        if (-not $auto -and -not $NoOpen) { try { Start-Process explorer.exe -ArgumentList ('/select,"{0}"' -f $dp) } catch {} }
    } else { Say '바탕화면과 임시 폴더 모두 진단 저장에 실패했습니다. 저장 권한과 디스크 여유 공간을 확인해 주세요.' 'Yellow' }
    Pause-End; exit 1
}
function Pkt {
    $r = ''; $code = -1
    try {
        $psi = New-Object Diagnostics.ProcessStartInfo 'pktmon'
        $psi.Arguments = (($args | ForEach-Object { Quote-WindowsArg "$_" }) -join ' ')
        $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
        $latin = [Text.Encoding]::GetEncoding(28591); $psi.StandardOutputEncoding = $latin; $psi.StandardErrorEncoding = $latin
        $pr = [Diagnostics.Process]::Start($psi)
        try {
            $errTask = $pr.StandardError.ReadToEndAsync(); $outText = $pr.StandardOutput.ReadToEnd(); $pr.WaitForExit(); $code = $pr.ExitCode
            $raw = $latin.GetBytes($outText + $errTask.Result)
            try { $r = (New-Object Text.UTF8Encoding($false, $true)).GetString($raw) }
            catch { $r = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage).GetString($raw) }
        } finally { $pr.Dispose() }
    } catch { $r = 'EXC ' + $_.Exception.Message }
    $script:PktExitCode = $code
    DiagAdd ('> pktmon ' + ($args -join ' ') + ' exit=' + $code + "`r`n" + $r.Trim()); return $r.Trim()
}
# 실행 중인 게임의 Steam 빌드 번호(appmanifest 의 buildid). 경로는 진단에 넣지 않고 숫자만 쓴다.
function Get-GameBuildId([string]$ExePath) {
    try {
        $dir = Split-Path -Parent $ExePath
        while ($dir) {
            $parent = Split-Path -Parent $dir
            if (-not $parent) { break }
            if ((Split-Path -Leaf $parent) -eq 'common') {
                $apps = Split-Path -Parent $parent; $install = Split-Path -Leaf $dir
                foreach ($m in @(Get-ChildItem -LiteralPath $apps -Filter 'appmanifest_*.acf' -File -ErrorAction Stop)) {
                    $t = [IO.File]::ReadAllText($m.FullName)
                    $installMatch = [regex]::Match($t, '"installdir"\s+"([^"]*)"')
                    $buildMatch = [regex]::Match($t, '"buildid"\s+"(\d+)"')
                    if ($installMatch.Success -and $installMatch.Groups[1].Value -eq $install -and $buildMatch.Success) { return $buildMatch.Groups[1].Value }
                }
                return $null
            }
            $dir = $parent
        }
    } catch { }
    return $null
}
function Record-GameState([string]$Phase) {
    $procs = @(Get-Process -Name StarSavior -ErrorAction SilentlyContinue)
    if ($Phase -eq 'end') { $script:GamePreexisting = $false }   # 안내대로 재실행했으면 마지막 관측 기준으로 다시 판정
    DiagAdd ('game ' + $Phase + ' present=' + ($procs.Count -gt 0))
    foreach ($proc in $procs) {
        $script:GameSeen = $true; $script:GamePids[$proc.Id] = $true
        try {
            $started = $proc.StartTime.ToUniversalTime()
            DiagAdd ('game ' + $Phase + ' PID=' + $proc.Id + ' start=' + $started.ToString('o'))
            if ($Phase -eq 'end') { DiagAdd ('game uptime-at-end=' + [int]([DateTime]::UtcNow - $started).TotalSeconds + 's') }
            if ($Phase -eq 'end') {
                $gameBuild = $null; try { $gameBuild = Get-GameBuildId $proc.Path } catch { }
                if ($gameBuild) { DiagAdd ('game build=' + $gameBuild + ' (도구 스키마 ' + $BuildLabel + $(if ($gameBuild -ne $BuildLabel) { ', 다름' } else { '' }) + ')') }
                else { DiagAdd 'game build=(확인 못 함)' }
            }
            if ($script:CaptureStart -and $started -lt $script:CaptureStart) { $script:GamePreexisting = $true }
        } catch { DiagAdd ('game start-query-failed PID=' + $proc.Id) }
    }
    if ($Phase -eq 'end') {
        try {
            $connections = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $script:GamePids.ContainsKey([int]$_.OwningProcess) })
            DiagAdd ('game TCP count=' + $connections.Count)
            foreach ($c in $connections) {
                $script:GameConnected = $true
                if ($c.State -eq 'Established' -and [int]$c.RemotePort -ge 9300 -and [int]$c.RemotePort -le 9400) { $script:GameServerConnected = $true }
                DiagAdd ('game TCP PID=' + $c.OwningProcess + ' local=[' + $c.LocalAddress + ']:' + $c.LocalPort + ' remote=[' + $c.RemoteAddress + ']:' + $c.RemotePort + ' state=' + $c.State)
            }
        } catch { DiagAdd ('game TCP query-failed: ' + $_.Exception.GetType().Name) }
        DiagAdd ('game server-connection(9300-9400 established)=' + $script:GameServerConnected)
    }
}
# 게임이 게임 서버(9300~9400)에 접속했는지. 로비 전에 Enter 를 누르면 접속 전이라 통신이 하나도 기록되지 않는다(12/09 제보).
function Test-GameServerConnected {
    try {
        $ids = @(Get-Process -Name StarSavior -ErrorAction Stop | ForEach-Object { $_.Id })
        if ($ids.Count -eq 0) { return $false }
        $hit = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $ids -contains [int]$_.OwningProcess -and [int]$_.RemotePort -ge 9300 -and [int]$_.RemotePort -le 9400 })
        return ($hit.Count -gt 0)
    } catch { return $true }   # 확인 못 하면 막지 않는다
}
function Get-FailureGuidance {
    if ($script:GamePreexisting) { return '게임을 완전히 종료한 뒤 다시 해 주세요' }
    if (-not $Pcap -and -not $script:GameSeen) { return '게임을 켜서 로비까지 들어간 뒤, 이 안내가 떠 있는 PowerShell 창(관리자 창)에서 Enter를 눌러 주세요(게임 화면에서 누르는 것이 아님)' }
    if (-not $Pcap -and [SsMyInfo]::GameFlows -eq 0 -and -not $script:GameServerConnected) { return '게임이 서버에 접속하기 전에 Enter 를 누른 것 같습니다. 게임을 완전히 종료한 뒤 도구를 처음부터 다시 실행하고, 로그인해서 로비 화면이 뜬 다음에 이 창에서 Enter 를 눌러 주세요. 그래도 같으면 바탕화면 내정보_진단.txt 내용을 아카라이브 원글 댓글로 남겨 주세요' }
    if (-not $Pcap -and [SsMyInfo]::GameFlows -eq 0) { return '게임 서버 통신이 기록되지 않았습니다. 게임 업데이트로 서버 포트가 바뀌었을 수 있어 도구 갱신이 필요합니다. 바탕화면 내정보_진단.txt 내용을 아카라이브 원글 댓글로 남겨 주세요' }
    if ([SsMyInfo]::CaptureDamaged) { return '통신 기록 일부가 깨졌을 수 있습니다. VPN·방송 송출·다운로드 등 통신을 많이 쓰는 프로그램을 끄고 다시 시도해 주세요(게임을 완전히 종료한 뒤 도구를 처음부터 실행). 그래도 실패하면 바탕화면 내정보_진단.txt 내용을 아카라이브 원글 댓글로 남겨 주세요' }
    return '게임 업데이트로 도구 갱신이 필요할 수 있습니다. 바탕화면 내정보_진단.txt 내용을 아카라이브 원글 댓글로 남겨 주세요'
}


$work = Join-Path $env:TEMP 'ss_myinfo'
$etl = ''; $pcapPath = $Pcap; $keepCap = $false; $script:CaptureActive = $false
$script:GamePids = @{}; $script:GameSeen = $false; $script:GamePreexisting = $false; $script:GameConnected = $false; $script:GameServerConnected = $false
if (-not $Pcap) { Clear-ExpiredCaptures $work }   # -Pcap 재분석 때 입력 파일을 지우지 않게
try { Validate-Inputs } catch { Fail $_.Exception.Message }

# ---------- 관리자 권한 (캡처에 필요) ----------
if (-not $Pcap) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Say '관리자 확인 창이 나오면 [예]를 눌러 주세요. (Windows 내장 통신 확인 도구를 쓰는 데 필요합니다)' 'Yellow'
        $launch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Port', "$Port", '-Out', $Out)
        if ($Page) { $launch += @('-Page', $Page) }
        if ($StopFile) { $launch += @('-StopFile', $StopFile) }
        if ($NoOpen -or -not $Page) { $launch += '-NoOpen' }
        $a = ($launch | ForEach-Object { Quote-WindowsArg $_ }) -join ' '
        try { Start-Process powershell -Verb RunAs -ArgumentList $a }
        catch {
            DiagAdd ('elevation-failed: ' + $_.Exception.GetType().Name)
            Fail '관리자 실행이 취소되었거나 시작되지 않았습니다. 다시 실행해 관리자 확인 창에서 [예]를 눌러 주세요.'
        }
        exit
    }
}

# ---------- 해독기 준비 ----------
$src = @'
// 스타세이비어 로그인 응답(LOGIN_ACK) 수동 캡처 해독 -> 내정보.json (ss-myinfo-v1)
// .NET Framework 4.x 만 사용(Windows PowerShell 5.1 의 Add-Type 으로 컴파일: 별도 SDK·런타임 설치 불필요).
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

public sealed class EnumV
{
    public long V; public string N;
    public override string ToString() { return N ?? V.ToString(); }
}

public static class SsMyInfo
{
    public const string Format = "ss-myinfo-v1";
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    struct TraceProperties
    {
        public uint BufferSize, ProviderId; public ulong HistoricalContext; public long TimeStamp;
        public Guid Guid; public uint ClientContext, Flags;
        public uint TraceBufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer, EnableFlags;
        public int AgeLimit; public uint NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten, LogBuffersLost, RealTimeBuffersLost;
        public IntPtr LoggerThreadId; public uint LogFileNameOffset, LoggerNameOffset;
    }
    [System.Runtime.InteropServices.DllImport("advapi32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern uint QueryAllTracesW([System.Runtime.InteropServices.In, System.Runtime.InteropServices.Out] IntPtr[] properties, uint count, out uint actual);
    public static uint TraceQueryCode;
    public static bool IsCaptureRunning(string path)
    {
        // Verify an active ETW file session for our exact file, independent of localized pktmon text.
        var buffers = new IntPtr[256]; int size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(TraceProperties));
        try
        {
            for (int i=0; i<buffers.Length; i++)
            {
                buffers[i] = System.Runtime.InteropServices.Marshal.AllocHGlobal(size+4096);
                var p = new TraceProperties { BufferSize=(uint)(size+4096), LogFileNameOffset=(uint)size, LoggerNameOffset=(uint)(size+2048) };
                System.Runtime.InteropServices.Marshal.StructureToPtr(p,buffers[i],false);
            }
            uint actual; TraceQueryCode = QueryAllTracesW(buffers,(uint)buffers.Length,out actual);
            if (TraceQueryCode != 0) return false;
            for (int i=0; i<Math.Min(actual,(uint)buffers.Length); i++)
            {
                var p = (TraceProperties)System.Runtime.InteropServices.Marshal.PtrToStructure(buffers[i],typeof(TraceProperties));
                if (p.LogFileNameOffset < size || p.LogFileNameOffset >= size+4096) continue;
                string file = System.Runtime.InteropServices.Marshal.PtrToStringUni(IntPtr.Add(buffers[i],(int)p.LogFileNameOffset));
                if (!String.IsNullOrEmpty(file) && String.Equals(Path.GetFullPath(file),Path.GetFullPath(path),StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }
        finally { foreach (IntPtr b in buffers) if (b != IntPtr.Zero) System.Runtime.InteropServices.Marshal.FreeHGlobal(b); }
    }
    static readonly byte[] StartMagic = { 0xDD, 0xCC, 0xBB, 0xAA };
    static readonly byte[] EndMagic = { 0x44, 0x33, 0x22, 0x11 };
    static readonly ulong[] Masks = { 0xC4A975489AA72956UL, 0xD7C1A29E30FAE47BUL, 0xDCD6D3F2CCC0DEF9UL, 0x3063872F85428EFCUL };

    // ------------------------------------------------------------------ pcapng + TCP
    sealed class Seg { public uint Seq; public byte[] P; }
    sealed class Flow
    {
        public string Key; public int Port, DPort, Session; public long Bytes, Packets;
        public bool Syn, Tls, Game; public List<Seg> Segs = new List<Seg>();
        public long Gaps, OverlapDiff;   // 진단: 빈 구간 수, 겹쳐 받은 구간에서 내용이 다른 바이트 수
    }
    sealed class Connection
    {
        public int Session; public bool Closed, Observed;
        public Dictionary<string, uint> Syns = new Dictionary<string, uint>();
    }
    public static string LastDiag = "";
    // 게임 흐름(시작 표식이 보인 흐름)에 빈 구간이나 내용이 다른 중복 조각이 있었는지(통신 기록 손상 의심)
    public static bool CaptureDamaged = false;
    // 해독기가 읽은 게임 포트(9300~9400) 흐름 수. 0 = 캡처에 게임 서버 통신이 없음(포트 변경 의심)
    public static int GameFlows = 0;
    static SortedDictionary<string, long> counts = new SortedDictionary<string, long>();
    static void Count(string key) { Count(key, 1); }
    static void Count(string key, long n) { long v; counts.TryGetValue(key, out v); counts[key] = v + n; }
    static uint U32(byte[] d, int p, bool le)
    {
        return le ? (uint)(d[p] | d[p+1] << 8 | d[p+2] << 16 | d[p+3] << 24)
            : (uint)(d[p] << 24 | d[p+1] << 16 | d[p+2] << 8 | d[p+3]);
    }
    static int U16(byte[] d, int p) { return d[p] << 8 | d[p+1]; }
    static string IP(byte[] d, int p, int n)
    {
        byte[] b = new byte[n]; Buffer.BlockCopy(d, p, b, 0, n);
        return new System.Net.IPAddress(b).ToString();
    }

    public static List<byte[]> ServerStreams(string pcapPath, int serverPort)
    {
        LastDiag = ""; counts.Clear(); CaptureDamaged = false; GameFlows = 0;
        byte[] d = File.ReadAllBytes(pcapPath);
        var links = new List<int>(); var snaps = new List<uint>();
        var flows = new Dictionary<string, Flow>(); var connections = new Dictionary<string, Connection>();
        bool le = true; int off = 0, sectionId = 0;
        while (off + 12 <= d.Length)
        {
            bool section = U32(d, off, true) == 0x0A0D0D0A;
            if (section)
            {
                if (U32(d, off+8, true) == 0x1A2B3C4D) le = true;
                else if (U32(d, off+8, false) == 0x1A2B3C4D) le = false;
                else { Count("malformed-block"); break; }
                links.Clear(); snaps.Clear(); connections.Clear(); sectionId++;
            }
            uint type = U32(d, off, le), len = U32(d, off+4, le);
            if (len < 12 || len % 4 != 0 || (long)off + len > d.Length || U32(d, off+(int)len-4, le) != len)
            { Count("malformed-block"); break; }
            Count("block." + type);
            if (type == 1 && len >= 20)
            {
                int lt = le ? d[off+8] | d[off+9] << 8 : U16(d, off+8);
                links.Add(lt); snaps.Add(U32(d, off+12, le)); Count("interface-linktype." + lt);
            }
            else if (type == 6 || type == 3 || type == 2)
            {
                int header = type == 3 ? 12 : 28;
                if (len < header+4) { Count("malformed-packet-block"); off += (int)len; continue; }
                uint iid = type == 3 ? 0 : type == 2 ? (uint)(le ? d[off+8] | d[off+9] << 8 : U16(d, off+8)) : U32(d, off+8, le);
                if (iid >= links.Count) { Count("unknown-interface"); off += (int)len; continue; }
                uint original = U32(d, off+(type == 3 ? 8 : 24), le);
                uint cap = type == 3 ? (snaps[(int)iid] == 0 ? original : Math.Min(original, snaps[(int)iid])) : U32(d, off+20, le);
                if (cap < original) Count("capture-truncated");
                if (cap > len-header-4) { Count("malformed-caplen"); cap = len-(uint)header-4; }
                Count("linktype." + links[(int)iid]);
                ParseTcp(d, off+header, (int)cap, links[(int)iid], sectionId, flows, connections);
            }
            else if (type != 1 && !section) Count("unsupported-block." + type);
            off += (int)len;
        }
        if (off != d.Length) Count("trailing-bytes", d.Length-off);
        var order = new List<Flow>(flows.Values);
        order.Sort((a,b) => { int c = ((a.Port >= 9300 && a.Port <= 9400) ? 0 : 1).CompareTo((b.Port >= 9300 && b.Port <= 9400) ? 0 : 1); return c != 0 ? c : b.Bytes.CompareTo(a.Bytes); });
        var result = new List<byte[]>();
        foreach (Flow f in order)
        {
            // Diagnose all ports, including TLS/443 and flows with no payload.
            List<byte[]> chunks = Assemble(f);
            foreach (byte[] chunk in chunks)
            {
                if (chunk.Length >= 5 && chunk[0] >= 20 && chunk[0] <= 24 && chunk[1] == 3 && chunk[2] <= 4 && U16(chunk, 3) <= 18432) f.Tls = true;
                int at = IndexOf(chunk, StartMagic, 0);
                if (at >= 0 && at+8 <= chunk.Length && U32(chunk, at+4, true) >= 12) f.Game = true;
                if (serverPort <= 0 || f.Port == serverPort) result.Add(chunk);
            }
            if (f.Game && (f.Gaps > 0 || f.OverlapDiff > 0)) { CaptureDamaged = true; Count("game-flow-damaged"); }
        }
        var sb = new StringBuilder(); sb.AppendLine("pcapng bytes=" + d.Length);
        foreach (var c in counts) sb.AppendLine(c.Key + "=" + c.Value);
        order.Sort((a,b) => b.Bytes.CompareTo(a.Bytes));
        sb.AppendLine("TCP flows total=" + order.Count + ", listed=" + Math.Min(20, order.Count) + " (top 20, all ports/directions)");
        for (int i=0; i<order.Count && i<20; i++)
        {
            Flow f = order[i]; sb.AppendLine(f.Key + " session=" + f.Session + " bytes=" + f.Bytes + " packets=" + f.Packets + " SYN=" + f.Syn + " TLS=" + f.Tls + " game-header=" + f.Game + " gaps=" + f.Gaps + " overlap-diff=" + f.OverlapDiff);
        }
        // 게임 서버 흐름(9300~9400 포트 또는 게임 프레임 표식)은 상위 20개 밖이어도 항상 적는다.
        // 0줄 = 해독기가 게임 포트 TCP 를 하나도 읽지 못함(캡처에 없거나 non-IP·malformed·조각 등 앞 단계에서 버려짐).
        int gameListed = 0;
        for (int i=0; i<order.Count; i++)
        {
            Flow f = order[i];
            if (!(f.Game || (f.Port >= 9300 && f.Port <= 9400) || (f.DPort >= 9300 && f.DPort <= 9400))) continue;
            gameListed++; sb.AppendLine("game-port-flow rank=" + (i+1) + " " + f.Key + " session=" + f.Session + " bytes=" + f.Bytes + " packets=" + f.Packets + " SYN=" + f.Syn + " game-header=" + f.Game + " gaps=" + f.Gaps + " overlap-diff=" + f.OverlapDiff);
        }
        sb.AppendLine("game-port-flows=" + gameListed); GameFlows = gameListed;
        LastDiag = sb.ToString(); return result;
    }

    static List<byte[]> Assemble(Flow f)
    {
        var output = new List<byte[]>(); if (f.Segs.Count == 0) return output;
        uint anchor = f.Segs[0].Seq;
        f.Segs.Sort((a,b) => unchecked((int)(a.Seq-anchor)).CompareTo(unchecked((int)(b.Seq-anchor))));
        uint first = f.Segs[0].Seq; // Reset after sorting, including sequence wraparound.
        long cur = 0; var ms = new MemoryStream();
        foreach (Seg seg in f.Segs)
        {
            long rel = unchecked((uint)(seg.Seq-first));
            if (rel > cur)
            {
                long gap = rel-cur; Count("gap-count"); Count("gap-bytes", gap); f.Gaps++;
                if (gap > 1048576) Count("gap-over-limit");
                // Never allocate or decode fabricated bytes across missing data.
                if (ms.Length > 0) output.Add(ms.ToArray()); ms.Dispose(); ms = new MemoryStream(); cur = rel;
            }
            // 겹친 부분은 먼저 받은 내용을 쓴다. 다르면 세기만 한다(어느 쪽이 맞는지 모르므로 고치지 않음).
            long chunkStart = cur-ms.Length, from = Math.Max(rel, chunkStart), to = Math.Min(rel+seg.P.Length, cur);
            if (to > from)
            {
                byte[] have = ms.GetBuffer(); long diff = 0;
                for (long k = from; k < to; k++) if (have[k-chunkStart] != seg.P[k-rel]) diff++;
                if (diff > 0) { f.OverlapDiff += diff; Count("overlap-diff-bytes", diff); Count("overlap-diff-segments"); }
            }
            if (rel+seg.P.Length <= cur) { Count("retransmit-packets"); continue; }
            int trim = (int)Math.Max(0, cur-rel);
            if (ms.Length + seg.P.Length-trim > 64*1024*1024)
            { Count("stream-size-limit"); output.Add(ms.ToArray()); ms.Dispose(); ms = new MemoryStream(); }
            ms.Write(seg.P, trim, seg.P.Length-trim); cur = rel+seg.P.Length;
        }
        if (ms.Length > 0) output.Add(ms.ToArray()); ms.Dispose(); return output;
    }

    static bool LooksRawIp(byte[] d, int pos, int cap)
    {
        if (cap >= 20 && (d[pos] >> 4) == 4)
        {
            int ihl = (d[pos]&15)*4, total = U16(d,pos+2);
            if (ihl < 20 || ihl > cap || total < ihl || total > cap) return false;
            uint sum = 0;
            for (int i = 0; i < ihl; i += 2) sum += (uint)U16(d,pos+i);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return sum == 0xFFFF;
        }
        if (cap >= 40 && (d[pos] >> 4) == 6) return 40+U16(d,pos+4) == cap;
        return false;
    }

    static void ParseTcp(byte[] d, int pos, int cap, int lt, int sectionId, Dictionary<string, Flow> flows, Dictionary<string, Connection> connections)
    {
        int end = pos+cap, et = 0;
        if (lt == 1)
        {
            if (cap < 14) { Count("short-link"); return; }
            int et0 = U16(d,pos+12);
            // VPN 터널 어댑터(예: Cato)는 이더넷 헤더 없이 IP 패킷을 내보내는데 pktmon 이 linktype 1 로 적는다.
            // 종류값이 IP·VLAN 이 아니고 맨 앞이 온전한 IP 헤더(IPv4 체크섬·길이, IPv6 길이 일치)면 그대로 IP 로 읽는다.
            if (et0 != 0x0800 && et0 != 0x86DD && et0 != 0x8100 && et0 != 0x88A8 && et0 != 0x9100 && LooksRawIp(d,pos,cap)) { Count("raw-IP-in-ethernet"); }
            else { et = et0; pos += 14; }
        }
        else if (lt == 113) { if (cap < 16) { Count("short-link"); return; } et = U16(d,pos+14); pos += 16; }
        else if (lt == 276) { if (cap < 20) { Count("short-link"); return; } et = U16(d,pos); pos += 20; }
        else if (lt == 0) { if (cap < 4) { Count("short-link"); return; } pos += 4; }
        else if (lt != 101) { Count("unsupported-linktype."+lt); return; }
        if (et != 0)
        {
            Count("EtherType."+et.ToString("X4"));
            while (et == 0x8100 || et == 0x88A8 || et == 0x9100)
            {
                if (end-pos < 4) { Count("short-vlan"); return; }
                et = U16(d,pos+2); pos += 4; Count("EtherType."+et.ToString("X4"));
            }
            if (et != 0x0800 && et != 0x86DD) { Count("non-IP"); return; }
        }
        if (pos >= end) { Count("short-IP"); return; }
        int t, ipEnd, next; string src, dst;
        if ((d[pos] >> 4) == 4)
        {
            if (end-pos < 20) { Count("short-IP"); return; }
            int ihl = (d[pos]&15)*4, total = U16(d,pos+2);
            // 보내는 쪽 묶음 처리(LSOv2)로 합쳐진 큰 패킷은 pktmon 기록에서 IP 전체 길이가 0으로 적힌다. 버리지 않고 캡처된 길이로 읽는다.
            // 이더넷 최소 프레임(IP 부분 46바이트)은 패딩이 섞일 수 있어 복구하지 않는다(LSO 패킷은 MSS 보다 커서 여기에 걸리지 않음).
            if (total == 0 && ihl >= 20 && end-pos > 46 && end-pos >= ihl+20) { Count("IPv4-length-zero-offload"); total = end-pos; }
            if (ihl < 20 || total < ihl) { Count("malformed-IP"); return; }
            if (pos+total > end) Count("IP-truncated");
            ipEnd = Math.Min(end,pos+total); next = d[pos+9]; Count("NextHeader."+next);
            if ((U16(d,pos+6)&0x3FFF) != 0) { Count("IPv4-fragment-unsupported"); return; }
            src = IP(d,pos+12,4); dst = IP(d,pos+16,4); t = pos+ihl;
        }
        else if ((d[pos] >> 4) == 6)
        {
            if (end-pos < 40) { Count("short-IP"); return; }
            int plen = U16(d,pos+4);
            if (plen == 0 && d[pos+6] != 0 && end-pos >= 60) { Count("IPv6-length-zero-offload"); plen = end-pos-40; }
            if (plen == 0) { Count("IPv6-jumbo-unsupported"); return; }
            if (pos+40+plen > end) Count("IP-truncated");
            ipEnd = Math.Min(end,pos+40+plen); next = d[pos+6]; t = pos+40;
            src = IP(d,pos+8,16); dst = IP(d,pos+24,16); Count("IPv6");
            Count("NextHeader."+next);
            while (next == 0 || next == 43 || next == 60)
            {
                if (t+2 > ipEnd) { Count("short-extension"); return; }
                int n = (d[t+1]+1)*8;
                if (t+n > ipEnd) { Count("short-extension"); return; }
                next = d[t]; t += n; Count("NextHeader."+next);
            }
            if (next == 44) { Count("IPv6-fragment-unsupported"); return; }
        }
        else { Count("non-IP"); return; }
        if (next != 6) { Count("non-TCP"); return; }
        if (t+20 > ipEnd) { Count("short-TCP"); return; }
        int sport = U16(d,t), dport = U16(d,t+2), th = (d[t+12]>>4)*4;
        if (th < 20 || t+th > ipEnd) { Count("short-TCP"); return; }
        string a = "["+src+"]:"+sport, b = "["+dst+"]:"+dport, direction = a+" > "+b;
        string pair = String.CompareOrdinal(a,b) < 0 ? a+"|"+b : b+"|"+a;
        Connection conn; if (!connections.TryGetValue(pair,out conn)) { conn = new Connection(); connections[pair] = conn; }
        bool syn = (d[t+13]&2) != 0; uint seq = U32(d,t+4,false), old;
        if (syn)
        {
            if (conn.Closed || (conn.Syns.TryGetValue(direction,out old) && old != seq) || (conn.Syns.Count == 0 && conn.Observed))
            { conn.Session++; conn.Syns.Clear(); conn.Closed = false; Count("session-restarts"); }
            conn.Syns[direction] = seq;
        }
        conn.Observed = true;
        string key = sectionId+"#"+direction+"#"+conn.Session;
        Flow f; if (!flows.TryGetValue(key,out f)) { f = new Flow { Key=direction, Port=sport, DPort=dport, Session=conn.Session }; flows[key] = f; }
        f.Packets++; f.Syn |= syn;
        int nbytes = ipEnd-t-th; f.Bytes += nbytes;
        if (nbytes > 0)
        {
            byte[] p = new byte[nbytes]; Buffer.BlockCopy(d,t+th,p,0,nbytes);
            f.Segs.Add(new Seg { Seq=unchecked(seq+(syn ? 1U : 0U)), P=p });
        }
        if ((d[t+13]&5) != 0) conn.Closed = true;
    }

    // ------------------------------------------------------------------ 프레임
    sealed class Frame { public int PacketId; public bool Compressed; public byte[] Body; }

    static IEnumerable<Frame> Frames(byte[] s)
    {
        int off = 0;
        while (true)
        {
            int st = IndexOf(s, StartMagic, off);
            if (st < 0 || st + 8 > s.Length) yield break;
            uint fl = BitConverter.ToUInt32(s, st + 4);
            if (fl < 12 || (long)st + fl > s.Length) { off = st + 1; continue; }
            int fend = st + (int)fl;
            if (!Eq(s, fend - 4, EndMagic)) { off = st + 1; continue; }
            Frame f;
            if (!TryFrame(s, st, fend, out f)) { off = st + 1; continue; }
            yield return f;
            off = fend;
        }
    }

    static bool TryFrame(byte[] s, int st, int fend, out Frame f)
    {
        f = null;
        try
        {
            int pos = st + 8;
            VarU(s, ref pos, 64);                       // sequence
            int pid = (int)VarU(s, ref pos, 32);
            if (pos >= fend - 4) return false;
            bool comp = s[pos++] != 0;
            int bl = (int)Zig(VarU(s, ref pos, 32));
            if (bl < 0 || pos + bl > fend - 4) return false;
            var body = new byte[bl];
            Buffer.BlockCopy(s, pos, body, 0, bl);
            f = new Frame { PacketId = pid, Compressed = comp, Body = body };
            return true;
        }
        catch (IndexOutOfRangeException) { return false; }
        catch (InvalidDataException) { return false; }
    }

    static int IndexOf(byte[] s, byte[] m, int from)
    {
        for (int i = from; i + m.Length <= s.Length; i++)
        {
            if (s[i] == m[0] && s[i + 1] == m[1] && s[i + 2] == m[2] && s[i + 3] == m[3]) return i;
        }
        return -1;
    }
    static bool Eq(byte[] s, int at, byte[] m) { for (int i = 0; i < m.Length; i++) if (s[at + i] != m[i]) return false; return true; }

    static ulong VarU(byte[] b, ref int pos, int maxBits)
    {
        ulong v = 0; int shift = 0;
        while (shift < maxBits)
        {
            byte x = b[pos++];
            v |= (ulong)(x & 0x7F) << shift;
            if ((x & 0x80) == 0) return v;
            shift += 7;
        }
        throw new InvalidDataException("varint");
    }
    static long Zig(ulong v) { return (long)(v >> 1) ^ -(long)(v & 1); }

    static byte[] XorBody(byte[] data)
    {
        var o = (byte[])data.Clone();
        int off = 0, mi = 0;
        while (off < o.Length)
        {
            ulong m = Masks[mi];
            int rem = o.Length - off;
            if (rem >= 8) { for (int j = 0; j < 8; j++) o[off + j] ^= (byte)(m >> (8 * j)); off += 8; }
            else { byte low = (byte)(m & 0xFF); for (int i = off; i < o.Length; i++) o[i] ^= low; off = o.Length; }
            mi = (mi + 1) % 4;
        }
        return o;
    }

    // ------------------------------------------------------------------ LZ4 (frame)
    static byte[] Lz4Frame(byte[] b)
    {
        if (b.Length < 7 || BitConverter.ToUInt32(b, 0) != 0x184D2204u) throw new InvalidDataException("LZ4 magic");
        int pos = 4; byte flg = b[pos++]; byte bd = b[pos++];
        bool blockChk = (flg & 0x10) != 0, hasSize = (flg & 0x08) != 0, hasDict = (flg & 1) != 0;
        if (hasSize) pos += 8; if (hasDict) pos += 4; pos++; // HC
        byte[] o = new byte[Math.Max(1 << 16, b.Length * 3)]; int op = 0, blocks = 0;
        LastLz4Info = "lz4 flg=0x" + flg.ToString("X2") + " bd=0x" + bd.ToString("X2");
        while (true)
        {
            uint bs = BitConverter.ToUInt32(b, pos); pos += 4;
            if (bs == 0) break;
            bool raw = (bs & 0x80000000u) != 0; int sz = (int)(bs & 0x7FFFFFFF); blocks++;
            if (raw) { Ensure(ref o, op + sz); Buffer.BlockCopy(b, pos, o, op, sz); op += sz; }
            else Lz4Block(b, pos, sz, ref o, ref op);
            pos += sz; if (blockChk) pos += 4;
        }
        LastLz4Info += " blocks=" + blocks + " out=" + op + " in-left=" + (b.Length - pos);
        var r = new byte[op]; Buffer.BlockCopy(o, 0, r, 0, op); return r;
    }
    static string LastLz4Info = "";

    static void Ensure(ref byte[] o, int need)
    {
        if (need <= o.Length) return;
        int n = o.Length; while (n < need) n *= 2;
        Array.Resize(ref o, n);
    }

    static void Lz4Block(byte[] src, int ip, int len, ref byte[] o, ref int op)
    {
        int end = ip + len;
        while (ip < end)
        {
            int token = src[ip++];
            int lit = token >> 4;
            if (lit == 15) { int s; do { s = src[ip++]; lit += s; } while (s == 255); }
            Ensure(ref o, op + lit);
            Buffer.BlockCopy(src, ip, o, op, lit); ip += lit; op += lit;
            if (ip >= end) break;
            int offset = src[ip] | (src[ip + 1] << 8); ip += 2;
            int ml = token & 15;
            if (ml == 15) { int s; do { s = src[ip++]; ml += s; } while (s == 255); }
            ml += 4;
            Ensure(ref o, op + ml);
            int from = op - offset;
            if (from < 0) throw new InvalidDataException("LZ4 offset");
            for (int i = 0; i < ml; i++) o[op + i] = o[from + i];
            op += ml;
        }
    }

    // ------------------------------------------------------------------ 스키마 해독
    sealed class Rd
    {
        public byte[] B; public int P;
        public byte Byte() { return B[P++]; }
        public bool Bool() { return B[P++] != 0; }
        public ulong VU(int bits) { return VarU(B, ref P, bits); }
        // Bs.ServerLibrary PacketReader: ZigZag.Decode32((uint)ReadRawVarInt32()) — 32비트로 자른 뒤 지그재그.
        public long I32() { uint u = (uint)VU(32); return (int)((u >> 1) ^ (0u - (u & 1))); }
        public long I64() { return Zig(VU(64)); }
        public int U16() { return (int)(VU(32) & 0xFFFF); }
        public int Short() { return (short)I32(); }
        // 읽은 문자열 바이트 구간 [시작, 끝): 실패 진단에서 이 바이트는 가린다(닉네임 등 개인 정보).
        public List<int[]> Strs = new List<int[]>();
        public string Str()
        {
            int n = Short();
            if (n == -1) return null;
            if (n < 0) throw new InvalidDataException("string len");
            Strs.Add(new int[] { P, P + n });
            string s = Encoding.UTF8.GetString(B, P, n); P += n; return s;
        }
        public long Raw8() { long v = BitConverter.ToInt64(B, P); P += 8; return v; }
    }

    sealed class Schema
    {
        public Dictionary<string, object> Classes, Enums;
        public string PacketClass;
    }

    static Schema LoadSchema(string json)
    {
        var js = new JavaScriptSerializer(); js.MaxJsonLength = int.MaxValue; js.RecursionLimit = 200;
        var root = (Dictionary<string, object>)js.DeserializeObject(json);
        var pk = (Dictionary<string, object>)((Dictionary<string, object>)root["packet_ids"])["403"];
        return new Schema { Classes = (Dictionary<string, object>)root["classes"], Enums = (Dictionary<string, object>)root["enums"], PacketClass = (string)pk["class"] };
    }

    static List<string> DiagPath = new List<string>();
    // 진단용: 경로 위 목록·사전의 (개수, 지금 읽는 순번). 예외가 나면 pop 하지 않아 실패 위치가 남는다.
    static List<int[]> DiagLists = new List<int[]>();
    static string ListSummary()
    {
        var sb = new StringBuilder();
        foreach (int[] x in DiagLists) { if (sb.Length > 0) sb.Append(" > "); sb.Append("[" + (x[1] + 1) + "/" + x[0] + "]"); }
        return sb.ToString();
    }
    // LOGIN_ACK(403) 프레임을 찾았으나 해독에 실패했는지(템플릿이 캡처 파일을 보존할지 판단)
    public static bool LoginAckFailed = false;

    static string PathSummary()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < DiagPath.Count; i++) { if (i > 0) sb.Append(" > "); sb.Append(DiagPath[i]); }
        return sb.ToString();
    }

    static object DecodeClass(Rd r, Schema sc, string cn)
    {
        object o;
        if (!sc.Classes.TryGetValue(cn, out o)) throw new InvalidDataException("class not found: " + cn);
        var desc = (Dictionary<string, object>)o;
        var fields = (Dictionary<string, object>)desc["fields"];
        var order = (object[])desc["order"];
        var vals = new List<object>(order.Length);
        int fi = 0;
        foreach (object po in order)
        {
            var pair = (object[])po;
            string fn = (string)pair[0], kind = (string)pair[1];
            fi++;
            // 진단용 경로(클래스 순번 아님: 스키마상 이름, 필드 번호, 형식, 버퍼 위치). 예외가 나면 pop 하지 않아 가장 깊은 위치가 남는다.
            DiagPath.Add(cn + " #" + fi + " (" + (string)fields[fn] + ") @" + r.P + "/" + r.B.Length);
            LastFieldStart = r.P; LastFieldType = ((string)fields[fn]).Trim(); LastFieldKind = kind;
            vals.Add(DecodeValue(r, sc, (string)fields[fn], kind));
            DiagPath.RemoveAt(DiagPath.Count - 1);
        }
        return vals;
    }

    // 가장 깊이 읽기 시작한 필드(예외가 나면 실패한 필드)
    static int LastFieldStart = -1; static string LastFieldType = ""; static string LastFieldKind = "";

    // 실패 진단용 원시 바이트(16진). 숫자 필드에서 실패했을 때만 남긴다:
    // 앞 = 실패 필드 시작 앞 최대 16바이트(이미 읽은 문자열 바이트는 __ 로 가림),
    // 뒤 = 실패 필드 자신의 바이트(클라 varint 최대 길이: int·enum 5, long 10). 그 뒤는 문자열일 수 있어 남기지 않는다.
    static string FailBytes(Rd r)
    {
        if (r == null || LastFieldStart < 0 || LastFieldStart > r.B.Length) return "(없음)";
        string t = LastFieldType; int max;
        if (LastFieldKind == "enum" && !t.StartsWith("List<")) max = 5;
        else if (LastFieldKind != "enum" && (t == "int" || t == "short" || t == "ushort")) max = 5;
        else if (LastFieldKind != "enum" && t == "long") max = 10;
        else return "(생략: 숫자 필드 아님)";
        int s = LastFieldStart;
        var sb = new StringBuilder("@" + s + " 앞");
        for (int i = Math.Max(0, s - 16); i < s; i++) sb.Append(' ').Append(InStr(r, i) ? "__" : r.B[i].ToString("X2"));
        sb.Append(" | 필드");
        for (int i = s; i < Math.Min(r.B.Length, s + max); i++) sb.Append(' ').Append(r.B[i].ToString("X2"));
        return sb.ToString();
    }
    static bool InStr(Rd r, int i) { foreach (int[] x in r.Strs) if (i >= x[0] && i < x[1]) return true; return false; }

    static object DecodeMessage(Rd r, Schema sc, string cn) { return r.Bool() ? DecodeClass(r, sc, cn) : null; }

    static EnumV MakeEnum(Schema sc, string type, long v)
    {
        string name = null; object eo;
        foreach (string key in new[] { type, type.Substring(type.LastIndexOf('.') + 1) })
        {
            if (sc.Enums.TryGetValue(key, out eo)) { var m = eo as Dictionary<string, object>; object n; if (m != null && m.TryGetValue(v.ToString(), out n)) { name = (string)n; break; } }
        }
        return new EnumV { V = v, N = name };
    }

    static bool Prim(Rd r, string t, out object val)
    {
        switch (t)
        {
            case "bool": val = r.Bool(); return true;
            case "sbyte": val = (long)(sbyte)r.Byte(); return true;
            case "byte": val = (long)r.Byte(); return true;
            case "short": val = (long)r.Short(); return true;
            case "ushort": val = (long)r.U16(); return true;
            case "int": val = r.I32(); return true;
            case "long": val = r.I64(); return true;
            case "float": { float f = BitConverter.ToSingle(r.B, r.P); r.P += 4; val = (double)f; return true; }
            case "double": { double f = BitConverter.ToDouble(r.B, r.P); r.P += 8; val = f; return true; }
            case "string": val = r.Str(); return true;
            case "DateTime": case "TimeSpan": val = r.Raw8(); return true;
        }
        val = null; return false;
    }

    static object DecodeValue(Rd r, Schema sc, string type, string kind)
    {
        type = type.Trim();
        object v;
        if (kind == "enum")
        {
            if (type.StartsWith("List<"))
            {
                string inner = type.Substring(5, type.Length - 6).Trim();
                int n = r.U16(); var l = new List<object>(n);
                for (int i = 0; i < n; i++) l.Add(MakeEnum(sc, inner, r.I32()));
                return l;
            }
            return MakeEnum(sc, type, r.I32());
        }
        if (Prim(r, type, out v)) return v;
        if (type == "byte[]") { int n = (int)r.I32(); var b = new byte[n]; Buffer.BlockCopy(r.B, r.P, b, 0, n); r.P += n; return b; }
        if (type == "int[]") { int n = r.U16(); var l = new List<object>(n); for (int i = 0; i < n; i++) l.Add(r.I32()); return l; }
        if (type.EndsWith("[]")) { string inner = type.Substring(0, type.Length - 2); int n = r.U16(); var l = new List<object>(n); for (int i = 0; i < n; i++) l.Add(DecodeMessage(r, sc, inner)); return l; }
        if (type.StartsWith("Dictionary<"))
        {
            string body = type.Substring(11, type.Length - 12);
            int comma = body.IndexOf(','); string kt = body.Substring(0, comma).Trim(), vt = body.Substring(comma + 1).Trim();
            int n = r.U16(); var d = new Dictionary<string, object>();
            var at = new int[] { n, 0 }; DiagLists.Add(at);
            for (int i = 0; i < n; i++)
            {
                at[1] = i;
                object k = DecodeValue(r, sc, kt, "value");
                object val = DecodeValue(r, sc, vt, "value");
                d[Convert.ToString(k)] = val;
            }
            DiagLists.RemoveAt(DiagLists.Count - 1);
            return d;
        }
        if (type.StartsWith("List<") || type.StartsWith("HashSet<"))
        {
            string inner = type.Substring(type.IndexOf('<') + 1, type.Length - type.IndexOf('<') - 2).Trim();
            int n = r.U16(); var l = new List<object>(n);
            object pv;
            var at = new int[] { n, 0 }; DiagLists.Add(at);
            for (int i = 0; i < n; i++)
            {
                at[1] = i;
                if (Prim(r, inner, out pv)) l.Add(pv); else l.Add(DecodeMessage(r, sc, inner));
            }
            DiagLists.RemoveAt(DiagLists.Count - 1);
            return l;
        }
        return DecodeMessage(r, sc, type);
    }

    // ------------------------------------------------------------------ 해독 진입점
    public static object DecodeLoginAck(string pcapPath, string schemaJson, int serverPort, out string info)
    {
        var sc = LoadSchema(schemaJson);
        int streams = 0, frames = 0, seen403 = 0, failed = 0;
        LoginAckFailed = false;
        foreach (byte[] s in ServerStreams(pcapPath, serverPort))
        {
            streams++;
            foreach (Frame f in Frames(s))
            {
                frames++;
                if (f.PacketId != 403) continue;
                seen403++;
                DiagPath.Clear(); DiagLists.Clear(); LastLz4Info = ""; LastFieldStart = -1;
                string stage = "본문 풀기";
                int bodyLen = f.Body == null ? -1 : f.Body.Length;
                Rd r = null;
                try
                {
                    byte[] body = f.Compressed ? Lz4Frame(f.Body) : XorBody(f.Body);
                    stage = "필드 해독";
                    r = new Rd { B = body, P = 0 };
                    object obj = DecodeClass(r, sc, sc.PacketClass);
                    if (r.P != body.Length)
                    {
                        failed++;
                        LastDiag += "decode-fail: 403 frame " + frames + " 해독 불일치 끝 위치 " + r.P + "/" + body.Length + Environment.NewLine;
                        continue;
                    }
                    LastDiag += "decode: LOGIN_ACK found in stream " + streams + " (frame " + frames + ")" + Environment.NewLine;
                    info = "stream " + streams + ", frames " + frames + ", body " + body.Length + " bytes";
                    LoginAckFailed = false;
                    return obj;
                }
                catch (Exception ex)
                {
                    failed++;
                    // 내용(값)은 넣지 않는다: 예외 종류, 단계, 프레임 번호, 클래스·필드 경로, 버퍼 위치만.
                    LastDiag += "decode-fail: 403 frame " + frames + " (압축 " + f.Compressed + ", 원본 " + bodyLen + "B) 단계=" + stage + " " + ex.GetType().Name + " @ " + (DiagPath.Count > 0 ? PathSummary() : "(필드 이전)") + Environment.NewLine;
                    LastDiag += "decode-fail-detail: 목록 위치 " + (DiagLists.Count > 0 ? ListSummary() : "(없음)") + ", " + (LastLz4Info.Length > 0 ? LastLz4Info : "lz4 없음") + ", 통신 기록 손상 의심=" + CaptureDamaged + Environment.NewLine;
                    if (stage == "필드 해독") LastDiag += "decode-fail-bytes: " + FailBytes(r) + Environment.NewLine;
                }
            }
        }
        if (seen403 > 0) LoginAckFailed = true;
        info = "streams " + streams + ", frames " + frames + (seen403 > 0 ? ", LOGIN_ACK " + seen403 + "개 중 해독 실패 " + failed : "");
        LastDiag += "decode: streams " + streams + ", frames " + frames + (seen403 > 0 ? ", LOGIN_ACK(403) " + seen403 + " found, all failed" : ", LOGIN_ACK(403) not found") + Environment.NewLine;
        return null;
    }

    // ------------------------------------------------------------------ 내보내기 (순번 기반: FIELDS.md)
    static long L(object o) { return o == null ? 0 : Convert.ToInt64(o); }
    static List<object> A(object o) { return (List<object>)o; }

    static Dictionary<string, object> Stat(object o)
    {
        var l = A(o); var d = new Dictionary<string, object>();
        d["stat"] = ((EnumV)l[0]).ToString(); d["value"] = L(l[1]); return d;
    }

    // CONTENTS_UNLOCK_TEMPLET.json:445-447, CT_SYNCHRO / NORMAL_BATTLE_CLEAR (SECTOR 3-15).
    const long SynchroUnlockStageId = 11003018;

    public static bool? SynchroUnlocked(object userData)
    {
        // NKM.Templets:25984,20118-20131: ud[6] = List<history>, entry[0] = stage ID.
        // NKC:540159-540163 replaces the entire history dictionary on login (no paging).
        // NKC:579633,539509 checks ContainsKey, not the three mission-star booleans.
        var ud = userData as List<object>;
        if (ud == null || ud.Count <= 6) return null;
        var history = ud[6] as List<object>;
        if (history == null) return null;
        bool found = false;
        foreach (object entry in history)
        {
            var row = entry as List<object>;
            if (row == null || row.Count != 4 || !(row[0] is long) ||
                !(row[1] is bool) || !(row[2] is bool) || !(row[3] is bool)) return null;
            if ((long)row[0] == SynchroUnlockStageId) found = true;
        }
        return found;
    }

    public static string Export(object ack, string buildLabel)
    {
        var ud = A(A(ack)[2]);
        var unitsD = (Dictionary<string, object>)ud[1];
        var gauntlets = A(ud[2]);
        var equipsD = (Dictionary<string, object>)ud[14];
        var synchro = A(ud[19]);
        var tactics = A(ud[21]);

        var gByUid = new Dictionary<long, Dictionary<string, object>>();
        foreach (object go in gauntlets)
        {
            var g = A(go); var jd = new Dictionary<string, object>();
            jd["journey"] = A(A(g[6])[0]); jd["level"] = L(g[3]);
            var pots = new List<object>();
            foreach (object po in A(g[8])) { var pl = new List<object>(); foreach (object v in A(po)) pl.Add(L(v)); pots.Add(pl); }
            jd["potentials"] = pots;                                  // [잠재력 ID, ?, ?, ?] (의미 일부 미확정)
            var bl = new List<object>(); foreach (object v in A(g[13])) bl.Add(L(v));
            jd["blessings"] = bl;                                     // 축복 ID 목록
            gByUid[L(g[0])] = jd;
        }

        var units = new List<object>();
        var keys = new List<long>();
        foreach (string k in unitsD.Keys) keys.Add(long.Parse(k));
        keys.Sort();
        foreach (long uid in keys)
        {
            var rec = A(unitsD[uid.ToString()]);
            var equip = new List<object>();
            foreach (object eu in A(rec[8]))
            {
                if (L(eu) == 0) continue;
                object eo;
                if (!equipsD.TryGetValue(L(eu).ToString(), out eo)) continue;
                var e = A(eo); var ed = new Dictionary<string, object>();
                ed["item_id"] = L(e[1]); ed["enhance"] = L(e[2]);
                ed["main"] = Stat(e[5]);
                var subs = new List<object>(); foreach (object so in A(e[6])) subs.Add(Stat(so));
                ed["subs"] = subs; equip.Add(ed);
            }
            var sk = A(rec[5]);
            var skills = new Dictionary<string, object>();
            skills["basic"] = L(sk[1]); skills["special"] = L(sk[2]); skills["ultimate"] = L(sk[3]); skills["passive"] = L(sk[4]);
            var u = new Dictionary<string, object>();
            u["id"] = uid; u["level"] = L(rec[1]); u["star"] = L(rec[2]); u["sigil"] = L(rec[3]); u["resonance"] = L(rec[4]);
            // NKM.Templets:19987,20005: actual blossom state, never inferred from rarity/level.
            if (rec.Count > 14 && rec[14] is bool) u["blossom"] = rec[14];
            u["skills"] = skills; u["favor"] = L(rec[10]); u["equip"] = equip;
            Dictionary<string, object> gd;
            if (gByUid.TryGetValue(L(rec[6]), out gd)) u["gauntlet"] = gd;
            units.Add(u);
        }

        var groups = new Dictionary<string, object>();
        foreach (object go in A(tactics[2]))
        {
            var g = A(go); var gd = new Dictionary<string, object>();
            gd["level"] = L(g[1]); gd["attack"] = L(g[2]); gd["defense"] = L(g[3]); gd["hp"] = L(g[4]);
            groups[((EnumV)g[0]).ToString()] = gd;
        }
        var tac = new Dictionary<string, object>();
        tac["facility_level"] = L(tactics[0]); tac["common_level"] = L(tactics[1]); tac["groups"] = groups;

        var root = new Dictionary<string, object>();
        root["format"] = Format; root["game_build"] = buildLabel;
        root["exported_at"] = DateTime.Now.ToString("yyyy-MM-ddTHH:mm:sszzz");
        root["star_link_level"] = L(synchro[2]); root["tactics"] = tac; root["units"] = units;
        var link = new Dictionary<string, object>();
        link["level"] = L(synchro[2]);
        bool? unlocked = SynchroUnlocked(ud);
        if (unlocked.HasValue) link["unlocked"] = unlocked.Value;
        var source = new List<object>();
        foreach (object id in A(synchro[3])) source.Add(L(id));
        link["source"] = source;
        var slots = new List<object>();
        foreach (object entry in A(synchro[4]))
        {
            if (entry == null) continue;
            var slot = A(entry); var sd = new Dictionary<string, object>();
            sd["index"] = L(slot[0]); sd["id"] = L(slot[1]); slots.Add(sd);
            // slot[2] is DateTime; it is not a level or an ID.
        }
        link["slots"] = slots; root["star_link"] = link;
        // 보유 브레이크 스킬(궤도 배열) ud[31]: [스킬 ID, 레벨]. 스킬 획득·레벨업 응답이 돌려주는 쌍과 같은 클래스(레벨 1~10). 실캡처 대조는 미검증
        var brk = new List<object>();
        foreach (object bo in A(ud[31]))
        {
            var b = A(bo); var bd = new Dictionary<string, object>();
            bd["id"] = L(b[0]); bd["level"] = L(b[1]); brk.Add(bd);
        }
        root["break_skills"] = brk;
        var js = new JavaScriptSerializer(); js.MaxJsonLength = int.MaxValue; js.RecursionLimit = 200;
        return js.Serialize(root);
    }

    // PowerShell 에서 한 번에 호출
    public static string Run(string pcapPath, string schemaJson, string buildLabel, int serverPort, out int unitCount, out string info)
    {
        unitCount = 0;
        object ack = DecodeLoginAck(pcapPath, schemaJson, serverPort, out info);
        if (ack == null) return null;
        string json;
        try { json = Export(ack, buildLabel); }
        catch (Exception ex) { LoginAckFailed = true; LastDiag += "export-fail: " + ex.GetType().Name + " " + ex.Message + Environment.NewLine; throw; }
        var ud = A(A(ack)[2]); unitCount = ((Dictionary<string, object>)ud[1]).Count;
        return json;
    }
}

'@
$schemaB64 = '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'
try {
    Add-Type -TypeDefinition $src -Language CSharp -ReferencedAssemblies 'System.Web.Extensions'
} catch { Fail ('도구를 준비하지 못했습니다: ' + $_.Exception.Message) }
try {
$ms = New-Object IO.MemoryStream (, [Convert]::FromBase64String($schemaB64))
$gz = New-Object IO.Compression.GZipStream ($ms, [IO.Compression.CompressionMode]::Decompress)
$sr = New-Object IO.StreamReader ($gz, [Text.Encoding]::UTF8)
$schemaJson = $sr.ReadToEnd(); $sr.Close()

} catch { Fail '내장 해독 자료를 읽지 못했습니다. 도구를 다시 받아 주세요.' }

try {
    if (-not $Pcap) {
        if (-not (Get-Command pktmon -ErrorAction SilentlyContinue)) { Fail 'Windows 10(1809 이상) 또는 11에서만 쓸 수 있습니다.' }
        New-Item -ItemType Directory -Force $work | Out-Null
        $captureId = [Guid]::NewGuid().ToString()
        $etl = Join-Path $work ('cap-' + $captureId + '.etl')
        $pcapPath = Join-Path $work ('cap-' + $captureId + '.pcapng')

        Say '=============================================================' 'Cyan'
        Say '  스타세이비어 내 정보 추출' 'Cyan'
        Say '=============================================================' 'Cyan'
        # 게임 서버 포트만 받는다. TCP 전체를 받으면 다른 게임 다운로드·스트리밍이 pktmon 기본 기록(원형 512MB, 가득 차면 오래된 것부터
        # 덮어씀)을 몇 초 만에 채워 로그인 응답이 지워진다(11/25 제보 «다른 게임 다운로드 중 실패»).
        # 포트 근거 = 클라 서버 목록(NKC: LiveKorea 9340·LiveJapan 9350·LiveGlobal 9380·LiveAsia 9390, 개발용 9300~9330) — 10 단위로 9300~9400 을 다 받는다.
        # pktmon 은 필터 하나에 -p 를 하나만 주면 «보내는 쪽이나 받는 쪽 포트»로 맞추고(두 개 주면 둘 다 가진 패킷만), 필터끼리는 «또는»이다. 최대 32개.
        [void](Pkt stop); [void](Pkt filter remove)
        $capPorts = if ($Port -gt 0) { @($Port) } else { @(9300, 9310, 9320, 9330, 9340, 9350, 9360, 9370, 9380, 9390, 9400) }
        foreach ($cp in $capPorts) {
            [void](Pkt filter add ('SSGame' + $cp) -t TCP -p $cp)
            if ($script:PktExitCode -ne 0) { Fail '캡처 필터 설정에 실패했습니다. 진단 파일의 pktmon 오류를 확인해 주세요.' }
        }
        [void](Pkt filter list)
        [void](Pkt list)
        $script:CaptureStart = [DateTime]::UtcNow
        DiagAdd ('capture-request=' + $script:CaptureStart.ToString('o'))
        Record-GameState 'start'
        if ($script:GamePreexisting) { Say '게임을 완전히 종료한 뒤 다시 해 주세요' 'Yellow' }
        $startOut = Pkt start --capture --pkt-size 0 --file-name $etl
        $startCode = $script:PktExitCode
        $script:CaptureActive = ($startCode -eq 0)
        $script:CaptureStart = [DateTime]::UtcNow
        DiagAdd ('capture-start=' + $script:CaptureStart.ToString('o'))
        Record-GameState 'confirmed'
        [void](Pkt status)
        $traceActive = $false
        try { $traceActive = [SsMyInfo]::IsCaptureRunning($etl) } catch { DiagAdd ('capture-status query-exception: ' + $_.Exception.GetType().Name) }
        DiagAdd ('capture-status ETW=' + $traceActive + ' query-code=' + [SsMyInfo]::TraceQueryCode)
        if (-not $traceActive -and $startCode -eq 0) { DiagAdd 'capture-status: ETW 세션 확인 실패 — 종료 코드 0 이라 계속 진행(확인 방식 오판으로 전원이 막히지 않게)' }
        if ($startCode -ne 0) {
            $reason = '활성 기록을 확인하지 못했습니다. 진단 파일 내용을 아카라이브 원글 댓글로 남겨 주세요.'
            if ($startCode -eq 5) { $reason = '권한이 거부되었습니다. 관리자 권한으로 다시 실행해 주세요.' }
            elseif ($startCode -ne 0) {
                $reason = ($startOut -split '[\r\n]+' | Where-Object { $_.Trim() } | Select-Object -First 1)
                if (-not $reason) { $reason = 'pktmon을 시작하지 못했습니다. 진단 파일 내용을 아카라이브 원글 댓글로 남겨 주세요.' }
                if ($reason.Length -gt 160) { $reason = $reason.Substring(0, 160) }
            }
            Fail ('캡처 시작 실패(종료 코드 ' + $startCode + '): ' + $reason)
        }
        Say ''
        Say '준비됐습니다. 아래 순서대로 해 주세요.' 'Green'
        Say '  1) 스타세이비어를 실행하세요. (켜져 있으면 완전히 종료한 뒤 다시 실행)'
        Say '  2) 로그인해서 로비 화면까지 들어가세요.'
        Say '  3) 로비가 보이면 바로 이 창(지금 이 글이 보이는 PowerShell 창)을 한 번 클릭하고 Enter를 누르세요.' 'Green'
        Say '     ※ 게임 화면이 아니라 이 창에서 누릅니다.'
        Say ''
        if ($auto) {
            $t0 = Get-Date
            while (-not (Test-Path $StopFile) -and ((Get-Date) - $t0).TotalMinutes -lt 15) { Start-Sleep -Milliseconds 500 }
        } else {
            $earlyWarned = $false
            while ($true) {
                [void](Read-Host '▶ 게임 실행을 확인하고 로비까지 들어갔다면 여기서 Enter')
                $running = @(Get-Process -Name StarSavior -ErrorAction SilentlyContinue).Count -gt 0
                if ($running -and -not $earlyWarned -and -not (Test-GameServerConnected)) {
                    $earlyWarned = $true
                    Say '아직 게임이 서버에 접속하지 않은 것 같습니다. 로그인해서 로비 화면이 뜬 뒤에 다시 Enter 를 눌러 주세요.' 'Yellow'
                    Say '  (로비가 이미 떠 있는데 계속 이 안내가 나오면 한 번 더 Enter — 그대로 진행합니다)'
                    continue
                }
                if ($running) { Say 'Enter 확인했습니다! 게임 실행 확인됨 → 내 정보를 가져오는 중입니다. 창을 닫지 말고 잠시 기다려 주세요.' 'Green'; break }
                Say '게임이 아직 실행되지 않은 것 같습니다. 게임을 실행해 로비까지 들어간 뒤 다시 Enter를 눌러 주세요.' 'Yellow'
                Say '  (게임을 이미 켰는데 이 안내가 계속 나오면 그냥 한 번 더 Enter — 그대로 진행합니다)'
                [void](Read-Host '▶ 로비까지 들어갔다면 Enter')
                Say 'Enter 확인했습니다! 내 정보를 가져오는 중입니다. 창을 닫지 말고 잠시 기다려 주세요.' 'Green'
                break
            }
        }
        Start-Sleep -Seconds 2   # 마지막 패킷이 캡처에 반영될 시간
        Say '마무리하는 중...'
        Record-GameState 'end'
        DiagAdd ('capture-end=' + [DateTime]::UtcNow.ToString('o'))
        [void](Pkt stop)
        if ($script:PktExitCode -ne 0) {
            # 종료 코드는 실패인데 실제로는 멈춘 경우가 있다(11/23 제보: exit=4201 «WMI 데이터 공급자가 … 인스턴스 이름을 인식하지 않습니다»,
            # 같은 출력에 «로그 플러시·손실된 이벤트 없음», 바로 다음 stop 은 «실행되고 있지 않음»). pktmon 문구 대신 ETW 세션 목록과 기록 파일로 판정한다.
            $stopCode = $script:PktExitCode; $stillRunning = $true; $queryOk = $false
            try { $stillRunning = [SsMyInfo]::IsCaptureRunning($etl); $queryOk = ([SsMyInfo]::TraceQueryCode -eq 0) } catch { DiagAdd ('capture-stop query-exception: ' + $_.Exception.GetType().Name) }
            if ($queryOk -and $stillRunning) {
                [void](Pkt stop)
                try { $stillRunning = [SsMyInfo]::IsCaptureRunning($etl); $queryOk = ([SsMyInfo]::TraceQueryCode -eq 0) } catch { $queryOk = $false }
            }
            $etlOk = (Test-Path $etl) -and ((Get-Item $etl).Length -gt 0)
            DiagAdd ('capture-stop recheck: first-exit=' + $stopCode + ' query-ok=' + $queryOk + ' running=' + $stillRunning + ' etl=' + $etlOk)
            if (-not $queryOk -or $stillRunning -or -not $etlOk) { Fail '캡처 종료에 실패했습니다. 진단 파일의 pktmon 오류를 확인해 주세요.' }
        }
        $script:CaptureActive = $false
        DiagAdd ('cap.etl: ' + $(if (Test-Path $etl) { (Get-Item $etl).Length.ToString() + ' bytes' } else { '없음' }))
        [void](Pkt etl2pcap $etl --out $pcapPath)
        $convertCode = $script:PktExitCode
        [void](Pkt filter remove)
        DiagAdd ('cap.pcapng: ' + $(if (Test-Path $pcapPath) { (Get-Item $pcapPath).Length.ToString() + ' bytes' } else { '없음' }))
        if ($convertCode -ne 0 -or -not (Test-Path $pcapPath)) { Fail ('통신 기록 변환에 실패했습니다(종료 코드 ' + $convertCode + '). 디스크 공간을 확인하고 다시 해 보세요. 계속되면 진단 파일 내용을 아카라이브 원글 댓글로 남겨 주세요.') }
    }

    Say '내 정보를 읽는 중... (몇 초 걸립니다)'
    $units = 0; $info = ''
    $json = [SsMyInfo]::Run($pcapPath, $schemaJson, $BuildLabel, $Port, [ref]$units, [ref]$info)
    DiagAdd ([SsMyInfo]::LastDiag)
    if (-not $json) {
        Preserve-Capture
        DiagAdd ('decode-result: ' + $info)
        Fail (Get-FailureGuidance)
    }
    Cleanup-Capture
    if (($diag -join "`n") -match 'capture-(delete|expiry)-failed:') {
        $cleanupDiag = Write-Diagnostic '캡처 파일 정리에 실패했습니다.'
        Say ('캡처 파일 정리에 실패했습니다. 진단 위치: ' + $cleanupDiag) 'Yellow'
    }
    [IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding($false)))
    Say ''
    Say '=============================================================' 'Green'
    Say ('  완료: 구원자 {0}명의 정보를 저장했습니다.' -f $units) 'Green'
    Say ('  저장 위치: ' + $Out) 'Green'
    Say '=============================================================' 'Green'
    if (-not $Pcap) { Say '(통신 기록 파일에는 로그인 정보가 있어 삭제를 시도했습니다. 정리 실패 시 위 진단 위치를 확인해 주세요.)' }
    if (-not $NoOpen -and $Page -and -not $auto) {
        # 주소의 '#' 뒤(해시)에 데이터를 실어 사이트를 연다. 해시는 서버로 전송되지 않고 브라우저 안에서만 읽힌다.
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $m2 = New-Object IO.MemoryStream
        $g2 = New-Object IO.Compression.GZipStream ($m2, [IO.Compression.CompressionMode]::Compress)
        $g2.Write($bytes, 0, $bytes.Length); $g2.Close()
        $b64 = [Convert]::ToBase64String($m2.ToArray()).Replace('+', '-').Replace('/', '_').TrimEnd('=')
        $url = $Page + '#myinfo=' + $b64
        if ($url.Length -lt 30000) {
            Say ''
            Say '사이트를 여는 중... 내 구원자가 자동으로 채워집니다.' 'Cyan'
            # 긴 주소를 explorer 에 직접 주면 해석하지 못하고 폴더가 열린다. 그래서 주소로 이동하는 작은 HTML 을 만들어
            # explorer 로 연다(관리자 창에서도 일반 권한의 기본 브라우저로 열림). 파일은 잠시 뒤 지운다.
            $open = Join-Path $env:TEMP 'ss_myinfo_open.html'
            $safeUrl = $url.Replace('&', '\u0026').Replace('<', '\u003c').Replace('>', '\u003e').Replace("'", '\u0027')
            $h = '<!doctype html><meta charset="utf-8"><title>스타세이비어 내 정보</title><body style="font-family:sans-serif;padding:24px">사이트로 이동 중입니다... 이동하지 않으면 <a id="a">여기</a>를 누르세요.<script>var u="' + $safeUrl + '";document.getElementById("a").href=u;location.replace(u);</script></body>'
            [IO.File]::WriteAllText($open, $h, (New-Object Text.UTF8Encoding($false)))
            Start-Process explorer.exe -ArgumentList ('"{0}"' -f $open)
            Start-Process powershell -WindowStyle Hidden -ArgumentList ('-NoProfile -Command "Start-Sleep 120; Remove-Item -LiteralPath ''{0}'' -Force -ErrorAction SilentlyContinue"' -f $open)
            Say '안 열리면 사이트의 [내 계정 정보 불러오기]에서 내정보.json 을 선택하세요.'
        } else {
            Say '자동으로 열기에는 데이터가 큽니다. 사이트의 [내 계정 정보 불러오기]에서 내정보.json 을 선택하세요.' 'Yellow'
        }
    } else {
        Say '파티 네비게이터의 [내 계정 정보 불러오기]에서 이 파일을 선택하세요.'
    }
}
catch {
    DiagAdd ('exception: ' + $_.Exception.GetType().Name + ' ' + $_.Exception.Message)
    DiagAdd ([SsMyInfo]::LastDiag)
    Preserve-Capture
    Fail $_.Exception.Message
}
finally { Cleanup-Capture }
Pause-End
