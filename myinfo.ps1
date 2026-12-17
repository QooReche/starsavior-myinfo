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
$BuildLabel = '27438453'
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
