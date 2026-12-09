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
$BuildLabel = '27103103'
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
    if ([SsMyInfo]::LoginAckFailed -and [SsMyInfo]::CaptureDamaged) { return '통신 기록 일부가 깨졌을 수 있습니다. 다운로드·방송 송출 등 통신을 많이 쓰는 프로그램을 잠시 멈추고, 게임을 완전히 종료한 뒤 도구를 처음부터 한 번 더 실행해 주세요. 그래도 실패하면 바탕화면 내정보_진단.txt 내용을 아카라이브 원글 댓글로 남겨 주세요' }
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
