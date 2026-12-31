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
$BuildLabel = '27790297'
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
