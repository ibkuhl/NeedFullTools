[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Target,

    [int]$Port = 443,

    [int]$TimeoutMs = 5000
)

function Test-TlsVersion {
    param(
        [string]$Server,
        [int]$Port,
        [System.Security.Authentication.SslProtocols]$Protocol,
        [int]$TimeoutMs
    )

    $result = [pscustomobject]@{
        Target              = $Server
        Port                = $Port
        RequestedProtocol   = $Protocol
        Supported           = $false
        NegotiatedProtocol  = $null
        CipherAlgorithm     = $null
        CipherStrengthBits  = $null
    }

    $tcp = $null
    $ssl = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect($Server, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return $result
        }
        $tcp.EndConnect($iar)

        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, { $true })
        $ssl.AuthenticateAsClient($Server, $null, $Protocol, $false)

        $result.Supported = $true
        $result.NegotiatedProtocol = $ssl.SslProtocol
        $result.CipherAlgorithm    = $ssl.CipherAlgorithm
        $result.CipherStrengthBits = $ssl.CipherStrength
    }
    catch {
        # silently skip errors
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Close() }
    }

    return $result
}

$desiredProtocols = 'Tls','Tls11','Tls12','Tls13'
$available = @{}
foreach ($name in $desiredProtocols) {
    try {
        $available[$name] = [System.Enum]::Parse([System.Security.Authentication.SslProtocols], $name)
    } catch {
        $available[$name] = $null
    }
}

$rows = @()

foreach ($name in $desiredProtocols) {
    $proto = $available[$name]
    if ($proto) {
        $rows += Test-TlsVersion -Server $Target -Port $Port -Protocol $proto -TimeoutMs $TimeoutMs
    }
    else {
        $rows += [pscustomobject]@{
            Target              = $Target
            Port                = $Port
            RequestedProtocol   = $name
            Supported           = $false
            NegotiatedProtocol  = $null
            CipherAlgorithm     = $null
            CipherStrengthBits  = $null
        }
    }
}

$rows | Sort-Object {
    switch ($_.RequestedProtocol) { 'Tls' {1}; 'Tls11' {2}; 'Tls12' {3}; 'Tls13' {4}; default {5} }
} | Format-Table -AutoSize
