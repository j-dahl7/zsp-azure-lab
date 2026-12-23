#Requires -Version 7.6
function Invoke-ZspAzText {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [switch]$NotFoundIsNull
    )

    $command = Get-Command az -ErrorAction Stop
    if ($command.CommandType -in @('Function', 'Filter')) {
        # Preserve the offline harness contract while keeping its error stream
        # separate from JSON, just like the native-process path below.
        $errors = [System.Collections.Generic.List[string]]::new()
        $output = @(& az @Arguments 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) { $errors.Add([string]$_) }
            else { $_ }
        })
        $exitCode = $LASTEXITCODE
        $stderr = $errors -join "`n"
        $text = ($output | Out-String).Trim()
    }
    else {
        $start = [System.Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $command.Source
        if ([System.IO.Path]::GetExtension($start.FileName) -in @('.cmd', '.bat')) {
            # The Windows MSI wrapper expands %* through cmd.exe. Invoke its
            # bundled Python directly so URLs/JSON remain individual arguments.
            $python = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $command.Source) '../python.exe'))
            if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
                throw 'The Azure CLI batch wrapper has no adjacent bundled python.exe; use a supported native Azure CLI installation.'
            }
            $start.FileName = $python
            foreach ($argument in @('-IBm', 'azure.cli')) { $start.ArgumentList.Add($argument) }
        }
        foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::new()
        $process.StartInfo = $start
        try {
            if (-not $process.Start()) { throw 'Could not start Azure CLI.' }
            $stdoutTask = $process.StandardOutput.ReadToEndAsync()
            $stderrTask = $process.StandardError.ReadToEndAsync()
            $process.WaitForExit()
            $text = $stdoutTask.GetAwaiter().GetResult().Trim()
            $stderr = $stderrTask.GetAwaiter().GetResult().Trim()
            $exitCode = $process.ExitCode
        }
        finally { $process.Dispose() }
    }
    $global:LASTEXITCODE = $exitCode
    if ($exitCode -ne 0) {
        $errorText = "$stderr`n$text"
        $providerCode = $null
        $reason = $null
        $isNotFound = $false
        if ($errorText -match '(?im)^\s*(?:ERROR:\s*)?\(([A-Za-z][A-Za-z0-9_.]{0,79})\)') {
            $providerCode = $Matches[1]
            $isNotFound = $providerCode -in @('ResourceGroupNotFound', 'ResourceNotFound', 'Request_ResourceNotFound')
        }
        elseif ($errorText.Trim() -match '^(?s)(?:ERROR:\s*)?(?<reason>Bad Request|Unauthorized|Forbidden|Not Found|Conflict|Too Many Requests|Internal Server Error|Service Unavailable|Gateway Timeout)\((?<body>\{.*\})\)$') {
            # az rest wraps the structured provider body in its HTTP reason.
            # Require both the 404 reason and a known absence code; do not
            # search arbitrary message text/identifiers for the digits 404.
            $reason = $Matches.reason
            $bodyText = $Matches.body
            try {
                $candidateCode = [string](($bodyText | ConvertFrom-Json -ErrorAction Stop).error.code)
                if ($candidateCode -match '^[A-Za-z][A-Za-z0-9_.]{0,79}$') { $providerCode = $candidateCode }
                $isNotFound = $reason -eq 'Not Found' -and $providerCode -in @('ResourceGroupNotFound', 'ResourceNotFound', 'Request_ResourceNotFound')
            }
            catch { $isNotFound = $false }
        }
        if ($NotFoundIsNull -and $isNotFound) { $global:LASTEXITCODE = 0; return $null }
        # Callers may handle this error without exposing a response body or an
        # argument containing credentials in a terminal/transcript.
        $errorCode = if ($providerCode) { " ($providerCode)" } else { '' }
        $failure = [System.InvalidOperationException]::new("Azure CLI command failed with exit code $exitCode$errorCode.")
        $failure.Data['AzureCliExitCode'] = $exitCode
        # Only an explicit provider rejection proves that nothing was written.
        $failure.Data['DefinitiveRejection'] = $isNotFound -or
            ($reason -in @('Bad Request', 'Unauthorized', 'Forbidden') -and [bool]$providerCode)
        $failure.Data['AzureCliRetryable'] = $providerCode -in @('TooManyRequests', 'Throttled', 'ServiceUnavailable', 'InternalServerError', 'GatewayTimeout', 'PrincipalNotFound', 'Request_ResourceNotFound') -or $reason -in @('Too Many Requests', 'Internal Server Error', 'Service Unavailable', 'Gateway Timeout')
        throw $failure
    }
    if (-not $text) { return $null }
    return $text
}


function Invoke-ZspAzJson {
    param([Parameter(Mandatory)][string[]]$Arguments, [switch]$NotFoundIsNull)
    $text = Invoke-ZspAzText -Arguments $Arguments -NotFoundIsNull:$NotFoundIsNull
    if ($text) { return $text | ConvertFrom-Json }
}

function Invoke-ZspAz {
    # Preserve native exit-code/line-output behavior for existing callers.
    # Diagnostics are bounded provider codes, never raw response bodies/args.
    $script:ZspLastCliError = $null
    $arguments = @($args | ForEach-Object { foreach ($value in @($_)) { [string]$value } })
    try {
        $text = Invoke-ZspAzText -Arguments $arguments
        if ($text) { return ($text -split "\r?\n") }
    }
    catch {
        $script:ZspLastCliError = $_.Exception
        if (-not $_.Exception.Data.Contains('AzureCliExitCode')) { $global:LASTEXITCODE = 1 }
        Write-Warning $_.Exception.Message
    }
}

function Read-ZspGraphCollection {
    param([Parameter(Mandatory)][string]$Url)
    $first = [uri]$Url
    $seen = @{}
    $items = [Collections.Generic.List[object]]::new()
    do {
        $pageUri = [uri]$Url
        if ($pageUri.Scheme -cne 'https' -or $pageUri.Host -cne 'graph.microsoft.com' -or
            $pageUri.Port -ne 443 -or $pageUri.UserInfo -or $pageUri.Fragment -or
            $pageUri.AbsolutePath -cne $first.AbsolutePath -or
            $seen.ContainsKey($Url) -or $seen.Count -ge 100) {
            throw 'Invalid or unbounded Microsoft Graph pagination.'
        }
        $seen[$Url] = $true
        $raw = Invoke-ZspAzText -Arguments @('rest','--method','GET','--uri',$Url,'--output','json')
        $page = $raw | ConvertFrom-Json -NoEnumerate -ErrorAction Stop
        if ($page -isnot [pscustomobject] -or $page.value -isnot [array]) {
            throw 'Expected a Microsoft Graph collection.'
        }
        foreach ($row in $page.value) {
            if ($row -isnot [pscustomobject] -or $row.id -isnot [string] -or
                [string]::IsNullOrWhiteSpace($row.id)) { throw 'Invalid Graph row.' }
            $items.Add($row)
        }
        if ($page.PSObject.Properties.Name -notcontains '@odata.nextLink') { break }
        $next = $page.'@odata.nextLink'
        if ($next -isnot [string] -or [string]::IsNullOrWhiteSpace($next) -or
            $next.Length -gt 8192 -or $next -match '[\s#\\]' -or
            -not $next.StartsWith("https://graph.microsoft.com$($first.AbsolutePath)?", [StringComparison]::Ordinal)) {
            throw 'Invalid Graph continuation link.'
        }
        $Url = $next
    } while ($true)
    return [pscustomobject]@{ value=$items.ToArray() }
}

# Each target is limited to the backup identity and its own supported roles.
# Write conditions inspect the request. Delete conditions inspect the assignment.
function Get-GrantCondition([string]$roles, [string]$backup) {
    $checks = foreach ($action in @('write','delete')) {
        $source = if ($action -eq 'write') { '@Request' } else { '@Resource' }
        $field = "$source[Microsoft.Authorization/roleAssignments"
        "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/$action'})) OR (" +
            "$($field):RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$roles} AND " +
            "$($field):PrincipalType] ForAnyOfAnyValues:StringEqualsIgnoreCase {'ServicePrincipal'} AND " +
            "$($field):PrincipalId] ForAnyOfAnyValues:GuidEquals {$backup}))"
    }
    return $checks -join ' AND '
}
function Get-ZspDelegations($receipt) {
    $backup = $receipt.backup_service_principal_id
    $reader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
    return @(
        @{scope=$receipt.key_vault_resource_id;condition=Get-GrantCondition "4633458b-17de-408a-b874-0445c86b69e6, 21090545-7ca7-4776-b22c-e363652d74d2, $reader" $backup},
        @{scope=$receipt.storage_resource_id;condition=Get-GrantCondition "ba92f5b4-2d11-453d-a403-e96b0029c9fe, 2a2b9908-6ea1-4ae2-8e65-a410df84e7d1, $reader" $backup}
    )
}

function Assert-ZspHostAssignments([string]$Storage, $Assignments) {
    $hostRoles = @('b7e6dc6d-f1e8-4753-8033-0f276bb0955b','974c5e8b-45b9-4653-ba55-5f855dd0fb88','0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3')
    $uuid = '[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}'
    if ($Assignments -isnot [array] -or $Assignments.Count -ne $hostRoles.Count) {
        throw 'Incomplete host storage assignments.'
    }
    $seen = @{}
    foreach ($entry in $Assignments) {
        if ($entry.role -isnot [string] -or $entry.role -notin $hostRoles -or $entry.id -isnot [string] -or
            $entry.id -notmatch "^$([regex]::Escape($Storage))/providers/Microsoft\.Authorization/roleAssignments/$uuid\z" -or
            $seen.ContainsKey($entry.role) -or $seen.ContainsKey($entry.id)) {
            throw 'Invalid or duplicate recorded host assignment.'
        }
        $seen[$entry.role] = $seen[$entry.id] = $true
    }
}
