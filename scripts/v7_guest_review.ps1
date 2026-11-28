# Strict read-only evidence reviewer for the 28-scenario guest acceptance matrix.
# Can be dot-sourced for `Invoke-GuestEvidenceReview` (offline tests) or invoked via
# `v7_guest_acceptance.ps1 -Mode Review` inside a verified disposable guest.

function Test-NoReparseInPath {
    param([Parameter(Mandatory)][string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    $parts = New-Object Collections.Generic.List[string]
    $cur = $full
    while ($cur) {
        $parts.Add($cur)
        $parent = Split-Path -Parent $cur
        if ($parent -eq $cur) { break }
        $cur = $parent
    }
    for ($i = $parts.Count - 1; $i -ge 0; $i--) {
        $p = $parts[$i]
        if (Test-Path -LiteralPath $p) {
            $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Redirected path rejected in evidence tree: $p"
            }
        }
    }
}

function Invoke-GuestEvidenceReview {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AdminRunDir,
        [string]$UserRunDir = '',
        [Parameter(Mandatory)]$ExpectedBinding,
        [string]$ManualObservationsPath = ''
    )

    $matrix = Get-GuestMatrix
    $observationsById = [ordered]@{}
    foreach ($id in $matrix.Keys) {
        $observationsById[$id] = New-Object Collections.ArrayList
    }
    $seenKeys = @{}
    $receipts = New-Object Collections.ArrayList
    $stageErrors = New-Object Collections.ArrayList
    $verifiedAttachments = @{}

    if (!(Test-Path -LiteralPath $AdminRunDir -PathType Container)) {
        throw "Admin run directory missing: $AdminRunDir"
    }
    Test-NoReparseInPath $AdminRunDir

    # Build strict allowlist of accepted media digests: current media plus any prior media
    # explicitly chained through verified immutable binding-migration*.json records.
    # Also freeze preserved prior-media receipt/started SHA-256 maps so prior receipts can NEVER be silently rewritten or forged!
    $allowedMedia = New-Object Collections.Generic.List[string]
    $allowedMedia.Add([string]$ExpectedBinding.media)
    $frozenPriorByMedia = @{}
    $migrationFiles = @(Get-ChildItem -LiteralPath $AdminRunDir -Filter 'binding-migration*.json' -File -Force -ErrorAction SilentlyContinue | Sort-Object Name)
    if ($migrationFiles.Count -gt 0) {
        $edges = @{}
        $recordsByTo = @{}
        foreach ($mf in $migrationFiles) {
            if ($mf.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Redirected migration record rejected: $($mf.FullName)"
            }
            $mObj = Get-Content -LiteralPath $mf.FullName -Raw | ConvertFrom-Json -ErrorAction Stop
            if ($mObj.schema -ne 1 -or
                $mObj.run -cne $ExpectedBinding.run -or
                $mObj.uuid -cne $ExpectedBinding.uuid -or
                [string]::IsNullOrWhiteSpace([string]$mObj.from_media) -or
                [string]::IsNullOrWhiteSpace([string]$mObj.to_media)) {
                throw "Invalid binding migration record: $($mf.Name)"
            }
            $toKey = [string]$mObj.to_media
            if ($edges.ContainsKey($toKey)) {
                throw "Conflicting duplicate binding migration records targeting media '$toKey'"
            }
            $edges[$toKey] = [string]$mObj.from_media
            $recordsByTo[$toKey] = $mObj
        }
        $cursor = [string]$ExpectedBinding.media
        $hops = 0
        while ($edges.ContainsKey($cursor) -and $hops -lt 10) {
            $prevM = $edges[$cursor]
            $recObj = $recordsByTo[$cursor]
            if ($allowedMedia -cnotcontains $prevM) { $allowedMedia.Add($prevM) }
            if ($recObj.PSObject.Properties['preserved_prior_receipts']) {
                $stageMap = @{}
                foreach ($pr in @($recObj.preserved_prior_receipts)) {
                    if ($null -eq $pr) { continue }
                    $k = "$($pr.source)::$($pr.stage)"
                    $stageMap[$k] = [ordered]@{
                        source = [string]$pr.source
                        stage = [string]$pr.stage
                        media = [string]$pr.media
                        receipt_sha256 = [string]$pr.receipt_sha256
                        started_sha256 = [string]$pr.started_sha256
                        seen = $false
                    }
                }
                $frozenPriorByMedia[$prevM] = $stageMap
            }
            $cursor = $prevM
            $hops++
        }
    }
    $allowedMediaArr = @($allowedMedia.ToArray())
    if ($ExpectedBinding -is [Collections.IDictionary] -and $ExpectedBinding.Contains('previous_media')) {
        foreach ($pm in @($ExpectedBinding['previous_media'])) {
            if ([string]$pm -cnotin $allowedMediaArr) {
                throw "Unverified previous_media entry without matching binding-migration record: $pm"
            }
        }
    } elseif ($ExpectedBinding.PSObject.Properties['previous_media']) {
        foreach ($pm in @($ExpectedBinding.previous_media)) {
            if ([string]$pm -cnotin $allowedMediaArr) {
                throw "Unverified previous_media entry without matching binding-migration record: $pm"
            }
        }
    }

    $roots = New-Object Collections.Generic.List[object]
    $roots.Add([pscustomobject]@{ source = 'admin'; path = $AdminRunDir })
    if (-not [string]::IsNullOrWhiteSpace($UserRunDir) -and (Test-Path -LiteralPath $UserRunDir -PathType Container)) {
        Test-NoReparseInPath $UserRunDir
        $roots.Add([pscustomobject]@{ source = 'user'; path = $UserRunDir })
    }

    foreach ($rootEntry in $roots) {
        $stageDirs = @(Get-ChildItem -LiteralPath $rootEntry.path -Directory -Force -ErrorAction Stop | Sort-Object Name)
        foreach ($stageDir in $stageDirs) {
            if ($stageDir.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Redirected stage directory rejected: $($stageDir.FullName)"
            }
            $receiptPath = Join-Path $stageDir.FullName 'receipt.json'
            $startedPath = Join-Path $stageDir.FullName 'started.json'
            if (!(Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
                continue
            }
            if (!(Test-Path -LiteralPath $startedPath -PathType Leaf)) {
                throw "Missing started.json beside receipt: $($stageDir.FullName)"
            }
            $startedItem = Get-Item -LiteralPath $startedPath -Force -ErrorAction Stop
            $receiptItem = Get-Item -LiteralPath $receiptPath -Force -ErrorAction Stop
            if (($startedItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                ($receiptItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Redirected receipt metadata rejected: $($stageDir.FullName)"
            }

            $startedObj = Get-Content -LiteralPath $startedPath -Raw | ConvertFrom-Json -ErrorAction Stop
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json -ErrorAction Stop

            if ($receipt.schema -ne 1 -or
                $receipt.run -cne $ExpectedBinding.run -or
                $receipt.uuid -cne $ExpectedBinding.uuid -or
                ($receipt.media -cnotin $allowedMediaArr) -or
                $receipt.stage -cne $stageDir.Name -or
                $startedObj.stage -cne $receipt.stage -or
                $startedObj.media -cne $receipt.media -or
                $startedObj.started -cne $receipt.started -or
                $startedObj.identity.run -cne $ExpectedBinding.run -or
                $startedObj.identity.uuid -cne $ExpectedBinding.uuid) {
                throw "Receipt identity binding mismatch in stage '$($stageDir.Name)'"
            }

            $receiptHash = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash
            $startedHash = (Get-FileHash -LiteralPath $startedPath -Algorithm SHA256).Hash
            if ($receipt.media -cne $ExpectedBinding.media -and $frozenPriorByMedia.ContainsKey([string]$receipt.media)) {
                $fMap = $frozenPriorByMedia[[string]$receipt.media]
                $fKey = "$($rootEntry.source)::$($receipt.stage)"
                if (-not $fMap.ContainsKey($fKey)) {
                    throw "Unlisted prior-media receipt rejected after migration: $fKey ($($receipt.media))"
                }
                $expEntry = $fMap[$fKey]
                if ($expEntry.receipt_sha256 -cne $receiptHash -or $expEntry.started_sha256 -cne $startedHash) {
                    throw "Preserved prior-media receipt rewritten or tampered after migration: $fKey"
                }
                $expEntry.seen = $true
            }
            $stageHasError = -not [string]::IsNullOrWhiteSpace([string]$receipt.error)
            if ($stageHasError) {
                $null = $stageErrors.Add([ordered]@{
                    source = $rootEntry.source
                    stage  = $receipt.stage
                    error  = [string]$receipt.error
                    receipt_sha256 = $receiptHash
                })
            }

            # Register verified attachments that belong to this stage directory.
            foreach ($fileObj in @(Get-ChildItem -LiteralPath $stageDir.FullName -File -Force -ErrorAction Stop)) {
                if ($fileObj.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "Redirected file in stage directory: $($fileObj.FullName)"
                }
                $key = "$($receipt.stage)/$($fileObj.Name)"
                $verifiedAttachments[$key] = [ordered]@{
                    dir  = $stageDir.FullName
                    name = $fileObj.Name
                    hash = (Get-FileHash -LiteralPath $fileObj.FullName -Algorithm SHA256).Hash
                }
            }

            foreach ($chk in @($receipt.checks)) {
                if ($null -eq $chk) { continue }
                $id = [string]$chk.id
                $checkName = [string]$chk.check
                $status = [string]$chk.status
                if (-not $matrix.Contains($id)) {
                    throw "Unknown scenario ID '$id' in receipt '$($receipt.stage)'"
                }
                $allowed = @($matrix[$id])
                if ($checkName -cnotin $allowed) {
                    throw "Unknown check '$checkName' for scenario '$id' in receipt '$($receipt.stage)'"
                }
                if ($status -cnotin 'PASS', 'FAIL', 'BLOCKED') {
                    throw "Invalid check status '$status' for $id/$checkName"
                }
                $dedupKey = "$id::$checkName"
                if ($seenKeys.ContainsKey($dedupKey)) {
                    throw "Duplicate observation for '$dedupKey' (already recorded in $($seenKeys[$dedupKey]), repeated in $($receipt.stage))"
                }
                $seenKeys[$dedupKey] = $receipt.stage

                $attList = New-Object Collections.Generic.List[object]
                if ($null -ne $chk.attachments) {
                    foreach ($attProp in $chk.attachments.PSObject.Properties) {
                        $attName = [string]$attProp.Name
                        $attHash = [string]$attProp.Value
                        Test-EvidenceFile $stageDir.FullName $attName $attHash
                        $attList.Add([ordered]@{ name = $attName; sha256 = $attHash; stage = $receipt.stage })
                    }
                }
                if ($id -ceq 'VM-03' -and $checkName -ceq 'separate-admin' -and $status -ceq 'PASS') {
                    throw 'Separate-admin rejection requires independent visual review'
                }
                if ($status -ceq 'PASS' -and $attList.Count -eq 0) {
                    throw "Unbacked PASS observation without attachment evidence: $id/$checkName in $($receipt.stage)"
                }

                $null = $observationsById[$id].Add([ordered]@{
                    check       = $checkName
                    status      = $status
                    source      = "stage:$($receipt.stage)"
                    detail      = $chk.detail
                    attachments = @($attList.ToArray())
                })
            }

            $null = $receipts.Add([ordered]@{
                source         = $rootEntry.source
                stage          = $receipt.stage
                sid            = $receipt.sid
                role           = $receipt.role
                started        = $receipt.started
                ended          = $receipt.ended
                error          = $receipt.error
                checks_count   = @($receipt.checks).Count
                receipt_sha256 = $receiptHash
            })
        }
    }

    # Verify every frozen prior-media receipt recorded at migration time is still present and unchanged.
    foreach ($priorMediaKey in $frozenPriorByMedia.Keys) {
        foreach ($entry in $frozenPriorByMedia[$priorMediaKey].Values) {
            if (-not $entry.seen) {
                throw "Preserved prior-media receipt missing after migration: $($entry.source)::$($entry.stage) ($priorMediaKey)"
            }
        }
    }

    # Optional operator-reviewed observations for visual/interactive/hypervisor subchecks.
    # Every PASS entry MUST reference a real verified attachment from an executed stage receipt.
    if (-not [string]::IsNullOrWhiteSpace($ManualObservationsPath) -and (Test-Path -LiteralPath $ManualObservationsPath -PathType Leaf)) {
        Test-NoReparseInPath $ManualObservationsPath
        $manualDoc = Get-Content -LiteralPath $ManualObservationsPath -Raw | ConvertFrom-Json -ErrorAction Stop
        if ($manualDoc.schema -ne 1 -or
            $manualDoc.run -cne $ExpectedBinding.run -or
            $manualDoc.uuid -cne $ExpectedBinding.uuid -or
            $manualDoc.media -cne $ExpectedBinding.media) {
            throw 'Manual observations binding mismatch'
        }
        foreach ($obs in @($manualDoc.observations)) {
            if ($null -eq $obs) { continue }
            $id = [string]$obs.id
            $checkName = [string]$obs.check
            $status = [string]$obs.status
            if (-not $matrix.Contains($id)) { throw "Unknown manual scenario ID '$id'" }
            if ($checkName -cnotin @($matrix[$id])) { throw "Unknown manual check '$checkName' for '$id'" }
            if ($status -cnotin 'PASS', 'FAIL', 'BLOCKED') { throw "Invalid manual check status '$status'" }
            if ([string]::IsNullOrWhiteSpace([string]$obs.reviewer) -or [string]::IsNullOrWhiteSpace([string]$obs.reviewed_utc)) {
                throw "Manual observation for $id/$checkName missing reviewer or reviewed_utc"
            }
            $dedupKey = "$id::$checkName"
            if ($seenKeys.ContainsKey($dedupKey)) {
                throw "Duplicate observation for '$dedupKey' (manual review conflicts with $($seenKeys[$dedupKey]))"
            }
            $seenKeys[$dedupKey] = 'manual-review'

            $attList = New-Object Collections.Generic.List[object]
            foreach ($evRef in @($obs.evidence)) {
                $refKey = "$($evRef.stage)/$($evRef.file)"
                if (-not $verifiedAttachments.ContainsKey($refKey)) {
                    throw "Manual observation for $id/$checkName references missing stage attachment '$refKey'"
                }
                $info = $verifiedAttachments[$refKey]
                if ($info.hash -ne [string]$evRef.sha256) {
                    throw "Manual observation for $id/$checkName attachment digest mismatch for '$refKey'"
                }
                Test-EvidenceFile $info.dir $info.name $info.hash
                $attList.Add([ordered]@{ name = $info.name; sha256 = $info.hash; stage = [string]$evRef.stage })
            }
            if ($id -ceq 'VM-03' -and $checkName -ceq 'separate-admin' -and $status -ceq 'PASS' -and
                @($attList | Where-Object { $_.stage -ceq 'SeparateAdmin' -and $_.name -ceq 'separate-admin.png' }).Count -ne 1) {
                throw 'Separate-admin visual approval requires the rejection capture from the SeparateAdmin stage'
            }
            if ($status -ceq 'PASS' -and $attList.Count -eq 0) {
                throw "Manual PASS observation for $id/$checkName requires at least one verified stage attachment"
            }

            $null = $observationsById[$id].Add([ordered]@{
                check        = $checkName
                status       = $status
                source       = 'operator-review'
                reviewer     = [string]$obs.reviewer
                reviewed_utc = [string]$obs.reviewed_utc
                detail       = $obs.detail
                attachments  = @($attList.ToArray())
            })
        }
    }

    $scenarioRows = New-Object Collections.ArrayList
    $counts = [ordered]@{ PASS = 0; FAIL = 0; BLOCKED = 0; PARTIAL = 0; 'NOT RUN' = 0 }
    foreach ($entry in $matrix.GetEnumerator()) {
        $id = $entry.Key
        $required = @($entry.Value)
        $obs = @($observationsById[$id].ToArray())
        $status = Get-CaseStatus -required $required -observations $obs
        $counts[$status]++
        $observedNames = @($obs | ForEach-Object { $_.check })
        $missingNames = @($required | Where-Object { $_ -cnotin $observedNames })
        $null = $scenarioRows.Add([ordered]@{
            id              = $id
            status          = $status
            required_checks = $required
            observed_checks = $observedNames
            missing_checks  = $missingNames
            observations    = $obs
        })
    }

    $all28Passed = (
        $counts['PASS'] -eq 28 -and
        $counts['FAIL'] -eq 0 -and
        $counts['BLOCKED'] -eq 0 -and
        $counts['PARTIAL'] -eq 0 -and
        $counts['NOT RUN'] -eq 0 -and
        $stageErrors.Count -eq 0
    )
    $overallStatus = if ($all28Passed) {
        'COMPLETE_28_OF_28_PASS'
    } elseif ($counts['FAIL'] -gt 0 -or $stageErrors.Count -gt 0) {
        'FAILED'
    } elseif ($counts['BLOCKED'] -gt 0) {
        'BLOCKED'
    } elseif ($counts['PASS'] -gt 0 -or $counts['PARTIAL'] -gt 0) {
        'PARTIAL_INCOMPLETE'
    } else {
        'NOT RUN'
    }

    return [ordered]@{
        schema        = 1
        reviewed_utc  = [datetime]::UtcNow.ToString('o')
        binding       = $ExpectedBinding
        overall_status = $overallStatus
        all_28_passed = $all28Passed
        complete      = $all28Passed
        counts        = [ordered]@{
            total   = 28
            passed  = $counts['PASS']
            failed  = $counts['FAIL']
            blocked = $counts['BLOCKED']
            partial = $counts['PARTIAL']
            not_run = $counts['NOT RUN']
        }
        stage_errors  = @($stageErrors.ToArray())
        receipts      = @($receipts.ToArray())
        scenarios     = @($scenarioRows.ToArray())
    }
}

if ((Get-Variable -Name Mode -ErrorAction SilentlyContinue) -and $Mode -eq 'Review') {
    $userEvidenceDir = Join-Path 'C:\Users\pcdx_user\AppData\Local\PCDXGuestEvidence' $identity.run
    $manualPath = Join-Path $runDir 'manual-observations.json'
    $effectiveBinding = if (Get-Variable -Name reviewBinding -ErrorAction SilentlyContinue) { $reviewBinding } else { $binding }
    $report = Invoke-GuestEvidenceReview `
        -AdminRunDir $runDir `
        -UserRunDir $userEvidenceDir `
        -ExpectedBinding $effectiveBinding `
        -ManualObservationsPath $manualPath
    $stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
    $reviewPath = Join-Path $runDir "review-$stamp.json"
    Write-NewJson $reviewPath $report
    Write-Output ($report | ConvertTo-Json -Depth 14)
    if (-not $report.all_28_passed) {
        Write-Warning "Guest acceptance is NOT complete ($($report.overall_status)): PASS=$($report.counts.passed)/28, PARTIAL=$($report.counts.partial), BLOCKED=$($report.counts.blocked), FAIL=$($report.counts.failed), NOT RUN=$($report.counts.not_run). Saved $reviewPath"
    }
}
