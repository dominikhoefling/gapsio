#Requires -Version 7.2
<#
.SYNOPSIS
    Logic and end-to-end tests for Gapsio without Azure: Graph, Advanced Hunting, the Defender API and
    storage are replaced with sample data in the module scope.
    Usage: pwsh ./tests/Test-Gapsio.ps1 [-OutDir <folder for generated snapshots>]
#>
param([string]$OutDir)
$ErrorActionPreference = 'Stop'
$env:GAPSIO_UPDATE_CHECK = 'false'   # no live GitHub calls during tests; the update test enables it explicitly
$root = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'src/functionapp/Modules/Gapsio/Gapsio.psd1') -Force
$mod = Get-Module Gapsio

$script:failed = 0; $script:passed = 0
function Assert { param([bool]$Condition, [string]$Message) if ($Condition) { $script:passed++ } else { $script:failed++; Write-Host "  FAILED: $Message" -ForegroundColor Red } }

Write-Host '== Unit tests' -ForegroundColor Cyan
& $mod {
    param($A)
    # Risk rating
    $r = Get-GapsioExclusionRisk -Type 'Process' -Value 'powershell.exe'
    & $A ($r.level -eq 'Critical') "powershell.exe as process exclusion should be Critical, is $($r.level)"
    $r = Get-GapsioExclusionRisk -Type 'Path' -Value 'C:\'
    & $A ($r.level -eq 'Critical') "Drive C:\ should be Critical, is $($r.level)"
    $r = Get-GapsioExclusionRisk -Type 'Path' -Value 'C:\Program Files\App\app.exe\:{PathType:file,ScanTrigger:OnAccess}'
    & $A ($r.level -eq 'Low') "Contextual file exclusion should be Low, is $($r.level)"
    $r = Get-GapsioExclusionRisk -Type 'Extension' -Value '.ps1'
    & $A ($r.level -eq 'Critical') ".ps1 extension should be Critical, is $($r.level)"
    $r = Get-GapsioExclusionRisk -Type 'Path' -Value '/tmp/tools' -Origin 'Local'
    & $A ($r.level -in 'High', 'Critical') "Local /tmp exclusion should be High, is $($r.level)"

    # Baseline comparison
    & $A (Test-GapsioBaselineValue -Value 'device_vendor_msft_policy_config_defender_cloudblocklevel_4' -Expect ([pscustomobject]@{ op = 'gte'; value = 2 })) 'cloudblocklevel_4 >= 2'
    & $A (-not (Test-GapsioBaselineValue -Value 'device_vendor_msft_policy_config_defender_cloudblocklevel_0' -Expect ([pscustomobject]@{ op = 'gte'; value = 2 }))) 'cloudblocklevel_0 < 2'
    & $A (Test-GapsioBaselineValue -Value '50' -Expect ([pscustomobject]@{ op = 'gte'; value = 50 })) 'timeout 50'
    & $A (Test-GapsioBaselineValue -Value 'x_submitsamplesconsent_3' -Expect ([pscustomobject]@{ op = 'in'; values = @(1, 3) })) 'samples in (1,3)'
    & $A (Test-GapsioBaselineValue -Value 'com.apple.managedclient.preferences_exclusionsmergepolicy_admin_only' -Expect ([pscustomobject]@{ op = 'match'; pattern = 'admin_?only$' })) 'mac admin_only'

    # mdatp commands
    $m = ConvertFrom-GapsioMdatpCommand 'mdatp exclusion folder add --path "/Users/Shared/my tools" --scope global'
    & $A ($m.Type -eq 'Path' -and $m.Value -eq '/Users/Shared/my tools' -and $m.Scope -eq 'Global' -and $m.Action -eq 'add') 'mdatp folder add with spaces and global scope'
    $m = ConvertFrom-GapsioMdatpCommand 'sudo mdatp exclusion process remove --name java'
    & $A ($m.Type -eq 'Process' -and $m.Action -eq 'remove' -and $m.Value -eq 'java') 'mdatp process remove'
    $m = ConvertFrom-GapsioMdatpCommand 'mdatp threat allowed add --name EICAR-Test-File'
    & $A ($m.Type -eq 'AllowedThreat') 'mdatp threat allowed'
    & $A ($null -eq (ConvertFrom-GapsioMdatpCommand 'mdatp health')) 'mdatp health ignored'

    # Settings Catalog parsing
    $inst = [pscustomobject]@{
        '@odata.type' = '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance'; settingDefinitionId = 'linux_mdatp_managed_exclusions'
        groupSettingCollectionValue = @([pscustomobject]@{ children = @(
                    [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'; settingDefinitionId = 'linux_mdatp_managed_exclusions_path'; simpleSettingValue = [pscustomobject]@{ value = '/opt/agent' } },
                    [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = 'linux_mdatp_managed_exclusions_scope'; choiceSettingValue = [pscustomobject]@{ value = 'linux_mdatp_managed_exclusions_scope_global'; children = @() } }
                ) })
    }
    $v = Get-GapsioSettingValues -Instance $inst
    & $A ($v.Count -eq 2 -and ($v | Where-Object kind -eq 'simple').value -eq '/opt/agent' -and $v[0].group -eq $v[1].group) 'Group settings are split with a shared group'

    $bl = [pscustomobject]@{ checks = @([pscustomobject]@{ id = 'x'; platform = 'Windows'; title = 'X'; severity = 'High'; definitionId = 'def_x'; expect = [pscustomobject]@{ op = 'eq'; value = 1 } }) }
    $r = Test-GapsioBaseline -Baseline $bl -SettingValues @([pscustomobject]@{ policyId = 'p'; policyName = 'P'; platform = 'Windows'; definitionId = 'def_x'; value = 'def_x_1'; kind = 'choice'; group = ''; assignments = @() }) -Devices @{}
    & $A ($r[0].status -eq 'NotAssigned') "Baseline without assignment -> 'NotAssigned', is $($r[0].status)"
    $r = Test-GapsioBaseline -Baseline $bl -SettingValues @([pscustomobject]@{ policyId = 'p'; policyName = 'P'; platform = 'Windows'; definitionId = 'def_x'; value = 'def_x_1'; kind = 'choice'; group = ''; assignments = @('Group: A') }) -Devices @{}
    & $A ($r[0].status -eq 'OK') "Baseline with assignment -> OK, is $($r[0].status)"
} ${function:Assert}

Write-Host '== Settings Catalog builder (test data script)' -ForegroundColor Cyan
. (Join-Path $PSScriptRoot 'tenant/SettingsCatalog.ps1')
$defs = @{
    'x_cloudblocklevel' = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingDefinition'; options = @([pscustomobject]@{ itemId = 'x_cloudblocklevel_0'; displayName = 'Default' }, [pscustomobject]@{ itemId = 'x_cloudblocklevel_2'; displayName = 'High' }) }
    'x_timeout'         = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingDefinition'; valueDefinition = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationIntegerSettingValueDefinition' } }
    'x_paths'           = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionDefinition'; valueDefinition = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValueDefinition' } }
    'x_asr'             = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSettingGroupCollectionDefinition'; childIds = @('x_asr_rulea', 'x_asr_ruleb') }
    'x_asr_rulea'       = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingDefinition'; options = @([pscustomobject]@{ itemId = 'x_asr_rulea_block' }, [pscustomobject]@{ itemId = 'x_asr_rulea_audit'; dependedOnBy = @([pscustomobject]@{ dependedOnBy = 'x_asr_rulea_perruleexclusions'; required = $false }) }) }
    'x_asr_rulea_perruleexclusions' = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionDefinition'; valueDefinition = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValueDefinition' }; dependentOn = @([pscustomobject]@{ dependentOn = 'x_asr_rulea_audit'; parentSettingId = 'x_asr_rulea' }) }
    'mac_excl'          = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSettingGroupCollectionDefinition'; childIds = @('mac_excl_item_$type', 'mac_excl_item_path') }
    'mac_excl_item_$type' = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingDefinition'; options = @([pscustomobject]@{ itemId = 'mac_excl_item_$type_excluded_path'; displayName = 'Path'; dependedOnBy = @([pscustomobject]@{ dependedOnBy = 'mac_excl_item_path'; required = $true }) }) }
    'mac_excl_item_path' = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingDefinition'; valueDefinition = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValueDefinition' }; dependentOn = @([pscustomobject]@{ dependentOn = 'mac_excl_item_$type_excluded_path'; parentSettingId = 'mac_excl_item_$type' }) }
}
$fetchFake = { param($id) if ($defs.ContainsKey($id)) { $defs[$id] } else { throw 'nf' } }.GetNewClosure()
$log = [System.Collections.Generic.List[string]]::new()
$set = New-GapsioSettingsList -Fetch $fetchFake -Log $log -Spec ([ordered]@{
        'x_cloudblocklevel' = '2'; 'x_timeout' = 50; 'x_paths' = @('C:\a', 'D:\b'); 'x_missing|x_cloudblocklevel' = '0'
        'x_asr' = @([ordered]@{ rulea = 'audit'; rulea_perruleexclusions = @('C:\x.exe'); rulez = 'block' })
        'mac_excl' = @([ordered]@{ '$type' = '0|path'; path = '/tmp/x' }, [ordered]@{ '$type' = 'nope'; path = '/tmp/orphan' })
        'gibtsnicht' = '1'
    })
Assert ($set.Count -eq 6) "6 settings expected, $($set.Count): $($log -join ' / ')"
Assert ($set[0].settingInstance.choiceSettingValue.value -eq 'x_cloudblocklevel_2') 'Choice by suffix'
Assert ($set[1].settingInstance.simpleSettingValue.'@odata.type' -match 'Integer' -and $set[1].settingInstance.simpleSettingValue.value -eq 50) 'Integer value'
Assert ($set[2].settingInstance.simpleSettingCollectionValue.Count -eq 2) 'String list'
Assert ($set[3].settingInstance.choiceSettingValue.value -eq 'x_cloudblocklevel_0') 'Candidate ID fallback'
Assert ($set[4].settingInstance.groupSettingCollectionValue[0].children.Count -eq 1 -and $set[4].settingInstance.groupSettingCollectionValue[0].children[0].choiceSettingValue.value -eq 'x_asr_rulea_audit') 'Group with unknown child'
Assert ($set[4].settingInstance.groupSettingCollectionValue[0].children[0].choiceSettingValue.children[0].settingDefinitionId -eq 'x_asr_rulea_perruleexclusions') 'Per-rule exclusions (not in childIds) nested under the rule option'
Assert ($set[5].settingInstance.groupSettingCollectionValue.Count -eq 1 -and @($log | Where-Object { $_ -like 'ITEM SKIPPED*mac_excl_item_path*' }).Count -eq 1) 'Item whose parent option did not resolve is skipped'
Assert ($set[5].settingInstance.groupSettingCollectionValue[0].children[0].choiceSettingValue.value -eq 'mac_excl_item_$type_excluded_path') 'Choice by display name (Path)'
Assert ($set[5].settingInstance.groupSettingCollectionValue[0].children.Count -eq 1 -and $set[5].settingInstance.groupSettingCollectionValue[0].children[0].choiceSettingValue.children[0].settingDefinitionId -eq 'mac_excl_item_path') 'Dependent setting (path) nested under the option'
Assert (@($log | Where-Object { $_ -like 'CHILD MISSING*rulez*' }).Count -eq 1 -and @($log | Where-Object { $_ -like 'MISSING*gibtsnicht*' }).Count -eq 1) 'Missing IDs are logged'
$json = $set | ConvertTo-Json -Depth 40
Assert ($json -match '"@odata.type":\s*"#microsoft.graph.deviceManagementConfigurationSetting"') 'Payload serialisable'

# ---------------------------------------------------------------- Sample data
function FxS { param($id, $value) [pscustomobject]@{ settingInstance = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'; settingDefinitionId = $id; simpleSettingValue = [pscustomobject]@{ value = $value } } } }
function FxC { param($id, $value) [pscustomobject]@{ settingInstance = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = $id; choiceSettingValue = [pscustomobject]@{ value = $value; children = @() } } } }
function FxL { param($id, [string[]]$values) [pscustomobject]@{ settingInstance = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionInstance'; settingDefinitionId = $id; simpleSettingCollectionValue = @($values | ForEach-Object { [pscustomobject]@{ value = $_ } }) } } }
function FxG { param($id, [object[]]$items) [pscustomobject]@{ settingInstance = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance'; settingDefinitionId = $id; groupSettingCollectionValue = @($items | ForEach-Object { [pscustomobject]@{ children = @($_) } }) } } }
function FxCi { param($id, $value) [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = $id; choiceSettingValue = [pscustomobject]@{ value = $value; children = @() } } }
function FxLi { param($id, [string[]]$values) [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionInstance'; settingDefinitionId = $id; simpleSettingCollectionValue = @($values | ForEach-Object { [pscustomobject]@{ value = $_ } }) } }
function FxCc { param($id, $value, [object[]]$children) [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = $id; choiceSettingValue = [pscustomobject]@{ value = $value; children = @($children) } } }
function FxSi { param($id, $value) [pscustomobject]@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'; settingDefinitionId = $id; simpleSettingValue = [pscustomobject]@{ value = $value } } }

$p = 'device_vendor_msft_policy_config_defender_'
$fixtures = @{
    policies = @(
        [pscustomobject]@{ id = 'pol-win'; name = 'MDAV Baseline Clients'; platforms = 'windows10'; technologies = 'mdm,microsoftSense'; lastModifiedDateTime = [DateTime]::UtcNow.AddDays(-59).ToString('o'); templateReference = [pscustomobject]@{ templateDisplayName = 'Microsoft Defender Antivirus' } },
        [pscustomobject]@{ id = 'pol-mac'; name = 'Defender macOS'; platforms = 'macOS'; technologies = 'mdm'; lastModifiedDateTime = '2026-08-01T10:00:00Z'; templateReference = $null },
        [pscustomobject]@{ id = 'pol-lnx'; name = 'Linux Global Exclusions'; platforms = 'linux'; technologies = 'microsoftSense'; lastModifiedDateTime = '2026-07-01T10:00:00Z'; templateReference = [pscustomobject]@{ templateDisplayName = 'Microsoft Defender Global Exclusions (AV+EDR)' } },
        [pscustomobject]@{ id = 'pol-edge'; name = 'Edge Settings'; platforms = 'windows10'; technologies = 'mdm'; lastModifiedDateTime = '2026-07-01T10:00:00Z'; templateReference = $null },
        [pscustomobject]@{ id = 'pol-asr'; name = 'ASR Clients'; platforms = 'windows10'; technologies = 'mdm,microsoftSense'; lastModifiedDateTime = [DateTime]::UtcNow.AddDays(-150).ToString('o'); templateReference = [pscustomobject]@{ templateDisplayName = 'Attack Surface Reduction Rules' } },
        [pscustomobject]@{ id = 'pol-asr2'; name = 'ASR Pilot'; platforms = 'windows10'; technologies = 'mdm,microsoftSense'; lastModifiedDateTime = '2026-09-11T10:00:00Z'; templateReference = [pscustomobject]@{ templateDisplayName = 'Attack Surface Reduction Rules' } },
        [pscustomobject]@{ id = 'pol-lnx2'; name = 'Linux AV'; platforms = 'linux'; technologies = 'mdm,microsoftSense'; lastModifiedDateTime = '2026-09-12T10:00:00Z'; templateReference = [pscustomobject]@{ templateDisplayName = 'Microsoft Defender Antivirus' } },
        # Posture checks: two policies for all devices that disagree (conflict), one device control policy for a pilot group
        [pscustomobject]@{ id = 'pol-scan1'; name = 'MDAV Scan Settings'; platforms = 'windows10'; technologies = 'mdm,microsoftSense'; lastModifiedDateTime = '2026-05-02T10:00:00Z'; templateReference = [pscustomobject]@{ templateDisplayName = 'Microsoft Defender Antivirus' } },
        [pscustomobject]@{ id = 'pol-scan2'; name = 'MDAV Scan Settings Pilot'; platforms = 'windows10'; technologies = 'mdm,microsoftSense'; lastModifiedDateTime = '2026-10-20T10:00:00Z'; templateReference = [pscustomobject]@{ templateDisplayName = 'Microsoft Defender Antivirus' } },
        [pscustomobject]@{ id = 'pol-dc'; name = 'Device Control Pilot'; platforms = 'windows10'; technologies = 'mdm,microsoftSense'; lastModifiedDateTime = '2026-10-01T10:00:00Z'; templateReference = [pscustomobject]@{ templateDisplayName = 'Device Control' } }
    )
    definitions = @{
        'linux_mdatp_managed_antivirusengine_enforcementlevel' = [pscustomobject]@{ id = 'linux_mdatp_managed_antivirusengine_enforcementlevel'; options = @(
                [pscustomobject]@{ itemId = 'linux_mdatp_managed_antivirusengine_enforcementlevel_0'; displayName = 'Real time'; optionValue = [pscustomobject]@{ value = 'real_time' } },
                [pscustomobject]@{ itemId = 'linux_mdatp_managed_antivirusengine_enforcementlevel_1'; displayName = 'On demand'; optionValue = [pscustomobject]@{ value = 'on_demand' } },
            [pscustomobject]@{ itemId = 'linux_mdatp_managed_antivirusengine_enforcementlevel_2'; displayName = 'Passive'; optionValue = [pscustomobject]@{ value = 'passive' } },
            [pscustomobject]@{ itemId = 'linux_mdatp_managed_antivirusengine_enforcementlevel_3'; displayName = 'Audit'; optionValue = [pscustomobject]@{ value = 'audit' } }) }
        'linux_mdatp_managed_tamperprotection_enforcementlevel' = [pscustomobject]@{ id = 'linux_mdatp_managed_tamperprotection_enforcementlevel'; options = @(
            [pscustomobject]@{ itemId = 'linux_mdatp_managed_tamperprotection_enforcementlevel_0'; displayName = 'Block'; optionValue = [pscustomobject]@{ value = 'block' } },
            [pscustomobject]@{ itemId = 'linux_mdatp_managed_tamperprotection_enforcementlevel_1'; displayName = 'Audit'; optionValue = [pscustomobject]@{ value = 'audit' } }) }
        'linux_mdatp_managed_exclusionsettings_mergepolicy' = [pscustomobject]@{ id = 'x'; options = @(
                [pscustomobject]@{ itemId = 'linux_mdatp_managed_exclusionsettings_mergepolicy_0'; displayName = 'merge'; optionValue = [pscustomobject]@{ value = 'merge' } },
                [pscustomobject]@{ itemId = 'linux_mdatp_managed_exclusionsettings_mergepolicy_1'; displayName = 'admin_only'; optionValue = [pscustomobject]@{ value = 'admin_only' } }) }
    }
    settings = @{
        'pol-win' = @(
            (FxC "${p}allowrealtimemonitoring" "${p}allowrealtimemonitoring_1"),
            (FxC "${p}allowcloudprotection" "${p}allowcloudprotection_1"),
            (FxC "${p}cloudblocklevel" "${p}cloudblocklevel_2"),
            (FxS "${p}cloudextendedtimeout" 50),
            (FxC "${p}submitsamplesconsent" "${p}submitsamplesconsent_1"),
            (FxC "${p}puaprotection" "${p}puaprotection_2"),
            (FxC "${p}enablenetworkprotection" "${p}enablenetworkprotection_1"),
            (FxL "${p}excludedpaths" @('C:\Users\*\AppData\Local\Temp\', 'D:\SQLData\db.mdf', 'C:\Program Files\App\app.exe\:{PathType:file,ScanTrigger:OnAccess}')),
            (FxL "${p}excludedprocesses" @('powershell.exe', 'C:\Program Files\Vendor\svc.exe')),
            (FxL "${p}excludedextensions" @('.ps1', '.log')),
            (FxG "${p}attacksurfacereductionrules" @((FxCi "${p}attacksurfacereductionrules_blockexecutionofpotentiallyobfuscatedscripts" "${p}attacksurfacereductionrules_blockexecutionofpotentiallyobfuscatedscripts_audit")))
        )
        'pol-mac' = @(
            (FxC 'com.apple.managedclient.preferences_enforcementlevel_tamperprotection' 'com.apple.managedclient.preferences_enforcementlevel_tamperprotection_1'),
            (FxC 'com.apple.managedclient.preferences_enforcementlevel_antivirusengine' 'com.apple.managedclient.preferences_enforcementlevel_antivirusengine_2'),
            (FxC 'com.apple.managedclient.preferences_enforcementlevel' 'com.apple.managedclient.preferences_enforcementlevel_0'),
            (FxC 'com.apple.managedclient.preferences_exclusionsmergepolicy' 'com.apple.managedclient.preferences_exclusionsmergepolicy_0'),
            (FxC 'com.apple.managedclient.preferences_enabled' 'com.apple.managedclient.preferences_enabled_true'),
            (FxG 'com.apple.managedclient.preferences_exclusions' @(@(
                        (FxCi 'com.apple.managedclient.preferences_exclusions_item_$type' 'com.apple.managedclient.preferences_exclusions_item_$type_0'),
                        (FxSi 'com.apple.managedclient.preferences_exclusions_item_path' '/Users/Shared/tools'),
                        (FxCi 'com.apple.managedclient.preferences_exclusions_item_isdirectory' 'com.apple.managedclient.preferences_exclusions_item_isdirectory_true')), @(
                        (FxCi 'com.apple.managedclient.preferences_exclusions_item_$type' 'com.apple.managedclient.preferences_exclusions_item_$type_2'),
                        (FxSi 'com.apple.managedclient.preferences_exclusions_item_name' 'python3')))),
            (FxG 'com.apple.managedclient.preferences_threattypesettings' @(@(
                        (FxCi 'com.apple.managedclient.preferences_threattypesettings_item_key' 'com.apple.managedclient.preferences_threattypesettings_item_key_0'),
                        (FxCi 'com.apple.managedclient.preferences_threattypesettings_item_value' 'com.apple.managedclient.preferences_threattypesettings_item_value_0')), @(
                        (FxCi 'com.apple.managedclient.preferences_threattypesettings_item_key' 'com.apple.managedclient.preferences_threattypesettings_item_key_1'),
                        (FxCi 'com.apple.managedclient.preferences_threattypesettings_item_value' 'com.apple.managedclient.preferences_threattypesettings_item_value_1')))),
            (FxG 'com.apple.managedclient.preferences_exclusions_tamperprotection' @(@(
                        (FxSi 'com.apple.managedclient.preferences_exclusions_item_path_tamperprotection' '/usr/local/bin/contoso-agent'),
                        (FxSi 'com.apple.managedclient.preferences_exclusions_item_teamid_tamperprotection' 'ABCDE12345')))),
            (FxL 'com.apple.managedclient.preferences_allowedthreats' @('EICAR-Test-File (not a virus)')),
            (FxC 'com.apple.managedclient.preferences_smartscreenenabled' 'com.apple.managedclient.preferences_smartscreenenabled_true')
        )
        'pol-lnx' = @(
            (FxG 'linux_mdatp_managed_exclusions' @(@((FxSi 'linux_mdatp_managed_exclusions_path' '/opt/agent'), (FxCi 'linux_mdatp_managed_exclusions_scope' 'linux_mdatp_managed_exclusions_scope_global'))))
        )
        'pol-edge' = @((FxC 'device_vendor_msft_policy_config_microsoft_edge_homepage' 'x'))
        'pol-scan1' = @((FxC "${p}allowfullscanremovabledrivescanning" "${p}allowfullscanremovabledrivescanning_1"), (FxS "${p}avgcpuloadfactor" 50), (FxC "${p}allowarchivescanning" "${p}allowarchivescanning_1"))
        'pol-scan2' = @((FxC "${p}allowfullscanremovabledrivescanning" "${p}allowfullscanremovabledrivescanning_0"), (FxS "${p}avgcpuloadfactor" 20), (FxC "${p}allowarchivescanning" "${p}allowarchivescanning_1"))
        'pol-dc' = @((FxC 'device_vendor_msft_defender_configuration_devicecontrolenabled' 'device_vendor_msft_defender_configuration_devicecontrolenabled_1'), (FxC 'device_vendor_msft_defender_configuration_defaultenforcement' 'device_vendor_msft_defender_configuration_defaultenforcement_2'))
        'pol-asr' = @(
            (FxG "${p}attacksurfacereductionrules" @(@(
                        (FxCi "${p}attacksurfacereductionrules_blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem" "${p}attacksurfacereductionrules_blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem_block"),
                        (FxCc "${p}attacksurfacereductionrules_blockallofficeapplicationsfromcreatingchildprocesses" "${p}attacksurfacereductionrules_blockallofficeapplicationsfromcreatingchildprocesses_warn" @(
                            (FxLi "${p}attacksurfacereductionrules_blockallofficeapplicationsfromcreatingchildprocesses_perruleexclusions" @('C:\Program Files\Addin\addin.exe')))),
                        (FxCi "${p}attacksurfacereductionrules_blockprocesscreationsfrompsexecandwmicommands" "${p}attacksurfacereductionrules_blockprocesscreationsfrompsexecandwmicommands_audit"))))
        )
        'pol-asr2' = @(
            (FxG "${p}attacksurfacereductionrules" @(@(
                        (FxCi "${p}attacksurfacereductionrules_blockallofficeapplicationsfromcreatingchildprocesses" "${p}attacksurfacereductionrules_blockallofficeapplicationsfromcreatingchildprocesses_block"))))
        )
        'pol-lnx2' = @(
            (FxC 'linux_mdatp_managed_antivirusengine_enforcementlevel' 'linux_mdatp_managed_antivirusengine_enforcementlevel_3'),
            (FxC 'linux_mdatp_managed_tamperprotection_enforcementlevel' 'linux_mdatp_managed_tamperprotection_enforcementlevel_1'),
            (FxC 'linux_mdatp_managed_exclusionsettings_mergepolicy' 'linux_mdatp_managed_exclusionsettings_mergepolicy_1'),
            (FxG 'linux_mdatp_managed_exclusionsettings_exclusions' @(@(
                        (FxCi 'linux_mdatp_managed_exclusionsettings_exclusions_item_$type' 'linux_mdatp_managed_exclusionsettings_exclusions_item_$type_0'),
                        (FxSi 'linux_mdatp_managed_exclusionsettings_exclusions_item_path' '/srv/app'),
                        (FxCi 'linux_mdatp_managed_exclusionsettings_exclusions_item_isdirectory' 'linux_mdatp_managed_exclusionsettings_exclusions_item_isdirectory_true'),
                        (FxLi 'linux_mdatp_managed_exclusionsettings_exclusions_item_scopes' @('epp', 'global'))), @(
                        (FxCi 'linux_mdatp_managed_exclusionsettings_exclusions_item_$type' 'linux_mdatp_managed_exclusionsettings_exclusions_item_$type_0'),
                        (FxSi 'linux_mdatp_managed_exclusionsettings_exclusions_item_path' '/home/*/git'),
                        (FxLi 'linux_mdatp_managed_exclusionsettings_exclusions_item_scopes' @('epp')))))
        )
    }
    assignmentsByPolicy = @{
        'pol-lnx'   = @()
        'pol-scan1' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
        'pol-scan2' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
        'pol-dc'    = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'g-dc' } })
    }
    detectionRules = @(
        [pscustomobject]@{ id = 'dr-1'; displayName = 'Encoded PowerShell from Office'; status = 'enabled'; createdBy = 'alice@contoso.com'; lastModifiedBy = 'alice@contoso.com'; lastModifiedDateTime = '2026-09-25T10:15:00Z'
            schedule = [pscustomobject]@{ frequency = 'PT1H' }; queryCondition = [pscustomobject]@{ queryText = 'DeviceProcessEvents | where FileName == "powershell.exe"' }
            detectionAction = [pscustomobject]@{ alertTemplate = [pscustomobject]@{ title = 'Encoded PowerShell from Office'; severity = 'high' }; automatedActions = [pscustomobject]@{ isolateDevices = @([pscustomobject]@{ deviceIdColumn = 'DeviceId'; isolationType = 'full' }); initiateInvestigations = @([pscustomobject]@{ deviceIdColumn = 'DeviceId' }) } } },
        [pscustomobject]@{ id = 'dr-2'; displayName = 'LSASS access by unsigned process'; status = 'autoDisabled'; createdBy = 'bob@contoso.com'; lastModifiedBy = 'bob@contoso.com'; lastModifiedDateTime = '2026-03-02T08:00:00Z'
            schedule = [pscustomobject]@{ frequency = 'PT3H' }; detectionAction = [pscustomobject]@{ alertTemplate = [pscustomobject]@{ title = 'LSASS access by unsigned process'; severity = 'medium' }; automatedActions = [pscustomobject]@{} } },
        [pscustomobject]@{ id = 'dr-3'; displayName = 'USB copy of finance files'; status = 'disabled'; createdBy = 'alice@contoso.com'; lastModifiedBy = 'carol@contoso.com'; lastModifiedDateTime = '2026-08-14T13:30:00Z'
            schedule = [pscustomobject]@{ frequency = 'P1D' }; detectionAction = [pscustomobject]@{ alertTemplate = [pscustomobject]@{ title = 'USB copy of finance files'; severity = 'low' } } },
        [pscustomobject]@{ id = 'dr-4'; displayName = 'New local administrator on server'; isEnabled = $true; createdBy = 'alice@contoso.com'; lastModifiedBy = 'alice@contoso.com'; lastModifiedDateTime = '2026-06-01T09:00:00Z'
            schedule = [pscustomobject]@{ period = '24H' }; lastRunDetails = [pscustomobject]@{ status = 'failed'; lastRunDateTime = (Get-Date).ToUniversalTime().AddHours(-5).ToString('o'); errorCode = 'queryTimeout'; failureReason = 'Query timed out' }
            detectionAction = [pscustomobject]@{ alertTemplate = [pscustomobject]@{ title = 'New local administrator on {{DeviceName}}'; severity = 'medium' }; organizationalScope = [pscustomobject]@{ deviceGroups = @('Server') } } }
    )
    managedDevices = @(
        [pscustomobject]@{ id = 'int-win1'; deviceName = 'WIN-01'; operatingSystem = 'Windows'; azureADDeviceId = 'AAD-WIN1'; lastSyncDateTime = ([DateTime]::UtcNow.AddDays(-1).ToString("o")); userPrincipalName = 'alice@contoso.com' },
        [pscustomobject]@{ id = 'int-gap1'; deviceName = 'LAPTOP-NEW'; operatingSystem = 'Windows'; azureADDeviceId = 'AAD-GAP1'; lastSyncDateTime = ([DateTime]::UtcNow.AddDays(-2).ToString("o")); userPrincipalName = 'bob@contoso.com' },
        [pscustomobject]@{ id = 'int-old'; deviceName = 'LAPTOP-RETIRED'; operatingSystem = 'Windows'; azureADDeviceId = 'AAD-RET'; lastSyncDateTime = ([DateTime]::UtcNow.AddDays(-90).ToString("o")); userPrincipalName = 'carol@contoso.com' },
        [pscustomobject]@{ id = 'int-ios'; deviceName = 'iPhone'; operatingSystem = 'iOS'; azureADDeviceId = 'AAD-IOS'; lastSyncDateTime = ([DateTime]::UtcNow.AddDays(-1).ToString("o")); userPrincipalName = 'dave@contoso.com' }
    )
    healthScripts = @([pscustomobject]@{ id = 'hs1'; displayName = 'Gapsio – local Defender exclusions (read-only)' }, [pscustomobject]@{ id = 'hs2'; displayName = 'Other script' })
    skus = @(
        [pscustomobject]@{ skuId = 'sku-p2'; skuPartNumber = 'WIN_DEF_ATP'; capabilityStatus = 'Enabled'; appliesTo = 'User'; consumedUnits = 12; prepaidUnits = [pscustomobject]@{ enabled = 10; suspended = 0; warning = 0 }; servicePlans = @([pscustomobject]@{ servicePlanId = '871d91ec-ec1a-452b-a83f-bd76c7d770ef'; servicePlanName = 'WINDEFATP'; provisioningStatus = 'Success' }) },
        [pscustomobject]@{ skuId = 'sku-p1'; skuPartNumber = 'DEFENDER_ENDPOINT_P1'; capabilityStatus = 'Enabled'; appliesTo = 'User'; consumedUnits = 1; prepaidUnits = [pscustomobject]@{ enabled = 5; suspended = 0; warning = 0 }; servicePlans = @([pscustomobject]@{ servicePlanId = '292cc034-7b7c-4950-aaf5-943befd3f1d4'; servicePlanName = 'MDE_LITE'; provisioningStatus = 'Success' }) },
        [pscustomobject]@{ skuId = 'sku-e3'; skuPartNumber = 'SPE_E3'; capabilityStatus = 'Enabled'; appliesTo = 'User'; consumedUnits = 50; prepaidUnits = [pscustomobject]@{ enabled = 60 }; servicePlans = @([pscustomobject]@{ servicePlanId = '00000000-0000-0000-0000-00000000aaaa'; servicePlanName = 'EXCHANGE_S_ENTERPRISE' }) },
        [pscustomobject]@{ skuId = 'sku-mdo1'; skuPartNumber = 'ATP_ENTERPRISE'; capabilityStatus = 'Enabled'; appliesTo = 'User'; consumedUnits = 3; prepaidUnits = [pscustomobject]@{ enabled = 2; suspended = 0; warning = 0 }; servicePlans = @([pscustomobject]@{ servicePlanId = 'f20fedf3-f3c3-43c3-8267-2bfdd51c0939'; servicePlanName = 'ATP_ENTERPRISE'; provisioningStatus = 'Success' }) },
        [pscustomobject]@{ skuId = 'sku-mdo2'; skuPartNumber = 'THREAT_INTELLIGENCE'; capabilityStatus = 'Enabled'; appliesTo = 'User'; consumedUnits = 1; prepaidUnits = [pscustomobject]@{ enabled = 5; suspended = 0; warning = 0 }; servicePlans = @([pscustomobject]@{ servicePlanId = '8e0c0a52-6a6c-4d40-8370-dd62790dcd70'; servicePlanName = 'THREAT_INTELLIGENCE'; provisioningStatus = 'Success' }) }
    )
    runStates = @(
        [pscustomobject]@{ lastStateUpdateDateTime = [DateTime]::UtcNow.AddMinutes(-30).ToString('o'); managedDevice = [pscustomobject]@{ deviceName = 'WIN-01'; azureADDeviceId = 'aad-win1' }
            preRemediationDetectionScriptOutput = '{"v":1,"m":1,"tp":0,"rm":"Normal","n":2,"tr":0,"x":[["P","L","C:\\Users\\Public\\x"],["P","L","C:\\Legacy\\Tool"]]}' },
        [pscustomobject]@{ lastStateUpdateDateTime = [DateTime]::UtcNow.AddMinutes(-30).ToString('o'); managedDevice = [pscustomobject]@{ deviceName = 'win-02'; azureADDeviceId = '' }
            preRemediationDetectionScriptOutput = '{"v":1,"m":0,"tp":1,"rm":"Passive Mode","n":2,"tr":0,"x":[["P","L","C:\\Users\\Public\\GapsioTest"],["E","G",".bak"]]}' },
        [pscustomobject]@{ lastStateUpdateDateTime = [DateTime]::UtcNow.ToString('o'); managedDevice = [pscustomobject]@{ deviceName = 'UNKNOWN-99'; azureADDeviceId = 'x' }; preRemediationDetectionScriptOutput = 'not json' }
    )
    assignments = @(
        [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'g-clients' } },
        [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = 'g-servers' } }
    )
    groups = @{ 'g-clients' = 'All clients'; 'g-servers' = 'Server'; 'g1' = 'Helpdesk-Team'; 'g2' = 'PIM-SecOps'; 'g4' = 'Service desk candidates'; 'g-dc' = 'USB pilot devices' }
    deviceConfigurations = @(
        [pscustomobject]@{ id = 'dc-1'; displayName = 'Legacy Endpoint Protection'; '@odata.type' = '#microsoft.graph.windows10EndpointProtectionConfiguration'; lastModifiedDateTime = '2024-01-01T00:00:00Z'; defenderProcessesToExclude = @('cmd.exe') }
    )
    indicators = @(
        [pscustomobject]@{ indicatorValue = 'ab12cd'; indicatorType = 'CertificateThumbprint'; action = 'Allowed'; title = 'Vendor-Zertifikat'; createdBy = 'admin@contoso.com'; creationTimeDateTimeUtc = '2025-01-01T00:00:00Z'; expirationTime = $null; rbacGroupNames = @() },
        [pscustomobject]@{ indicatorValue = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'; indicatorType = 'FileSha256'; action = 'Allowed'; title = 'Tool'; createdBy = 'admin@contoso.com'; creationTimeDateTimeUtc = '2025-01-01T00:00:00Z'; expirationTime = '2027-01-01T00:00:00Z'; rbacGroupNames = @('IT') },
        [pscustomobject]@{ indicatorValue = 'bad.example'; indicatorType = 'DomainName'; action = 'Block'; title = 'Block'; createdBy = 'x' },
        [pscustomobject]@{ indicatorValue = '10.1.2.3'; indicatorType = 'IpAddress'; action = 'Allowed'; title = 'Internal'; createdBy = 'x'; creationTimeDateTimeUtc = '2025-01-01T00:00:00Z' },
        [pscustomobject]@{ indicatorValue = 'cdn.example/tools/agent.exe'; indicatorType = 'Url'; action = 'Allowed'; title = 'Path'; createdBy = 'x'; creationTimeDateTimeUtc = '2025-01-01T00:00:00Z' },
        [pscustomobject]@{ indicatorValue = 'AB12CD'; indicatorType = 'CertificateThumbprint'; action = 'Block'; title = 'Conflict'; createdBy = 'x' }
    )
}

$now = [DateTime]::UtcNow
function T { param([int]$DaysAgo) $now.AddDays(-$DaysAgo).ToString('o') }
$hunting = @{
    DeviceInfo = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; DeviceName = 'WIN-01'; OSPlatform = 'Windows11'; OSVersion = '10.0.26100'; OSBuild = '26100'; ConnectivityType = 'Streamlined'; MachineGroup = 'Clients'; DeviceType = 'Workstation'; AadDeviceId = 'AAD-WIN1'; ManagedBy = 'Intune'; LastSeen = (T 0); DeviceManualTags = '["Finance Dept","VIP"]'; IsInternetFacing = 'false' },
        [pscustomobject]@{ DeviceId = 'd-win2'; DeviceName = 'WIN-02'; OSPlatform = 'Windows11'; OSVersion = '10.0.26100'; MachineGroup = 'Clients'; DeviceType = 'Workstation'; LastSeen = (T 0); IsExcluded = 'true'; ExclusionReason = 'Duplicate device' },
        [pscustomobject]@{ DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; OSPlatform = 'macOS'; OSVersion = '15.6'; MachineGroup = 'Mac'; DeviceType = 'Workstation'; LastSeen = (T 0) },
        [pscustomobject]@{ DeviceId = 'd-win3'; DeviceName = 'SRV-01'; OSPlatform = 'WindowsServer2022'; OSVersion = '10.0.20348'; ConnectivityType = 'Standard'; MachineGroup = 'Server'; DeviceType = 'Server'; LastSeen = (T 0); IsInternetFacing = 'true'; ExposureLevel = 'High'; AssetValue = 'High'; RegistryDeviceTag = 'DMZ' },
        [pscustomobject]@{ DeviceId = 'd-lnx1'; DeviceName = 'LNX-01'; OSPlatform = 'Linux'; OSVersion = 'Ubuntu 24.04'; MachineGroup = 'Server'; DeviceType = 'Server'; LastSeen = (T 0) }
    )
    # Defender for Office 365 (office module): one fixture per probe key
    Office = @{
        threat_in_inbox = @([pscustomobject]@{ messages = 412; inInbox = 7; inboxPhish = 6; inboxMalware = 1; inboxRecipients = 5; deliveredThenRemoved = 38 })
        threat_allowed = @([pscustomobject]@{ messages = 23; delivered = 19; byOrgPolicy = 15; byMailboxPolicy = 8; recipients = 11 })
        threat_allowed_policies = @(
            [pscustomobject]@{ Level = 'Organisation'; Policy = 'Tenant Allow/Block List: partner-portal.example'; messages = 12; delivered = 12; recipients = 6 },
            [pscustomobject]@{ Level = 'Mailbox'; Policy = 'Safe senders list'; messages = 8; delivered = 5; recipients = 4 },
            [pscustomobject]@{ Level = 'Organisation'; Policy = 'Transport rule: Skip filtering for scanner'; messages = 3; delivered = 2; recipients = 2 })
        safelinks_clicks = @([pscustomobject]@{ clicks = 1830; threatClicks = 41; clickedThrough = 9; clickThroughUsers = 6; clickThroughUrls = 8 })
        safelinks_by_workload = @([pscustomobject]@{ Workload = 'Email'; clicks = 1510; threatClicks = 36; clickedThrough = 7 }, [pscustomobject]@{ Workload = 'Teams'; clicks = 260; threatClicks = 5; clickedThrough = 2 }, [pscustomobject]@{ Workload = 'Office'; clicks = 60; threatClicks = 0; clickedThrough = 0 })
        own_domain_spoof = @([pscustomobject]@{ messages = 96; dmarcFail = 14; dmarcFailDelivered = 3; domains = 1; recipients = 3 })
        post_delivery = @([pscustomobject]@{ events = 61; messages = 44; phishZap = 31; malwareZap = 7; manual = 23 })
        threat_trend_daily = @(foreach ($d in 29..0) { [pscustomobject]@{ day = (T $d); bucket = 'Phish'; events = 9 + ($d % 5) * 3 }; [pscustomobject]@{ day = (T $d); bucket = 'Malware'; events = 1 + ($d % 3) }; [pscustomobject]@{ day = (T $d); bucket = 'Spam'; events = 60 + ($d % 7) * 8 } })
        action_trend_daily = @(foreach ($d in 29..0) { [pscustomobject]@{ day = (T $d); bucket = 'Allow'; events = 900 + ($d % 6) * 40 }; [pscustomobject]@{ day = (T $d); bucket = 'Junk'; events = 70 + ($d % 4) * 9 }; [pscustomobject]@{ day = (T $d); bucket = 'Quarantine'; events = 12 + ($d % 5) * 2 }; [pscustomobject]@{ day = (T $d); bucket = 'Block'; events = 25 + ($d % 3) * 5 } })
        threat_themes = @(
            [pscustomobject]@{ ThreatTypes = 'Phish'; ThreatClassification = 'Invoice'; events = 131; delivered = 4; recipients = 77 },
            [pscustomobject]@{ ThreatTypes = 'Phish'; ThreatClassification = 'Payroll'; events = 88; delivered = 2; recipients = 51 },
            [pscustomobject]@{ ThreatTypes = 'Malware'; ThreatClassification = ''; events = 44; delivered = 1; recipients = 30 })
        policy_actions = @(
            [pscustomobject]@{ EmailActionPolicy = 'Antispam'; EmailAction = 'Move message to junk mail folder'; messages = 2210; recipients = 380 },
            [pscustomobject]@{ EmailActionPolicy = 'Anti-phishing spoof'; EmailAction = 'Send to quarantine'; messages = 190; recipients = 95 },
            [pscustomobject]@{ EmailActionPolicy = 'Safe Attachments'; EmailAction = 'Send to quarantine'; messages = 31; recipients = 22 })
        org_policies = @(
            [pscustomobject]@{ OrgLevelPolicy = 'Tenant Allow/Block List: partner-portal.example'; OrgLevelAction = 'Allow'; messages = 240; withThreat = 12; delivered = 240; recipients = 60 },
            [pscustomobject]@{ OrgLevelPolicy = 'Tenant Allow/Block List: bad-sender.example'; OrgLevelAction = 'Block'; messages = 75; withThreat = 40; delivered = 0; recipients = 31 })
        mailbox_policies = @(
            [pscustomobject]@{ UserLevelPolicy = 'Safe senders list'; UserLevelAction = 'Allow'; messages = 510; withThreat = 8; delivered = 505; recipients = 90 },
            [pscustomobject]@{ UserLevelPolicy = 'Blocked senders list'; UserLevelAction = 'Block'; messages = 120; withThreat = 3; delivered = 0; recipients = 41 })
        teams_threats = @([pscustomobject]@{ messages = 5400; threats = 14; phish = 11; malware = 3; blocked = 6; delivered = 8; stillThere = 3; external = 9; senders = 5 })
        teams_post_delivery = @([pscustomobject]@{ events = 6; messages = 5; phishZap = 4; malwareZap = 1; manual = 1; quarantined = 5 })
        teams_threat_senders = @(
            [pscustomobject]@{ SenderEmailAddress = 'helpdesk@it-support.example'; SenderType = 'User'; ThreatTypes = 'Phish'; messages = 6; delivered = 4; external = 6; lastSeen = (T 2) },
            [pscustomobject]@{ SenderEmailAddress = 'billing@invoice-portal.example'; SenderType = 'User'; ThreatTypes = 'Malware'; messages = 3; delivered = 1; external = 3; lastSeen = (T 5) })
        teams_url_domains = @([pscustomobject]@{ UrlDomain = 'login-check.example'; ThreatTypes = 'Phish'; urls = 4; messages = 6 })
        quarantine_actions = @([pscustomobject]@{ events = 96; released = 21; requested = 12; denied = 5; deleted = 30; previewed = 26; exported = 2 })
        quarantine_released = @([pscustomobject]@{ releases = 21; matched = 19; phish = 4; malware = 1; spam = 11; actors = 2 })
        quarantine_releasers = @(
            [pscustomobject]@{ Actor = 'alice@contoso.com'; releases = 12; phish = 3; malware = 1; lastRelease = (T 1) },
            [pscustomobject]@{ Actor = 'carol@contoso.com'; releases = 9; phish = 1; malware = 0; lastRelease = (T 6) })
        spo_malware = @([pscustomobject]@{ detections = 4; files = 3; sites = 2; users = 2; sharepoint = 2; onedrive = 1; teams = 1 })
        spo_malware_files = @(
            [pscustomobject]@{ FileName = 'invoice-q4.xlsm'; Site = 'https://contoso.example/sites/finance'; Application = 'Microsoft SharePoint Online'; detections = 2; downloads = 3; shares = 1; lastSeen = (T 1) },
            [pscustomobject]@{ FileName = 'payroll-update.zip'; Site = 'https://contoso.example/personal/carol'; Application = 'Microsoft OneDrive for Business'; detections = 1; downloads = 1; shares = 0; lastSeen = (T 2) },
            [pscustomobject]@{ FileName = 'payload-test.docm'; Site = 'https://contoso.example/sites/projects'; Application = 'Microsoft Teams'; detections = 1; downloads = 0; shares = 0; lastSeen = (T 4) })
        email_risky_attachments = @([pscustomobject]@{ attachments = 9; messages = 7; recipients = 6; execOrLure = 6; macroOffice = 3; withThreat = 1 })
        email_risky_attachments_top = @(
            [pscustomobject]@{ ext = 'html'; attachments = 4; messages = 4; recipients = 4; withThreat = 1 },
            [pscustomobject]@{ ext = 'docm'; attachments = 3; messages = 2; recipients = 2; withThreat = 0 },
            [pscustomobject]@{ ext = 'iso'; attachments = 2; messages = 1; recipients = 1; withThreat = 0 })
        outbound_threats = @([pscustomobject]@{ messages = 3; phish = 2; malware = 0; spam = 1; delivered = 2; blocked = 1; senders = 1 })
        outbound_threat_senders = @(
            [pscustomobject]@{ SenderFromAddress = 'bob@contoso.com'; messages = 3; phish = 2; malware = 0; spam = 1; delivered = 2; lastSeen = (T 1) })
        click_then_endpoint = @([pscustomobject]@{ chains = 2; users = 1; devices = 1; highAlerts = 1 })
        click_then_endpoint_list = @(
            [pscustomobject]@{ User = 'carol@contoso.com'; Workload = 'Email'; DeviceName = 'WIN-01'; AlertTitle = 'Suspicious PowerShell execution after phish click'; AlertSeverity = 'High'; ServiceSource = 'MicrosoftDefenderForEndpoint'; ClickTime = (T 2); AlertTime = (T 2); ThreatTypes = 'Phish'; Url = 'https://login-check.example/auth' },
            [pscustomobject]@{ User = 'carol@contoso.com'; Workload = 'Teams'; DeviceName = 'WIN-01'; AlertTitle = 'Anomalous token replay'; AlertSeverity = 'Medium'; ServiceSource = 'MicrosoftDefenderForIdentity'; ClickTime = (T 3); AlertTime = (T 3); ThreatTypes = 'Phish'; Url = 'https://payroll-sync.example/view' })
        url_cross_workload = @(
            [pscustomobject]@{ UrlDomain = 'login-check.example'; emailMessages = 9; teamsMessages = 6; emailDelivered = 3; teamsDelivered = 2; lastSeen = (T 1) },
            [pscustomobject]@{ UrlDomain = 'payroll-sync.example'; emailMessages = 4; teamsMessages = 2; emailDelivered = 1; teamsDelivered = 1; lastSeen = (T 3) })
        policy_changes = @(
            [pscustomobject]@{ Timestamp = $now.AddDays(-20); ActionType = 'New-TransportRule'; Target = 'Scanner bypass'; Actor = 'carol@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Name'; Value = 'Scanner bypass' }, @{ Name = 'SenderIpRanges'; Value = '203.0.113.10' }, @{ Name = 'SetSCL'; Value = '-1' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-12); ActionType = 'Set-HostedContentFilterPolicy'; Target = 'Default'; Actor = 'carol@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Identity'; Value = 'Default' }, @{ Name = 'ZapEnabled'; Value = 'False' }, @{ Name = 'AllowedSenderDomains'; Value = 'partner-portal.example' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-10); ActionType = 'Set-AntiPhishPolicy'; Target = 'Executives'; Actor = 'carol@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Identity'; Value = 'Executives' }, @{ Name = 'PhishThresholdLevel'; Value = '1' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-8); ActionType = 'Set-SafeAttachmentPolicy'; Target = 'Finance attachments'; Actor = 'alice@contoso.com'; Result = 'False'; Params = (@(@{ Name = 'Identity'; Value = 'Finance attachments' }, @{ Name = 'Action'; Value = 'Allow' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-6); ActionType = 'Set-SafeLinksPolicy'; Target = 'Standard links'; Actor = 'alice@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Identity'; Value = 'Standard links' }, @{ Name = 'AllowClickThrough'; Value = 'True' }, @{ Name = 'ScanUrls'; Value = 'True' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-5); ActionType = 'Disable-SafeLinksRule'; Target = 'Pilot links'; Actor = 'alice@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Identity'; Value = 'Pilot links' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-3); ActionType = 'New-TenantAllowBlockListItems'; Target = ''; Actor = 'alice@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'ListType'; Value = 'Sender' }, @{ Name = 'Entries'; Value = 'partner-portal.example' }, @{ Name = 'Allow'; Value = 'True' }, @{ Name = 'NoExpiration'; Value = 'True' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-2); ActionType = 'Set-MalwareFilterPolicy'; Target = 'Default'; Actor = 'alice@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Identity'; Value = 'Default' }, @{ Name = 'EnableFileFilter'; Value = 'True' }) | ConvertTo-Json -Compress) })
        antiphish_changes = @(
            [pscustomobject]@{ Timestamp = $now.AddDays(-20); ActionType = 'New-AntiPhishPolicy'; Policy = 'Executives'; Actor = 'alice@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Name'; Value = 'Executives' }, @{ Name = 'PhishThresholdLevel'; Value = '3' }, @{ Name = 'TargetedUserProtectionAction'; Value = 'Quarantine' }) | ConvertTo-Json -Compress) },
            [pscustomobject]@{ Timestamp = $now.AddDays(-10); ActionType = 'Set-AntiPhishPolicy'; Policy = 'Executives'; Actor = 'carol@contoso.com'; Result = 'True'; Params = (@(@{ Name = 'Identity'; Value = 'Executives' }, @{ Name = 'PhishThresholdLevel'; Value = '1' }, @{ Name = 'TargetedUserProtectionAction'; Value = 'MoveToJmf' }) | ConvertTo-Json -Compress) })
        antiphish_outcomes = @(foreach ($d in 29..0) {
                $del = if ($d -le 10) { 9 } else { 2 }
                [pscustomobject]@{ day = $now.Date.AddDays(-$d); Policy = 'Executives'; Method = 'Impersonation user'; Outcome = 'Delivered'; Confidence = 'Normal'; events = $del }
                [pscustomobject]@{ day = $now.Date.AddDays(-$d); Policy = 'Executives'; Method = 'Impersonation user'; Outcome = 'Quarantine'; Confidence = 'High'; events = 6 }
            })
    }
    OfficeFail = @()
    OfficeMissing = @()
    UsbMounts = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; Name = 'WIN-01'; Mounts = 12; Drives = 3; LastMount = (T 1) },
        [pscustomobject]@{ DeviceId = 'd-win2'; Name = 'WIN-02'; Mounts = 5; Drives = 2; LastMount = (T 3) },
        [pscustomobject]@{ DeviceId = 'd-mac1'; Name = 'MAC-01'; Mounts = 2; Drives = 1; LastMount = (T 9) }
    )
    DeviceControl = @([pscustomobject]@{ DeviceId = 'd-win1'; Name = 'WIN-01'; Triggers = 7; Denied = 3; Policies = @('Block unapproved USB'); LastTrigger = (T 1) })
    Mdi = @([pscustomobject]@{ Events = 1250 })
    Disruption = @(
        [pscustomobject]@{ ActionType = 'ContainedUserLogonBlocked'; ReportType = 'Prevented'; Events = 14; Devices = 2; Last = (T 6) },
        [pscustomobject]@{ ActionType = 'ContainedUserSmbFileOpenBlocked'; ReportType = 'Prevented'; Events = 3; Devices = 1; Last = (T 6) }
    )
    DetectionAlerts = @(
        [pscustomobject]@{ Title = 'encoded powershell from office'; Alerts = 4; Last = (T 2) },
        [pscustomobject]@{ Title = 'Some built-in alert'; Alerts = 9; Last = (T 1) }
    )
    Troubleshooting = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; Starts = 4; Name = 'WIN-01'; Timestamp = (T 2); Reason = 'Troubleshooting mode ended' },
        [pscustomobject]@{ DeviceId = 'd-win2'; Starts = 1; Name = 'WIN-02'; Timestamp = $now.AddHours(-1).ToString('o'); Reason = 'Troubleshooting mode started by admin' }
    )
    Tampering = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; Attempts = 3; Last = (T 1); Name = 'WIN-01' },
        [pscustomobject]@{ DeviceId = 'd-win3'; Attempts = 12; Last = (T 1); Name = 'SRV-01' }
    )
    AsrTelemetry = @(
        [pscustomobject]@{ Rule = 'ObfuscatedScript'; Kind = 'Audited'; Events = 4; Devices = 1; Top = '["powershell.exe (4)"]' }
    )
    Wsl = @([pscustomobject]@{ DeviceId = 'd-win1'; Wsl = 1; Plugin = 0 })
    BrowserExtensions = @([pscustomobject]@{ ExtensionId = 'abcdefghijklmnop'; ExtensionName = 'Free VPN Unlimited'; Risk = 'High'; Devices = 2; Ids = '["d-win1","d-win2"]'; Browsers = '["Edge","Chrome"]'; Vendor = 'Unknown Vendor' })
    # Defender Vulnerability Management: the mock returns all rows (the query takes limit + 1, so 4 rows with a limit of 3 = truncated)
    Cves = @(
        [pscustomobject]@{ CveId = 'CVE-2099-0001'; Devices = 1; Software = '["microsoft windows_11 10.0.26100"]'; Update = 'KB5099001'; Tags = @('["ZeroDay"]'); Severity = 'Critical'; Cvss = 9.8; Exploit = 1; Published = (T 60); TotalCves = 5; TotalExploitable = 3 },
        [pscustomobject]@{ CveId = 'CVE-2099-0002'; Devices = 1; Software = @('microsoft iis 10.0'); Update = ''; Tags = @(); Severity = 'High'; Cvss = 8.1; Exploit = 1; Published = (T 5); TotalCves = 5; TotalExploitable = 3 },
        [pscustomobject]@{ CveId = 'CVE-2099-0004'; Devices = 1; Software = '["openssl openssl 3.0.2"]'; Update = 'openssl 3.0.15'; Tags = @(); Severity = 'High'; Cvss = 8.8; Exploit = 1; Published = (T 90); TotalCves = 5; TotalExploitable = 3 },
        [pscustomobject]@{ CveId = 'CVE-2099-0003'; Devices = 2; Software = '["openssl openssl 3.0.2"]'; Update = 'openssl 3.0.15'; Tags = @(); Severity = 'High'; Cvss = 7.5; Exploit = 0; Published = (T 200); TotalCves = 5; TotalExploitable = 3 }
    )
    CveDevices = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; Cves = '["CVE-2099-0001"]' },
        [pscustomobject]@{ DeviceId = 'd-win3'; Cves = @('CVE-2099-0002') },
        [pscustomobject]@{ DeviceId = 'd-lnx1'; Cves = '["CVE-2099-0004","CVE-2099-0003"]' },
        [pscustomobject]@{ DeviceId = 'd-mac1'; Cves = '["CVE-2099-0003"]' }
    )
    ThreatActions = @([pscustomobject]@{ DeviceId = 'd-win1'; Name = 'WIN-01'; RegistryKey = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Threats\ThreatIdDefaultAction'; RegistryValueName = '2147519003'; RegistryValueData = '6'; Timestamp = (T 2); InitiatingProcessFileName = 'reg.exe' })
    ThirdPartyAv = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; Products = '["CrowdStrike Falcon Sensor"]' },
        [pscustomobject]@{ DeviceId = 'd-win2'; Products = @('SentinelOne Sentinel Agent') }
    )
    LicDevices = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; DeviceName = 'WIN-01'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; AadDeviceId = 'AAD-WIN1'; MachineGroup = 'Clients'; LastSeen = (T 0); LoggedOnUsers = '[{"UserName":"alice","DomainName":"CONTOSO"}]' },
        [pscustomobject]@{ DeviceId = 'd-win2'; DeviceName = 'WIN-02'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; AadDeviceId = 'AAD-WIN2'; MachineGroup = 'Clients'; LastSeen = (T 0) },
        [pscustomobject]@{ DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; OSPlatform = 'macOS'; DeviceType = 'Workstation'; MachineGroup = 'Mac'; LastSeen = (T 0) },
        [pscustomobject]@{ DeviceId = 'd-win3'; DeviceName = 'SRV-01'; OSPlatform = 'WindowsServer2022'; DeviceType = 'Server'; MachineGroup = 'Server'; LastSeen = (T 0) },
        [pscustomobject]@{ DeviceId = 'd-lnx1'; DeviceName = 'LNX-01'; OSPlatform = 'Linux'; DeviceType = 'Server'; MachineGroup = 'Server'; LastSeen = (T 0) }
    )
    LicLogons = @(
        [pscustomobject]@{ DeviceId = 'd-win2'; AccountName = 'zed'; Logons = 4; Last = (T 1) },
        [pscustomobject]@{ DeviceId = 'd-mac1'; AccountName = 'hank'; Logons = 2; Last = (T 2) }
    )
    AsrInfo = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; Asr = '{"LsassCredentialTheft":"Block","ObfuscatedScript":"Audit","OfficeChildProcess":"Warn","VulnerableSignedDriver":"Off","BlockWebshellCreation":""}' },
        [pscustomobject]@{ DeviceId = 'd-win2'; Asr = '{"LsassCredentialTheft":"Off","ObfuscatedScript":"Audit","OfficeChildProcess":"Off","VulnerableSignedDriver":"Off","BlockWebshellCreation":""}' }
    )
    AsrTvm = @(
        [pscustomobject]@{ DeviceId = 'd-win3'; Modes = [pscustomobject]@{ 'scid-2509' = 'Block'; 'scid-2505' = 'Block'; 'scid-2515' = 'Off'; 'scid-2516' = 'Block' } },
        [pscustomobject]@{ DeviceId = 'd-win1'; Modes = [pscustomobject]@{ 'scid-2509' = 'Off'; 'scid-2510' = 'Audit' } }
    )
    MdatpConfig = @(
        [pscustomobject]@{ Timestamp = (T 2); DeviceId = 'd-lnx1'; DeviceName = 'LNX-01'; ProcessCommandLine = 'mdatp config real-time-protection --value disabled'; AccountName = 'root' },
        [pscustomobject]@{ Timestamp = (T 3); DeviceId = 'd-lnx1'; DeviceName = 'LNX-01'; ProcessCommandLine = 'mdatp config behavior-monitoring --value disabled'; AccountName = 'root' },
        [pscustomobject]@{ Timestamp = (T 1); DeviceId = 'd-lnx1'; DeviceName = 'LNX-01'; ProcessCommandLine = 'mdatp config behavior-monitoring --value enabled'; AccountName = 'root' }
    )
    FileEvents = @(
        [pscustomobject]@{ Timestamp = (T 2); DeviceId = 'd-lnx1'; DeviceName = 'LNX-01'; ActionType = 'FileModified'; FolderPath = '/etc/opt/microsoft/mdatp/managed/mdatp_managed.json'; InitiatingProcessFileName = 'python3'; InitiatingProcessCommandLine = 'python3 /usr/bin/ansible-playbook site.yml'; InitiatingProcessAccountName = 'root' }
    )
    Tvm = @(
        foreach ($d in 'd-win1', 'd-win2') {
            foreach ($s in 'scid-2010', 'scid-2012', 'scid-91', 'scid-2016', 'scid-2013', 'scid-2003', 'scid-2011', 'scid-2002') {
                $bad = ($d -eq 'd-win1' -and $s -eq 'scid-2003')
                [pscustomobject]@{ DeviceId = $d; DeviceName = ($(if ($d -eq 'd-win1') { 'WIN-01' } else { 'WIN-02' })); OSPlatform = 'Windows11'; ConfigurationId = $s; IsApplicable = $true; IsCompliant = (-not $bad) }
            }
        }
    )
    TvmMac = @(
        [pscustomobject]@{ DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; OSPlatform = 'macOS'; ConfigurationId = 'scid-5001'; ConfigurationName = 'Turn on tamper protection'; IsApplicable = $true; IsCompliant = $false },
        [pscustomobject]@{ DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; OSPlatform = 'macOS'; ConfigurationId = 'scid-5002'; ConfigurationName = 'Enable real-time protection'; IsApplicable = $true; IsCompliant = $true },
        [pscustomobject]@{ DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; OSPlatform = 'macOS'; ConfigurationId = 'scid-5003'; ConfigurationName = 'Grant Full Disk Access to Microsoft Defender'; IsApplicable = $true; IsCompliant = $true }
    )
    AgentVersions = @([pscustomobject]@{ DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; SoftwareVersion = '101.2510.0001' })
    Info = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; AvMode = '0'; AvSig = 'true'; AvPlat = 'true'; AvEng = 'true'; AvPlatVer = '4.18.25090.3'; AvEngVer = '1.1.25090.2'; AvSigVer = '1.435.100.0'; AvSigTime = (T 0); AvScan = ('{"Quick":{"ScanStatus":"Completed","Timestamp":"' + (T 20) + '"},"Full":{"ScanStatus":"Completed","Timestamp":"' + (T 40) + '"}}') },
        [pscustomobject]@{ DeviceId = 'd-win2'; AvMode = '1'; AvSig = 'true'; AvPlat = 'true'; AvEng = 'true'; AvPlatVer = '4.18.25040.1'; AvEngVer = '1.1.25040.1'; AvSigVer = '1.430.10.0'; AvSigTime = (T 10) },
        [pscustomobject]@{ DeviceId = 'd-win3'; AvMode = '0'; AvSig = 'true'; AvPlat = 'true'; AvEng = 'true'; AvPlatVer = '4.18.25080.2'; AvSigTime = (T 1); AvScan = ('{"Quick":{"ScanStatus":"Completed","Timestamp":"' + (T 1) + '"}}') },
        [pscustomobject]@{ DeviceId = 'd-mac1'; AvMode = '0'; AvSig = 'true'; AvPlat = 'true'; AvEng = 'true' }
    )
    Alerts = @([pscustomobject]@{ DeviceId = 'd-win1'; Alerts = 1; LastAlert = (T 2) })
    TvmWin = @(
        [pscustomobject]@{ DeviceId = 'd-win1'; DeviceName = 'WIN-01'; OSPlatform = 'Windows11'; ConfigurationId = 'scid-96'; ConfigurationName = 'Turn on Microsoft Defender Antivirus network protection'; IsApplicable = $true; IsCompliant = $false },
        [pscustomobject]@{ DeviceId = 'd-win2'; DeviceName = 'WIN-02'; OSPlatform = 'Windows11'; ConfigurationId = 'scid-96'; ConfigurationName = 'Turn on Microsoft Defender Antivirus network protection'; IsApplicable = $true; IsCompliant = $true },
        [pscustomobject]@{ DeviceId = 'd-win1'; DeviceName = 'WIN-01'; OSPlatform = 'Windows11'; ConfigurationId = 'scid-2021'; ConfigurationName = 'Turn on EDR in block mode'; IsApplicable = $true; IsCompliant = $true }
    )
    NpEvents = @(
        [pscustomobject]@{ DeviceId = 'd-win3'; Blocked = 2; Audited = 0; Last = (T 1) },
        [pscustomobject]@{ DeviceId = 'd-win1'; Blocked = 0; Audited = 5; Last = (T 1) }
    )
    Coverage = @(
        [pscustomobject]@{ DeviceId = 'd-old1'; DeviceName = 'OLD-01'; OSPlatform = 'Windows10'; OnboardingStatus = 'Onboarded'; AadDeviceId = 'AAD-OLD1'; DeviceType = 'Workstation'; LastSeen = (T 20) },
        [pscustomobject]@{ DeviceId = 'd-disc1'; DeviceName = 'PRINTER-7'; OSPlatform = 'Windows10'; OnboardingStatus = 'Can be onboarded'; AadDeviceId = ''; DeviceType = 'Workstation'; LastSeen = (T 1) },
        [pscustomobject]@{ DeviceId = 'd-disc2'; DeviceName = 'win-01.contoso.local'; OSPlatform = 'Windows11'; OnboardingStatus = 'Can be onboarded'; AadDeviceId = ''; DeviceType = 'Workstation'; LastSeen = (T 1) },
        [pscustomobject]@{ DeviceId = 'd-win1'; DeviceName = 'WIN-01'; OSPlatform = 'Windows11'; OnboardingStatus = 'Onboarded'; AadDeviceId = 'AAD-WIN1'; DeviceType = 'Workstation'; LastSeen = (T 0) }
    )
    Usage = @(
        [pscustomobject]@{ Key = 'n|powershell.exe'; Hits = 1234; Last = (T 0) },
        [pscustomobject]@{ Key = 'e|.ps1'; Hits = 77; Last = (T 1) }
    )
    Ps = @(
        [pscustomobject]@{ Timestamp = (T 3).Replace('Z',''); DeviceId = 'd-win2'; FileName = 'powershell.exe'; ProcessCommandLine = 'powershell.exe -c Add-MpPreference -ExclusionPath "C:\Users\Public\GapsioTest"'; AccountName = 'system' }
    )
    Registry = @(
        [pscustomobject]@{ Timestamp = (T 3); DeviceId = 'd-win2'; DeviceName = 'WIN-02'; ActionType = 'RegistryValueSet'; RegistryKey = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'; RegistryValueName = 'C:\Users\Public\GapsioTest'; InitiatingProcessFileName = 'MsMpEng.exe'; InitiatingProcessCommandLine = 'MsMpEng.exe'; InitiatingProcessAccountName = 'system' },
        [pscustomobject]@{ Timestamp = (T 10); DeviceId = 'd-win1'; DeviceName = 'WIN-01'; ActionType = 'RegistryValueSet'; RegistryKey = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'; RegistryValueName = 'C:\Users\Public\x'; InitiatingProcessFileName = 'powershell.exe'; InitiatingProcessCommandLine = 'powershell.exe Add-MpPreference -ExclusionPath C:\Users\Public\x'; InitiatingProcessAccountName = 'admin' },
        [pscustomobject]@{ Timestamp = (T 9); DeviceId = 'd-win1'; DeviceName = 'WIN-01'; ActionType = 'RegistryValueSet'; RegistryKey = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes'; RegistryValueName = 'cmd.exe'; InitiatingProcessFileName = 'setup.exe'; InitiatingProcessCommandLine = 'setup.exe /quiet'; InitiatingProcessAccountName = 'system' },
        [pscustomobject]@{ Timestamp = (T 8); DeviceId = 'd-win2'; DeviceName = 'WIN-02'; ActionType = 'RegistryValueSet'; RegistryKey = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'; RegistryValueName = 'D:\Temp\'; InitiatingProcessFileName = 'powershell.exe'; InitiatingProcessCommandLine = 'x'; InitiatingProcessAccountName = 'admin' },
        [pscustomobject]@{ Timestamp = (T 7); DeviceId = 'd-win2'; DeviceName = 'WIN-02'; ActionType = 'RegistryValueDeleted'; RegistryKey = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'; RegistryValueName = 'D:\Temp\'; InitiatingProcessFileName = 'powershell.exe'; InitiatingProcessCommandLine = 'x'; InitiatingProcessAccountName = 'admin' },
        [pscustomobject]@{ Timestamp = (T 6); DeviceId = 'd-win2'; DeviceName = 'WIN-02'; ActionType = 'RegistryValueSet'; RegistryKey = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions'; RegistryValueName = '.bak'; InitiatingProcessFileName = 'svchost.exe'; InitiatingProcessCommandLine = 'svchost.exe -k netsvcs -p -s gpsvc'; InitiatingProcessAccountName = 'system' }
    )
    Process = @(
        [pscustomobject]@{ Timestamp = (T 5); DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; OSPlatform = 'macOS'; ProcessCommandLine = 'mdatp exclusion folder add --path /tmp/tools --scope epp'; AccountName = 'root' },
        [pscustomobject]@{ Timestamp = (T 4); DeviceId = 'd-mac1'; DeviceName = 'MAC-01'; OSPlatform = 'macOS'; ProcessCommandLine = 'mdatp threat allowed add --name EICAR-Test-File'; AccountName = 'root' }
    )
}

# Access
$users = @{
    'u-alice' = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-alice'; userPrincipalName = 'alice@contoso.com'; displayName = 'Alice'; userType = 'Member'; accountEnabled = $true; assignedPlans = @([pscustomobject]@{ servicePlanId = '871d91ec-ec1a-452b-a83f-bd76c7d770ef'; servicePlanName = 'WINDEFATP'; capabilityStatus = 'Enabled' }, [pscustomobject]@{ servicePlanId = '8e0c0a52-6a6c-4d40-8370-dd62790dcd70'; servicePlanName = 'THREAT_INTELLIGENCE'; capabilityStatus = 'Enabled' }) }
    'u-olga'  = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-olga'; userPrincipalName = 'olga@contoso.com'; displayName = 'Olga'; userType = 'Member'; accountEnabled = $false; assignedPlans = @([pscustomobject]@{ servicePlanId = 'f20fedf3-f3c3-43c3-8267-2bfdd51c0939'; servicePlanName = 'ATP_ENTERPRISE'; capabilityStatus = 'Enabled' }) }
    'u-bob'   = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-bob'; userPrincipalName = 'bob@contoso.com'; displayName = 'Bob'; userType = 'Member'; accountEnabled = $true; assignedPlans = @([pscustomobject]@{ servicePlanId = '292cc034-7b7c-4950-aaf5-943befd3f1d4'; servicePlanName = 'MDE_LITE'; capabilityStatus = 'Enabled' }) }
    'u-carol' = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-carol'; userPrincipalName = 'carol@contoso.com'; displayName = 'Carol'; userType = 'Member'; accountEnabled = $true; assignedPlans = @([pscustomobject]@{ servicePlanId = '871d91ec-ec1a-452b-a83f-bd76c7d770ef'; servicePlanName = 'WINDEFATP'; capabilityStatus = 'Enabled' }) }
    'u-dave'  = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-dave'; userPrincipalName = 'dave@contoso.com'; displayName = 'Dave'; userType = 'Member'; accountEnabled = $true; assignedPlans = @([pscustomobject]@{ servicePlanId = '871d91ec-ec1a-452b-a83f-bd76c7d770ef'; servicePlanName = 'WINDEFATP'; capabilityStatus = 'Deleted' }) }
    'u-erin'  = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-erin'; userPrincipalName = 'erin@contoso.com'; displayName = 'Erin'; userType = 'Member' }
    'u-frank' = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-frank'; userPrincipalName = 'frank@contoso.com'; displayName = 'Frank'; userType = 'Member' }
    'u-gina'  = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-gina'; userPrincipalName = 'gina@contoso.com'; displayName = 'Gina'; userType = 'Member' }
    'u-hank'  = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u-hank'; userPrincipalName = 'hank@contoso.com'; displayName = 'Hank'; userType = 'Member' }
}
$grp = { param($id, $name) [pscustomobject]@{ '@odata.type' = '#microsoft.graph.group'; id = $id; displayName = $name } }
$GA = '62e90394-69f5-4237-9190-012177145e10'; $SR = '5d6b6bb7-de71-4623-b4af-96380a352509'
$XSO = 'xdr-secops'; $XRD = 'xdr-reader'; $XCF = 'xdr-config'
$xdrRole = { param($id, $name, $actions) [pscustomobject]@{ id = $id; displayName = $name; description = ''; isBuiltIn = $true; rolePermissions = @([pscustomobject]@{ allowedResourceActions = @($actions) }) } }
$access = @{
    groups = @{ 'g1' = (& $grp 'g1' 'Helpdesk-Team'); 'g4' = (& $grp 'g4' 'Helpdesk-Candidates') }
    roleDefs = @(
        (& $xdrRole $XSO 'SecOps Responder' @('microsoft.xdr/secops/securitydata/basic/read', 'microsoft.xdr/secops/securitydata/alerts/manage', 'microsoft.xdr/secops/securitydata/response/manage', 'microsoft.xdr/secops/securitydata/liveresponse-basic/manage')),
        (& $xdrRole $XRD 'Defender Reader' @('microsoft.xdr/secops/securitydata/basic/read', 'microsoft.xdr/securityposture/posturemanagement/read')),
        (& $xdrRole $XCF 'Defender Settings Admin' @('microsoft.xdr/configuration/security/manage'))
    )
    # unifiedRoleAssignmentMultiple: principalIds + appScopeIds ("/" = all data sources, "Mde" = Defender for Endpoint)
    assignments = @(
        [pscustomobject]@{ id = 'xa1'; displayName = 'SecOps – everything'; roleDefinitionId = $XSO; principalIds = @('u-alice'); appScopeIds = @('/') },
        [pscustomobject]@{ id = 'xa2'; displayName = 'SecOps – endpoints'; roleDefinitionId = $XSO; principalIds = @('g1'); appScopeIds = @('Mde') },
        [pscustomobject]@{ id = 'xa3'; displayName = 'Readers'; roleDefinitionId = $XRD; principalIds = @('u-bob'); appScopeIds = @('Mde', 'Mdi') },
        [pscustomobject]@{ id = 'xa4'; displayName = 'Settings'; roleDefinitionId = $XCF; principalIds = @('u-carol'); appScopeIds = @('/') }
    )
    members = @{ 'g1' = @($users['u-dave'], $users['u-erin']); 'g4' = @($users['u-hank']); 'g5' = @($users['u-frank']) }
    pimGroups = @{ 'g1' = @([pscustomobject]@{ groupId = 'g1'; principalId = 'u-gina'; accessId = 'member'; endDateTime = (T -30) }) }
    pimActivations = @{ 'g1' = @([pscustomobject]@{ groupId = 'g1'; principalId = 'u-gina'; accessId = 'member'; action = 'selfActivate'; createdDateTime = (T 10) }) }
    signIns = @(
        [pscustomobject]@{ userId = 'u-alice'; createdDateTime = (T 2) },
        [pscustomobject]@{ userId = 'u-alice'; createdDateTime = (T 9) },
        [pscustomobject]@{ userId = 'u-gina'; createdDateTime = (T 10) }
    )
    # Entra roles bypassing unified RBAC
    entraBypass = @(
        [pscustomobject]@{ principalId = 'u-alice'; roleDefinitionId = $GA; directoryScopeId = '/'; principal = $users['u-alice'] },
        [pscustomobject]@{ principalId = 'u-bob'; roleDefinitionId = $SR; directoryScopeId = '/'; principal = $users['u-bob'] },
        # Highly privileged roles outside the bypass list: only sign-in reality uses them (direct, group-assigned, scoped = ignored)
        [pscustomobject]@{ principalId = 'u-carol'; roleDefinitionId = 'e8611ab8-c189-46e8-94e1-60213ab1f814'; directoryScopeId = '/'; principal = $users['u-carol'] },
        [pscustomobject]@{ principalId = 'g5'; roleDefinitionId = '29232cdf-9323-42fd-ade2-1d097af3e4de'; directoryScopeId = '/'; principal = (& $grp 'g5' 'Tier0-Admins') },
        [pscustomobject]@{ principalId = 'g5'; roleDefinitionId = 'fe930be7-5e62-47db-91af-98c3a49a38b1'; directoryScopeId = '/'; principal = (& $grp 'g5' 'Tier0-Admins') },
        [pscustomobject]@{ principalId = 'u-dave'; roleDefinitionId = '729827e3-9c14-49f7-bb1b-9608f156bbb8'; directoryScopeId = '/administrativeUnits/au-berlin'; principal = $users['u-dave'] }
    )
    deviceCode = @(); userSignIns = @{}; signInLogDenied = $false; signInLogCalls = 0
    aps = @(
        [pscustomobject]@{ id = 'ap1'; displayName = 'Helpdesk access'; assignmentPolicies = @([pscustomobject]@{ id = 'pol1'; displayName = 'Candidates'; allowedTargetScope = 'specificDirectoryUsers'; requestorSettings = [pscustomobject]@{ enableTargetsToSelfAddAccess = $true }; specificAllowedTargets = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupMembers'; groupId = 'g4' }) }) },
        [pscustomobject]@{ id = 'ap2'; displayName = 'SecOps for everyone'; assignmentPolicies = @([pscustomobject]@{ id = 'pol2'; displayName = 'All employees'; allowedTargetScope = 'allMemberUsers'; requestorSettings = [pscustomobject]@{ enableTargetsToSelfAddAccess = $true }; specificAllowedTargets = @() }) }
    )
    apDetail = @{
        'ap1' = [pscustomobject]@{ resourceRoleScopes = @([pscustomobject]@{ role = [pscustomobject]@{ originSystem = 'AadGroup'; originId = 'Member_g1'; resource = [pscustomobject]@{ originId = 'g1' } }; scope = [pscustomobject]@{ originId = 'g1' } }) }
        'ap2' = [pscustomobject]@{ resourceRoleScopes = @([pscustomobject]@{ role = [pscustomobject]@{ originSystem = 'AadGroup'; originId = 'Member_g1'; resource = [pscustomobject]@{ originId = 'g1' } }; scope = [pscustomobject]@{ originId = 'g1' } }) }
    }
    apAssignments = @([pscustomobject]@{ state = 'delivered'; accessPackage = [pscustomobject]@{ id = 'ap1'; displayName = 'Helpdesk access' }; target = [pscustomobject]@{ objectId = 'u-erin'; principalName = 'erin@contoso.com'; displayName = 'Erin' }; schedule = [pscustomobject]@{ expiration = [pscustomobject]@{ endDateTime = (T -90) } } })
}

# AI agents (Entra Agent ID, Agent 365 Registry, Defender AgentsInfo, Conditional Access)
$agentFx = @{
    blueprints = @([pscustomobject]@{ id = 'bp-obj-1'; appId = 'bp-app-1'; displayName = 'Contoso Helpdesk Blueprint'; publisherDomain = 'contoso.com'; createdDateTime = '2026-05-01T00:00:00Z' })
    principals = @([pscustomobject]@{ id = 'bpp-1'; appId = 'bp-app-1'; displayName = 'Contoso Helpdesk Blueprint'; accountEnabled = $true })
    identities = @(
        [pscustomobject]@{ id = 'ai-1'; appId = 'ai-app-1'; displayName = 'Helpdesk Agent'; accountEnabled = $true; agentIdentityBlueprintId = 'bp-app-1'; createdDateTime = '2026-06-01T00:00:00Z'; sponsors = @([pscustomobject]@{ id = 'u-alice'; displayName = 'Alice'; userPrincipalName = 'alice@contoso.com' }) },
        [pscustomobject]@{ id = 'ai-2'; appId = 'ai-app-2'; displayName = 'Report Agent'; accountEnabled = $true; agentIdentityBlueprintId = 'bp-app-1'; createdDateTime = '2026-06-02T00:00:00Z'; sponsors = @() },
        [pscustomobject]@{ id = 'ai-3'; appId = 'ai-app-3'; displayName = 'Legacy Agent'; accountEnabled = $true; agentIdentityBlueprintId = 'bp-unknown'; createdDateTime = '2026-06-03T00:00:00Z'; sponsors = @([pscustomobject]@{ id = 'u-bob'; displayName = 'Bob' }) }
    )
    users = @(
        [pscustomobject]@{ id = 'au-1'; displayName = 'Helpdesk Agent'; userPrincipalName = 'helpdesk-agent@contoso.com'; accountEnabled = $true; identityParentId = 'ai-1' },
        [pscustomobject]@{ id = 'au-2'; displayName = 'Report Agent'; userPrincipalName = 'report-agent@contoso.com'; accountEnabled = $true; identityParentId = 'ai-2' },
        [pscustomobject]@{ id = 'au-3'; displayName = 'Orphan'; userPrincipalName = 'orphan-agent@contoso.com'; accountEnabled = $true; identityParentId = 'ai-gone' }
    )
    registry = @(
        [pscustomobject]@{ id = 'reg-1'; displayName = 'Helpdesk Agent'; agentIdentityId = 'ai-1'; agentIdentityBlueprintId = 'bp-obj-1'; agentUserId = 'au-1'; originatingStore = 'Copilot Studio'; ownerIds = @('u-alice') },
        [pscustomobject]@{ id = 'reg-2'; displayName = 'Sales Agent'; originatingStore = 'Copilot Studio'; sourceAgentId = 'cs-77'; ownerIds = @('u-carol') }
    )
    policies = @(
        [pscustomobject]@{ id = 'ca-1'; displayName = 'Agents: approved only'; state = 'enabled'; conditions = [pscustomobject]@{ clientApplications = [pscustomobject]@{ includeAgentIdServicePrincipals = @('All'); excludeAgentIdServicePrincipals = @('ai-3') }; applications = [pscustomobject]@{ includeApplications = @('All') } }; grantControls = [pscustomobject]@{ operator = 'OR'; builtInControls = @('block') } },
        [pscustomobject]@{ id = 'ca-2'; displayName = 'Agent users: compliant device'; state = 'enabledForReportingButNotEnforced'; conditions = [pscustomobject]@{ users = [pscustomobject]@{ includeUsers = @('AllAgentIdUsers'); excludeUsers = @('au-2') }; applications = [pscustomobject]@{ includeApplications = @('All') } }; grantControls = [pscustomobject]@{ operator = 'OR'; builtInControls = @('compliantDevice') } },
        [pscustomobject]@{ id = 'ca-3'; displayName = 'All users: MFA'; state = 'enabled'; conditions = [pscustomobject]@{ users = [pscustomobject]@{ includeUsers = @('All') }; applications = [pscustomobject]@{ includeApplications = @('All') } }; grantControls = [pscustomobject]@{ operator = 'OR'; builtInControls = @('mfa') } },
        [pscustomobject]@{ id = 'ca-4'; displayName = 'Agents: high risk (disabled)'; state = 'disabled'; conditions = [pscustomobject]@{ clientApplications = [pscustomobject]@{ includeAgentIdServicePrincipals = @('All') }; agentIdRiskLevels = @('high') }; grantControls = [pscustomobject]@{ builtInControls = @('block') } }
    )
}
foreach ($cv in @(@('d-win1', '10.8750.26100.4061'), @('d-win2', '10.8295.22621.1'), @('d-win3', '10.8760.20348.1'))) { $hunting.DeviceInfo | Where-Object DeviceId -eq $cv[0] | Add-Member -NotePropertyName ClientVersion -NotePropertyValue $cv[1] -Force }
$hunting.AgentsInfo = @(
    [pscustomobject]@{ AgentId = 'mde-1'; Name = 'Report Agent'; Platform = 'Microsoft Foundry'; EntraAgentId = 'ai-2'; EntraBlueprintId = 'bp-app-1'; PublishedStatus = 'Published'; LifecycleStatus = 'Active'
        Model = 'gpt-5'; Guardrails = '[]'; Endpoints = '[{"url":"https://agent.contoso.com/api","transport":"https","isExternal":true}]'; Owners = '[{"displayName":"Bob","userPrincipalName":"bob@contoso.com"}]'
        DeclaredTools = '[{"name":"search"},{"name":"mail"}]'; McpServers = '[{"name":"crm","url":"https://mcp.contoso.com","transport":"http"}]' },
    [pscustomobject]@{ AgentId = 'mde-2'; Name = 'Local Agent'; Platform = 'LocalAgents'; EntraAgentId = ''; EntraBlueprintId = ''; PublishedStatus = ''; LifecycleStatus = ''; IsLocal = $true
        # Device as Microsoft documents it for local agents: Entra device ID and name, no Defender device ID, no OS
        Vendor = 'OpenAI'; LocalDeviceId = ''; LocalAadDeviceId = 'aad-win1'; LocalDeviceName = 'WIN-01'; LocalOs = ''; LocalUser = 'alice@contoso.com'; AutoApprove = 'true'; TrustedProcess = 'true'; Process = 'codex.exe'
        LocalMcps = '[{"name":"filesystem","commandName":"npx","commandArgs":["-y","@modelcontextprotocol/server-filesystem"]},{"name":"pinned","commandName":"npx","commandArgs":["tool@1.2.3"]}]'; McpServers = '[]' }
)
$fixtures.agents = $agentFx
$access.members['g-dc'] = @([pscustomobject]@{ id = 'dev-obj-win1'; deviceId = 'AAD-WIN1' })

Write-Host '== HTTP layer (real local server)' -ForegroundColor Cyan
# Checks Invoke-GapsioRest with the real cmdlets (Invoke-WebRequest/-RestMethod) – parameter errors only show up this way.
$port = Get-Random -Minimum 20000 -Maximum 40000
$listener = [System.Net.HttpListener]::new(); $listener.Prefixes.Add("http://127.0.0.1:$port/"); $listener.Start()
$ps = [powershell]::Create().AddScript({
    param($l)
    for ($i = 0; $i -lt 4; $i++) {
        $c = $l.GetContext()
        $code = if ($c.Request.Url.AbsolutePath -like '*missing*') { 404 } else { 200 }
        $body = if ($code -eq 200) { '{"ok":true,"text":"äö"}' } else { '{"error":"nope"}' }
        $bytes = [Text.Encoding]::UTF8.GetBytes($body)
        $c.Response.StatusCode = $code; $c.Response.ContentType = 'application/json; charset=utf-8'
        $c.Response.OutputStream.Write($bytes, 0, $bytes.Length); $c.Response.Close()
    }
}).AddArgument($listener)
$async = $ps.BeginInvoke()
try {
    & $mod {
        param($A, $Port)
        function Get-GapsioToken { param($Resource) 'test-token' }
        $base = "http://127.0.0.1:$Port"
        $raw = Invoke-GapsioRest -Uri "$base/blob" -Resource 'https://storage.azure.com' -Raw -MaxRetries 0
        & $A ($raw -is [string] -and $raw -match '"ok":true') "Invoke-GapsioRest -Raw returns text ($raw)"
        $obj = Invoke-GapsioRest -Uri "$base/obj" -Resource 'https://graph.microsoft.com' -MaxRetries 0
        & $A ($obj.ok -eq $true -and $obj.text -eq 'äö') 'Invoke-GapsioRest returns an object with UTF-8'
        $st = $null; try { Invoke-GapsioRest -Uri "$base/missing" -Resource 'https://storage.azure.com' -Raw -MaxRetries 0 | Out-Null } catch { $st = $_.Exception.Data['Status'] ; if (-not $st) { $st = [string]$_ } }
        & $A ([string]$st -match '404') "Invoke-GapsioRest -Raw reports 404 ($st)"
        $st = $null; try { Invoke-GapsioRest -Uri "$base/missing" -Resource 'https://graph.microsoft.com' -MaxRetries 0 | Out-Null } catch { $st = $_.Exception.Data['Status'] ; if (-not $st) { $st = [string]$_ } }
        & $A ([string]$st -match '404') "Invoke-GapsioRest reports 404 ($st)"
    } ${function:Assert} $port
}
finally { $listener.Stop(); $ps.Dispose() }

Write-Host '== Least privilege: features and federated data app' -ForegroundColor Cyan
& $mod {
    param($A)
    $saved = @{}; foreach ($n in 'GAPSIO_FEATURES', 'GAPSIO_DEVICE_INVENTORY', 'GAPSIO_DATA_APP_ID', 'GAPSIO_TENANT_ID', 'IDENTITY_ENDPOINT', 'IDENTITY_HEADER', 'GAPSIO_CLIENT_ID') { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
    try {
        $env:GAPSIO_FEATURES = $null; $env:GAPSIO_DEVICE_INVENTORY = $null
        & $A ((Test-GapsioFeature 'hunting') -and (Test-GapsioFeature 'indicators') -and -not (Test-GapsioFeature 'inventory')) 'Default features: hunting + indicators, no inventory'
        $env:GAPSIO_FEATURES = 'indicators'
        & $A (-not (Test-GapsioFeature 'Hunting') -and (Test-GapsioFeature 'INDICATORS')) 'GAPSIO_FEATURES limits features (case-insensitive)'
        & $A ($null -eq (Invoke-GapsioHuntingSafe -Query 'DeviceInfo' -Context 'x')) 'Hunting off -> no Advanced Hunting call'
        $env:GAPSIO_DEVICE_INVENTORY = 'true'
        & $A (Test-GapsioFeature 'inventory') 'Legacy GAPSIO_DEVICE_INVENTORY still enables inventory'

        $calls = [System.Collections.Generic.List[object]]::new()
        function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $Headers)
            $calls.Add([pscustomobject]@{ Uri = [string]$Uri; Body = $Body })
            if ($Uri -like '*oauth2/v2.0/token') { return [pscustomobject]@{ access_token = "app-token-$($Body.scope)"; expires_in = 3600 } }
            [pscustomobject]@{ access_token = 'mi-assertion'; expires_on = [DateTimeOffset]::UtcNow.AddHours(1).ToUnixTimeSeconds() }
        }
        $env:IDENTITY_ENDPOINT = 'http://mi.local/msi/token'; $env:IDENTITY_HEADER = 'h'; $env:GAPSIO_CLIENT_ID = 'mi-client'
        $env:GAPSIO_DATA_APP_ID = 'data-app-1'; $env:GAPSIO_TENANT_ID = 'tenant-1'
        $script:GapsioTokens.Clear()
        $t = Get-GapsioToken -Resource 'https://graph.microsoft.com'
        $ex = @($calls | Where-Object { $_.Uri -like '*oauth2*' })[0]
        & $A ($t -eq 'app-token-https://graph.microsoft.com/.default') "Graph token comes from the data app ($t)"
        & $A ($ex.Uri -eq 'https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token' -and $ex.Body.client_id -eq 'data-app-1' -and $ex.Body.client_assertion -eq 'mi-assertion' -and $ex.Body.client_assertion_type -like '*jwt-bearer') 'Token exchange: client assertion from the managed identity'
        & $A (@($calls | Where-Object { $_.Uri -like '*AzureADTokenExchange*' -and $_.Uri -like '*client_id=mi-client*' }).Count -eq 1) 'Assertion requested for api://AzureADTokenExchange'
        $n = $calls.Count
        $s = Get-GapsioToken -Resource 'https://storage.azure.com'
        & $A ($s -eq 'mi-assertion' -and @($calls | Select-Object -Skip $n | Where-Object { $_.Uri -like '*oauth2*' }).Count -eq 0) 'Storage keeps using the managed identity directly'
        $n = $calls.Count; $null = Get-GapsioToken -Resource 'https://graph.microsoft.com'
        & $A ($calls.Count -eq $n) 'Data app token is cached'
        $env:GAPSIO_DATA_APP_ID = $null; $script:GapsioTokens.Clear()
        & $A ((Get-GapsioToken -Resource 'https://graph.microsoft.com') -eq 'mi-assertion') 'Without GAPSIO_DATA_APP_ID: managed identity token'
    }
    finally {
        foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) }
        $script:GapsioTokens.Clear()
        Remove-Item function:Invoke-RestMethod -ErrorAction SilentlyContinue
    }
} ${function:Assert}

& $mod {
    param($A)
    $b64 = { param($o) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $iat = [DateTimeOffset]::new(2026, 10, 30, 6, 0, 0, [TimeSpan]::Zero).ToUnixTimeSeconds()
    $jwt = 'eyJhbGciOiJub25lIn0.' + (& $b64 @{ iat = $iat; roles = @('Policy.Read.All', 'ThreatHunting.Read.All') }) + '.sig'
    $script:GapsioTokens['https://graph.microsoft.com'] = @{ Token = $jwt; ExpiresOn = [DateTime]::UtcNow.AddMinutes(30) }
    $e403 = New-GapsioHttpException -Status 403 -Message 'HTTP 403 for GET https://graph.microsoft.com/beta/x :: {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}'
    $t = Get-GapsioErrorText -Exception $e403 -Context 'Agent identities (AgentIdentity.Read.All)'
    & $A ($t -like 'HTTP 403 (Authorization_RequestDenied)*' -and $t -like '*Token issued 2026-10-30 06:00 UTC with 2 permission(s)*' -and $t -like '*Not in the token: AgentIdentity.Read.All*' -and $t -like '*up to 24 hours*') "403 notice explains the token ($t)"
    $t = Get-GapsioErrorText -Exception $e403 -Context 'Conditional Access policies (Policy.Read.All)'
    & $A ($t -like '*The token contains Policy.Read.All*') '403 notice: permission present in the token'
    $e404 = New-GapsioHttpException -Status 404 -Message 'HTTP 404 for GET x :: nf'
    & $A ((Get-GapsioErrorText -Exception $e404 -Context 'X') -eq 'HTTP 404 for GET x :: nf') 'Other errors keep their message'
    $eTable = [Exception]::new('HTTP 400 for POST https://graph.microsoft.com/v1.0/security/runHuntingQuery :: {"error":{"code":"BadRequest","message":"''where'' operator: Failed to resolve table expression named ''[\"TvmBrowserExtensions\"]'' in Database=''''. Fix semantic errors in your query."}}'); $eTable.Data['Status'] = 400
    $t = Get-GapsioErrorText -Exception $eTable -Context 'Advanced Hunting browser extensions'
    & $A ($t -match '^The Advanced Hunting table TvmBrowserExtensions does not exist in this tenant' -and $t -match 'check is skipped' -and $t -match '\[HTTP 400\]$' -and $t -notmatch 'semantic|request-id|graph\.microsoft') 'Missing hunting table: calm notice instead of the raw HTTP 400'
    $script:GapsioTokens.Clear()
    $saved = @{ IDENTITY_ENDPOINT = $env:IDENTITY_ENDPOINT; IDENTITY_HEADER = $env:IDENTITY_HEADER }
    try {
        function Invoke-RestMethod { [pscustomobject]@{ access_token = 'long'; expires_on = [DateTimeOffset]::UtcNow.AddHours(24).ToUnixTimeSeconds() } }
        $env:IDENTITY_ENDPOINT = 'http://mi.local/msi/token'; $env:IDENTITY_HEADER = 'h'
        $null = Get-GapsioToken -Resource 'https://graph.microsoft.com'
        & $A ($script:GapsioTokens['https://graph.microsoft.com'].ExpiresOn -le [DateTime]::UtcNow.AddMinutes(61)) 'Managed identity tokens are cached for at most an hour'
    }
    finally {
        foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) }
        $script:GapsioTokens.Clear()
        Remove-Item function:Invoke-RestMethod -ErrorAction SilentlyContinue
    }
} ${function:Assert}

Write-Host '== Setup: permission model' -ForegroundColor Cyan
. (Join-Path $root 'setup/GapsioSetup.ps1')
Assert ((Resolve-GapsioFeatures -Features 'hunting', 'Hunting') -join ',' -eq 'Core,Hunting') 'Resolve-GapsioFeatures: Core always, names normalised, no duplicates'
Assert ((Resolve-GapsioFeatures -Features 'hunting', 'Office') -join ',' -eq 'Core,Hunting,OfficePreview') 'Resolve-GapsioFeatures: Office alias resolves to OfficePreview'
$threw = $false; try { Resolve-GapsioFeatures -Features 'Everything' | Out-Null } catch { $threw = $true }
Assert $threw 'Unknown feature is rejected'
$ps = @(Get-GapsioPermissionSet -Features 'Core', 'Hunting' | ForEach-Object Value)
Assert (($ps -contains 'ThreatHunting.Read.All') -and ($ps -contains 'DeviceManagementConfiguration.Read.All') -and -not ($ps -contains 'Policy.Read.All') -and -not ($ps -contains 'Ti.Read.All')) "Core + Hunting grants only their permissions ($($ps -join ', '))"
$permModel = Get-Content -Raw (Join-Path $root 'setup/permissions.json') | ConvertFrom-Json
$allPerms = @($permModel.features | ForEach-Object { $_.permissions } | Where-Object { $_.readOnlyVia -ne 'directoryRole' } | ForEach-Object value)
Assert (@($allPerms | Where-Object { $_ -notmatch '\.Read(Basic)?\.' }).Count -eq 0) "All Gapsio permissions are read-only ($(@($allPerms | Where-Object { $_ -notmatch '\.Read(Basic)?\.' }) -join ', '))"
# A permission that is only read-only through a reader directory role must come with exactly such a role on its feature
$viaRole = @($permModel.features | Where-Object { @($_.permissions | Where-Object { $_.readOnlyVia -eq 'directoryRole' }).Count })
Assert ($viaRole.Count -eq 1 -and $viaRole[0].id -eq 'OfficePolicies' -and @($viaRole[0].permissions).value -join ',' -eq 'Exchange.ManageAsApp' -and @($viaRole[0].directoryRoles).templateId -join ',' -eq 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' -and -not $viaRole[0].default) 'Exchange.ManageAsApp is only granted with the read-only Global Reader role (opt-in feature OfficePolicies)'
Assert ((Resolve-GapsioFeatures -Features 'exo') -join ',' -eq 'Core,OfficePolicies') 'Resolve-GapsioFeatures: exo alias resolves to OfficePolicies'
Assert (@(Get-GapsioDirectoryRoleSet -Features 'Core', 'OfficePreview').Count -eq 0 -and @(Get-GapsioDirectoryRoleSet -Features 'Core', 'OfficePolicies').Name -join ',' -eq 'Global Reader') 'Directory roles are only assigned for OfficePolicies'

Assert (@($permModel.features | Where-Object required).id -join ',' -eq 'Core') 'Only Core is required'
Assert (@($permModel.features | ForEach-Object { $_.permissions } | Where-Object { -not $permModel.resources.($_.resource) }).Count -eq 0) 'Every permission references a known resource'

$blobs = @{}
$queue = [System.Collections.Generic.List[string]]::new()
& $mod {
    param($Fx, $Hunt, $Acc, $Users, $Blobs, $Queue)
    $script:Fx = $Fx; $script:Hunt = $Hunt; $script:Acc = $Acc; $script:Users = $Users; $script:Blobs = $Blobs; $script:Queue = $Queue
    $script:HuntQueries = [System.Collections.Generic.List[string]]::new()
    $script:ExoCalls = [System.Collections.Generic.List[string]]::new(); $script:Exo = @{ Fail = @{}; Data = @{} }
    $script:GapsioHuntingCallsPerMinute = 1000000   # the hunting API is simulated: do not wait for the real 45-calls-per-minute budget
    $script:GapsioSignInLogCallsPer10s = 1000000    # same for the sign-in log budget (5 requests per 10 seconds)
    $env:GAPSIO_STORAGE_ACCOUNT = 'teststorage'; $env:GAPSIO_TENANT_ID = '00000000-0000-0000-0000-000000000001'; $env:GAPSIO_FEATURES = 'hunting,indicators,coverage,response,detections'

    function script:V { param($Items) [pscustomobject]@{ value = @($Items) } }

    function script:Invoke-GapsioRest {
        param([string]$Uri, [string]$Method = 'GET', $Body, [string]$Resource, [hashtable]$Headers = @{}, [string]$ContentType, [switch]$Raw, [int]$MaxRetries, [ref]$ResponseHeaders)
        if ($Uri -match '\.blob\.core\.windows\.net/(.+)$') {
            $k = $Matches[1]
            if ($Method -eq 'GET' -and @($script:BlobReadFail) -contains $k) { throw (New-GapsioHttpException -Status 503 -Message "503 $k") }
            # Conditional writes like Azure Storage: ETag = hash of the content; If-Match -> 412, If-None-Match: * -> 409
            if ($Method -eq 'PUT') {
                if ($script:BeforeBlobPut) { $hook = $script:BeforeBlobPut; $script:BeforeBlobPut = $null; & $hook $k }
                if ($Headers['If-Match'] -and (-not $script:Blobs.ContainsKey($k) -or $Headers['If-Match'] -ne "`"$(Get-GapsioHash $script:Blobs[$k])`"")) { throw (New-GapsioHttpException -Status 412 -Message "412 $k") }
                if ($Headers['If-None-Match'] -eq '*' -and $script:Blobs.ContainsKey($k)) { throw (New-GapsioHttpException -Status 409 -Message "409 $k") }
                $script:Blobs[$k] = [string]$Body; return ''
            }
            if ($Method -eq 'DELETE') { if ($script:Blobs.ContainsKey($k)) { $script:Blobs.Remove($k); return '' }; throw (New-GapsioHttpException -Status 404 -Message "404 $k") }
            if (-not $script:Blobs.ContainsKey($k)) { throw (New-GapsioHttpException -Status 404 -Message "404 $k") }
            if ($ResponseHeaders) { $ResponseHeaders.Value = @{ ETag = @("`"$(Get-GapsioHash $script:Blobs[$k])`"") } }
            if ($Raw) { return $script:Blobs[$k] } else { return ($script:Blobs[$k] | ConvertFrom-Json) }
        }
        if ($Uri -match '\.queue\.core\.windows\.net/') { $script:Queue.Add([string]$Body); return '' }
        if ($Uri -match '/adminapi/beta/[^/]+/InvokeCommand') {
            # Exchange Online admin API: one fixture list per cmdlet; Exo.Fail = cmdlet -> HTTP status, '*' for all
            $cmd = [string]$Body.CmdletInput.CmdletName
            $script:ExoCalls.Add($cmd)
            if ($Headers['X-CmdletName'] -ne $cmd -or $Headers['X-AnchorMailbox'] -notmatch '^APP:SystemMailbox\{bb558c35-97f1-4cb9-8ff7-d53741dc928c\}@' -or $Resource -ne 'https://outlook.office365.com' -or $Method -ne 'POST') { throw 'unexpected Exchange Online admin API call' }
            $st = if ($script:Exo.Fail.ContainsKey('*')) { $script:Exo.Fail['*'] } else { $script:Exo.Fail[$cmd] }
            if ($st) { throw (New-GapsioHttpException -Status $st -Message "HTTP $st for POST $Uri :: {`"error`":{`"code`":`"$st`",`"message`":`"mock`"}}") }
            $items = @($script:Exo.Data[$cmd])
            if ($cmd -eq 'Get-TransportRule' -and $Uri -notmatch 'page=2' -and $items.Count -gt 1) { return [pscustomobject]@{ value = @($items[0]); '@odata.nextLink' = "https://outlook.office365.com/adminapi/beta/x/InvokeCommand?page=2" } }
            if ($cmd -eq 'Get-TransportRule' -and $Uri -match 'page=2') { return (V @($items | Select-Object -Skip 1)) }
            return (V $items)
        }
        if ($Uri -match 'runHuntingQuery') {
            $q = [string]$Body.Query
            $script:HuntQueries.Add($q)
            $rows = if ($q -match '^AgentsInfo\s*\|\s*getschema') { if ($script:Hunt.AgentsSchemaFail) { throw 'getschema is not supported' }; @($script:Hunt.AgentsSchema | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ ColumnName = $_ } }) }
            elseif ($q -match '^AgentsInfo') { $script:Hunt.AgentsInfo }
            elseif ($q -match '// GapsioOffice:(\w+)') { $ok = $Matches[1]; if ($script:Hunt.OfficeFail -contains $ok) { throw (New-GapsioHttpException -Status 400 -Message "Failed to resolve table for $ok") }; if ($script:Hunt.OfficeMissing -contains $ok) { throw (New-GapsioHttpException -Status 400 -Message 'HTTP 400 for POST https://graph.microsoft.com/v1.0/security/runHuntingQuery :: {"error":{"code":"BadRequest","message":"''where'' operator: Failed to resolve table expression named ''[\"MessageEvents\"]'' in the database. Fix semantic errors in your query."}}') }; $script:Hunt.Office[$ok] }
            elseif ($q -match '// GapsioSignIns') { if ($script:Hunt.SignInsMissing) { throw (New-GapsioHttpException -Status 400 -Message "Failed to resolve table expression named 'EntraIdSignInEvents'") }; $script:Hunt.SignIns }
            elseif ($q -match '// GapsioCveDevices') { $script:Hunt.CveDevices }
            elseif ($q -match '// GapsioCves') { if ($script:Hunt.CvesMissing) { throw (New-GapsioHttpException -Status 400 -Message 'HTTP 400 for POST https://graph.microsoft.com/v1.0/security/runHuntingQuery :: {"error":{"code":"BadRequest","message":"''join'' operator: Failed to resolve table expression named ''[\"DeviceTvmSoftwareVulnerabilitiesKB\"]'' in the database. Fix semantic errors in your query."}}') }; $script:Hunt.Cves }
            elseif ($q -match '// GapsioUsbMounts') { $script:Hunt.UsbMounts }
            elseif ($q -match '// GapsioDeviceControl') { $script:Hunt.DeviceControl }
            elseif ($q -match '// GapsioMdi') { if ($script:Hunt.MdiMissing) { throw "Failed to resolve table expression named 'IdentityDirectoryEvents'" }; $script:Hunt.Mdi }
            elseif ($q -match '// GapsioDisruption') { $script:Hunt.Disruption }
            elseif ($q -match '// GapsioDetectionAlerts') { $script:Hunt.DetectionAlerts }
            elseif ($q -match '// GapsioAsrTelemetry') { $script:Hunt.AsrTelemetry }
            elseif ($q -match '// GapsioWsl') { $script:Hunt.Wsl }
            elseif ($q -match '// GapsioBrowserExtensions') { $script:Hunt.BrowserExtensions }
            elseif ($q -match '// GapsioThreatActions') { $script:Hunt.ThreatActions }
            elseif ($q -match '// GapsioCoverage') { $script:Hunt.Coverage }
            elseif ($q -match '// GapsioFleetTroubleshooting') { $script:Hunt.Troubleshooting }
            elseif ($q -match '// GapsioFleetTampering') { $script:Hunt.Tampering }
            elseif ($q -match '// GapsioThirdPartyAv') { $script:Hunt.ThirdPartyAv }
            elseif ($q -match '// GapsioLicensingDevices') { $script:Hunt.LicDevices }
            elseif ($q -match '// GapsioLicensingLogons') { $script:Hunt.LicLogons }
            elseif ($q -match '// GapsioUsage') { $script:Hunt.Usage }
            elseif ($q -match '// GapsioNetworkProtection') { $script:Hunt.NpEvents }
            elseif ($q -match 'startswith "Windows"') { $script:Hunt.TvmWin }
            elseif ($q -match 'AsrConfigurationStates') { $script:Hunt.AsrInfo }
            elseif ($q -match 'Attack Surface Reduction') { $script:Hunt.AsrTvm }
            elseif ($q -match 'DeviceFileEvents') { $script:Hunt.FileEvents }
            elseif ($q -match '"--value"') { $script:Hunt.MdatpConfig }
            elseif ($q -match 'DeviceRegistryEvents') { $script:Hunt.Registry }
            elseif ($q -match 'MpPreference') { $script:Hunt.Ps }
            elseif ($q -match 'DeviceProcessEvents') { $script:Hunt.Process }
            elseif ($q -match 'DeviceTvmSoftwareInventory') { $script:Hunt.AgentVersions }
            elseif ($q -match 'DeviceTvmSecureConfigurationAssessmentKB') { $script:Hunt.TvmMac }
            elseif ($q -match 'DeviceTvmSecureConfigurationAssessment') { $script:Hunt.Tvm }
            elseif ($q -match 'DeviceTvmInfoGathering') { $script:Hunt.Info }
            elseif ($q -match 'AlertInfo') { $script:Hunt.Alerts }
            elseif ($q -match 'DeviceInfo') { if ($script:Hunt.DeviceInfoFail) { throw 'HTTP 500 for POST runHuntingQuery :: test' }; $script:Hunt.DeviceInfo }
            else { throw "Unbekannte Hunting-Abfrage" }
            return [pscustomobject]@{ schema = @(); results = @($rows) }
        }
        if ($Uri -match 'api.securitycenter.microsoft.com/api/indicators') { return (V $script:Fx.indicators) }
        if ($Uri -match 'api.securitycenter.microsoft.com/api/machineactions') { return (V $script:Fx.machineActions) }
        if ($Uri -match 'api.securitycenter.microsoft.com/api/alerts') { return (V $script:Fx.mdeAlerts) }
        if ($Uri -match 'api.securitycenter.microsoft.com/api/machines\?') {
            if ($Uri -notmatch "healthStatus eq 'Inactive' and lastSeen lt ") { throw "machines filter unexpected: $Uri" }
            return (V @([pscustomobject]@{ id = 'd-old9'; computerDnsName = 'OLD-09'; osPlatform = 'Windows10'; lastSeen = ([DateTime]::UtcNow.AddDays(-120).ToString('o')); rbacGroupName = 'Clients'; onboardingStatus = 'Onboarded'; healthStatus = 'Inactive' }))
        }

        $path = ($Uri -replace '^https://graph.microsoft.com/(v1.0|beta)/', '')
        switch -Regex ($path) {
            '^deviceManagement/configurationPolicies\?' { return (V $script:Fx.policies) }
            '^deviceManagement/assignmentFilters\?' { return (V @()) }
            '^deviceManagement/operationApprovalPolicies' { if ($script:Fx.maaPolicies) { return (V $script:Fx.maaPolicies) }; throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 Forbidden') }
            '^applications/microsoft.graph.agentIdentityBlueprint' { return (V $script:Fx.agents.blueprints) }
            '^servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal' { return (V $script:Fx.agents.principals) }
            '^servicePrincipals/microsoft.graph.agentIdentity\?' { return (V $script:Fx.agents.identities) }
            '^identityProtection/riskyAgents' { throw (New-GapsioHttpException -Status 404 -Message 'HTTP 404 Not Found') }
            '^servicePrincipals/[^/]+/(appRoleAssignments|oauth2PermissionGrants)' { throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 Forbidden') }
            '^servicePrincipals/[^/?]+\?\$select=id,isHardDeleteProtectionEnabled' { throw (New-GapsioHttpException -Status 404 -Message 'HTTP 404 Not Found') }
            "^servicePrincipals\?\`$filter=appId eq '00000003-0000-0000-c000-000000000000'" { return (V @()) }
            '^users/microsoft.graph.agentUser' { return (V $script:Fx.agents.users) }
            '^copilot/admin/catalog/packages' {
                if ($script:Fx.agents.packages) { return (V $script:Fx.agents.packages) }
                throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 Forbidden')
            }
            '^agentRegistry/agentInstances' { if ($script:Fx.agents.registry404) { throw (New-GapsioHttpException -Status 404 -Message 'HTTP 404 Not Found') }; if ($script:Fx.agents.registry502) { throw (New-GapsioHttpException -Status 502 -Message 'HTTP 502 for GET https://graph.microsoft.com/beta/agentRegistry/agentInstances :: {"error":{"code":"UnknownError","message":""}}') }; return (V $script:Fx.agents.registry) }
            '^deviceManagement/managedDevices\?' { return (V $script:Fx.managedDevices) }
            '^subscribedSkus' { return (V $script:Fx.skus) }
            '^admin/serviceAnnouncement/messages' { if ($script:Fx.messagesDenied) { throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 for GET https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/messages :: {"error":{"code":"UnknownError","message":"Forbidden"}}') }
                # Like the service: oldest posts first, in pages with a link to the next one; a $top in the query caps
                # the whole list and returns no link (found against a real tenant, where only the oldest 100 posts came back)
                $script:Fx.messagesPrefer = [string]$Headers['Prefer']
                $mcAll = @($script:Fx.messages); $mcPage = 5
                if ($Uri -match '\$top=') { return (V @($mcAll | Select-Object -First $mcPage)) }
                $mcSkip = if ($Uri -match '\$skip=(\d+)') { [int]$Matches[1] } else { 0 }
                $mcRes = V @($mcAll | Select-Object -Skip $mcSkip -First $mcPage)
                if ($mcSkip + $mcPage -lt $mcAll.Count) { $mcRes | Add-Member -NotePropertyName '@odata.nextLink' -NotePropertyValue "https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/messages?`$skip=$($mcSkip + $mcPage)" }
                return $mcRes
            }
            '^security/rules/detectionRules' { if ($Uri -notmatch '/v1\.0/') { throw 'detection rules must be read from v1.0 first' }; return (V $script:Fx.detectionRules) }
            '^users\?\$select=id,userPrincipalName,displayName,accountEnabled,userType,assignedPlans' { return (V @($script:Users.Values)) }
            '^identity/conditionalAccess/policies' { return (V $script:Fx.agents.policies) }
            '^policies/identitySecurityDefaultsEnforcementPolicy' { return [pscustomobject]@{ isEnabled = $false } }
            "^deviceManagement/configurationSettings\('([^']+)'\)" { if ($script:Fx.definitions.ContainsKey($Matches[1])) { return $script:Fx.definitions[$Matches[1]] }; throw (New-GapsioHttpException -Status 404 -Message 'nf') }
            "^deviceManagement/configurationPolicies\('([^']+)'\)/settings" { return (V $script:Fx.settings[$Matches[1]]) }
            "^deviceManagement/configurationPolicies\('([^']+)'\)/assignments" { if ($script:Fx.assignmentsByPolicy -and $script:Fx.assignmentsByPolicy.ContainsKey($Matches[1])) { return (V $script:Fx.assignmentsByPolicy[$Matches[1]]) }; return (V $script:Fx.assignments) }
            '^deviceManagement/intents\?' { return (V @()) }
            '^deviceManagement/deviceHealthScripts\?' { return (V $script:Fx.healthScripts) }
            '^deviceManagement/deviceHealthScripts/([^/]+)/deviceRunStates' { return (V $script:Fx.runStates) }
            '^deviceManagement/deviceConfigurations$' { return (V $script:Fx.deviceConfigurations) }
            '^deviceManagement/deviceConfigurations/[^/]+/assignments' { return (V @($script:Fx.assignments[0])) }
            '^groups/([^/?]+)\?\$select=id,displayName' { $id = $Matches[1]; return [pscustomobject]@{ id = $id; displayName = $script:Fx.groups[$id] } }
            '^groups/([^/]+)/transitiveMembers' { return (V $script:Acc.members[$Matches[1]]) }
            '^roleManagement/defender/roleDefinitions' { return (V $script:Acc.roleDefs) }
            '^roleManagement/defender/roleAssignments' { return (V $script:Acc.assignments) }
            '^roleManagement/directory/roleDefinitions\?' { return (V @()) }
            '^roleManagement/directory/roleAssignmentScheduleInstances\?' { return (V @()) }
            '^deviceManagement/compliancePolicies\?' { return (V @()) }
            '^roleManagement/directory/roleAssignments\?' {
                if ($Path -match ' in \(') { throw 'HTTP 400 Multiple roleDefinitionId in filter not supported.' }
                if ($Path -match "roleDefinitionId eq '([^']+)'") { $rid = $Matches[1]; return (V @($script:Acc.entraBypass | Where-Object { $_.roleDefinitionId -eq $rid })) }
                return (V $script:Acc.entraBypass)
            }
            "^identityGovernance/privilegedAccess/group/eligibilityScheduleInstances\?\`$filter=groupId eq '([^']+)'" { return (V $script:Acc.pimGroups[$Matches[1]]) }
            "^identityGovernance/privilegedAccess/group/assignmentScheduleRequests\?\`$filter=groupId eq '([^']+)'" { return (V $script:Acc.pimActivations[$Matches[1]]) }
            '^auditLogs/signIns\?' {
                if ($Uri -match 'signInEventTypes') { return (V @()) }
                if ($Uri -match "authenticationProtocol eq 'deviceCode'|userId eq '") {
                    if ($Uri -notmatch '/beta/' -or $Uri -notmatch 'createdDateTime ge \d{4}-') { throw "sign-in log stage 2 must read beta with a time filter: $Uri" }
                    if ($script:Acc.signInLogDenied) { throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 for GET https://graph.microsoft.com/beta/auditLogs/signIns :: {"error":{"code":"Authentication_RequestFromNonPremiumTenantOrB2CTenant","message":"Tenant does not have a SKU required for this feature"}}') }
                    $script:Acc.signInLogCalls++
                    if ($Uri -match "userId eq '([^']+)'") { return (V @($script:Acc.userSignIns[$Matches[1]])) }
                    return (V $script:Acc.deviceCode)
                }
                if ($Uri -notmatch '80ccca67-54bd-44ab-8625-4b79c4dc7775') { throw 'sign-in filter without Defender portal appId' }
                return (V $script:Acc.signIns)
            }
            '^identityGovernance/entitlementManagement/accessPackages\?' { return (V $script:Acc.aps) }
            '^identityGovernance/entitlementManagement/accessPackages/([^?]+)\?' { return $script:Acc.apDetail[$Matches[1]] }
            '^identityGovernance/entitlementManagement/assignments' { return (V $script:Acc.apAssignments) }
            '^directoryObjects/getByIds' {
                if ($Method -ne 'POST') { throw 'getByIds must be POST' }
                return (V @(foreach ($id in @($Body.ids)) { if ($script:Users.ContainsKey($id)) { $script:Users[$id] } elseif ($script:Acc.groups.ContainsKey($id)) { $script:Acc.groups[$id] } }))
            }
            '^directoryObjects/(.+)$' { $id = $Matches[1]; if ($script:Users.ContainsKey($id)) { return $script:Users[$id] }; if ($script:Acc.groups.ContainsKey($id)) { return $script:Acc.groups[$id] }; throw (New-GapsioHttpException -Status 404 -Message 'nf') }
            '^users\?\$filter=startswith\(displayName,''([^'']*)''\)' { $q = $Matches[1]; return (V @($script:Users.Values | Where-Object { [string]$_.displayName -like "$q*" })) }
            '^groups\?\$filter=startswith\(displayName,''([^'']*)''\)' { $q = $Matches[1]; return (V @($script:Acc.groups.Values | Where-Object { [string]$_.displayName -like "$q*" })) }
            '^users/([^?]+)\?' { return $script:Users[$Matches[1]] }
            "^servicePrincipals\(appId='([^']+)'\)" {
                $rid = $Matches[1]
                $roles = switch ($rid) {
                    'fc780465-2017-40d4-a0c5-307022471b92' { @([pscustomobject]@{ id = 'r-off'; value = 'Machine.Offboard' }, [pscustomobject]@{ id = 'r-read'; value = 'Machine.Read.All' }) }
                    '00000003-0000-0000-c000-000000000000' { @([pscustomobject]@{ id = 'g-hunt'; value = 'ThreatHunting.Read.All' }, [pscustomobject]@{ id = 'g-mail'; value = 'Mail.Read' }) }
                    default { @() }
                }
                return [pscustomobject]@{ id = "res-$rid"; appId = $rid; displayName = $rid; appRoles = $roles }
            }
            '^servicePrincipals/res-([^/]+)/appRoleAssignedTo' {
                $rows = switch ($Matches[1]) {
                    'fc780465-2017-40d4-a0c5-307022471b92' { @([pscustomobject]@{ principalType = 'ServicePrincipal'; principalId = 'sp-auto'; principalDisplayName = 'SOAR automation'; appRoleId = 'r-off' }, [pscustomobject]@{ principalType = 'ServicePrincipal'; principalId = 'sp-wl'; principalDisplayName = 'Gapsio'; appRoleId = 'r-read' }) }
                    '00000003-0000-0000-c000-000000000000' { @([pscustomobject]@{ principalType = 'ServicePrincipal'; principalId = 'sp-wl'; principalDisplayName = 'Gapsio'; appRoleId = 'g-hunt' }, [pscustomobject]@{ principalType = 'ServicePrincipal'; principalId = 'sp-mail'; principalDisplayName = 'Mail app'; appRoleId = 'g-mail' }) }
                    default { @() }
                }
                return (V $rows)
            }
            '^servicePrincipals/(sp-[^/?]+)\?' { $id = $Matches[1]; return [pscustomobject]@{ id = $id; appId = "app-$id"; displayName = $id; appOwnerOrganizationId = (Get-GapsioSetting -Name 'GAPSIO_TENANT_ID'); accountEnabled = $true } }
            "^applications\(appId='app-sp-auto'\)" { return [pscustomobject]@{ id = 'obj-auto'; passwordCredentials = @([pscustomobject]@{ startDateTime = [DateTime]::UtcNow.AddDays(-10).ToString('o'); endDateTime = [DateTime]::UtcNow.AddYears(3).ToString('o') }); keyCredentials = @() } }
            "^applications\(appId='app-sp-wl'\)" { return [pscustomobject]@{ id = 'obj-wl'; passwordCredentials = @(); keyCredentials = @([pscustomobject]@{ startDateTime = [DateTime]::UtcNow.AddDays(-10).ToString('o'); endDateTime = [DateTime]::UtcNow.AddDays(355).ToString('o') }) } }
            '^applications/obj-auto/owners' { return (V @()) }
            '^applications/obj-wl/owners' { return (V @([pscustomobject]@{ id = 'u-alice'; userPrincipalName = 'alice@contoso.com' })) }
            '^identityGovernance/accessReviews/definitions' { return (V @()) }
            '^deviceManagement/mobileThreatDefenseConnectors' { return (V @([pscustomobject]@{ id = 'fc780465-2017-40d4-a0c5-307022471b92'; partnerState = 'enabled'; windowsEnabled = $true; macEnabled = $false; iosEnabled = $true; androidEnabled = $true; lastHeartbeatDateTime = [DateTime]::UtcNow.AddHours(-3).ToString('o') })) }
            '^deviceManagement/deviceCompliancePolicies' { return (V @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.windows10CompliancePolicy'; id = 'cp-win'; displayName = 'Windows compliance'; deviceThreatProtectionEnabled = $true; deviceThreatProtectionRequiredSecurityLevel = 'medium'; assignments = @([pscustomobject]@{ id = 'a1' }) })) }
            '^policies/roleManagementPolicyAssignments' {
                return [pscustomobject]@{ value = @([pscustomobject]@{ policy = [pscustomobject]@{ rules = @(
                                    [pscustomobject]@{ id = 'Enablement_EndUser_Assignment'; enabledRules = @('Justification') },
                                    [pscustomobject]@{ id = 'Expiration_EndUser_Assignment'; maximumDuration = 'PT10H' },
                                    [pscustomobject]@{ id = 'Approval_EndUser_Assignment'; setting = [pscustomobject]@{ isApprovalRequired = $false } }) } }) }
            }
            default { throw "Nicht simulierter Aufruf: $Method $Uri" }
        }
    }
} $fixtures $hunting $access $users $blobs $queue

# ---------------------------------------------------------------- End-to-end
Write-Host '== End-to-end: endpoint' -ForegroundColor Cyan
# Device collections are stored in pages (large fleets); this reassembles the snapshot as the older inline format for the assertions.
function Get-EpSnapshot {
    $s = $blobs['state/endpoint-latest.json'] | ConvertFrom-Json -Depth 64
    foreach ($c in 'devices', 'coverage', 'vulnerabilities') {
        $items = & $mod { param($n, $s) Get-GapsioPagedCollection -Module 'endpoint' -Name $n -Snapshot $s } $c $s
        $s | Add-Member -NotePropertyName $c -NotePropertyValue @($items) -Force
    }
    $s
}
$r1 = Invoke-GapsioEndpointCollection 6>$null
$ep = Get-EpSnapshot
Assert ($null -eq ($blobs['state/endpoint-latest.json'] | ConvertFrom-Json -Depth 64).devices -and $ep.devicesPages.count -eq 5 -and $ep.devicesPages.pages -eq 1) "Devices are paged, not inline (pages=$($ep.devicesPages.pages), count=$($ep.devicesPages.count))"
Assert ($blobs.ContainsKey('state/endpoint-devices/0000.json') -and $blobs.ContainsKey('state/endpoint-devices.tsv') -and $blobs.ContainsKey('state/endpoint-devices-fp.json')) 'Device page, index and fingerprint blobs written'
Assert (($blobs['state/endpoint-devices.tsv'] -split "`n")[0] -like "deviceId`tdeviceName`t*`tchecks`t*`ttags`t*`t_filter`t_search`tpage") 'Device index header'
Assert ($ep.deviceStats.devices -eq 5 -and $ep.deviceStats.charts.os.Windows11 -eq 2 -and $ep.deviceStats.charts.TamperProtection.on -ge 1 -and $ep.deviceStats.groups.Server -eq 2) "deviceStats aggregates (devices=$($ep.deviceStats.devices), Windows11=$($ep.deviceStats.charts.os.Windows11))"
Assert ($ep.warnings.Count -eq 0) "Warnings in the endpoint run: $($ep.warnings -join ' | ')"
Assert ($ep.summary.devices -eq 5) "5 devices expected, $($ep.summary.devices)"
$pe = @($ep.policyExclusions)
Assert ($pe.Count -eq 16) "16 policy exclusions expected, found $($pe.Count): $(($pe | ForEach-Object { "$($_.platform):$($_.type):$($_.value)" }) -join ', ')"
Assert (@($pe | Where-Object { $_.platform -eq 'macOS' -and $_.type -eq 'Process' -and $_.value -eq 'python3' }).Count -eq 1) 'macOS file name exclusion as process'
Assert (@($pe | Where-Object { $_.type -eq 'TamperException' -and $_.value -eq '/usr/local/bin/contoso-agent' -and $_.risk.level -in 'High','Critical' }).Count -eq 1) 'macOS tamper exception detected and rated High'
Assert (@($pe | Where-Object { $_.value -eq 'ABCDE12345' }).Count -eq 0) 'TeamID is not a separate exclusion'
Assert (@($pe | Where-Object { $_.type -eq 'AllowedThreat' -and $_.platform -eq 'macOS' }).Count -eq 1) 'macOS allowedThreats detected'
Assert (@($pe | Where-Object { $_.value -eq 'true' }).Count -eq 0) 'isdirectory=true must not be an exclusion'
Assert (@($pe | Where-Object { $_.platform -eq 'Linux' -and $_.scope -eq 'Global' -and $_.value -eq '/opt/agent' }).Count -eq 1) 'Linux global exclusion detected'
Assert (@($pe | Where-Object { $_.platform -eq 'macOS' -and $_.value -eq '/Users/Shared/tools' }).Count -eq 1) 'macOS exclusion detected'
Assert (@($pe | Where-Object { $_.value -eq 'powershell.exe' -and $_.risk.level -eq 'Critical' }).Count -eq 1) 'powershell.exe Critical'
Assert (@($pe | Where-Object { $_.value -eq 'cmd.exe' -and $_.source -eq 'IntuneLegacy' }).Count -eq 1) 'Legacy exclusion detected'
Assert (@($pe | Where-Object { $_.assignments -contains 'Group: All clients' }).Count -gt 0) 'Assignments with group names'
Assert (@($pe | Where-Object { $_.assignments -contains 'Group: Server' }).Count -eq 0) 'Exclusion group not listed as an assignment as well'
$le = @($ep.localExclusions)
Assert ($le.Count -eq 7) "7 local exclusions expected, $($le.Count)"
Assert (@($le | Where-Object { $_.value -eq 'D:\Temp\' -and -not $_.present }).Count -eq 1) 'Deleted local exclusion marked as removed'
Assert (@($le | Where-Object { $_.origin -eq 'GPO' -and $_.value -eq '.bak' }).Count -eq 1) 'GPO exclusion detected'
Assert (@($le | Where-Object { $_.platform -eq 'macOS' -and $_.type -eq 'AllowedThreat' }).Count -eq 1) 'mdatp threat allowed detected'
Assert (@($ep.indicators).Count -eq 4) 'Allow indicators only'
$f = @($ep.findings)
Assert (@($f | Where-Object { $_.title.en -eq 'Tamper Protection off and local exclusions present' -and $_.deviceName -eq 'WIN-01' }).Count -eq 1) 'Combined finding TP + local for WIN-01'
Assert (@($f | Where-Object { $_.title.en -eq 'Microsoft Defender Antivirus in passive mode' -and $_.deviceName -eq 'WIN-02' }).Count -eq 1) 'Passive mode WIN-02'
# Dependency findings (book-derived: configured but inert)
$dep = @($f | Where-Object { $_.category -eq 'Dependency' })
Assert (@($dep | Where-Object { $_.title.en -match '^Passive mode' -and $_.deviceName -eq 'WIN-02' }).Count -eq 1) 'Dependency: passive mode leaves protections inert (WIN-02)'
Assert (@($dep | Where-Object { $_.title.en -match 'private IP' -and $_.title.en -match '10\.1\.2\.3' }).Count -eq 1) 'Dependency: RFC1918 indicator'
Assert (@($dep | Where-Object { $_.title.en -match 'URL indicator with a path' }).Count -eq 1) 'Dependency: URL path indicator'
Assert (@($dep | Where-Object { $_.title.en -match 'Allow and block indicator' -and $_.title.en -match 'ab12cd' }).Count -eq 1) 'Dependency: allow/block conflict (case-insensitive)'
Assert (@($dep | Where-Object { $_.title.en -eq 'File indicators without EnableFileHashComputation' }).Count -eq 1) 'Dependency: file hash computation'
Assert (@($dep | Where-Object { $_.title.en -match 'cloud block level below High' }).Count -eq 0) 'Dependency: no block-level finding when cloudblocklevel_2 is set'
Assert (@($dep | Where-Object { $_.deviceName -eq 'MAC-01' -or $_.deviceName -eq 'LNX-01' }).Count -eq 0) 'Dependency: Windows-only device findings'
# Update findings (platform age vs. fleet, signature age, rings)
$upd = @($f | Where-Object { $_.category -eq 'Updates' })
Assert (@($upd | Where-Object { $_.title.en -match 'supported window' -and $_.deviceName -eq 'WIN-02' -and $_.severity -eq 'Medium' }).Count -eq 1) 'Updates: WIN-02 platform 5 releases behind'
Assert (@($upd | Where-Object { $_.title.en -match 'supported window' -and $_.deviceName -ne 'WIN-02' }).Count -eq 0) 'Updates: SRV-01 (N-1) and WIN-01 (newest) not flagged'
Assert (@($upd | Where-Object { $_.title.en -match 'Security intelligence older' -and $_.deviceName -eq 'WIN-02' -and $_.severity -eq 'High' }).Count -eq 1) 'Updates: WIN-02 signatures 10 days old'
Assert (@($upd | Where-Object { $_.title.en -match 'Security intelligence older' }).Count -eq 1) 'Updates: only one signature-age finding'
Assert (@($upd | Where-Object { $_.title.en -match 'update rings' }).Count -eq 0) 'Updates: ring findings suppressed for small fleets'
# Inventory findings (grouping, duplicates, management channel, eternal audit)
$inv = @($f | Where-Object { $_.category -eq 'Inventory' })
Assert (@($ep.devices | Where-Object { $_.deviceName -eq 'WIN-01' -and $_.managedBy -eq 'Intune' }).Count -eq 1) 'Inventory: ManagedBy collected from DeviceInfo'
Assert (@($inv | Where-Object { $_.title.en -match 'device group|Duplicate|management channel' }).Count -eq 0) 'Inventory: clean fixture -> no grouping/duplicate/unmanaged findings'
Assert (@($inv | Where-Object { $_.title.en -match '^ASR rule in audit mode for 1\d\d\+ days' }).Count -eq 1) 'Inventory: eternal audit for pol-asr (psexec-wmi), not for the 59-day-old pol-win'
Assert (@($inv | Where-Object { $_.title.en -eq 'Linux antivirus in audit mode' -and $_.title.de -eq 'Linux-Antivirus im Audit-Modus' -and $_.detail.en -match 'Linux AV' -and $_.detail.en -match 'Group: All clients' }).Count -eq 1) 'Inventory: Linux antivirus audit mode preview finding'
Assert (@($inv | Where-Object { $_.title.en -eq 'Linux tamper protection in audit mode' -and $_.detail.en -match 'Linux AV' -and $_.detail.en -match 'Group: All clients' }).Count -eq 1) 'Inventory: Linux tamper audit mode preview finding'
Assert (@($f | Where-Object { $_.title.en -match 'Tamper' -and $_.deviceName -eq 'MAC-01' }).Count -eq 1) 'macOS tamper finding'
# Fleet (tags, internet-facing, TVM exclusion, troubleshooting mode, tampering attempts, inactive devices)
$flt = @($f | Where-Object { $_.category -eq 'Fleet' })
$dw1 = @($ep.devices | Where-Object { $_.deviceName -eq 'WIN-01' })[0]; $ds1 = @($ep.devices | Where-Object { $_.deviceName -eq 'SRV-01' })[0]

# Policy exclusions per device: policy platform is a family ("Windows"), device OS a product ("Windows11", "WindowsServer2025")
& $mod {
    param($A)
    $devs = @{}
    foreach ($p in @(@('w11', 'Windows11'), @('srv', 'WindowsServer2025'), @('mac', 'macOS'))) { $devs[$p[0]] = New-GapsioDevice -Id $p[0] -Name $p[0] -Os $p[1] }
    $xs = @([pscustomobject]@{ policyId = 'pw'; platform = 'Windows'; assigned = $true; value = 'C:\a' }, [pscustomobject]@{ policyId = 'pw'; platform = 'Windows'; assigned = $true; value = 'C:\b' },
        [pscustomobject]@{ policyId = 'pm'; platform = 'macOS'; assigned = $true; value = '/tmp' })
    $tg = @{ pw = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }); pm = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }) }
    Set-GapsioDevicePolicyExclusions -Devices $devs -Exclusions $xs -Targets $tg
    & $A ($devs['w11'].policyExclusions -eq 2 -and $devs['srv'].policyExclusions -eq 2 -and $devs['mac'].policyExclusions -eq 1) "Policy exclusions per device match by platform family (w11=$($devs['w11'].policyExclusions), srv=$($devs['srv'].policyExclusions), mac=$($devs['mac'].policyExclusions))"
} ${function:Assert}
Assert (@($dw1.tags) -contains 'Finance Dept' -and @($dw1.tags) -contains 'VIP' -and @($ds1.tags) -contains 'DMZ' -and $dw1.internetFacing -eq $false -and $ds1.internetFacing -eq $true) "Fleet: tags and internet-facing parsed (WIN-01: $(@($dw1.tags) -join ','))"
Assert ($dw1.troubleshooting30d -eq 4 -and -not $dw1.troubleshootingActive -and $dw1.tampering30d -eq 3) 'Fleet: troubleshooting/tampering counters on WIN-01'
Assert (@($flt | Where-Object { $_.title.en -eq 'Internet-facing device with high exposure' -and $_.deviceName -eq 'SRV-01' -and $_.severity -eq 'Medium' }).Count -eq 1) 'Fleet: internet-facing + high exposure (SRV-01)'
Assert (@($flt | Where-Object { $_.title.en -eq 'Troubleshooting mode active' -and $_.deviceName -eq 'WIN-02' -and $_.severity -eq 'High' }).Count -eq 1) 'Fleet: troubleshooting mode active (started 1h ago)'
Assert (@($flt | Where-Object { $_.title.en -match '^Troubleshooting mode used 4 times' -and $_.deviceName -eq 'WIN-01' }).Count -eq 1) 'Fleet: repeated troubleshooting mode'
Assert (@($flt | Where-Object { $_.title.en -eq '3 tampering attempt(s) in 30 days' -and $_.deviceName -eq 'WIN-01' -and $_.severity -eq 'High' }).Count -eq 1) 'Fleet: tampering on device with tamper protection off -> High'
Assert (@($flt | Where-Object { $_.title.en -eq '12 tampering attempt(s) in 30 days' -and $_.deviceName -eq 'SRV-01' -and $_.severity -eq 'High' }).Count -eq 1) 'Fleet: 10+ tampering attempts -> High'
Assert (@($flt | Where-Object { $_.title.en -eq '1 device(s) excluded from Vulnerability Management' -and $_.detail.en -match 'WIN-02' -and $_.detail.en -match 'Duplicate device' }).Count -eq 1) 'Fleet: TVM-excluded devices'
Assert (@($flt | Where-Object { $_.title.en -match 'without a device tag' }).Count -eq 0) 'Fleet: tag finding suppressed for small fleets'
Assert (@($flt | Where-Object { $_.title.en -eq '1 device(s) inactive for 90+ days still in the inventory' -and $_.detail.en -match 'OLD-09' }).Count -eq 1) 'Fleet: inactive devices from MDE API'
Assert ($ep.summary.fleet.internetFacingHigh -eq 1 -and $ep.summary.fleet.tampering30d -eq 2 -and $ep.summary.fleet.troubleshootingActive -eq 1 -and $ep.summary.fleet.tvmExcluded -eq 1 -and $ep.summary.fleet.tagged -eq 2 -and $ep.summary.fleet.inactive90d -eq 1) "Fleet summary ($($ep.summary.fleet | ConvertTo-Json -Compress))"
Assert (@($ep.inactiveDevices).Count -eq 1 -and $ep.inactiveDevices[0].deviceName -eq 'OLD-09') 'Fleet: inactive devices in snapshot'
# Hygiene: scans, connectivity, WSL, threat actions, ASR telemetry, end of support
Assert (@($flt | Where-Object { $_.title.en -eq '1 device(s) without a quick scan in 14 days' -and $_.detail.en -match 'WIN-01' }).Count -eq 1) 'Hygiene: quick scan older than 14 days (WIN-01)'
Assert (@($flt | Where-Object { $_.title.en -eq '1 device(s) never completed a full scan' -and $_.detail.en -match 'SRV-01' }).Count -eq 1) 'Hygiene: never a full scan (SRV-01)'
Assert (@($flt | Where-Object { $_.title.en -eq '1 device(s) still on standard connectivity' -and $_.detail.en -match 'SRV-01' }).Count -eq 1) 'Hygiene: standard connectivity (SRV-01)'
Assert (@($flt | Where-Object { $_.title.en -eq '1 device(s) run WSL without the Defender plug-in' -and $_.detail.en -match 'WIN-01' }).Count -eq 1) 'Hygiene: WSL without plug-in'
Assert (@($ep.findings | Where-Object { $_.title.en -eq 'Detected threats are allowed to run' -and $_.deviceName -eq 'WIN-01' -and $_.severity -eq 'High' }).Count -eq 1) 'Hygiene: ThreatIdDefaultAction = Allow (registry)'
Assert (@($flt | Where-Object { $_.title.en -eq "High-risk browser extension 'Free VPN Unlimited' on 2 device(s)" -and $_.severity -eq 'Medium' -and $_.detail.en -match 'Chrome/Edge' -and $_.detail.en -match 'WIN-01, WIN-02' -and $_.deviceCount -eq 2 }).Count -eq 1) 'Hygiene: high-risk browser extension aggregated per extension'
$obf = @($ep.asrRules | Where-Object { $_.id -eq 'obfuscated' })[0]
Assert ($obf.telemetry.audited -eq 4 -and @($obf.telemetry.topAudited) -contains 'powershell.exe (4)') 'ASR telemetry attached to rule (obfuscated: 4 audit events)'
$eos = & $mod {
    @(
        (Get-GapsioOsSupportState -Device ([pscustomobject]@{ os = 'Windows10'; osBuild = '19045' }) -NewestMacMajor 0).name,
        [string](Get-GapsioOsSupportState -Device ([pscustomobject]@{ os = 'Windows10'; osBuild = '17763' }) -NewestMacMajor 0),
        (Get-GapsioOsSupportState -Device ([pscustomobject]@{ os = 'Windows11'; osBuild = '22621' }) -NewestMacMajor 0).name,
        [string](Get-GapsioOsSupportState -Device ([pscustomobject]@{ os = 'Windows11'; osBuild = '26100' }) -NewestMacMajor 0),
        (Get-GapsioOsSupportState -Device ([pscustomobject]@{ os = 'macOS'; osVersion = '13.6' }) -NewestMacMajor 26).name,
        [string](Get-GapsioOsSupportState -Device ([pscustomobject]@{ os = 'macOS'; osVersion = '15.6' }) -NewestMacMajor 26),
        (Get-GapsioOsSupportState -Device ([pscustomobject]@{ os = 'WindowsServer2012R2'; osBuild = '9600' }) -NewestMacMajor 0).name)
}
Assert ($eos[0] -eq 'Windows 10' -and -not $eos[1] -and $eos[2] -eq 'Windows 11 22H2' -and -not $eos[3] -and $eos[4] -eq 'macOS 13' -and -not $eos[5] -and $eos[6] -eq 'Windows Server 2012 R2') "End of support: Win10 22H2 yes, LTSC 2019 no, Win11 22H2 yes, 24H2 no, macOS n-3 yes, n-2 no, 2012 R2 yes ($($eos -join ' | '))"
$auditF = & $mod { Get-GapsioDefenderAuditFindings -Audit ([pscustomobject]@{ summary = [pscustomobject]@{ events = @(
                    [pscustomobject]@{ kind = 'Offboarding'; operation = 'DownloadOffboardingPkg'; user = 'eve@contoso.com'; at = '2026-10-01T10:00:00Z' },
                    [pscustomobject]@{ kind = 'LiveResponse'; operation = 'RunLiveResponseSession'; user = 'bob@contoso.com'; at = '2026-10-02T10:00:00Z' }) } }) }
Assert (@($auditF | Where-Object { $_.title.en -eq 'Offboarding package downloaded 1 time(s) in 30 days' -and $_.detail.en -match 'eve@' }).Count -eq 1 -and @($auditF | Where-Object { $_.title.en -like '1 live response action(s) by 1 person(s)*' }).Count -eq 1) 'Audit log: offboarding download and live response findings'
$scanAge = & $mod { Get-GapsioScanAge -ScanResults ('{"Quick":{"Timestamp":"' + [DateTime]::UtcNow.AddDays(-3).ToString('o') + '"}}') -Kind 'Quick' }
Assert ($scanAge -eq 3) "Scan age from AvScanResults ($scanAge)"
$cov = @($ep.findings | Where-Object { $_.category -eq 'Coverage' })
Assert (@($cov | Where-Object { $_.title.en -eq 'Defender connector off for 1 platform(s) in use' -and $_.detail.en -match 'macOS' }).Count -eq 1) 'Intune connector: macOS toggle off while macOS devices exist'
Assert (@($cov | Where-Object { $_.title.en -eq 'Defender device risk not part of compliance for 1 platform(s)' -and $_.detail.en -match 'macOS' }).Count -eq 1) 'Compliance: no macOS policy with machine risk score'
Assert (@($cov | Where-Object { $_.title.en -eq '1 compliance policy(ies) tolerate medium or high device risk' }).Count -eq 1) 'Compliance: Windows policy allows medium risk'
# Third-party AV/EDR (software inventory)
$dw2 = @($ep.devices | Where-Object { $_.deviceName -eq 'WIN-02' })[0]
Assert (@($dw1.thirdPartyAv) -contains 'CrowdStrike Falcon Sensor' -and @($dw2.thirdPartyAv) -contains 'SentinelOne Sentinel Agent' -and @($ds1.thirdPartyAv).Count -eq 0) 'Fleet: third-party products parsed (JSON string and array)'
Assert (@($flt | Where-Object { $_.title.en -eq 'Third-party AV/EDR alongside active Defender Antivirus' -and $_.deviceName -eq 'WIN-01' -and $_.severity -eq 'Medium' }).Count -eq 1) 'Fleet: third-party AV + Defender active -> Medium (WIN-01)'
Assert (@($flt | Where-Object { $_.title.en -eq 'Third-party AV/EDR alongside active Defender Antivirus' -and $_.deviceName -eq 'WIN-02' }).Count -eq 0) 'Fleet: no double-AV finding when Defender is passive (WIN-02)'
Assert (@($flt | Where-Object { $_.title.en -eq '2 onboarded device(s) with a third-party AV/EDR product' -and $_.deviceCount -eq 2 -and $_.detail.en -match 'CrowdStrike \(1\)' -and $_.detail.en -match '1 device\(s\) run Defender in passive' }).Count -eq 1) 'Fleet: aggregated third-party AV finding'
Assert ($ep.summary.fleet.thirdPartyAv -eq 2) 'Fleet summary: thirdPartyAv count'
# ASR
$asr = @{}; foreach ($x in $ep.asrRules) { $asr[$x.id] = $x }
Assert (@($ep.asrRules).Count -eq 19) "19 ASR rules expected, $(@($ep.asrRules).Count)"
Assert ($asr['office-child'].status -eq 'Conflict') "office-child conflict (Warn vs. Block), is $($asr['office-child'].status)"
Assert ($asr['lsass'].status -eq 'DeviceDeviation' -and $asr['lsass'].belowMinimum -eq 1 -and $asr['lsass'].effective.Block -eq 2) "lsass: 1 device below target, 2 Block (InfoGathering before TVM), is $($asr['lsass'].status) $($asr['lsass'].belowMinimum) $($asr['lsass'].effective.Block)"
Assert ($asr['vulnerable-driver'].status -eq 'NotConfigured' -and $asr['vulnerable-driver'].belowMinimum -eq 3) "vulnerable-driver not configured, 3 devices below target, is $($asr['vulnerable-driver'].status)/$($asr['vulnerable-driver'].belowMinimum)"
Assert ($asr['obfuscated'].status -eq 'BlockRecommended') "obfuscated: Audit meets the minimum, is $($asr['obfuscated'].status)"
Assert ($asr['psexec-wmi'].configured[0].mode -eq 'Audit') 'psexec-wmi configured Audit'
Assert ($asr['webshell'].effective.NotApplicable -eq 2 -and $asr['webshell'].effective.Block -eq 1) 'Webshell: Clients n/a, Server Block'
$ag = @{}; foreach ($x in $ep.asrGroups) { $ag[$x.group] = $x }
Assert ($ag['Clients'].devices -eq 2 -and $ag['Server'].devices -eq 1 -and $ag['Clients'].rules.lsass.below -eq 1) 'ASR per device group (Windows only)'
Assert (@($pe | Where-Object { $_.type -eq 'ASR' -and $_.scope -eq 'ASR' -and $_.asrRule -eq 'office-child' -and $_.value -eq 'C:\Program Files\Addin\addin.exe' }).Count -eq 1) 'Per-rule ASR exclusion detected'
Assert (@($f | Where-Object { $_.category -eq 'ASR' -and $_.title.en -match 'conflict' }).Count -eq 1) 'Finding ASR conflict'
Assert (@($f | Where-Object { $_.category -eq 'ASR' -and $_.title.en -match 'not configured: Block abuse' }).Count -eq 1) 'Finding ASR not configured'
$dWin1 = @($ep.devices | Where-Object { $_.deviceId -eq 'd-win1' })[0]
Assert ($dWin1.asr.lsass -eq 'Block' -and $dWin1.asr.'psexec-wmi' -eq 'Audit') 'Device: ASR modes (InfoGathering + TVM fallback)'
# Linux
Assert (@($pe | Where-Object { $_.platform -eq 'Linux' -and $_.value -eq '/srv/app' -and $_.scope -eq 'Global' }).Count -eq 1) 'Linux: scopes [epp, global] -> Global'
Assert (@($pe | Where-Object { $_.platform -eq 'Linux' -and $_.value -eq '/home/*/git' -and $_.scope -eq 'AV' }).Count -eq 1) 'Linux: scopes [epp] -> AV'
Assert (@($pe | Where-Object { $_.value -in 'epp', 'global' }).Count -eq 0) 'Linux: scope values are not exclusions'
Assert (@($f | Where-Object { $_.title.en -eq 'Defender weakened locally: real-time-protection = disabled' -and $_.deviceName -eq 'LNX-01' }).Count -eq 1) 'Linux: mdatp config real-time-protection disabled'
Assert (@($f | Where-Object { $_.title.en -match 'behavior-monitoring' }).Count -eq 0) 'Linux: re-enabled later -> no finding'
Assert (@($f | Where-Object { $_.title.en -eq 'Managed Defender configuration changed locally' }).Count -eq 1) 'Linux: mdatp_managed.json changed'
Assert ($ep.summary.edrExclusions -ge 3) "EDR-effective exclusions counted ($($ep.summary.edrExclusions))"
Assert (@($f | Where-Object { $_.category -eq 'Indicator' -and $_.title.en -match 'CertificateThumbprint' }).Count -eq 1) 'Certificate indicator'
$b = @{}; foreach ($x in $ep.baseline) { $b[$x.id] = $x }
Assert ($b['cloud-block-level'].status -eq 'OK') "cloud-block-level OK, is $($b['cloud-block-level'].status)"
Assert ($b['pua-protection'].status -eq 'Deviation') "PUA deviation (Audit), is $($b['pua-protection'].status)"
Assert ($b['disable-local-admin-merge'].status -eq 'NotConfigured') 'DisableLocalAdminMerge not configured'
Assert ($b['tamper-protection'].status -eq 'DeviceDeviation' -and $b['tamper-protection'].effective.bad -eq 1) 'Tamper effective: 1 device bad (Windows only)'
Assert ($b['running-mode'].effective.bad -eq 1) 'Running mode: 1 device passive'
Assert ($b['mac-tamper-protection'].status -eq 'Deviation') "macOS tamper audit -> Deviation, is $($b['mac-tamper-protection'].status)"
Assert ($b['mac-enforcement-level'].status -eq 'OK') "macOS real_time OK, is $($b['mac-enforcement-level'].status)"
Assert ($b['mac-exclusions-merge-policy'].status -eq 'Deviation') "macOS merge -> Deviation, is $($b['mac-exclusions-merge-policy'].status)"
Assert ($b['mac-pua'].status -eq 'Deviation') "macOS PUA audit (archive_bomb block does not count) -> Deviation, is $($b['mac-pua'].status)"
Assert ($b['mac-network-protection'].status -eq 'Deviation') "macOS network protection disabled -> Deviation, is $($b['mac-network-protection'].status)"
Assert ($b['mac-cloud'].status -eq 'OK') "macOS cloud enabled -> OK, is $($b['mac-cloud'].status)"
Assert ($b['linux-enforcement-level'].status -eq 'Deviation' -and $b['linux-enforcement-level'].configured[0].value -match 'audit') "Linux enforcementLevel audit -> Deviation (display name), is $($b['linux-enforcement-level'].status) / $($b['linux-enforcement-level'].configured[0].value)"
Assert ($b['linux-exclusions-merge-policy'].status -eq 'OK') "Linux mergePolicy admin_only -> OK, is $($b['linux-exclusions-merge-policy'].status)"
Assert ($b['linux-tamper-protection'].status -in 'NoData', 'OK', 'DeviceDeviation' -and -not $b['linux-tamper-protection'].configured.Count) "Linux tamper is effective-only (no Settings Catalog setting), is $($b['linux-tamper-protection'].status)"
Assert ($b['linux-enforcement-level'].definitionId -eq 'linux_mdatp_managed_antivirusengine_enforcementlevel') 'Linux checks carry the exact Settings Catalog ID'
Assert ($b['mac-cloud-block-level'].status -eq 'NotConfigured') "macOS cloud block level not configured, is $($b['mac-cloud-block-level'].status)"
Assert (@($ep.seenDefenderSettings | Where-Object { $_ -match 'smartscreen' }).Count -eq 0) 'Edge SmartScreen (mac) ignored'
Assert (@($ep.seenDefenderSettings | Where-Object { $_ -match 'edge' }).Count -eq 0) 'Edge settings ignored'
Assert ($ep.isFirstRun -eq $true) 'First run flagged'
$viaPs = @($le | Where-Object { $_.value -eq 'C:\Users\Public\GapsioTest' })
Assert ($viaPs.Count -eq 1 -and $viaPs[0].addedBy.process -eq 'powershell.exe' -and $viaPs[0].addedBy.commandLine -match 'Add-MpPreference') "Caller of Add-MpPreference detected instead of MsMpEng.exe (is: $($viaPs[0].addedBy.process))"
Assert (@($pe | Where-Object { $_.platform -eq 'Linux' -and $_.assigned -eq $false }).Count -eq 1) 'Unassigned Linux policy detected'
Assert (@($pe | Where-Object { $_.platform -eq 'Windows' -and $_.assigned -eq $true }).Count -ge 1) 'Windows policy detected as assigned'

# Posture checks (Posture.ps1): policy conflicts, device control, attack disruption readiness, detection rules
$epf = @($ep.findings)
# Exploitable vulnerabilities correlated with the device protection state
$vs = $ep.summary.vulnerabilities; $vl = @($ep.vulnerabilities)
function Cve { param($id) @($vl | Where-Object { $_.cveId -eq $id })[0] }
Assert ($vs.state -eq 'ok' -and $vs.correlated -and $vs.cves -eq 5 -and $vs.exploitable -eq 3 -and $vs.listed -eq 4 -and -not $vs.truncated -and $vs.devicesAffected -eq 4) "Vulnerability summary: $($vs | ConvertTo-Json -Compress)"
Assert ($blobs.ContainsKey('state/endpoint-vulnerabilities/0000.json') -and $ep.vulnerabilitiesPages.count -eq 4 -and $null -eq ($blobs['state/endpoint-latest.json'] | ConvertFrom-Json -Depth 64).vulnerabilities) 'Vulnerabilities are paged like devices'
$c1 = Cve 'CVE-2099-0001'
Assert ($c1.findingSeverity -eq 'High' -and $c1.weakenedDevices -eq 1 -and @($c1.weakenedReasons) -contains 'TamperOff' -and $c1.affected[0].deviceName -eq 'WIN-01' -and $c1.priority -eq 75 -and @($c1.cveTags) -contains 'ZeroDay' -and $c1.update -eq 'KB5099001') "Exploit on a device with Tamper Protection off: High, priority 75 ($($c1 | ConvertTo-Json -Compress -Depth 5))"
$c2 = Cve 'CVE-2099-0002'
Assert ($c2.findingSeverity -eq 'High' -and $c2.internetFacingDevices -eq 1 -and $c2.highValueDevices -eq 1 -and $null -eq $c2.update -and $c2.ageDays -eq 5) "Exploit on an internet-facing high-value server: High although only 5 days old ($($c2 | ConvertTo-Json -Compress -Depth 5))"
$c3 = Cve 'CVE-2099-0003'
Assert (-not $c3.exploit -and $null -eq $c3.findingSeverity -and $c3.priority -lt 40) 'Not exploitable: listed, but no finding'
$c4 = Cve 'CVE-2099-0004'
Assert ($vl[0].priority -ge $vl[1].priority -and $vl[-1].cveId -eq 'CVE-2099-0003') 'Vulnerabilities sorted by priority'
$vf = @($epf | Where-Object { $_.category -eq 'Vulnerability' })
$vf1 = @($vf | Where-Object { $_.subject -eq 'vuln|CVE-2099-0001' })[0]
Assert ($vf1 -and $vf1.severity -eq 'High' -and $vf1.title.en -eq 'Exploitable CVE-2099-0001 on devices with weakened protection' -and $vf1.detail.en -match 'WIN-01 \(Tamper Protection off' -and $vf1.detail.de -match 'Tamper Protection aus' -and $vf1.recommendation.en -match '^Install KB5099001' -and $vf1.deviceCount -eq 1 -and $vf1.key -eq (& $mod { Get-GapsioHash 'find|Vulnerability|vuln|CVE-2099-0001|' })) "High finding for CVE-2099-0001 with device, reason, update and a CVE-based key ($($vf1.detail.en))"
$vf2 = @($vf | Where-Object { $_.subject -eq 'vuln|CVE-2099-0002' })[0]
Assert ($vf2 -and $vf2.severity -eq 'High' -and $vf2.detail.en -match 'Internet-facing: SRV-01\.' -and $vf2.recommendation.en -match 'lists no security update') 'High finding for the internet-facing exploit without a listed update'
Assert (@($vf | Where-Object { $_.subject -eq 'vuln|CVE-2099-0003' }).Count -eq 0) 'No finding for the CVE without exploit'
Assert ($c4.findingSeverity -eq 'Medium' -and @($vf | Where-Object { $_.subject -eq 'vuln|CVE-2099-0004' -and $_.severity -eq 'Medium' -and $_.title.en -match 'unpatched for 90 days' }).Count -eq 1) "Exploit older than 30 days on a device without weakened protection: Medium ($($c4 | ConvertTo-Json -Compress -Depth 5))"
$w1 = @($ep.devices | Where-Object { $_.deviceName -eq 'WIN-01' })[0]; $w2 = @($ep.devices | Where-Object { $_.deviceName -eq 'WIN-02' })[0]
Assert ($w1.exploitableCves -eq 1 -and $w1.cves[0].cveId -eq 'CVE-2099-0001' -and $w2.exploitableCves -eq 0 -and @($w2.cves).Count -eq 0) 'Device records carry their listed CVEs'
$pc = @($ep.policyConflicts)
Assert ($pc.Count -eq 2 -and $ep.summary.policyConflicts -eq 2) "Two settings in conflict (same devices, different values), found $($pc.Count)"
$c1 = @($pc | Where-Object { $_.setting -eq 'avgcpuloadfactor' })[0]
Assert ($c1.devices -eq 3 -and $c1.overlap -eq 'Devices' -and @($c1.values).Count -eq 2 -and (@($c1.values | ForEach-Object value) -join ',') -eq '20,50' -and $c1.values[0].policies[0].name -eq 'MDAV Scan Settings Pilot') 'Conflict: number setting, 3 Windows devices, both policies named'
Assert (@($pc | Where-Object { $_.setting -match 'allowarchivescanning|cloudblocklevel|attacksurfacereduction' }).Count -eq 0) 'Same value in both policies, or policies for different devices: no conflict'
Assert (@($epf | Where-Object { $_.category -eq 'Conflict' -and $_.severity -eq 'Medium' -and $_.title.en -eq '2 Defender setting(s) reach the same devices with different values' -and $_.detail.en -match 'might|may not be applied' }).Count -eq 1) 'Conflict finding (one, aggregated)'
$dcx = $ep.deviceControl
Assert ($dcx.usage -eq 'ok' -and $dcx.summary.assignedPolicies -eq 1 -and $dcx.summary.usbDevices -eq 3 -and $dcx.summary.usbWithoutPolicy -eq 2 -and $dcx.summary.denied -eq 3) "Device control summary ($($dcx.summary | ConvertTo-Json -Compress))"
Assert (@($dcx.devices | Where-Object { $_.deviceName -eq 'WIN-01' -and $_.hasPolicy -eq $true -and $_.policies -contains 'Device Control Pilot' -and $_.triggers -eq 7 }).Count -eq 1) 'WIN-01 is in the pilot group: device control policy reaches it'
Assert (@($dcx.devices | Where-Object { $_.deviceName -eq 'WIN-02' -and $_.hasPolicy -eq $false -and $_.mounts -eq 5 }).Count -eq 1) 'WIN-02 mounts USB drives without a policy'
Assert (@($epf | Where-Object { $_.category -eq 'DeviceControl' -and $_.title.en -eq 'USB storage used on 2 device(s) without a device control policy' -and $_.detail.en -match 'WIN-02 \(5\)' -and $_.detail.en -notmatch 'WIN-01' }).Count -eq 1) 'Device control finding lists only devices without a policy'
Assert (@($ep.policies | Where-Object { $_.name -eq 'Device Control Pilot' }).Count -eq 1) 'Device control policy is collected'
$dis = $ep.disruption
function Chk { param($id) @($dis.checks | Where-Object { $_.id -eq $id })[0] }
Assert ((Chk 'sense').status -eq 'Gap' -and (Chk 'sense').count -eq 1 -and (Chk 'sense').total -eq 3 -and (Chk 'sense').devices[0] -match '^WIN-02 \(10\.8295') 'Disruption: one of three Windows devices below Sense 10.8470'
Assert ((Chk 'mdi').status -eq 'OK' -and (Chk 'onboarding').status -eq 'Gap') 'Disruption: Defender for Identity signals present, coverage gaps reported'
Assert (@($dis.checks | Where-Object { $_.status -eq 'NotMeasurable' } | ForEach-Object id) -join ',' -eq 'discovery,automation,exclusions' -and (Chk 'exclusions').where.en -match 'Automated response') 'Disruption: what Microsoft does not expose is "not measurable" with the portal path'
Assert ($dis.eventsStatus -eq 'ok' -and $dis.summary.events30d -eq 17 -and $dis.events[0].actionType -eq 'ContainedUserLogonBlocked') 'Disruption events of the last 30 days'
Assert (@($epf | Where-Object { $_.category -eq 'Response' -and $_.title.en -eq 'Contain User cannot be enforced on 1 Windows device(s)' }).Count -eq 1) 'Disruption finding for old Sense agents'
$dr = @($ep.detectionRules)
function Rule { param($n) @($dr | Where-Object { $_.name -eq $n })[0] }
Assert ($ep.detectionRulesStatus -eq 'ok' -and $dr.Count -eq 4 -and $dr[0].status -eq 'autoDisabled' -and $ep.summary.detectionRulesOff -eq 2) 'Detection rules: four rules, automatically disabled first'
Assert ((Rule 'Encoded PowerShell from Office').alerts30d -eq 4 -and ((Rule 'Encoded PowerShell from Office').impactActions -join ',') -eq 'isolateDevices' -and (Rule 'Encoded PowerShell from Office').frequency -eq 'PT1H') 'Detection rule: alerts matched by title (case-insensitive), impact actions, frequency'
Assert ($null -eq (Rule 'New local administrator on server').alerts30d -and (Rule 'New local administrator on server').status -eq 'enabled' -and (Rule 'New local administrator on server').lastRun.errorCode -eq 'queryTimeout' -and ((Rule 'New local administrator on server').deviceGroups -join ',') -eq 'Server') 'Detection rule: dynamic title gives no alert count; isEnabled and lastRunDetails still understood'
Assert (@($epf | Where-Object { $_.category -eq 'Detection' }).Count -eq 4 -and @($epf | Where-Object { $_.category -eq 'Detection' -and $_.severity -eq 'High' -and $_.title.en -match 'switched off automatically' -and $_.detail.en -match 'LSASS' }).Count -eq 1) 'Detection findings: auto-disabled (High), failed, disabled, automatic actions'

Write-Host '== End-to-end: protection features, coverage, exclusion usage' -ForegroundColor Cyan
$dWin2 = @($ep.devices | Where-Object { $_.deviceId -eq 'd-win2' })[0]
Assert ($dWin1.checks.NetworkProtection -eq 'BAD' -and $dWin2.checks.NetworkProtection -eq 'GOOD' -and $dWin1.checks.EdrBlockMode -eq 'GOOD') 'Network protection and EDR block mode per device (TVM by name)'
$dWin3 = @($ep.devices | Where-Object { $_.deviceId -eq 'd-win3' })[0]
Assert ($dWin3.checks.NetworkProtection -eq 'GOOD' -and $dWin3.networkProtectionSource -eq 'EventsBlock' -and -not $dWin1.networkProtectionSource) 'Network protection from block events when TVM has no assessment; TVM wins'
$npb = @($ep.baseline | Where-Object { $_.id -eq 'network-protection' })[0]
Assert ($npb.effective.check -eq 'NetworkProtection' -and $npb.effective.bad -eq 1 -and $npb.effective.good -eq 2) "Baseline network protection effective 1 bad / 2 good (TVM + events) ($($npb.effective.bad)/$($npb.effective.good))"
$cov = @($ep.coverage)
Assert (@($cov | Where-Object { $_.deviceName -eq 'LAPTOP-NEW' -and $_.status -eq 'NotOnboarded' -and $_.source -eq 'Intune' }).Count -eq 1) 'Coverage: Intune device not in Defender'
Assert (@($cov | Where-Object { $_.deviceName -in 'LAPTOP-RETIRED', 'iPhone', 'WIN-01' }).Count -eq 0) 'Coverage: stale, mobile and onboarded devices are not gaps'
Assert (@($cov | Where-Object { $_.deviceName -eq 'OLD-01' -and $_.status -eq 'SensorInactive' }).Count -eq 1) 'Coverage: onboarded device without recent data = sensor inactive'
Assert (@($cov | Where-Object { $_.deviceName -eq 'PRINTER-7' -and $_.status -eq 'CanBeOnboarded' }).Count -eq 1) 'Coverage: device discovery'
Assert (@($cov | Where-Object { $_.deviceId -eq 'd-disc2' }).Count -eq 0) 'Coverage: stale discovery row of an onboarded host (FQDN) is suppressed'
Assert ($dWin1.intuneDeviceId -eq 'int-win1') 'Intune device ID on the Defender device (deep link)'
Assert (@($f | Where-Object { $_.category -eq 'Coverage' -and $_.title.en -notmatch 'connector|compliance|Conditional Access' }).Count -eq 3 -and $ep.summary.coverageGaps -eq 2 -and $ep.summary.discoveredDevices -eq 1) "Coverage findings and summary ($($ep.summary.coverageGaps)/$($ep.summary.discoveredDevices))"
$ps = @($pe | Where-Object { $_.value -eq 'powershell.exe' })[0]
$svc = @($pe | Where-Object { $_.value -eq 'C:\Program Files\Vendor\svc.exe' })[0]
$wild = @($pe | Where-Object { $_.value -like '*`**' })[0]
Assert ($ps.usage -eq 'Used' -and $ps.usageHits -eq 1234) 'Usage: process exclusion seen in Advanced Hunting'
Assert ($svc.usage -eq 'Unused' -and $svc.usageHits -eq 0) 'Usage: process path without activity = unused'
Assert ($wild.usage -eq 'NotChecked') 'Usage: wildcard values are not checked'
Assert ($ep.summary.unusedExclusions -ge 1 -and @($f | Where-Object { $_.category -eq 'Hygiene' }).Count -eq 1) "Usage: summary and one hygiene finding ($($ep.summary.unusedExclusions))"
$uq = & $mod { @($script:HuntQueries | Where-Object { $_ -match '// GapsioUsage' })[0] }
Assert ($uq -match 'let paths = dynamic\(\[' -and $uq -match 'p startswith "c:\\\\program files\\\\app\\\\app.exe"' -and $uq -notmatch '\*') 'Usage query: normalised paths, prefilter, no wildcards'

Write-Host '== Accepted risks and notifications' -ForegroundColor Cyan
& $mod {
    param($A)
    $a1 = Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'cccc3333'; kind = 'finding'; module = 'endpoint'; title = 'Test'; justification = 'Known vendor requirement, ticket open'; owner = 'App team'; ticket = 'CHG-1'; expires = [DateTime]::UtcNow.AddDays(30).ToString('yyyy-MM-dd') }) -By 'alice@contoso.com'
    & $A ($a1.acceptedBy -eq 'alice@contoso.com' -and (Test-GapsioAcceptanceActive $a1)) 'Acceptance stored and active'
    $bad = $null; try { Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'dddd4444'; justification = 'short'; owner = 'x'; expires = '2099-01-01' }) -By 'a' | Out-Null } catch { $bad = $_.Exception.Message }
    & $A ($bad -match 'justification') "Acceptance validation ($bad)"
    $bad = $null; try { Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'dddd4444'; justification = 'long enough text'; owner = 'x'; expires = [DateTime]::UtcNow.AddYears(11).ToString('yyyy-MM-dd') }) -By 'a' | Out-Null } catch { $bad = $_.Exception.Message }
    & $A ($bad -match 'ten years') 'Acceptance at most ten years'
    $bad = $null; try { Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'dddd4444'; justification = 'long enough text'; owner = 'x'; expires = '2020-01-01' }) -By 'a' | Out-Null } catch { $bad = $_.Exception.Message }
    & $A ($bad -match 'future') 'Acceptance must be in the future'
    & $A (-not (Test-GapsioAcceptanceActive ([pscustomobject]@{ key = 'x'; expires = [DateTime]::UtcNow.AddDays(-1).ToString('yyyy-MM-dd') }))) 'Expired acceptance is not active'
    $unl = Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'ffff6666'; kind = 'finding'; module = 'endpoint'; title = 'Unlimited'; justification = 'Permanent compensating control in place'; owner = 'CISO'; expires = $null }) -By 'alice@contoso.com'
    & $A ($null -eq $unl.expires -and (Test-GapsioAcceptanceActive $unl)) 'Unlimited exception (no expiry) is active'
    $unl2 = Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'ffff6666'; kind = 'finding'; module = 'endpoint'; title = 'Unlimited'; justification = 'Permanent compensating control in place'; owner = 'CISO'; expires = 'never' }) -By 'alice@contoso.com'
    & $A ($null -eq $unl2.expires) "Expiry 'never' means unlimited"
    Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'ffff6666' }) -By 'alice@contoso.com' -Revoke | Out-Null

    # A failed read must never let a write replace the stored list (or the audit log) with a shorter one
    $keepAcc = $script:Blobs['state/acceptances.json']; $keepLog = $script:Blobs['state/acceptances-log.json']; $keepAsg = $script:Blobs['state/assignments.json']
    $script:BlobReadFail = @('state/acceptances.json')
    $err = $null; try { Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'eeee5555'; justification = 'Known vendor requirement'; owner = 'App team' }) -By 'a' | Out-Null } catch { $err = $_.Exception.Message }
    & $A ($err -match '503' -and $script:Blobs['state/acceptances.json'] -eq $keepAcc -and $script:Blobs['state/acceptances-log.json'] -eq $keepLog) 'Exceptions: a failed read stops the write, the stored list and the audit log stay unchanged'
    $script:BlobReadFail = @('state/acceptances-log.json')
    $err = $null; try { Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'eeee5555'; justification = 'Known vendor requirement'; owner = 'App team' }) -By 'a' | Out-Null } catch { $err = $_.Exception.Message }
    & $A ($err -match '503' -and $script:Blobs['state/acceptances-log.json'] -eq $keepLog) 'Audit log: a failed read is never answered by rewriting the log from scratch'
    $script:Blobs['state/acceptances.json'] = $keepAcc
    $script:BlobReadFail = @('state/assignments.json')
    $err = $null; try { Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'eeee5555'; assignee = 'secops@contoso.com' }) -By 'a' | Out-Null } catch { $err = $_.Exception.Message }
    & $A ($err -match '503' -and $script:Blobs['state/assignments.json'] -eq $keepAsg) 'Assignments: a failed read stops the write'
    & $A (@(Get-GapsioAssignments 3>$null).Count -eq 0) 'Reading for display only (notifications, counts) still degrades to an empty list'
    $script:BlobReadFail = @()

    # Two administrators at the same time: the second write must not drop the first (ETag, If-Match, retry)
    $script:BeforeBlobPut = { param($k) $l = @($script:Blobs[$k] | ConvertFrom-Json) + @([pscustomobject]@{ key = 'abcd9999'; title = 'Parallel'; justification = 'Accepted in another browser'; owner = 'Bob'; acceptedBy = 'bob@contoso.com'; acceptedAt = [DateTime]::UtcNow.ToString('o') }); $script:Blobs[$k] = ConvertTo-Json -InputObject $l -Depth 10 -Compress }
    $keepLogC = $script:Blobs['state/acceptances-log.json']; $keepAccC = $script:Blobs['state/acceptances.json']
    $logBefore = @($script:Blobs['state/acceptances-log.json'] | ConvertFrom-Json).Count
    $par = Set-GapsioAcceptance -Data ([pscustomobject]@{ key = '1234abcd'; kind = 'finding'; module = 'endpoint'; title = 'Mine'; justification = 'Accepted in this browser'; owner = 'Alice' }) -By 'alice@contoso.com'
    $accNow = @($script:Blobs['state/acceptances.json'] | ConvertFrom-Json)
    & $A ($par.key -eq '1234abcd' -and @($accNow | Where-Object { $_.key -eq 'abcd9999' }).Count -eq 1 -and @($accNow | Where-Object { $_.key -eq '1234abcd' }).Count -eq 1 -and $null -eq $script:BeforeBlobPut) 'Concurrent acceptance: the conflicting write is retried and both exceptions are kept'
    & $A (@($script:Blobs['state/acceptances-log.json'] | ConvertFrom-Json).Count -eq $logBefore + 1) 'Concurrent acceptance: logged once'
    $script:BeforeBlobPut = { param($k) $l = @([pscustomobject]@{ at = [DateTime]::UtcNow.ToString('o'); action = 'assign'; by = 'bob@contoso.com'; key = 'abcd9999' }) + @($script:Blobs[$k] | ConvertFrom-Json); $script:Blobs[$k] = ConvertTo-Json -InputObject $l -Depth 10 -Compress }
    Add-GapsioAcceptanceLog -Entry ([pscustomobject]@{ at = [DateTime]::UtcNow.ToString('o'); action = 'accept'; by = 'alice@contoso.com'; key = '1234abcd' })
    $logNow = @($script:Blobs['state/acceptances-log.json'] | ConvertFrom-Json)
    & $A ($logNow.Count -eq $logBefore + 3 -and $logNow[0].by -eq 'alice@contoso.com' -and $logNow[1].by -eq 'bob@contoso.com') 'Concurrent audit-log entries: none is lost'
    $script:Blobs.Remove('state/new-list.json') | Out-Null
    $script:BeforeBlobPut = { param($k) $script:Blobs[$k] = '[{"key":"other"}]' }
    Update-GapsioBlobList -Container 'state' -Name 'new-list.json' -Update { param($items) @($items) + @([pscustomobject]@{ key = 'mine' }) }
    & $A ((@($script:Blobs['state/new-list.json'] | ConvertFrom-Json).key -join ',') -eq 'other,mine') 'New list created concurrently: If-None-Match conflict is retried'
    $script:Blobs['state/acceptances.json'] = $keepAccC; $script:Blobs['state/acceptances-log.json'] = $keepLogC; $script:Blobs.Remove('state/new-list.json') | Out-Null

    # Assignments: user / group / distribution list / plain e-mail, one per key, audit-logged
    $as1 = Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'aaaa1111'; kind = 'finding'; module = 'endpoint'; title = 'New high'; assignee = [pscustomobject]@{ type = 'user'; id = 'u-bob'; displayName = 'Bob'; mail = 'bob@contoso.com' }; note = 'Please check' }) -By 'alice@contoso.com'
    & $A ($as1.assignee.type -eq 'user' -and $as1.assignee.mail -eq 'bob@contoso.com' -and $as1.assignedBy -eq 'alice@contoso.com') 'Assignment to an Entra user stored'
    $as2 = Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'bbbb2222'; assignee = 'secops@contoso.com' }) -By 'alice@contoso.com'
    & $A ($as2.assignee.type -eq 'email' -and $as2.assignee.displayName -eq 'secops@contoso.com' -and $null -eq $as2.assignee.id) 'Assignment to a plain e-mail address (string shorthand)'
    $as3 = Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'bbbb2222'; assignee = [pscustomobject]@{ type = 'distributionList'; id = 'g-dl'; displayName = 'Workplace DL'; mail = 'workplace@contoso.com' } }) -By 'alice@contoso.com'
    & $A ($as3.assignee.type -eq 'distributionList' -and @(Get-GapsioAssignments | Where-Object { $_.key -eq 'bbbb2222' }).Count -eq 1) 'Re-assigning replaces the previous assignment (one per key)'
    $bad = $null; try { Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'bbbb2222'; assignee = [pscustomobject]@{ type = 'email'; mail = 'not-an-address' } }) -By 'a' | Out-Null } catch { $bad = $_.Exception.Message }
    & $A ($bad -match 'e-mail') 'Assignment: invalid e-mail rejected'
    $bad = $null; try { Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'bbbb2222'; assignee = [pscustomobject]@{ type = 'robot'; id = 'x'; displayName = 'y' } }) -By 'a' | Out-Null } catch { $bad = $_.Exception.Message }
    & $A ($bad -match 'type') 'Assignment: unknown assignee type rejected'
    $bad = $null; try { Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'bbbb2222'; assignee = [pscustomobject]@{ type = 'group'; displayName = 'No id' } }) -By 'a' | Out-Null } catch { $bad = $_.Exception.Message }
    & $A ($bad -match 'object id') 'Assignment: group without directory id rejected'
    $bad = $null; try { Set-GapsioAssignment -Data ([pscustomobject]@{ key = 'bbbb2222' }) -By 'a' | Out-Null } catch { $bad = $_.Exception.Message }
    & $A ($bad -match 'assignee is required') 'Assignment: empty assignee rejected'

    # Directory search for the people picker
    $script:Dir = @{ users = @([pscustomobject]@{ id = 'u-bob'; displayName = 'Bob Builder'; mail = 'bob@contoso.com'; userPrincipalName = 'bob@contoso.com'; accountEnabled = $true }, [pscustomobject]@{ id = 'u-old'; displayName = 'Bobby Old'; mail = $null; userPrincipalName = 'old@contoso.com'; accountEnabled = $false })
        groups = @([pscustomobject]@{ id = 'g-sec'; displayName = 'Bob Security'; mail = $null; mailEnabled = $false; securityEnabled = $true; groupTypes = @() }, [pscustomobject]@{ id = 'g-dl'; displayName = 'Bob DL'; mail = 'bobdl@contoso.com'; mailEnabled = $true; securityEnabled = $false; groupTypes = @() }, [pscustomobject]@{ id = 'g-m365'; displayName = 'Bob Team'; mail = 'bobteam@contoso.com'; mailEnabled = $true; securityEnabled = $false; groupTypes = @('Unified') }) }
    function Invoke-GapsioGraph { param($Path, [switch]$Beta, [switch]$All, $Method, $Body, $Headers)
        if ($Path -match "^users\?.*startswith\(displayName,'Bob'\)") { return [pscustomobject]@{ value = $script:Dir.users } }
        if ($Path -match "^groups\?.*startswith\(displayName,'Bob'\)") { return [pscustomobject]@{ value = $script:Dir.groups } }
        if ($Path -match "^users\?.*O''Brien") { return [pscustomobject]@{ value = @() } }
        if ($Path -match "^groups\?") { throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 Forbidden') }
        throw "unexpected $Path"
    }
    $s = Search-GapsioDirectory -Query 'Bob'
    & $A (@($s.results).Count -eq 4 -and @($s.results | Where-Object { $_.id -eq 'u-old' }).Count -eq 0) 'Directory search: users + groups, disabled accounts skipped'
    & $A (($s.results | Where-Object { $_.id -eq 'g-dl' }).type -eq 'distributionList' -and ($s.results | Where-Object { $_.id -eq 'g-sec' }).type -eq 'group' -and ($s.results | Where-Object { $_.id -eq 'g-m365' }).type -eq 'group') 'Directory search: mail-enabled non-security group = distribution list; M365 group = group'
    & $A ($s.results[0].type -eq 'user' -and $s.results[0].mail -eq 'bob@contoso.com') 'Directory search: users first, mail resolved'
    $s = Search-GapsioDirectory -Query "O'Brien"
    & $A (@($s.results).Count -eq 0 -and @($s.notices).Count -eq 1 -and $s.notices[0] -match 'Groups') 'Directory search: quotes escaped, missing group permission becomes a notice'
    & $A (@((Search-GapsioDirectory -Query 'B').results).Count -eq 0) 'Directory search: needs at least two characters'
    Remove-Item function:Invoke-GapsioGraph

    $env:GAPSIO_NOTIFY_WEBHOOK = 'https://example.invalid/hook'; $env:GAPSIO_NOTIFY_MIN_SEVERITY = 'High'
    $script:posted = $null
    function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $TimeoutSec) $script:posted = $Body | ConvertFrom-Json -Depth 20 }
    $snap = [ordered]@{ findings = @(
            [pscustomobject]@{ key = 'aaaa1111'; severity = 'High'; category = 'Coverage'; title = (New-GapsioText 'New high' 'Neu hoch'); deviceName = 'PC1' },
            [pscustomobject]@{ key = 'bbbb2222'; severity = 'Low'; category = 'Hygiene'; title = (New-GapsioText 'New low' 'Neu niedrig') },
            [pscustomobject]@{ key = 'cccc3333'; severity = 'Critical'; category = 'Combined'; title = (New-GapsioText 'Accepted' 'Akzeptiert') },
            [pscustomobject]@{ key = 'eeee5555'; severity = 'Critical'; category = 'Combined'; title = (New-GapsioText 'Old' 'Alt') }) }
    $ch = @(
        [pscustomobject]@{ collection = 'findings'; change = 'Added'; key = 'aaaa1111' }, [pscustomobject]@{ collection = 'findings'; change = 'Added'; key = 'bbbb2222' },
        [pscustomobject]@{ collection = 'findings'; change = 'Added'; key = 'cccc3333' }, [pscustomobject]@{ collection = 'findings'; change = 'Changed'; key = 'eeee5555' })
    $n = Send-GapsioNotification -Module 'endpoint' -Changes $ch -Snapshot $snap
    & $A ($n -eq 1 -and @($script:posted.gapsio.findings).Count -eq 1 -and $script:posted.gapsio.findings[0].key -eq 'aaaa1111') 'Notification: only new findings >= High that are not accepted'
    & $A ($script:posted.gapsio.findings[0].assignee.mail -eq 'bob@contoso.com' -and $script:posted.attachments[0].content.body[1].text -match 'Bob <bob@contoso.com>') 'Notification: assignee included in payload and card'
    & $A ($script:posted.attachments[0].contentType -eq 'application/vnd.microsoft.card.adaptive' -and $script:posted.type -eq 'message') 'Notification: Teams adaptive card payload'
    $script:posted = $null
    $n = Send-GapsioNotification -Module 'endpoint' -Changes @([pscustomobject]@{ collection = 'findings'; change = 'Added'; key = 'bbbb2222' }) -Snapshot $snap
    & $A ($null -eq $n -and $null -eq $script:posted) 'Notification: nothing to send, no call'
    $env:GAPSIO_NOTIFY_WEBHOOK = 'http://insecure.example/hook'
    Reset-GapsioWarnings
    & $A ($null -eq (Send-GapsioNotification -Module 'endpoint' -Changes $ch -Snapshot $snap) -and @(Get-GapsioWarnings).Count -eq 1) 'Notification: http webhook refused'
    $env:GAPSIO_NOTIFY_WEBHOOK = $null; $env:GAPSIO_NOTIFY_MIN_SEVERITY = $null
    Remove-Item function:Invoke-RestMethod
    Set-GapsioAcceptance -Data ([pscustomobject]@{ key = 'cccc3333' }) -By 'alice@contoso.com' -Revoke | Out-Null
    & $A (-not (Test-GapsioAcceptanceActive (@(Get-GapsioAcceptances | Where-Object { $_.key -eq 'cccc3333' })[0]))) 'Revoked acceptance is not active'
} ${function:Assert}
$log = $blobs['state/acceptances-log.json'] | ConvertFrom-Json
Assert (@($log).Count -eq 8 -and $log[0].action -eq 'revoke' -and $log[-1].action -eq 'accept' -and @($log | Where-Object { $_.action -eq 'assign' }).Count -eq 3 -and $log[1].assignee.type -eq 'distributionList') 'Acceptance audit log (accept, revoke, assign with assignee)'

Write-Host '== End-to-end: drift' -ForegroundColor Cyan
$fixtures.settings['pol-win'][9] = (FxL "${p}excludedextensions" @('.log'))   # .ps1 removed
$r2 = Invoke-GapsioEndpointCollection 6>$null
$changes = $blobs['state/endpoint-changes.json'] | ConvertFrom-Json -Depth 64
Assert (@($changes | Where-Object { $_.change -eq 'Removed' -and $_.label.en -match "\.ps1" }).Count -ge 1) 'Removed .ps1 exclusion detected as a change'
Assert ($r2.changes -ge 1) 'Second run reports changes'
Assert (@($blobs.Keys | Where-Object { $_ -like 'snapshots/endpoint/*' }).Count -eq 2) 'Two dated snapshots'
$runIdx = @($blobs['state/runs.json'] | ConvertFrom-Json -Depth 64)
$lastRun = $runIdx[0]
Assert ($lastRun.drift.Removed -ge 1 -and ($lastRun.drift.Added + $lastRun.drift.Changed + $lastRun.drift.Removed) -eq $lastRun.changes) 'Run index: drift per kind'
Assert ($null -ne $lastRun.findings.Critical -and ($lastRun.findings.High + $lastRun.findings.Critical + $lastRun.findings.Medium + $lastRun.findings.Low) -ge 1) 'Run index: open findings per severity'
Assert ($lastRun.protection.devices -ge 4 -and $lastRun.protection.NetworkProtection.on -ge 1 -and $lastRun.protection.NetworkProtection.off -ge 1) 'Run index: devices per protection feature'
& $mod {
    param($A)
    $mk = { param($k, $p, $rem) [pscustomobject]@{ key = $k; present = $p; removedAt = $rem; state = $(if ($p) { 'present' } else { 'removed' }); fp = (Get-GapsioHash "$p"); label = (New-GapsioText "x $k" "x $k") } }
    $old = @((& $mk 'k1' $true $null), (& $mk 'k2' $false '2026-01-01'), (& $mk 'k3' $false '2026-01-01'), (& $mk 'k4' $true $null))
    $new = @((& $mk 'k1' $false '2026-02-01'), (& $mk 'k2' $false '2026-02-02'), (& $mk 'k4' $true $null), (& $mk 'k5' $false '2026-02-01'), (& $mk 'k6' $true $null))
    $c = @(Compare-GapsioCollection -Module 'endpoint' -Name 'localExclusions' -Old $old -New $new -At 'now')
    & $A (@($c | Where-Object { $_.key -eq 'k1' -and $_.change -eq 'Removed' -and $_.before -eq 'present' -and $null -eq $_.after }).Count -eq 1) 'Lifecycle: present -> removed is reported as Removed'
    & $A (@($c | Where-Object { $_.key -eq 'k2' }).Count -eq 0) 'Lifecycle: bookkeeping on an already removed entry is not a change'
    & $A (@($c | Where-Object { $_.key -eq 'k3' }).Count -eq 0) 'Lifecycle: 90-day clean-up of a removed entry is not a change'
    & $A (@($c | Where-Object { $_.key -eq 'k5' }).Count -eq 0) 'Lifecycle: entry first seen already removed is not Added'
    & $A (@($c | Where-Object { $_.key -eq 'k6' -and $_.change -eq 'Added' -and $_.after -eq 'present' }).Count -eq 1 -and $c.Count -eq 2) 'Lifecycle: new present entry is Added, nothing else'
    $c = @(Compare-GapsioCollection -Module 'endpoint' -Name 'localExclusions' -Old @((& $mk 'k1' $false '2026-01-01')) -New @((& $mk 'k1' $true $null)) -At 'now')
    & $A ($c.Count -eq 1 -and $c[0].change -eq 'Added') 'Lifecycle: removed -> present again is Added'
} ${function:Assert}

Write-Host '== End-to-end: a run without changes reports none' -ForegroundColor Cyan
# Advanced Hunting returns rows in no fixed order. The same tenant read in a different order must not produce
# "Changed" devices or findings (device state text, check merging, name lists in findings).
$huntRef = & $mod { $script:Hunt }
$savedHunt = @{}
foreach ($k in @($huntRef.Keys)) { $savedHunt[$k] = $huntRef[$k]; $v = @($huntRef[$k]); if ($v.Count -gt 1) { [array]::Reverse($v); $huntRef[$k] = $v } }
$rSame = Invoke-GapsioEndpointCollection 6>$null
foreach ($k in @($savedHunt.Keys)) { $huntRef[$k] = $savedHunt[$k] }
$sameCh = @(@($blobs['state/endpoint-changes.json'] | ConvertFrom-Json -Depth 64) | Select-Object -First ([int]$rSame.changes))   # newest first
Assert ($rSame.changes -eq 0) "Unchanged tenant, rows in reverse order: no changes ($(@($sameCh | ForEach-Object { "$($_.collection):$($_.change):$(if ($_.label.en) { $_.label.en } else { $_.label })" }) -join ' | '))"
& $mod {
    param($A)
    & $A ((Merge-GapsioCheckValue -Current 'N/A' -New 'GOOD') -eq 'GOOD' -and (Merge-GapsioCheckValue -Current 'GOOD' -New 'N/A') -eq 'GOOD' -and (Merge-GapsioCheckValue -Current 'GOOD' -New 'BAD') -eq 'BAD' -and (Merge-GapsioCheckValue -Current 'BAD' -New 'GOOD') -eq 'BAD' -and (Merge-GapsioCheckValue -Current $null -New 'N/A') -eq 'N/A') 'Check merging: BAD over GOOD over N/A, in any order'
} ${function:Assert}

Write-Host '== End-to-end: device inventory (optional)' -ForegroundColor Cyan
Assert ($ep.localDetection -eq 'AdvancedHunting') 'Default: Advanced Hunting only'
$env:GAPSIO_DEVICE_INVENTORY = 'true'
$r3 = Invoke-GapsioEndpointCollection 6>$null
$env:GAPSIO_DEVICE_INVENTORY = $null
$ep3 = Get-EpSnapshot
Assert ($ep3.warnings.Count -eq 0) "Warnings with inventory: $($ep3.warnings -join ' | ')"
Assert ($ep3.localDetection -eq 'AdvancedHuntingAndInventory') 'Mode with inventory reported'
Assert ($ep3.summary.devicesWithInventory -eq 2) "2 devices with inventory (AAD ID and name), is $($ep3.summary.devicesWithInventory)"
$le3 = @($ep3.localExclusions)
$legacy = @($le3 | Where-Object { $_.value -eq 'C:\Legacy\Tool' })
Assert ($legacy.Count -eq 1 -and $legacy[0].present -and $legacy[0].source -eq 'DeviceInventory' -and $legacy[0].deviceName -eq 'WIN-01') 'Old exclusion detected by inventory only'
$cmd = @($le3 | Where-Object { $_.value -eq 'cmd.exe' -and $_.deviceName -eq 'WIN-01' })
Assert ($cmd.Count -eq 1 -and -not $cmd[0].present -and $cmd[0].removedBy.process -like '*inventory*') 'Exclusion removed according to inventory marked as removed'
$x3 = @($le3 | Where-Object { $_.value -eq 'C:\Users\Public\x' })
Assert ($x3.Count -eq 1 -and $x3[0].present -and $x3[0].confirmedAt) 'Present exclusion confirmed by inventory'
$w1 = @($ep3.devices | Where-Object { $_.deviceName -eq 'WIN-01' })[0]
Assert ($w1.localMergeDisabled -eq $true -and $w1.inventoryAt) 'DisableLocalAdminMerge per device from inventory'
$f3 = @($ep3.findings)
Assert (@($f3 | Where-Object { $_.title.en -eq 'Local exclusions are effective' -and $_.deviceName -eq 'WIN-01' }).Count -eq 0) 'WIN-01: merge disabled on device -> no finding'
Assert (@($f3 | Where-Object { $_.title.en -eq 'Local exclusions are effective' -and $_.deviceName -eq 'WIN-02' }).Count -eq 1) 'WIN-02: merge active -> finding'
$ch3 = $blobs['state/endpoint-changes.json'] | ConvertFrom-Json -Depth 64
Assert (@($ch3 | Where-Object { $_.change -eq 'Added' -and $_.label.en -match 'Legacy' }).Count -ge 1) 'Inventory hit appears as a change'

Write-Host '== End-to-end: agents' -ForegroundColor Cyan
$rg = Invoke-GapsioAgentsCollection 6>$null
$agSnap = $blobs['state/agents-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($agSnap.warnings.Count -eq 0) "Warnings in the agent run: $($agSnap.warnings -join ' | ')"
$ags = @{}; foreach ($x in $agSnap.agents) { $ags[$x.name] = $x }
Assert (@($agSnap.agents).Count -eq 6) "6 agents expected, $(@($agSnap.agents).Count): $(($agSnap.agents | ForEach-Object name) -join ', ')"
$a1 = $ags['Helpdesk Agent']
Assert ($a1.blueprintAppId -eq 'bp-app-1' -and $a1.agentId -eq 'ai-1' -and $a1.agentUserId -eq 'au-1' -and $a1.blueprintName -eq 'Contoso Helpdesk Blueprint' -and $a1.blueprintPrincipalId -eq 'bpp-1') 'Helpdesk agent: blueprint, agent and agent user ID'
Assert ($a1.platform -eq 'Copilot Studio' -and @($a1.sources) -contains 'Agent365Registry') 'Registry match via agentIdentityId'
Assert ($a1.caIdentity.status -eq 'Protected' -and $a1.caUser.status -eq 'ReportOnly') "Helpdesk: CA agent protected, agent user report-only, is $($a1.caIdentity.status)/$($a1.caUser.status)"
Assert (@($a1.caUser.policies | Where-Object { $_.id -eq 'ca-3' }).Count -eq 0) '"All users" does not apply to agent users'
$a2 = $ags['Report Agent']
Assert ($a2.platform -eq 'Microsoft Foundry' -and @($a2.sources) -contains 'DefenderAgentsInfo') 'AgentsInfo match via EntraAgentId'
Assert ($a2.model -eq 'gpt-5' -and $a2.guardrails -eq 0 -and $a2.tools -eq 2 -and $null -eq $a2.permissions -and @($a2.owners) -contains 'Bob (bob@contoso.com)') "AgentsInfo details (model=$($a2.model) guardrails=$($a2.guardrails) tools=$($a2.tools) owners=$(@($a2.owners) -join ','))"
Assert (@($a2.endpoints).Count -eq 1 -and $a2.endpoints[0].external -eq $true -and $a2.endpoints[0].url -eq 'https://agent.contoso.com/api') 'AgentsInfo endpoints parsed'
Assert (@($a2.mcpServers).Count -eq 1 -and $a2.mcpServers[0].endpoint -eq 'https://mcp.contoso.com' -and $a2.mcpServers[0].kind -eq 'http') 'AgentsInfo McpServers parsed'
Assert ($a2.caUser.status -eq 'NotCovered') "Report agent user: excluded from report-only -> not covered, is $($a2.caUser.status)"
Assert ($ags['Legacy Agent'].caIdentity.status -eq 'Excluded') "Legacy agent excluded, is $($ags['Legacy Agent'].caIdentity.status)"
Assert ($ags['Sales Agent'].caIdentity.status -eq 'NoAgentId' -and $ags['Sales Agent'].agentType -eq 'Cloud') 'Agents without Entra Agent ID'
Assert ($ags['Orphan'].agentUserId -eq 'au-3' -and -not $ags['Orphan'].agentId -and $ags['Orphan'].caIdentity.status -eq 'IdentityMissing') 'Orphaned agent user'
Assert (@($agSnap.findings | Where-Object { $_.title.en -eq 'Orphaned agent user: orphan-agent@contoso.com' }).Count -eq 1) 'Finding: orphaned agent user'
$pol = @{}; foreach ($x in $agSnap.policies) { $pol[$x.id] = $x }
Assert ($pol['ca-1'].coveredIdentities -eq 2 -and $pol['ca-2'].coveredUsers -eq 2 -and -not $pol.ContainsKey('ca-3')) "CA summary (ca-1: $($pol['ca-1'].coveredIdentities), ca-2: $($pol['ca-2'].coveredUsers))"
$af = @($agSnap.findings)
Assert (@($af | Where-Object { $_.title.en -eq 'No enabled Conditional Access policy for agent users' }).Count -eq 1) 'Finding: no enabled policy for agent users'
Assert (@($af | Where-Object { $_.title.en -eq 'No enabled Conditional Access policy for agent identities' }).Count -eq 0) 'No finding for agent identities (ca-1 enabled)'
Assert (@($af | Where-Object { $_.title.en -eq 'Agent without sponsor: Report Agent' }).Count -eq 1) 'Finding: agent without sponsor'
Assert (@($af | Where-Object { $_.title.en -eq 'Agent excluded from Conditional Access: Legacy Agent' }).Count -eq 1) 'Finding: agent excluded'
Assert (@($af | Where-Object { $_.title.en -eq 'Blueprint unknown in this tenant: Legacy Agent' }).Count -eq 1) 'Finding: unknown blueprint'
Assert (@($af | Where-Object { $_.title.en -match '^Cloud agent without Entra Agent ID' }).Count -eq 1) 'Finding: agents without Entra Agent ID'
Assert (@($af | Where-Object { $_.title.en -eq 'Agent without guardrails: Report Agent' -and $_.severity -eq 'Low' }).Count -eq 1) 'Finding: agent without guardrails (explicit empty array)'
Assert (@($af | Where-Object { $_.title.en -eq 'Agent endpoint reachable from outside: Report Agent' -and $_.severity -eq 'Medium' }).Count -eq 1) 'Finding: externally reachable agent endpoint'
Assert (@($af | Where-Object { $_.title.en -match '^Agent without guardrails' }).Count -eq 1) 'No guardrail finding when Guardrails is unknown (null)'
$la = $ags['Local Agent']
Assert ($la.agentType -eq 'Local' -and $la.caIdentity.status -eq 'UserContext' -and $la.device.name -eq 'WIN-01' -and $la.user -eq 'alice@contoso.com' -and $la.autoApprove) 'Local agent with device, user and auto-approve'
Assert (@($la.mcpServers | Where-Object { $_.unpinned }).Count -eq 1) 'Local agent: one unpinned MCP server'
Assert (@($af | Where-Object { $_.category -eq 'LocalAgent' -and $_.title.en -match 'without confirmation: Local Agent' }).Count -eq 1) 'Finding: local agent auto-approve'
Assert (@($af | Where-Object { $_.title.en -match '^MCP server loaded unpinned' }).Count -eq 1) 'Finding: unpinned MCP server'
Assert (@($af | Where-Object { $_.category -eq 'Combined' -and $_.title.en -match 'weakened device: Local Agent' -and $_.severity -eq 'Critical' }).Count -eq 1) 'Finding: local agent on weakened device (tamper off + auto-approve)'
Assert ($agSnap.summary.localAgents -eq 1 -and $agSnap.summary.cloudAgents -eq 5) "Summary cloud/local ($($agSnap.summary.cloudAgents)/$($agSnap.summary.localAgents))"
# Defender runtime protection for AI agents: no policy sets it in this tenant
Assert ($la.device.id -eq 'd-win1' -and $la.device.os -eq 'Windows11' -and $la.device.runtimeProtection -eq 'NotConfigured') "Local agent: device found by its Entra device ID, OS from the endpoint module, runtime protection not configured ($($la.device.id)/$($la.device.os)/$($la.device.runtimeProtection))"
$rpf = @($af | Where-Object { $_.title.en -match 'run local AI agents without Defender runtime protection' })
Assert ($rpf.Count -eq 1 -and $rpf[0].severity -eq 'High' -and $rpf[0].category -eq 'LocalAgent' -and $rpf[0].title.en -match '^1 Windows device' -and $rpf[0].detail.en -match 'WIN-01 \(1\)' -and $rpf[0].detail.de -match 'ohne Bestätigung' -and $agSnap.summary.localNoRuntimeProtection -eq 1) 'Finding: device with a local agent (auto-approve) and no runtime protection policy – one finding per state, High'
Assert ($dWin1.aiAgentProtection -eq 'NotConfigured' -and @($ep.devices | Where-Object { $_.os -eq 'macOS' })[0].aiAgentProtection -eq 'NotSupported' -and $ep.aiAgentProtection.devices.NotConfigured -ge 2 -and @($ep.aiAgentProtection.policies).Count -eq 0) "Endpoint: AI agent runtime protection per device (Windows not configured, macOS not supported)"
$blAi = @($ep.baseline | Where-Object { $_.id -eq 'ai-agent-protection' })[0]
$blMem = @($ep.baseline | Where-Object { $_.id -eq 'linux-memory-scan' })[0]
Assert ($blMem.state -eq 'NotConfigured' -and @($f | Where-Object { $_.title.en -match '^Linux: memory scan enabled' -and $_.severity -eq 'Low' }).Count -eq 1) "Baseline: Linux memory scan is a Low finding while the Linux policies do not set it ($($blMem.state))"
Assert ($blAi.state -eq 'NotConfigured' -and @($f | Where-Object { $_.title.en -match '^Runtime protection for local AI agents in block mode' }).Count -eq 1) "Baseline: runtime protection for local AI agents is a check and a finding while no policy sets it ($($blAi.state))"
& $mod {
    param($A, $BaselinePath)
    # --- mode of a policy value ---
    $modes = @(
        (ConvertTo-GapsioAiAgentMode -Value 'device_vendor_msft_defender_configuration_aiagentprotection_1' -Display ''),
        (ConvertTo-GapsioAiAgentMode -Value 'device_vendor_msft_defender_configuration_aiagentprotection_2' -Display ''),
        (ConvertTo-GapsioAiAgentMode -Value 'device_vendor_msft_defender_configuration_aiagentprotection_0' -Display ''),
        (ConvertTo-GapsioAiAgentMode -Value 'x_7' -Display 'Block'), (ConvertTo-GapsioAiAgentMode -Value 'x_7' -Display 'Audit'), (ConvertTo-GapsioAiAgentMode -Value 'x_7' -Display 'Default'), (ConvertTo-GapsioAiAgentMode -Value 'x_7' -Display ''))
    & $A (($modes -join ',') -eq 'Block,Audit,Off,Block,Audit,Off,Unknown') "AI agent mode: numeric option suffix (1 block, 2 audit, 0 off), the option's display name wins, anything else is Unknown ($($modes -join ','))"

    # --- per device: which mode do the assigned policies set ---
    $devs = @{}
    foreach ($x in @(@('w1', 'Windows11'), @('w2', 'Windows11'), @('w3', 'WindowsServer2022'), @('w4', 'Windows10'), @('w5', 'Windows11'), @('m1', 'macOS'), @('l1', 'Linux'))) { $devs[$x[0]] = [ordered]@{ deviceId = $x[0]; deviceName = $x[0].ToUpper(); os = $x[1]; aiAgentProtection = $null } }
    $def = 'device_vendor_msft_defender_configuration_aiagentprotection'
    $sv = { param($pol, $val, $assigned = $true) [pscustomobject]@{ policyId = $pol; policyName = "Policy $pol"; platform = 'Windows'; definitionId = $def; value = "${def}_$val"; display = $null; assignments = $(if ($assigned) { @('All devices') } else { @() }) } }
    $settings = @((& $sv 'p-block' 1), (& $sv 'p-audit' 2), (& $sv 'p-off' 0), (& $sv 'p-unassigned' 1 $false),
        [pscustomobject]@{ policyId = 'p-other'; policyName = 'Other'; platform = 'Windows'; definitionId = 'device_vendor_msft_defender_configuration_disablelocaladminmerge'; value = 'x_1'; display = $null; assignments = @('All devices') })
    $origMap = ${function:Get-GapsioPolicyDeviceMap}
    try {
        function script:Get-GapsioPolicyDeviceMap { param($Devices, $Targets, $PolicyPlatform, $Cache) @{ 'p-block' = @('w1', 'w4'); 'p-audit' = @('w2', 'w4'); 'p-off' = @('w3') } }
        $r = Set-GapsioDeviceAiAgentProtection -SettingValues $settings -Devices $devs -Targets @{}
    }
    finally { ${function:script:Get-GapsioPolicyDeviceMap} = $origMap }
    $got = (@('w1', 'w2', 'w3', 'w4', 'w5', 'm1', 'l1') | ForEach-Object { "$_=$($devs[$_].aiAgentProtection)" }) -join ' '
    & $A ($got -eq 'w1=Block w2=Audit w3=Off w4=Conflict w5=NotConfigured m1=NotSupported l1=NotSupported') "AI agent protection per device: block, audit, off, conflict of two policies, no policy, not Windows ($got)"
    & $A ($r.devices.Block -eq 1 -and $r.devices.Audit -eq 1 -and $r.devices.Off -eq 1 -and $r.devices.Conflict -eq 1 -and $r.devices.NotConfigured -eq 1 -and @($r.policies).Count -eq 4 -and @($r.policies | Where-Object { $_.id -eq 'p-unassigned' })[0].assigned -eq $false -and @($r.policies | Where-Object { $_.id -eq 'p-block' })[0].devices -eq 2) 'AI agent protection: counts per mode, policies with their mode and reach; an unassigned policy protects nothing'

    # --- baseline: block is the target, audit a deviation ---
    $bl = Get-Content $BaselinePath -Raw | ConvertFrom-Json -Depth 32
    $one = [pscustomobject]@{ checks = @($bl.checks | Where-Object { $_.id -eq 'ai-agent-protection' }) }
    $st = { param($val) @(Test-GapsioBaseline -Baseline $one -SettingValues @((& $sv 'p' $val)) -Devices @{})[0].state }
    & $A ((& $st 1) -eq 'OK' -and (& $st 2) -eq 'Deviation' -and (& $st 0) -eq 'Deviation' -and @(Test-GapsioBaseline -Baseline $one -SettingValues @() -Devices @{})[0].state -eq 'NotConfigured') "Baseline check ai-agent-protection: block OK, audit and off are deviations, no policy is NotConfigured"

    # --- Linux memory scan (preview): enabled is the target; without Linux devices and policies the check is not relevant ---
    $mem = [pscustomobject]@{ checks = @($bl.checks | Where-Object { $_.id -eq 'linux-memory-scan' }) }
    $msv = { param($val, $disp) [pscustomobject]@{ policyId = 'pl'; policyName = 'Linux AV'; platform = 'Linux'; definitionId = 'linux_mdatp_managed_antivirusengine_memoryscan'; value = "linux_mdatp_managed_antivirusengine_memoryscan_$val"; display = $disp; assignments = @('All devices') } }
    $lnx = @{ 'l1' = [ordered]@{ deviceId = 'l1'; deviceName = 'LNX-1'; os = 'Linux'; checks = [ordered]@{} } }
    $mst = { param($settings, $devs) @(Test-GapsioBaseline -Baseline $mem -SettingValues $settings -Devices $devs)[0].state }
    & $A ($mem.checks.Count -eq 1 -and $mem.checks[0].severity -eq 'Low' -and (& $mst @((& $msv 'enabled' 'Enabled')) $lnx) -eq 'OK' -and (& $mst @((& $msv '1' $null)) $lnx) -eq 'OK' -and (& $mst @((& $msv '0' $null)) $lnx) -eq 'Deviation' -and (& $mst @((& $msv 'disabled' 'Disabled')) $lnx) -eq 'Deviation' -and (& $mst @((& $msv 'true' $null)) $lnx) -eq 'OK' -and (& $mst @() $lnx) -eq 'NotConfigured' -and (& $mst @() @{}) -eq 'NotRelevant') "Baseline check linux-memory-scan (Low): enabled is OK (by display name or option number), disabled a deviation, no policy NotConfigured, no Linux devices NotRelevant"

    # --- device of a local agent: Defender device ID, Entra device ID, name (also FQDN) ---
    $ix = @{ cols = @{ deviceId = 0; deviceName = 1; aadDeviceId = 2; page = 3 }; rows = [System.Collections.Generic.List[string[]]]::new() }
    $ix.rows.Add([string[]]@('d-a', 'PC-A', 'AAD-A', '0')); $ix.rows.Add([string[]]@('d-b', 'PC-B', 'AAD-B', '1')); $ix.rows.Add([string[]]@('d-c', 'pc-c.corp.contoso.com', '', '1'))
    $pagesRead = [System.Collections.Generic.List[int]]::new()
    $getPage = { param($p) $pagesRead.Add($p); if ($p -eq 0) { @([pscustomobject]@{ deviceId = 'd-a'; deviceName = 'PC-A'; aiAgentProtection = 'Block' }) } else { @([pscustomobject]@{ deviceId = 'd-b'; deviceName = 'PC-B' }, [pscustomobject]@{ deviceId = 'd-c'; deviceName = 'pc-c.corp.contoso.com' }) } }.GetNewClosure()
    $row = { param($id, $aad, $name) [pscustomobject]@{ AgentId = "$id$aad$name"; IsLocal = $true; LocalDeviceId = $id; LocalAadDeviceId = $aad; LocalDeviceName = $name } }
    $rows = @((& $row 'd-a' '' ''), (& $row '' 'aad-b' 'whatever'), (& $row '' '' 'PC-C'), (& $row '' '' 'pc-b.other.domain'), (& $row 'gone' 'AAD-GONE' 'GONE'), [pscustomobject]@{ AgentId = 'cloud'; IsLocal = $false; LocalDeviceId = 'd-a' })
    $res = Resolve-GapsioAgentDevices -AgentsInfo $rows -Index $ix -GetPage $getPage
    & $A ((@($rows | ForEach-Object { $_.LocalDeviceId }) -join ',') -eq 'd-a,d-b,d-c,d-b,gone,d-a' -and (@($res.Keys | Sort-Object) -join ',') -eq 'd-a,d-b,d-c' -and $res['d-a'].aiAgentProtection -eq 'Block' -and $pagesRead.Count -eq 2) "Local agent devices: by Defender device ID, Entra device ID (any case) and name (with or without DNS suffix); unknown devices stay unresolved; each page is read once ($(@($rows | ForEach-Object { $_.LocalDeviceId }) -join ','))"
    $inl = Resolve-GapsioAgentDevices -AgentsInfo @((& $row '' 'AAD-X' '')) -Index $null -Inline @{ 'd-x' = [pscustomobject]@{ deviceId = 'd-x'; deviceName = 'X'; aadDeviceId = 'aad-x' } }
    & $A ($inl.ContainsKey('d-x')) 'Local agent devices: also resolved against devices stored inline by older snapshots'

    # --- findings: one per state with the devices, not one per agent ---
    $ag = { param($name, $dev, $rp, $auto = $false) [pscustomobject]@{ name = $name; agentType = 'Local'; defenderAgentId = "id-$name"; autoApprove = $auto; trustedProcess = $true; mcpServers = @(); user = 'u'; device = [ordered]@{ id = "d-$dev"; name = $dev; os = 'Windows11'; tamper = 'GOOD'; localExclusions = 0; runtimeProtection = $rp } } }
    $fa = @(Get-GapsioAgentFindings -Agents @((& $ag 'Claude Code' 'PC-B' 'NotConfigured'), (& $ag 'Copilot CLI' 'PC-B' 'NotConfigured'), (& $ag 'Cursor' 'PC-A' 'Off'), (& $ag 'Codex' 'PC-D' 'Conflict'),
            (& $ag 'Gemini' 'PC-E' 'Audit'), (& $ag 'Warp' 'MAC-1' 'NotSupported'), (& $ag 'Old' 'PC-F' $null), (& $ag 'Safe' 'PC-G' 'Block'), (& $ag 'Odd' 'PC-H' 'Unknown')) -PolicySummary @() -SecurityDefaults $false)
    $off = @($fa | Where-Object { $_.title.en -match 'without Defender runtime protection' }); $aud = @($fa | Where-Object { $_.title.en -match 'only audits' })
    & $A ($fa.Count -eq 2 -and $off.Count -eq 1 -and $off[0].severity -eq 'Medium' -and $off[0].title.en -match '^3 Windows device' -and $off[0].detail.en -match 'PC-A \(1\), PC-B \(2\), PC-D \(1\)' -and $off[0].detail.en -match 'different modes reach PC-D' -and $off[0].detail.de -match 'PC-A \(1\), PC-B \(2\), PC-D \(1\)') "Runtime protection finding: three devices (sorted, with agent counts), Medium without auto-approve, the conflict is named ($($off[0].title.en))"
    & $A ($aud.Count -eq 1 -and $aud[0].severity -eq 'Low' -and $aud[0].detail.en -match 'PC-E \(1\)') 'Runtime protection finding: audit-only devices are a separate Low finding; block, not supported, unknown and not evaluated raise nothing'
    $k1 = $off[0].key
    $fb = @(Get-GapsioAgentFindings -Agents @((& $ag 'Claude Code' 'PC-B' 'NotConfigured' $true)) -PolicySummary @() -SecurityDefaults $false | Where-Object { $_.title.en -match 'without Defender runtime protection' })
    & $A ($fb[0].severity -eq 'High' -and $fb[0].key -eq $k1 -and $fb[0].detail.en -match '1 agent\(s\) there run actions without confirmation') 'Runtime protection finding: High when an agent there runs without confirmation; the key stays the same when the device count changes'
} ${function:Assert} (Join-Path $root 'src/functionapp/config/mdav-baseline.json')
$qAgents = & $mod { @($script:HuntQueries | Where-Object { $_ -match '^AgentsInfo\s*\n\| summarize' })[-1] }
Assert ($qAgents -match 'LocalAadDeviceId = tostring\(m\.aadDeviceId\)' -and $qAgents -match 'LocalAccountName = tostring\(m\.accountName\)' -and $qAgents -match 'LocalDeviceId = tostring\(m\.machineId\)') 'AgentsInfo query reads the documented device and account fields of local agents next to the earlier ones'
Assert ($agSnap.summary.identitiesCovered -eq 2 -and $agSnap.summary.withEntraId -eq 3) 'Agents summary'
# Attribute filter
$fxp = [pscustomobject]@{ id = 'ca-f'; displayName = 'Filter'; state = 'enabled'; conditions = [pscustomobject]@{ clientApplications = [pscustomobject]@{ agentIdServicePrincipalFilter = [pscustomobject]@{ mode = 'include'; rule = 'CustomSecurityAttribute.Agents.Approved -eq "true"' } } } }
$cov = & $mod { param($p) Get-GapsioAgentCaCoverage -Policies @($p) -Kind Identity -Ids @('x') -DirectId 'x' -SecurityDefaults $false } $fxp
Assert ($cov.status -eq 'Unclear') "Attribute filter -> Unclear, is $($cov.status)"
$cov = & $mod { param($p) Get-GapsioAgentCaCoverage -Policies @($p) -Kind Identity -Ids @('x') -DirectId 'x' -SecurityDefaults $true } $fxp
Assert ($cov.status -eq 'SecurityDefaults') 'Security defaults override CA'
$bp2 = [pscustomobject]@{ id = 'ca-b'; displayName = 'Blueprint'; state = 'enabled'; conditions = [pscustomobject]@{ clientApplications = [pscustomobject]@{ includeAgentIdServicePrincipals = @('BP-OBJ-1') } } }
$cov = & $mod { param($p) Get-GapsioAgentCaCoverage -Policies @($p) -Kind Identity -Ids @('ai-9', 'bp-obj-1') -DirectId 'ai-9' -SecurityDefaults $false } $bp2
Assert ($cov.status -eq 'Protected' -and $cov.policies[0].via -eq 'Blueprint') 'Blueprint target covers the agent (case-insensitive)'

$fixtures.agents.registry404 = $true
$null = Invoke-GapsioAgentsCollection 6>$null 3>$null
$ag404 = $blobs['state/agents-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($ag404.registryStatus -eq 'NotAvailable' -and @($ag404.warnings | Where-Object { $_ -match 'registry' }).Count -eq 0) 'Agent 365 registry 404: status, no warning'
Assert ($ag404.registryNote -match 'CopilotPackages.Read.All') 'Package API 403 is recorded as a note'
$fixtures.agents.registry404 = $false
Assert ($agSnap.registrySource -eq 'AgentRegistry') 'Legacy registry used when the package API is denied'
# The legacy registry is retired: a server error there is "not available", not a warning on every run
$fixtures.agents | Add-Member -NotePropertyName registry502 -NotePropertyValue $true -Force
$null = Invoke-GapsioAgentsCollection 6>$null 3>$null
$ag502 = $blobs['state/agents-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($ag502.registryStatus -eq 'NotAvailable' -and @($ag502.warnings | Where-Object { $_ -match 'registry' }).Count -eq 0 -and $ag502.registryNote -match 'CopilotPackages.Read.All') 'Retired legacy registry answers HTTP 502: not available, no warning'
$fixtures.agents.registry502 = $false

# AgentsInfo is in preview and its columns differ between tenants: the query is built from the columns that exist
$agentsQuery = { & $mod { @($script:HuntQueries | Where-Object { $_ -match '^AgentsInfo\s*\|\s*summarize' })[-1] } }
& $mod { Reset-GapsioWarnings; $script:HuntQueries.Clear(); $null = Get-GapsioAgentsInfo }
$q0 = & $agentsQuery
Assert ($q0 -match 'Name = tostring\(AgentName\)' -and $q0 -match 'Model = tostring\(Model\)' -and $q0 -match 'extend m = RawAgentInfo\.localAgentMetadata' -and @(& $mod { Get-GapsioWarnings }).Count -eq 0) 'AgentsInfo without a readable schema: documented columns, no notice'
$hunting.AgentsSchema = @('Timestamp', 'AgentId', 'Name', 'Platform', 'Description', 'EntraAgentID', 'Owners', 'RawAgentInfo')
$rowsAi = & $mod { Reset-GapsioWarnings; $script:HuntQueries.Clear(); @(Get-GapsioAgentsInfo) }
$q1 = & $agentsQuery
$w1 = @(& $mod { Get-GapsioWarnings })
Assert ($q1 -match 'Name = tostring\(Name\)' -and $q1 -notmatch 'AgentName|AgentDescription' -and $q1 -match 'Description = tostring\(Description\)' -and $q1 -cmatch 'EntraAgentId = tostring\(EntraAgentID\)' -and $q1 -match 'EntraBlueprintId = ""' -and $q1 -match 'Model = ""' -and $q1 -match 'InstanceCount = long\(null\)' -and $q1 -match 'CreatedDateTime = datetime\(null\)' -and $q1 -match 'Guardrails = ""' -and $q1 -match 'Owners = tostring\(Owners\)' -and $rowsAi.Count -gt 0) 'AgentsInfo with other columns: the query uses what exists and empty values for the rest'
Assert ($w1.Count -eq 1 -and $w1[0] -match 'has no column\(s\) Version, EntraBlueprintId, SourceAgentId' -and $w1[0] -notmatch 'AgentName|AgentDescription' -and $w1[0] -cnotmatch 'EntraAgentId' -and $w1[0] -match 'Columns present: Timestamp, AgentId, Name') 'One notice names the columns that exist under no known name, and the columns present'
# The column list of a real tenant (November 2026): every value is found, nothing to report
$hunting.AgentsSchema = @('Timestamp', 'AgentId', 'Name', 'Platform', 'Description', 'Version', 'SourceAgentId', 'EntraAgentID', 'EntraBlueprintID', 'ToolsAuthenticationType', 'Permissions', 'PublishedStatus', 'LifecycleStatus', 'Availability', 'CreatedDateTime', 'LastPublishedDateTime', 'LastUpdatedDateTime', 'Owners', 'SharedWith', 'InstanceCount', 'Instructions', 'Model', 'Channels', 'Capabilities', 'DeclaredDataSources', 'DeclaredTools', 'McpServers', 'Skills', 'ConnectedAgents', 'Memory', 'Triggers', 'Guardrails', 'Endpoints', 'ObservabilityID', 'RawAgentInfo', 'RiskIndicators')
& $mod { Reset-GapsioWarnings; $script:HuntQueries.Clear(); $null = Get-GapsioAgentsInfo }
$qr = & $agentsQuery
Assert (@(& $mod { Get-GapsioWarnings }).Count -eq 0 -and $qr -cmatch 'EntraBlueprintId = tostring\(EntraBlueprintID\)' -and $qr -match 'Description = tostring\(Description\)' -and $qr -match 'InstanceCount = InstanceCount' -and $qr -notmatch '= ""|null\)') 'AgentsInfo with the column names real tenants use: all values read, no notice'
$hunting.AgentsSchema = @('Timestamp', 'AgentId', 'AgentName', 'Platform')
& $mod { Reset-GapsioWarnings; $script:HuntQueries.Clear(); $null = Get-GapsioAgentsInfo }
$q2 = & $agentsQuery
Assert ($q2 -match 'extend m = dynamic\(null\)' -and $q2 -match 'RawMcpServers = ""' -and $q2 -match 'IsLocal = isnotempty\(m\) or Platform has "Local"' -and $q2 -notmatch 'RawAgentInfo') 'AgentsInfo without RawAgentInfo: no local agent details, query still valid'
$hunting.AgentsSchema = @('Timestamp', 'Name')
$none = & $mod { Reset-GapsioWarnings; $script:HuntQueries.Clear(); @(Get-GapsioAgentsInfo) }
Assert ($none.Count -eq 0 -and @(& $mod { $script:HuntQueries | Where-Object { $_ -match 'summarize' } }).Count -eq 0 -and @(& $mod { Get-GapsioWarnings })[0] -match 'no AgentId column') 'AgentsInfo without AgentId: skipped with a notice, no failing query'
$hunting.AgentsSchema = $null
$hunting.AgentsSchemaFail = $true
& $mod { Reset-GapsioWarnings; $script:HuntQueries.Clear(); $null = Get-GapsioAgentsInfo }
Assert ((& $agentsQuery) -match 'Name = tostring\(AgentName\)' -and @(& $mod { Get-GapsioWarnings }).Count -eq 0) 'Schema query fails: fall back to the documented columns'
$hunting.AgentsSchemaFail = $false

# Agent 365 Package Management API (successor of the registry)
$fixtures.agents.packages = @(
    [pscustomobject]@{ id = 'P_1'; displayName = 'Helpdesk Agent'; type = 'custom'; platform = 'Copilot Studio'; publisher = 'Contoso'; agentIdentityId = 'ai-1'; appId = 'app-ai-1'; manifestId = 'm-1'; isBlocked = $false; availableTo = 'all'; deployedTo = 'some'; supportedHosts = @('Copilot'); elementTypes = @('DeclarativeAgent'); lastModifiedDateTime = '2026-01-01T00:00:00Z' },
    [pscustomobject]@{ id = 'P_2'; displayName = 'Finance Agent'; type = 'custom'; platform = 'Microsoft 365 Copilot Agent Builder'; publisher = 'Contoso'; isBlocked = $true; availableTo = 'none'; deployedTo = 'none'; supportedHosts = @('Copilot'); elementTypes = @('DeclarativeAgent'); lastModifiedDateTime = '2026-02-01T00:00:00Z' }
)
$null = Invoke-GapsioAgentsCollection 6>$null 3>$null
$agP = $blobs['state/agents-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($agP.registryStatus -eq 'Available' -and $agP.registrySource -eq 'Agent365Packages' -and -not $agP.registryNote) 'Package API used when available'
$agsP = @{}; foreach ($x in $agP.agents) { $agsP[$x.name] = $x }
Assert (@($agsP['Helpdesk Agent'].sources) -contains 'Agent365Packages' -and $agsP['Helpdesk Agent'].registryId -eq 'P_1' -and $agsP['Helpdesk Agent'].publisher -eq 'Contoso' -and $agsP['Helpdesk Agent'].deployedTo -eq 'some') 'Package matched to agent identity via agentIdentityId'
Assert ($agsP['Finance Agent'].blocked -eq $true -and $agsP['Finance Agent'].platform -eq 'Microsoft 365 Copilot Agent Builder' -and $agsP['Finance Agent'].caIdentity.status -eq 'NoAgentId') 'Package without agent identity listed as cloud agent'
$fixtures.agents.packages = $null

Write-Host '== End-to-end: access' -ForegroundColor Cyan
$env:GAPSIO_MODULES = 'endpoint,agents,access'
# Permission usage evidence (feature Response is on in these tests, Audit is off)
$fixtures.machineActions = @(
    [pscustomobject]@{ id = 'ma1'; type = 'Isolate'; status = 'Succeeded'; requestor = 'Alice@contoso.com'; creationDateTimeUtc = (T 3); machineId = 'd-win1'; computerDnsName = 'WIN-01' },
    [pscustomobject]@{ id = 'ma2'; type = 'RunAntiVirusScan'; status = 'Succeeded'; requestor = 'erin@contoso.com'; creationDateTimeUtc = (T 4); machineId = 'd-win2'; computerDnsName = 'WIN-02' },
    [pscustomobject]@{ id = 'ma3'; type = 'LiveResponse'; status = 'Succeeded'; requestor = 'Automation'; creationDateTimeUtc = (T 5); machineId = 'd-win2'; computerDnsName = 'WIN-02'; commands = @([pscustomobject]@{ command = [pscustomobject]@{ type = 'RunScript' } }) },
    [pscustomobject]@{ id = 'ma4'; type = 'Isolate'; status = 'Succeeded'; requestor = 'carol@contoso.com'; creationDateTimeUtc = (T 45); machineId = 'd-win2'; computerDnsName = 'WIN-02' },
    [pscustomobject]@{ id = 'ma5'; type = 'Offboard'; status = 'Succeeded'; requestor = 'alice@contoso.com'; creationDateTimeUtc = (T 6); machineId = 'd-old9'; computerDnsName = 'OLD-09' }
)
$fixtures.mdeAlerts = @(
    [pscustomobject]@{ id = 'al1'; status = 'Resolved'; assignedTo = 'alice@contoso.com'; resolvedTime = (T 2); lastUpdateTime = (T 2); comments = @([pscustomobject]@{ createdBy = 'alice@contoso.com'; createdTime = (T 2); comment = 'benign' }) },
    [pscustomobject]@{ id = 'al2'; status = 'New'; assignedTo = 'dave@contoso.com'; lastUpdateTime = (T 1); comments = @() }
)
$ra = Invoke-GapsioAccessCollection 6>$null
$ac = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($ac.warnings.Count -eq 0) "Warnings in the access run: $($ac.warnings -join ' | ')"
Assert ($ac.summary.apiApps -eq 2 -and $ac.summary.apiAppsHighImpact -eq 1) "API apps: 2 with Defender permissions, 1 with write permissions (Mail.Read app ignored) ($($ac.summary.apiApps)/$($ac.summary.apiAppsHighImpact))"
$apiF = @($ac.findings | Where-Object { $_.title.en -eq 'API app with Defender write permissions: SOAR automation' })
Assert ($apiF.Count -eq 1 -and $apiF[0].severity -eq 'High' -and $apiF[0].detail.en -match 'client secret' -and $apiF[0].detail.en -match 'no owner' -and $apiF[0].detail.en -match 'Machine.Offboard') 'API app: offboard permission with secret, 3-year credential, no owner -> High'
Assert (@($ac.findings | Where-Object { $_.title.en -match 'Gapsio' }).Count -eq 0) 'API app: read-only app with certificate -> no finding'
Assert (@($ac.findings | Where-Object { $_.title.en -match 'Defender role group\(s\) without an access review' }).Count -eq 1) 'Access reviews: role groups without review'
Assert (@($ac.findings | Where-Object { $_.title.en -like 'Weak PIM activation for Defender group:*' -and $_.detail.en -match 'no MFA' -and $_.detail.en -match '10 hours' }).Count -ge 1) 'PIM for Groups: activation without MFA, 10 hours'
$e = @($ac.entitlements)
function Has { param($upn, $role, $state, $via) @($e | Where-Object { $_.upn -eq $upn -and $_.role -eq $role -and $_.state -eq $state -and $_.via -like $via }).Count -ge 1 }
function Ent { param($upn, $role, $state) @($e | Where-Object { $_.upn -eq $upn -and $_.role -eq $role -and $_.state -eq $state })[0] }
Assert ($ac.summary.roles -eq 3 -and @($ac.roles | Where-Object { $_.platform -ne 'Defender' }).Count -eq 0) 'Only Defender unified RBAC roles'
Assert (@($ac.roles | Where-Object { $_.name -eq 'SecOps Responder' })[0].privileged -eq $true -and @($ac.roles | Where-Object { $_.name -eq 'Defender Reader' })[0].privileged -eq $false) 'Response/live response marks a role as privileged, read does not'
Assert ((@($ac.roles | Where-Object { $_.name -eq 'SecOps Responder' })[0].permissionGroups -join ',') -eq 'secops') 'Permission groups derived from microsoft.xdr/<group>/'
Assert (Has 'alice@contoso.com' 'SecOps Responder' 'Active' 'direct') 'Alice SecOps active direct'
Assert ((Ent 'alice@contoso.com' 'SecOps Responder' 'Active').allDataSources -eq $true -and (Ent 'alice@contoso.com' 'SecOps Responder' 'Active').assignment -eq 'SecOps – everything') 'Alice: "/" = all data sources, assignment name kept'
Assert (Has 'dave@contoso.com' 'SecOps Responder' 'Active' 'Group: Helpdesk-Team') 'Dave SecOps via group'
Assert ((Ent 'dave@contoso.com' 'SecOps Responder' 'Active').scope -eq 'Defender for Endpoint' -and ((Ent 'dave@contoso.com' 'SecOps Responder' 'Active').dataSources -join ',') -eq 'Mde') 'Group assignment scoped to Mde data source'
Assert ((Ent 'bob@contoso.com' 'Defender Reader' 'Active').scope -eq 'Defender for Endpoint, Defender for Identity') 'Multiple data sources listed'
Assert (Has 'gina@contoso.com' 'SecOps Responder' 'Eligible' 'PIM for groups: Helpdesk-Team') 'Gina SecOps eligible via PIM for groups'
Assert ((Ent 'gina@contoso.com' 'SecOps Responder' 'Eligible').lastActivated -and (Ent 'gina@contoso.com' 'SecOps Responder' 'Eligible').usage -eq 'Used') 'Gina: last PIM activation recorded, portal sign-in counts as used'
Assert (Has 'hank@contoso.com' 'SecOps Responder' 'Requestable' 'Access package: Helpdesk access*') 'Hank SecOps requestable via package'
Assert (Has 'erin@contoso.com' 'SecOps Responder' 'Active' 'Access package: Helpdesk access (assigned*') 'Erin assigned via package'
Assert (@($ac.audiences | Where-Object { $_.audience -eq 'allMemberUsers' -and $_.grants[0].role -eq 'SecOps Responder' }).Count -eq 1) 'Open package for all members'
Assert ((Ent 'alice@contoso.com' 'SecOps Responder' 'Active').usage -eq 'Used' -and ([datetime](Ent 'alice@contoso.com' 'SecOps Responder' 'Active').lastUsed).ToUniversalTime() -eq ([datetime](T 2)).ToUniversalTime()) 'Alice: latest portal sign-in is last used'
Assert ((Ent 'carol@contoso.com' 'Defender Settings Admin' 'Active').usage -eq 'Unused' -and -not (Ent 'carol@contoso.com' 'Defender Settings Admin' 'Active').lastUsed) 'Carol: no sign-in in 30 days = unused'
Assert (([datetime]$ac.principalUsage.'u-alice').ToUniversalTime() -eq ([datetime](T 2)).ToUniversalTime() -and $ac.usageObservedSince) 'Usage carried in snapshot for the next run'
$byp = @($ac.bypass)
Assert (@($byp | Where-Object { $_.upn -eq 'alice@contoso.com' -and $_.role -eq 'Global Administrator' -and $_.level -eq 'High' }).Count -eq 1) 'Alice GA listed as bypass (High)'
Assert (@($byp | Where-Object { $_.upn -eq 'bob@contoso.com' -and $_.role -eq 'Security Reader' -and $_.level -eq 'Low' }).Count -eq 1) 'Bob Security Reader listed as bypass (Low)'
Assert (@($e | Where-Object { $_.role -in 'Global Administrator', 'Security Reader' }).Count -eq 0) 'Entra roles not mixed into the unified RBAC table'
$af = @($ac.findings)
Assert (@($af | Where-Object { $_.category -notin 'LeastPrivilege', 'Platform' }).Count -eq 0 -and $af.Count -ge 5) "Access findings are LeastPrivilege/Platform ($($af.Count))"
Assert (@($af | Where-Object { $_.title.en -like 'Standing Defender permission never used: Carol' -and $_.severity -eq 'Medium' }).Count -eq 1) 'Finding: Carol holds settings permission but never used the portal'
Assert (@($af | Where-Object { $_.title.en -like 'Standing Defender permission never used: Dave' }).Count -eq 1) 'Finding: Dave (via group) never used the portal'
Assert (@($af | Where-Object { $_.title.en -like 'Standing Defender permission never used: Alice' }).Count -eq 0) 'No unused finding for Alice (used 2 days ago)'
Assert (@($af | Where-Object { $_.title.en -like 'Standing Defender permission never used: Bob' }).Count -eq 0) 'No unused finding for read-only role'
Assert (@($af | Where-Object { $_.title.en -like '*full Defender access through Entra roles' -and $_.severity -eq 'High' }).Count -eq 1) 'Finding: GA bypasses unified RBAC'
Assert (@($af | Where-Object { $_.title.en -like '*read all Defender data through Entra reader roles' }).Count -eq 1) 'Finding: Security Reader bypass'
Assert (@($af | Where-Object { $_.title.en -like '*permanent response permissions on all data sources' }).Count -eq 0) 'Standing finding needs 3+ people (only Alice and Carol)'
Assert (@($af | Where-Object { $_.title.en -like '*assignment(s) to individual users' }).Count -eq 1) 'Finding: direct user assignments'
Assert (@($af | Where-Object { $_.title.en -like 'Eligible Defender role never activated*' }).Count -eq 0) 'Gina activated her eligibility – no idle finding'
Assert ($ac.summary.standingPrivileged -eq 2 -and $ac.summary.unusedActive -ge 3 -and $ac.summary.bypassUsers -eq 2) "Access summary (standing $($ac.summary.standingPrivileged), unused $($ac.summary.unusedActive), bypass $($ac.summary.bypassUsers))"
# Held versus used
$cov = @($ac.permissionCoverage)
function Cov { param($upn, $perm) @($cov | Where-Object { $_.upn -eq $upn -and $_.permissionId -eq $perm })[0] }
Assert ($ac.permissionSourceState.actions -eq 'ok' -and $ac.permissionSourceState.alerts -eq 'ok' -and $ac.permissionSourceState.audit -eq 'off' -and (@($ac.permissionSources) -join ',') -eq 'Response actions,Alerts') 'Permission sources: response actions and alerts read, audit off'
Assert ((Cov 'alice@contoso.com' 'response').status -eq 'Used' -and (Cov 'alice@contoso.com' 'response').count -eq 1) 'Alice: isolation = Response used (requestor case-insensitive)'
Assert ((Cov 'alice@contoso.com' 'alerts').status -eq 'Used' -and (Cov 'alice@contoso.com' 'alerts').count -eq 2) 'Alice: resolved alert and comment = Alerts used'
Assert ((Cov 'alice@contoso.com' 'lr-basic').status -eq 'Unused' -and (Cov 'alice@contoso.com' 'lr-basic').reason -eq 'checked') 'Alice: basic live response held but not used'
Assert ((Cov 'erin@contoso.com' 'alerts').status -eq 'Used' -and (Cov 'erin@contoso.com' 'response').status -eq 'Unused') 'Erin: antivirus scan counts as Alerts (manage), not Response'
Assert ((Ent 'erin@contoso.com' 'SecOps Responder' 'Active').usage -eq 'Used') 'Erin: an action counts as use without a portal sign-in'
Assert ((Cov 'dave@contoso.com' 'alerts').status -eq 'Unused') 'Dave: an alert that is only assigned (New) is not use'
Assert ((Cov 'carol@contoso.com' 'coresettings').status -eq 'NotMeasurable' -and (Cov 'carol@contoso.com' 'coresettings').reason -eq 'off.audit') 'Carol: settings permission not measurable without the audit feature'
Assert (@($ac.permissionUsage | Where-Object { $_.upn -eq 'carol@contoso.com' }).Count -eq 0) 'Carol: action older than 30 days ignored'
Assert ((Cov 'bob@contoso.com' 'read').status -eq 'Unused' -and (Cov 'bob@contoso.com' 'read').reason -eq 'signIn') 'Bob: read access judged by portal sign-in'
Assert (@((Cov 'gina@contoso.com' 'response').states) -contains 'Eligible') 'Eligible permissions are listed'
Assert (@($cov | Where-Object { $_.upn -eq 'hank@contoso.com' }).Count -eq 0) 'Requestable permissions are not held'
Assert (@($ac.permissionUsage | Where-Object { $_.upn -eq 'alice@contoso.com' -and $_.permissionId -eq 'coresettings' -and @($_.actions | Where-Object action -eq 'Offboard').Count -eq 1 }).Count -eq 1 -and (Cov 'alice@contoso.com' 'coresettings') -eq $null) 'Offboarding counts as Core security settings (Microsoft: "onboard and offboard devices"); not held by Alice, so usage only'
Assert (@($ac.permissionUsage | Where-Object { $_.upn -notmatch '@' }).Count -eq 0 -and @($ac.permissionUsage | Where-Object { $_.upn -eq 'alice@contoso.com' -and $_.permission -eq 'Response (manage)' }).Count -eq 1) 'Usage table: catalog names, no automation requestors'
$pf = @($ac.findings | Where-Object { $_.title.en -like 'Defender permissions held but not used:*' })
Assert (@($pf | Where-Object { $_.title.en -like '*: Alice' -and $_.severity -eq 'Medium' -and $_.detail.en -match 'Basic live response' -and $_.detail.en -cnotmatch 'Alerts \(manage\)|Response \(manage\)' }).Count -eq 1) 'Finding: Alice holds live response but did not use it (Medium)'
Assert (@($pf | Where-Object { $_.title.en -like '*: Erin' -and $_.detail.en -match 'Response \(manage\)' }).Count -eq 1) 'Finding: Erin holds response but only scanned'
Assert (@($pf | Where-Object { $_.title.en -like '*: Dave' -or $_.title.en -like '*: Carol' -or $_.title.en -like '*: Gina' }).Count -eq 0) 'No permission finding for never-signed-in (already reported), not measurable or eligible-only'
Assert ($ac.summary.unusedPermissions -ge 3 -and $ac.summary.peopleWithUnusedPermissions -ge 2 -and $ac.summary.notMeasurablePermissions -ge 1) "Summary: unused $($ac.summary.unusedPermissions), people $($ac.summary.peopleWithUnusedPermissions), not measurable $($ac.summary.notMeasurablePermissions)"

# Second run: a previous snapshot with an older sign-in and an eligible user who never activated
$access.pimActivations['g1'] = @()
$access.signIns = @([pscustomobject]@{ userId = 'u-alice'; createdDateTime = (T 2) })
$ra2 = Invoke-GapsioAccessCollection 6>$null
$ac2 = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
$e = @($ac2.entitlements)
Assert (([datetime](Ent 'gina@contoso.com' 'SecOps Responder' 'Eligible').lastUsed).ToUniversalTime() -eq ([datetime](T 10)).ToUniversalTime() -and (Ent 'gina@contoso.com' 'SecOps Responder' 'Eligible').usage -eq 'Used') 'Sign-in from the previous snapshot carried forward'
Assert (@($ac2.findings | Where-Object { $_.title.en -like 'Eligible Defender role never activated: Gina' }).Count -eq 0) 'Portal usage within window still counts for eligible user'
$access.pimActivations['g1'] = @([pscustomobject]@{ groupId = 'g1'; principalId = 'u-gina'; accessId = 'member'; action = 'selfActivate'; createdDateTime = (T 10) })
$access.signIns = @([pscustomobject]@{ userId = 'u-alice'; createdDateTime = (T 2) }, [pscustomobject]@{ userId = 'u-gina'; createdDateTime = (T 10) })
$e = @($ac.entitlements)
# Sign-in reality: successful sign-ins that Conditional Access should have stopped (EntraIdSignInEvents)
$siRow = { param($kind, $upn, $oid, $n, $client = 'Browser', $risk = 0) [pscustomobject]@{ Kind = $kind; AccountUpn = $upn; AccountObjectId = $oid; SignIns = $n; LastSeen = (T 1); Apps = '["Office 365 Exchange Online","Azure Portal"]'; Clients = "[`"$client`"]"; Countries = '["DE"]'; MaxRisk = $risk } }
$hunting.SignInsMissing = $true
$null = Invoke-GapsioAccessCollection 6>$null
$acS3 = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($acS3.signInSummary.state -eq 'unavailable' -and @($acS3.warnings | Where-Object { $_ -match 'Entra ID P2' }).Count -eq 1 -and @($acS3.findings | Where-Object { $_.category -eq 'SignIn' }).Count -eq 0) 'Table missing (no Entra ID P2): notice, state unavailable, no finding'
$hunting.SignInsMissing = $false
$hunting.SignIns = @((& $siRow 'legacy' 'scanner@contoso.com' 'u-scan' 7 'POP3'))
$access.signInLogCalls = 0
$null = Invoke-GapsioAccessCollection 6>$null
$acS2 = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
$legKey = @($acS2.findings | Where-Object { $_.category -eq 'SignIn' })[0].key
Assert (@($acS2.findings | Where-Object { $_.category -eq 'SignIn' }).Count -eq 1 -and $acS2.signInSummary.legacySignIns -eq 7) 'One legacy account: one aggregated finding'
# Sign-in reality, stage 2 (Graph sign-in logs): wider privileged set, device code flow, phishing-resistant MFA
Assert (($acS2.privilegedMethods | ForEach-Object { "$($_.upn)=$(@($_.roles) -join '+')" }) -join ';' -eq 'alice@contoso.com=Global Administrator;carol@contoso.com=Privileged Role Administrator;frank@contoso.com=Exchange Administrator+User Administrator') "Privileged set: active tenant-wide assignments of highly privileged roles, group-assigned roles via members, scoped ones ignored ($(($acS2.privilegedMethods | ForEach-Object { $_.upn }) -join ','))"
Assert (@($acS2.privilegedMethods | Where-Object { $_.phishingResistant -ne 'nosignin' }).Count -eq 0 -and $acS2.signInSummary.methodsState -eq 'ok' -and $acS2.signInSummary.deviceCodeState -eq 'ok' -and $access.signInLogCalls -eq 4) "No sign-ins in the log: 'nosignin', one device code read plus one read per privileged account ($($access.signInLogCalls))"
Assert (@($acS2.bypass | Where-Object { $_.role -in 'Privileged Role Administrator', 'Exchange Administrator', 'User Administrator' }).Count -eq 0) 'Unified RBAC bypass list unchanged by the wider privileged set'
$access.signInLogDenied = $true
$null = Invoke-GapsioAccessCollection 6>$null
$acS4 = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($acS4.signInSummary.deviceCodeState -eq 'unavailable' -and $acS4.signInSummary.methodsState -eq 'unavailable' -and @($acS4.warnings | Where-Object { $_ -match 'Entra ID P1' }).Count -eq 1 -and @($acS4.privilegedMethods | Where-Object { $_.phishingResistant -ne 'unknown' }).Count -eq 0 -and @($acS4.findings | Where-Object { $_.category -eq 'SignIn' }).Count -eq 1) "Sign-in logs 403 (no Entra ID P1): one notice, state unavailable, methods unknown, no extra finding ($($acS4.warnings -join ' | '))"
$access.signInLogDenied = $false
$cls = & $mod {
    $d = { param([string[]]$m) [pscustomobject]@{ authenticationDetails = @($m | ForEach-Object { [pscustomobject]@{ authenticationMethod = $_; succeeded = $true } }) } }
    @((Get-GapsioSignInMethods -SignIn (& $d 'Password', 'Mobile app notification')).phishingResistant,
        (Get-GapsioSignInMethods -SignIn (& $d 'FIDO2 security key')).phishingResistant,
        (Get-GapsioSignInMethods -SignIn (& $d 'Passkey (device-bound)')).phishingResistant,
        (Get-GapsioSignInMethods -SignIn (& $d 'Windows Hello for Business')).phishingResistant,
        (Get-GapsioSignInMethods -SignIn (& $d 'X.509 Certificate')).phishingResistant,
        (Get-GapsioSignInMethods -SignIn (& $d 'X.509 Certificate', 'OATH verification code')).phishingResistant,
        (Get-GapsioSignInMethods -SignIn (& $d 'Password', 'Previously satisfied')).phishingResistant,
        (Get-GapsioSignInMethods -SignIn ([pscustomobject]@{ authenticationDetails = @([pscustomobject]@{ authenticationMethod = 'Text message'; succeeded = $false }, [pscustomobject]@{ authenticationMethod = 'FIDO2 security key'; succeeded = $true }) })).phishingResistant) | ForEach-Object { "$_" }
}
Assert (($cls -join ',') -eq 'False,True,True,True,True,False,,True') "Phishing-resistant classification: push no, FIDO2/passkey/WHfB/CBA yes, certificate plus OTP no, previously satisfied unknown, failed steps ignored ($($cls -join ','))"
# The last access run keeps the full data set so the demo shows the section
$hunting.SignIns = @(
    (& $siRow 'noca' 'alice@contoso.com' 'U-ALICE' 4),
    (& $siRow 'legacy' 'scanner@contoso.com' 'u-scan' 120 'Authenticated SMTP'),
    (& $siRow 'legacy' 'bob@contoso.com' 'u-bob' 3 'IMAP4'),
    (& $siRow 'risky' 'frank@contoso.com' 'u-frank' 2 'Browser' 100),
    (& $siRow 'noca' 'gina@contoso.com' 'u-gina' 9),
    (& $siRow 'singlefactor' 'hank@contoso.com' 'u-hank' 5)
)
$logSi = { param($uid, $upn, [string[]]$methods, $app = 'Office 365 Exchange Online', $days = 1, $err = 0, $proto = 'none') [pscustomobject]@{ userId = $uid; userPrincipalName = $upn; createdDateTime = (T $days); appDisplayName = $app; isInteractive = $true; authenticationProtocol = $proto; status = [pscustomobject]@{ errorCode = $err }; location = [pscustomobject]@{ countryOrRegion = 'DE' }; authenticationDetails = @($methods | ForEach-Object { [pscustomobject]@{ authenticationMethod = $_; succeeded = $true } }) } }
$access.deviceCode = @(
    (& $logSi 'U-CAROL' 'Carol@contoso.com' @('Password', 'Mobile app notification') 'Microsoft Azure CLI' 3 0 'deviceCode'),
    (& $logSi 'u-gina' 'gina@contoso.com' @('Password', 'Mobile app notification') 'Microsoft Office' 2 0 'deviceCode'),
    (& $logSi 'u-gina' 'gina@contoso.com' @('Password', 'Mobile app notification') 'Microsoft Teams' 5 0 'deviceCode'),
    (& $logSi 'u-hank' 'hank@contoso.com' @('Password') 'Microsoft Office' 4 50126 'deviceCode')
)
$access.userSignIns = @{
    'u-alice' = @((& $logSi 'u-alice' 'alice@contoso.com' @('FIDO2 security key') 'Azure Portal' 1), (& $logSi 'u-alice' 'alice@contoso.com' @('Passkey (Microsoft Authenticator)') 'Microsoft Defender XDR' 4))
    'u-carol' = @((& $logSi 'u-carol' 'carol@contoso.com' @('Windows Hello for Business') 'Azure Portal' 1), (& $logSi 'u-carol' 'carol@contoso.com' @('Password', 'Mobile app notification') 'Microsoft Entra admin center' 6), (& $logSi 'u-carol' 'carol@contoso.com' @('Password', 'Text message') 'Azure Portal' 12))
    'u-frank' = @((& $logSi 'u-frank' 'frank@contoso.com' @('Password', 'Previously satisfied') 'Exchange admin center' 2))
}
$null = Invoke-GapsioAccessCollection 6>$null
$acS = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
Assert (@(& $mod { $script:HuntQueries | Where-Object { $_ -match '// GapsioSignIns' } })[-1] -match 'ErrorCode == 0' -and $acS.warnings.Count -eq 0) "Sign-in reality: query on EntraIdSignInEvents, no warning ($($acS.warnings -join ' | '))"
$ss = $acS.signInSummary
Assert ($ss.state -eq 'ok' -and $ss.legacyAccounts -eq 2 -and $ss.legacySignIns -eq 123 -and $ss.riskyAccounts -eq 1 -and $ss.noCaAccounts -eq 2 -and $ss.singleFactorAccounts -eq 1 -and $ss.privilegedAccounts -eq 1 -and -not $ss.truncated) "Sign-in summary: $($ss | ConvertTo-Json -Compress)"
$siAlice = @($acS.signIns | Where-Object { $_.upn -eq 'alice@contoso.com' })
Assert ($acS.signIns[0].privileged -and $siAlice.Count -eq 1 -and $siAlice[0].privileged -and @($siAlice[0].privilegedRoles) -contains 'Global Administrator' -and @($siAlice[0].apps).Count -eq 2) 'Sign-in rows: privileged accounts first, object ID matched case-insensitively, apps parsed'
Assert ($ss.deviceCodeState -eq 'ok' -and $ss.deviceCodeAccounts -eq 2 -and $ss.deviceCodeSignIns -eq 3 -and $ss.deviceCodePrivileged -eq 1 -and $ss.methodsState -eq 'ok' -and $ss.privilegedTotal -eq 3 -and $ss.privilegedPhishingResistant -eq 1 -and $ss.privilegedNotPhishingResistant -eq 1 -and $ss.privilegedUnknown -eq 1) "Sign-in summary, stage 2: $($ss | ConvertTo-Json -Compress)"
$dcCarol = @($acS.signIns | Where-Object { $_.kind -eq 'devicecode' -and $_.objectId -eq 'u-carol' })
Assert ($dcCarol.Count -eq 1 -and $dcCarol[0].privileged -and $dcCarol[0].upn -eq 'carol@contoso.com' -and @($dcCarol[0].privilegedRoles) -contains 'Privileged Role Administrator' -and @($dcCarol[0].apps) -contains 'Microsoft Azure CLI' -and -not @($acS.signIns | Where-Object { $_.kind -eq 'devicecode' -and $_.upn -eq 'hank@contoso.com' }).Count) 'Device code rows: one per account, privileged roles attached, failed sign-ins ignored'
$pmBy = @{}; foreach ($m in @($acS.privilegedMethods)) { $pmBy[$m.upn] = $m }
Assert ($pmBy['alice@contoso.com'].phishingResistant -eq 'yes' -and $pmBy['carol@contoso.com'].phishingResistant -eq 'no' -and $pmBy['frank@contoso.com'].phishingResistant -eq 'unknown' -and (@($pmBy['carol@contoso.com'].weakMethods) -join ',') -eq 'Mobile app notification,Password,Text message' -and $pmBy['carol@contoso.com'].weakSignIns -eq 2 -and $pmBy['carol@contoso.com'].signIns -eq 3 -and $acS.privilegedMethods[0].upn -eq 'carol@contoso.com') 'Privileged methods: FIDO2/passkey yes, push and SMS no, previously satisfied unknown, weakest first'
$sf = @($acS.findings | Where-Object { $_.category -eq 'SignIn' })
$sfPriv = @($sf | Where-Object { $_.title.en -eq 'Privileged account signs in without MFA: alice@contoso.com' })
Assert ($sfPriv.Count -eq 1 -and $sfPriv[0].severity -eq 'High' -and $sfPriv[0].detail.en -match 'no Conditional Access policy' -and $sfPriv[0].detail.de -match 'Global Administrator') 'Privileged account without CA: High finding per account'
$sfLeg = @($sf | Where-Object { $_.title.en -match '^Legacy authentication succeeded for 2 account' })
Assert ($sfLeg.Count -eq 1 -and $sfLeg[0].severity -eq 'High' -and $sfLeg[0].detail.en -match 'Authenticated SMTP, IMAP4' -and $sfLeg[0].detail.en -match 'scanner@contoso.com \(120\)') 'Legacy authentication: one aggregated High finding with clients and accounts'
Assert ($sfLeg[0].key -eq $legKey) 'Aggregated sign-in finding keeps its key when the counts change (acceptances stay attached)'
Assert (@($sf | Where-Object { $_.title.en -match '^Risky sign-ins succeeded for 1' -and $_.detail.en -match '1 account\(s\) with high risk' }).Count -eq 1) 'Risky sign-ins: aggregated finding'
Assert (@($sf | Where-Object { $_.title.en -match '^1 account\(s\) signed in without any Conditional Access' -and $_.detail.en -match 'gina' -and $_.detail.en -notmatch 'alice' }).Count -eq 1) 'No CA: privileged accounts are not counted twice'
Assert (@($sf | Where-Object { $_.title.en -match 'without MFA from unmanaged devices' -and $_.severity -eq 'Medium' }).Count -eq 1) 'Single factor: Medium'
$sfDc = @($sf | Where-Object { $_.title.en -eq 'Privileged account signed in with the device code flow: carol@contoso.com' })
Assert ($sfDc.Count -eq 1 -and $sfDc[0].severity -eq 'High' -and $sfDc[0].detail.en -match 'Microsoft Azure CLI' -and $sfDc[0].detail.de -match 'Privileged Role Administrator') 'Device code flow, privileged account: High finding per account'
$sfDcAll = @($sf | Where-Object { $_.title.en -match '^Device code flow used by 1 account' })
Assert ($sfDcAll.Count -eq 1 -and $sfDcAll[0].severity -eq 'Medium' -and $sfDcAll[0].detail.en -match 'gina@contoso.com \(2\)' -and $sfDcAll[0].detail.en -match 'Microsoft Office' -and $sfDcAll[0].detail.en -notmatch 'carol') 'Device code flow, other accounts: one aggregated Medium finding with apps'
$sfWeak = @($sf | Where-Object { $_.title.en -match '^Privileged account signs in without phishing-resistant MFA' })
Assert ($sfWeak.Count -eq 1 -and $sfWeak[0].title.en -match 'carol@contoso.com' -and $sfWeak[0].severity -eq 'High' -and $sfWeak[0].detail.en -match 'Mobile app notification, Password, Text message' -and $sfWeak[0].detail.en -match 'Microsoft Entra admin center') 'Phishing-resistant MFA: High finding per privileged account with weak methods'
Assert ($sf.Count -eq 8) "Eight sign-in findings in total ($($sf.Count))"
$wkKey = $sfWeak[0].key
$access.userSignIns['u-carol'] = @((& $logSi 'u-carol' 'carol@contoso.com' @('Password', 'Software OATH token') 'Azure Portal' 1))
$rS5 = Invoke-GapsioAccessCollection 6>$null
$acS5 = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
$chS5 = @(@($blobs['state/access-changes.json'] | ConvertFrom-Json -Depth 32) | Select-Object -First ([int]$rS5.changes))
$sfWeak5 = @($acS5.findings | Where-Object { $_.title.en -match '^Privileged account signs in without phishing-resistant MFA' })
Assert ($sfWeak5.Count -eq 1 -and $sfWeak5[0].key -eq $wkKey -and $sfWeak5[0].detail.en -match 'Software OATH token') 'Phishing-resistant MFA finding keeps its key when the methods change'
Assert (@($chS5 | Where-Object { $_.collection -eq 'privilegedMethods' -and $_.change -eq 'Changed' -and $_.label -eq 'carol@contoso.com' }).Count -eq 1) "Privileged methods are part of the snapshot drift ($(@($chS5 | ForEach-Object { "$($_.collection):$($_.change)" }) -join ', '))"
# restore the full demo data set for the final blob state
$access.userSignIns['u-carol'] = @((& $logSi 'u-carol' 'carol@contoso.com' @('Windows Hello for Business') 'Azure Portal' 1), (& $logSi 'u-carol' 'carol@contoso.com' @('Password', 'Mobile app notification') 'Microsoft Entra admin center' 6), (& $logSi 'u-carol' 'carol@contoso.com' @('Password', 'Text message') 'Azure Portal' 12))
$null = Invoke-GapsioAccessCollection 6>$null
$acS = $blobs['state/access-latest.json'] | ConvertFrom-Json -Depth 64
Assert (@($acS.findings | Where-Object { $_.category -eq 'SignIn' }).Count -eq 8 -and $acS.warnings.Count -eq 0) 'Final access run keeps the full sign-in data set'
$fixtures.machineActions = $null; $fixtures.mdeAlerts = $null

Write-Host '== End-to-end: licensing (Defender for Endpoint)' -ForegroundColor Cyan
$env:GAPSIO_MODULES = 'endpoint,agents,access,licensing'
$rl = Invoke-GapsioLicensingCollection 6>$null
$lic = $blobs['state/licensing-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($lic.module -eq 'licensing' -and $lic.scope -eq 'Defender for Endpoint, Defender for Office 365') 'Licensing snapshot written'
Assert ($lic.warnings.Count -eq 0) "Warnings in the licensing run: $($lic.warnings -join ' | ')"
Assert (@($lic.skus | Where-Object { $_.product -eq 'MDE' }).Count -eq 2 -and @($lic.skus | Where-Object { $_.skuPartNumber -eq 'SPE_E3' }).Count -eq 0) 'Only SKUs with an MDE plan are listed as MDE (E3 without MDE plan skipped)'
Assert (@($lic.skus | Where-Object { $_.product -eq 'MDO' }).Count -eq 2 -and @($lic.skus | Where-Object { $_.skuPartNumber -eq 'THREAT_INTELLIGENCE' })[0].skuName -eq 'Defender for Office 365 P2' -and @($lic.skus | Where-Object { $_.skuPartNumber -eq 'THREAT_INTELLIGENCE' })[0].tier -eq 'P2') 'MDO SKUs listed with product MDO and display name'
Assert ($lic.summary.mdoUsers -eq 2 -and $lic.summary.mdoUsersP2 -eq 1 -and $lic.summary.mdoUsersP1 -eq 1 -and $lic.summary.mdoUsersWithoutMde -eq 1 -and $lic.summary.mdoUsersDisabled -eq 1) "MDO users: $($lic.summary.mdoUsers) (P2 $($lic.summary.mdoUsersP2), P1 $($lic.summary.mdoUsersP1), without MDE $($lic.summary.mdoUsersWithoutMde))"
Assert ($lic.summary.mdoP1Enabled -eq 2 -and $lic.summary.mdoP1Consumed -eq 3 -and $lic.summary.mdoP2Enabled -eq 5) 'MDO units summed per tier'
Assert (@($lic.mdoUsers | Where-Object { $_.upn -eq 'olga@contoso.com' })[0].state -eq 'Disabled' -and -not @($lic.mdoUsers | Where-Object { $_.upn -eq 'olga@contoso.com' })[0].mdeTier) 'Olga: MDO-only, disabled account'
Assert (@($lic.users | Where-Object { $_.upn -eq 'olga@contoso.com' }).Count -eq 0) 'MDO-only users do not appear in the MDE user table'
$p2 = @($lic.skus | Where-Object { $_.skuPartNumber -eq 'WIN_DEF_ATP' })[0]
Assert ($p2.tier -eq 'P2' -and $p2.enabled -eq 10 -and $p2.consumed -eq 12 -and -not $p2.isServer) 'P2 SKU: tier, units'
Assert ($p2.skuName -eq 'Defender for Endpoint P2' -and @($lic.skus | Where-Object { $_.skuPartNumber -eq 'DEFENDER_ENDPOINT_P1' })[0].skuName -eq 'Defender for Endpoint P1') 'SKU display names: WIN_DEF_ATP -> Defender for Endpoint P2, DEFENDER_ENDPOINT_P1 -> P1'
Assert ((Get-GapsioSkuDisplayName -PartNumber 'CONTOSO_BUNDLE' -Tier 'P2') -eq 'Defender for Endpoint P2 (in CONTOSO_BUNDLE)' -and (Get-GapsioSkuDisplayName -PartNumber 'SPE_E5' -Tier 'P2') -eq 'Microsoft 365 E5') 'SKU display names: suites and unknown part numbers'
Assert ($lic.summary.licensedUsers -eq 3 -and $lic.summary.usersP2 -eq 2 -and $lic.summary.usersP1 -eq 1) "Licensed users: $($lic.summary.licensedUsers) (P2 $($lic.summary.usersP2), P1 $($lic.summary.usersP1)) – Dave's deleted plan does not count"
Assert ($lic.summary.servers -eq 2 -and $lic.summary.clients -eq 3) "Servers ($($lic.summary.servers)) are separated from clients ($($lic.summary.clients))"
$lw1 = @($lic.devices | Where-Object { $_.deviceName -eq 'WIN-01' })[0]
Assert ($lw1.state -eq 'Licensed' -and $lw1.licensedBy -eq 'alice@contoso.com' -and $lw1.confidence -eq 'Intune' -and $lw1.tier -eq 'P2') 'WIN-01 licensed via Intune primary user (exact match)'
$lw2 = @($lic.devices | Where-Object { $_.deviceName -eq 'WIN-02' })[0]
Assert ($lw2.state -eq 'Unlicensed' -and $lw2.confidence -eq 'Logon') 'WIN-02: only an unlicensed account (zed) logged on'
$lm1 = @($lic.devices | Where-Object { $_.deviceName -eq 'MAC-01' })[0]
Assert ($lm1.state -eq 'Unlicensed' -and $lm1.users[0].upn -eq 'hank' -and -not $lm1.users[0].tier) 'MAC-01: Hank (no MDE plan) seen by logon name, not licensed'
Assert (@($lic.users | Where-Object { $_.upn -eq 'carol@contoso.com' })[0].state -eq 'NoDevice') 'Carol licensed but no device'
Assert ($lic.summary.clientsUnlicensed -eq 2 -and $lic.summary.clientsLicensed -eq 1 -and $lic.summary.usersNoDevice -eq 2) "Licensing summary (unlicensed $($lic.summary.clientsUnlicensed), licensed $($lic.summary.clientsLicensed), noDevice $($lic.summary.usersNoDevice))"
$lf = @($lic.findings)
Assert (@($lf | Where-Object { $_.title.en -like 'More licences assigned than purchased: Defender for Endpoint P2' -and $_.severity -eq 'High' }).Count -eq 1) 'Finding: consumed > enabled'
Assert (@($lf | Where-Object { $_.title.en -like 'More licences assigned than purchased: Defender for Office 365 P1' -and $_.severity -eq 'High' }).Count -eq 1) 'Finding: MDO consumed > enabled'
Assert (@($lf | Where-Object { $_.subject -eq 'mdo-mixed' }).Count -eq 1 -and @($lf | Where-Object { $_.subject -eq 'mdo-disabled' }).Count -eq 1) 'Findings: MDO mixed plans and disabled account with plan'
Assert (@($lf | Where-Object { $_.title.en -like '2 onboarded client(s) used only by users without*' -and $_.deviceCount -eq 2 }).Count -eq 1) 'Finding: unlicensed clients (aggregated with device count)'
Assert (@($lf | Where-Object { $_.title.en -like '*licensed user(s) without an onboarded device*' }).Count -eq 1) 'Finding: licensed users without device'
Assert (@($lf | Where-Object { $_.title.en -like '*covered only by Plan 1*' }).Count -eq 0) 'No P1 finding (Bob has no device)'
Assert (@($lf | Where-Object { $_.title.en -like '2 onboarded server(s)*' }).Count -eq 1) 'Finding: servers without visible server SKU'
Assert (@($lf | Where-Object { $_.category -ne 'Licensing' }).Count -eq 0) 'All licensing findings use category Licensing'
Assert (@($lic.caveats).Count -ge 3 -and $lic.caveats[0].de) 'Caveats are bilingual'
$env:GAPSIO_LICENSING_DETAIL = 'aggregate'
$null = Invoke-GapsioLicensingCollection 6>$null
$lic2 = $blobs['state/licensing-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($lic2.detail -eq 'aggregate' -and @($lic2.users | Where-Object { $_.upn -like '*@*' }).Count -eq 0 -and $null -eq $lic2.users[0].displayName) 'GAPSIO_LICENSING_DETAIL=aggregate pseudonymises users'
$env:GAPSIO_LICENSING_DETAIL = $null
$null = Invoke-GapsioLicensingCollection 6>$null
# Unit: plan tier resolution by name and by ID, best tier
& $mod {
    param($A)
    & $A ((Get-GapsioMdePlanTier ([pscustomobject]@{ servicePlanId = 'BFC1BBD9-981B-4F71-9B82-17C35FD0E2A4' })) -eq 'MDB') 'Plan tier by ID (case-insensitive)'
    & $A ((Get-GapsioMdePlanTier ([pscustomobject]@{ servicePlanName = 'mde_lite' })) -eq 'P1') 'Plan tier by name'
    & $A ($null -eq (Get-GapsioMdePlanTier ([pscustomobject]@{ servicePlanName = 'EXCHANGE_S_ENTERPRISE' }))) 'Non-MDE plan -> null'
    & $A ((Get-GapsioBestTier @('P1', 'MDB', 'P2', $null)) -eq 'P2' -and (Get-GapsioBestTier @('P1', 'MDB')) -eq 'MDB') 'Best tier ranking'
    $m = Get-GapsioLicensingModel -Skus @() -Users @() -Data @{ devices = @(); logons = @(); intune = @() }
    & $A ($m.summary.clients -eq 0 -and @($m.findings).Count -eq 0) 'Empty model: no findings'
    # Usage classification: shared (many people), kiosk (Intune self-deploying), VDI (model), service accounts ignored
    $usersX = @(1..6 | ForEach-Object { [pscustomobject]@{ id = "u$_"; upn = "user$_@contoso.com"; displayName = "User $_"; tier = 'P2'; accountEnabled = $true; userType = 'Member'; names = @("user$_") } })
    $devX = @(
        [pscustomobject]@{ DeviceId = 'x-shared'; DeviceName = 'PC-FLOOR1'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; MachineGroup = 'Clients'; LastSeen = (Get-Date).ToString('o') },
        [pscustomobject]@{ DeviceId = 'x-kiosk'; DeviceName = 'PC-0042'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; AadDeviceId = 'AAD-KIOSK'; MachineGroup = 'Clients'; LastSeen = (Get-Date).ToString('o') },
        [pscustomobject]@{ DeviceId = 'x-vdi'; DeviceName = 'PC-0043'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; MachineGroup = 'Clients'; Model = 'Virtual Machine'; Vendor = 'Microsoft Corporation'; LastSeen = (Get-Date).ToString('o') },
        [pscustomobject]@{ DeviceId = 'x-svc'; DeviceName = 'PC-0044'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; MachineGroup = 'Clients'; LastSeen = (Get-Date).ToString('o') }
    )
    $logX = @(1..5 | ForEach-Object { [pscustomobject]@{ DeviceId = 'x-shared'; AccountName = "user$_"; Logons = 1; Last = (Get-Date).ToString('o') } }) + @(
        [pscustomobject]@{ DeviceId = 'x-vdi'; AccountName = 'user6'; Logons = 1; Last = (Get-Date).ToString('o') },
        [pscustomobject]@{ DeviceId = 'x-svc'; AccountName = 'svc-backup'; Logons = 9; Last = (Get-Date).ToString('o') },
        [pscustomobject]@{ DeviceId = 'x-svc'; AccountName = 'kioskUser0'; Logons = 9; Last = (Get-Date).ToString('o') })
    $intX = @([pscustomobject]@{ id = 'i1'; azureADDeviceId = 'aad-kiosk'; userPrincipalName = $null; userId = $null; deviceEnrollmentType = 'windowsAzureADJoinUsingDeviceAuth'; enrollmentProfileName = 'Lobby kiosk'; model = 'OptiPlex'; manufacturer = 'Dell' })
    $mx = Get-GapsioLicensingModel -Skus @() -Users $usersX -Data @{ devices = $devX; logons = $logX; intune = $intX }
    $by = @{}; foreach ($d in $mx.devices) { $by[$d.deviceId] = $d }
    & $A ($by['x-shared'].usage -eq 'Shared' -and $by['x-shared'].distinctUsers -eq 5) 'Usage: 5 distinct people -> Shared'
    & $A ($by['x-kiosk'].usage -eq 'Kiosk' -and $by['x-kiosk'].state -eq 'NoUser') 'Usage: Intune self-deploying enrolment -> Kiosk'
    & $A ($by['x-vdi'].usage -eq 'VDI' -and $by['x-vdi'].state -eq 'Licensed') 'Usage: model "Virtual Machine" -> VDI, still licensed by its user'
    & $A ($by['x-svc'].usage -eq 'Personal' -and $by['x-svc'].state -eq 'NoUser' -and @($by['x-svc'].serviceAccounts).Count -eq 2) 'Service accounts are recorded but not counted as users'
    & $A ($mx.summary.clientsShared -eq 1 -and $mx.summary.clientsKiosk -eq 1 -and $mx.summary.clientsVdi -eq 1 -and $mx.summary.serviceAccounts -eq 2 -and $mx.summary.clientsNoUserPersonal -eq 1) 'Usage summary counters'
    $u1 = $mx.users | Where-Object upn -eq 'user1@contoso.com'; $u6 = $mx.users | Where-Object upn -eq 'user6@contoso.com'
    & $A ($u1.deviceCount -eq 0 -and $u1.sharedDeviceCount -eq 1 -and $u1.state -eq 'InUse') 'Shared device does not count against the per-user limit but keeps the user "in use"'
    & $A ($u6.deviceCount -eq 0 -and $u6.sharedDeviceCount -eq 1) 'VDI device is listed under shared devices for its user'
    & $A (@($mx.findings | Where-Object subject -eq 'clients-shared').Count -eq 1) 'Info finding for shared-like clients'
} ${function:Assert}

Write-Host '== Typographic quotes do not end strings' -ForegroundColor Cyan
# For PowerShell, typographic double quotes are string delimiters: inside a double-quoted string they end it and the
# rest of the text is silently lost (German finding texts were cut off this way). Allowed: in single-quoted strings,
# here-strings and comments, or escaped with a backtick.
$tq = '[' + (-join ([char]0x201C, [char]0x201D, [char]0x201E)) + ']'
$tqBad = @(foreach ($file in Get-ChildItem -Recurse -Filter *.ps1 -Path (Join-Path $root 'src'), (Join-Path $root 'setup'), (Join-Path $root 'build'), (Join-Path $root 'tools')) {
        $text = [IO.File]::ReadAllText($file.FullName)
        if ($text -notmatch $tq) { continue }
        $tokens = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$null)
        # Tokens and matches are both in text order: one pass with a moving token index
        $safe = [System.Collections.Generic.List[object]]::new()
        foreach ($tok in $tokens) { if ($tok.Kind -in 'StringLiteral', 'HereStringLiteral', 'HereStringExpandable', 'Comment') { $safe.Add($tok.Extent) } }
        $si = 0
        foreach ($m in [regex]::Matches($text, $tq)) {
            if ($m.Index -gt 0 -and $text[$m.Index - 1] -eq '`') { continue }
            while ($si -lt $safe.Count -and $safe[$si].EndOffset -le $m.Index) { $si++ }
            if ($si -ge $safe.Count -or $m.Index -lt $safe[$si].StartOffset) { "$($file.Name):$(($text.Substring(0, $m.Index) -split "`n").Count)" }
        }
    })
Assert ($tqBad.Count -eq 0) "Typographic quotes end a double-quoted string in: $(($tqBad | Select-Object -Unique -First 8) -join ', ')"

Write-Host '== Function entry points call exported functions only' -ForegroundColor Cyan
# The Function App scripts (timers, queue, HTTP) import the module and can only call what it exports.
$exported = @((Get-Module Gapsio).ExportedFunctions.Keys)
foreach ($entry in Get-ChildItem (Join-Path $root 'src/functionapp') -Recurse -Filter run.ps1) {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($entry.FullName, [ref]$null, [ref]$null)
    $called = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '^[A-Za-z]+-Gapsio' } | Sort-Object -Unique)
    $local = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
    $missing = @($called | Where-Object { $_ -notin $exported -and $_ -notin $local })
    Assert ($missing.Count -eq 0) "$($entry.Directory.Name)/run.ps1 calls functions the module does not export: $($missing -join ', ')"
}

Write-Host '== Scripts parse without errors' -ForegroundColor Cyan
# Setup, build and maintainer scripts are not loaded by the tests – a syntax error there would only show when run
foreach ($script in @(Get-ChildItem (Join-Path $root 'setup'), (Join-Path $root 'build'), (Join-Path $root 'tools') -Filter *.ps1)) {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref]$null, [ref]$errs)
    Assert (@($errs).Count -eq 0) "$($script.Directory.Name)/$($script.Name) parses$(if (@($errs).Count) { ": $($errs[0].Message) (line $($errs[0].Extent.StartLineNumber))" })"
}

Write-Host '== Timer functions' -ForegroundColor Cyan
# Every scheduled collection skips a module that is not enabled; the endpoint timer goes through Invoke-GapsioCollection,
# which also runs the daily update check and refreshes the assistant's knowledge index.
foreach ($fn in Get-ChildItem (Join-Path $root 'src/functionapp') -Directory -Filter 'Collect*') {
    $code = Get-Content (Join-Path $fn.FullName 'run.ps1') -Raw
    Assert ($code -match "Test-GapsioModuleEnabled -Name '\w+'") "$($fn.Name): skips the module when it is not enabled"
}
Assert ((Get-Content (Join-Path $root 'src/functionapp/CollectEndpoint/run.ps1') -Raw) -match "Invoke-GapsioCollection -Module 'endpoint'") 'CollectEndpoint: runs through Invoke-GapsioCollection (update check, knowledge index)'

Write-Host '== Portal: no empty value is inserted into the page as text' -ForegroundColor Cyan
# Element.append(null) and replaceChildren(null) show the text "null" (the helper h() skips empty children, the
# native methods do not). Finds every such call whose argument can be null, undefined or false.
function Get-PortalEmptyInsertions {
    param([string]$Js)
    $bad = [System.Collections.Generic.List[string]]::new()
    foreach ($m in [regex]::Matches($Js, '\.(append|replaceChildren|prepend|before|after)\(')) {
        $i = $m.Index + $m.Length; $depth = 0; $top = [System.Text.StringBuilder]::new(); $list = [System.Collections.Generic.List[string]]::new()
        while ($i -lt $Js.Length) {
            $c = $Js[$i]
            if ($c -eq "'" -or $c -eq '"') { $q = $c; $i++; while ($i -lt $Js.Length -and $Js[$i] -ne $q) { if ($Js[$i] -eq '\') { $i++ }; $i++ }; if ($depth -eq 0) { [void]$top.Append('S') }; $i++; continue }
            if ($c -eq '`') {
                $d = 0; $i++
                while ($i -lt $Js.Length) { if ($Js[$i] -eq '\') { $i += 2; continue }; if ($Js[$i] -eq '`' -and $d -eq 0) { break }; if ($Js[$i] -eq '$' -and $Js[$i + 1] -eq '{') { $d++; $i += 2; continue }; if ($Js[$i] -eq '}' -and $d -gt 0) { $d-- }; $i++ }
                if ($depth -eq 0) { [void]$top.Append('T') }; $i++; continue
            }
            if ($c -eq '(' -or $c -eq '[' -or $c -eq '{') { $depth++ }
            elseif ($c -eq ')' -or $c -eq ']' -or $c -eq '}') { if ($depth -eq 0) { $list.Add($top.ToString()); break }; $depth-- }
            elseif ($c -eq ',' -and $depth -eq 0) { $list.Add($top.ToString()); [void]$top.Clear(); $i++; continue }
            elseif ($depth -eq 0) { [void]$top.Append($c) }
            $i++
        }
        foreach ($a in $list) {
            $t = $a.Trim()
            if ($t.StartsWith('...')) { continue }
            if ($t -match ':\s*(null|undefined)$' -or $t -match '^(null|undefined|false)$' -or ($t -match '&&' -and $t -notmatch '\?')) { $bad.Add("line $(($Js.Substring(0, $m.Index) -split "`n").Count): $t") }
        }
    }
    $bad.ToArray()
}
$portalJs = Get-Content (Join-Path $root 'src/functionapp/www/app.js') -Raw
$emptyInsertions = @(Get-PortalEmptyInsertions -Js $portalJs)
Assert ($emptyInsertions.Count -eq 0) "Portal: native append()/replaceChildren() never gets null or false ($($emptyInsertions -join ' | '))"
$probe = @(Get-PortalEmptyInsertions -Js "main.append(h('p', null, a ? b : null), cond ? h('i') : null);`nbox.replaceChildren(x && h('b'));`nok.append(h('p'), flag ? h('b') : '', ...items.map(i => i ? h('li') : null));")
Assert ($probe.Count -eq 2 -and $probe[0] -match '^line 1: cond \? h : null$' -and $probe[1] -match '^line 2: x && h$') "The check finds a null argument and an && argument, and ignores what h() handles ($($probe -join ' | '))"

Write-Host '== End-to-end: office preview (Defender for Office 365)' -ForegroundColor Cyan
$env:GAPSIO_MODULES = 'endpoint,agents,access,licensing,officepreview'
$ro = Invoke-GapsioOfficePreviewCollection 6>$null
$of = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($of.module -eq 'officepreview' -and $of.schema -eq 6 -and $of.errors -eq 0 -and $of.unavailable -eq 0 -and $of.ok -ge 32 -and $of.warnings.Count -eq 0) "Office snapshot written with change history naming (ok $($of.ok), errors $($of.errors))"
Assert ($of.summary.threatsInInbox -eq 7 -and $of.summary.threatsAllowed -eq 23 -and $of.summary.clickThroughs -eq 9 -and $of.summary.ownDomainSpoofDelivered -eq 3 -and $of.summary.zapActions -eq 38 -and $of.summary.spoMalwareDetections -eq 4 -and $of.summary.spoMalwareExposed -eq 2 -and $of.summary.riskyAttachmentsDelivered -eq 6 -and $of.summary.outboundThreats -eq 3 -and $of.summary.crossWorkloadChains -eq 2 -and $of.summary.crossWorkloadDomains -eq 2) 'Office summary from all-workloads probes'
$offi = @($of.findings)
Assert (@($offi | Where-Object { -not $_.key -or -not $_.fp -or $_.category -ne 'Office' }).Count -eq 0 -and $offi.Count -eq 14) "Office findings carry key and fingerprint like every other finding ($($offi.Count))"
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '2 malicious SharePoint, OneDrive or Teams file(s) were downloaded or shared' -and $_.detail.en -match 'invoice-q4.xlsm' }).Count -eq 1) 'Finding: SPO/OneDrive malware downloaded or shared'
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '6 high-risk attachment(s) were delivered by email' -and $_.detail.en -match '\.html: 4' }).Count -eq 1) 'Finding: risky attachments delivered'
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '3 outbound mail(s) with a threat verdict from 1 internal sender(s)' -and $_.detail.en -match 'bob@contoso.com: 3' }).Count -eq 1) 'Finding: outbound threats from internal sender'
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '2 risky link click(s) were followed by Defender alerts within 24 hours' -and $_.detail.en -match 'WIN-01|carol@contoso.com' }).Count -eq 1) 'Finding: click-to-alert cross-workload chain'
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '2 threat domain(s) appeared across both email and Teams' -and $_.detail.en -match 'login-check.example' }).Count -eq 1) 'Finding: threat domain across email and Teams'
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '7 message(s) rated phish or malware are still in inboxes' -and $_.detail.de -match 'Posteingang' }).Count -eq 1) 'Finding: threats still in inboxes (High, bilingual)'
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -like 'Allows let 23 message(s)*' -and $_.detail.en -match 'partner-portal.example \[Organisation\]: 12' -and $_.detail.en -match '8 through the recipient' }).Count -eq 1) 'Finding: allows that delivered threats, organisation and mailbox level kept apart'
Assert (@($offi | Where-Object { $_.title.en -like 'Users clicked through the Safe Links warning 9 time(s)' }).Count -eq 1 -and @($offi | Where-Object { $_.title.en -like '3 message(s) spoofing your own domains were delivered' }).Count -eq 1) 'Findings: Safe Links click-through and own-domain spoofing'
Assert (@($offi | Where-Object { $_.title.en -eq 'Anti-phish protection was weakened' }).Count -eq 1 -and $of.antiphish.changes.Count -eq 2) 'Anti-phish drift is part of the run and its findings are converted'
Assert (@($of.results | Where-Object { $_.key -match 'tabl|overlap|precedence|encrypted|first_contact' }).Count -eq 0) 'Probes on undocumented or misread columns are gone'
# Teams, quarantine and policy changes
Assert ($of.summary.teamsThreatsDelivered -eq 3 -and $of.summary.quarantineReleases -eq 21 -and $of.summary.quarantineThreatsReleased -eq 5 -and $of.summary.policyChanges30d -eq 8 -and $of.summary.policyWeakened30d -eq 5) "Office summary: Teams, quarantine, policy changes ($($of.summary.policyChanges30d)/$($of.summary.policyWeakened30d))"
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '3 Teams message(s) rated phishing or malware were delivered and not removed' -and $_.detail.en -match '14 Teams message\(s\) from 5 sender\(s\)' -and $_.detail.de -match 'Teams-Nachricht' }).Count -eq 1) 'Finding: Teams threats delivered and not removed'
Assert (@($offi | Where-Object { $_.severity -eq 'High' -and $_.title.en -eq '5 message(s) with a phishing or malware verdict were released from quarantine' -and $_.detail.en -match '19 could be matched' -and $_.detail.en -match 'alice@contoso.com: 4; carol@contoso.com: 1' }).Count -eq 1) 'Finding: threats released from quarantine, with who released them (High because of malware)'
$pw = @($offi | Where-Object { $_.title.en -eq '5 policy change(s) weakened Defender for Office 365 protection' })
Assert ($pw.Count -eq 1 -and $pw[0].severity -eq 'High' -and $pw[0].detail.en -match "SafeLinks 'Standard links': AllowClickThrough=True \(alice@contoso.com" -and $pw[0].detail.en -match 'AllowBlockList: NoExpiration=True' -and $pw[0].detail.en -match "TransportRule 'Scanner bypass': SetSCL=-1" -and $pw[0].detail.en -notmatch 'Executives|Finance attachments|MalwareFilter') 'Finding: policy changes that weaken protection; anti-phish, failed and harmless changes are not in it'
$pcs = @($of.policyChanges.changes)
Assert ($pcs.Count -eq 8 -and $pcs[0].cmdlet -eq 'Set-MalwareFilterPolicy' -and @($pcs[0].weaker).Count -eq 0 -and @($pcs | Where-Object { $_.family -eq 'AntiSpam' })[0].weaker.Count -eq 2 -and @($pcs | Where-Object { $_.cmdlet -eq 'Disable-SafeLinksRule' })[0].weaker[0].id -eq 'ruleDisabled') 'Policy changes: newest first, family and weakening reasons per change'
Assert (@($pcs | Where-Object { $_.family -eq 'SafeAttachments' })[0].failed -eq $true -and @(@($pcs | Where-Object { $_.family -eq 'SafeAttachments' })[0].weaker).Count -eq 0 -and @(@($pcs | Where-Object { $_.family -eq 'AntiPhish' })[0].weaker).Count -eq 0 -and @($of.policyChanges.families | Where-Object { $_.family -eq 'SafeLinks' })[0].changes -eq 2) 'Policy changes: a failed call and anti-phish changes are listed but not rated'
Assert (($blobs['state/office-policy-history.json'] | ConvertFrom-Json).changes.Count -eq 8) 'Policy change history is kept in its own blob'
Assert (@(($blobs['state/runs.json'] | ConvertFrom-Json) | Where-Object { $_.module -eq 'officepreview' }).Count -eq 1) 'Office run is in the run index'
# A failed read of the history must not be followed by a write (30 days of Advanced Hunting would replace 400 days)
$keepHist = $blobs['state/office-policy-history.json']
& $mod { $script:BlobReadFail = @('state/office-policy-history.json') }
$ofr = Invoke-GapsioOfficePreviewCollection 6>$null
& $mod { $script:BlobReadFail = @() }
$ofrs = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($blobs['state/office-policy-history.json'] -eq $keepHist -and @($ofrs.warnings | Where-Object { $_ -match 'office policy history could not be read' }).Count -eq 1) 'Policy change history: a failed read leaves the stored history untouched and says so'
# A probe that fails is an error – not "no data" – and removes nothing silently
$hunting.OfficeFail = @('threat_in_inbox', 'own_domain_spoof')
$null = Invoke-GapsioOfficePreviewCollection 6>$null
$of2 = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($of2.errors -eq 2 -and @($of2.results | Where-Object { $_.key -eq 'threat_in_inbox' -and $_.status -eq 'error' -and $_.error }).Count -eq 1 -and $null -eq $of2.summary.threatsInInbox) 'Failed probe: status error with text, summary value missing (not 0)'
Assert (@($of2.findings | Where-Object { $_.title.en -match 'still in inboxes|spoofing your own' }).Count -eq 0 -and @($of2.findings).Count -eq 12) 'Failed probe produces no finding'
Assert (@($of2.policyChanges.changes).Count -eq 8 -and @($of2.results | Where-Object key -eq 'policy_changes')[0].result[0].newChanges -eq 0) 'Second run: policy changes come from the history, none is counted twice'
Assert ($of2.changesSincePrevious -ge 2 -and @(($blobs['state/officepreview-changes.json'] | ConvertFrom-Json) | Where-Object { $_.change -eq 'Removed' }).Count -ge 2) 'Change history records what changed between office runs'
$hunting.OfficeFail = @()
# Safe Links workload coverage gaps (only Email telemetry present despite Teams traffic)
$savedSl = $hunting.Office['safelinks_by_workload']
try {
    $hunting.Office['safelinks_by_workload'] = @([pscustomobject]@{ Workload = 'Email'; clicks = 1510; threatClicks = 36; clickedThrough = 7 })
    $null = Invoke-GapsioOfficePreviewCollection 6>$null
    $ofsl = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
    Assert (@($ofsl.findings | Where-Object { $_.subject -eq 'office.safelinks_teams_gap' -and $_.severity -eq 'Medium' }).Count -eq 1 -and @($ofsl.findings | Where-Object { $_.subject -eq 'office.safelinks_office_gap' -and $_.severity -eq 'Low' }).Count -eq 1) 'Findings: missing Safe Links telemetry for Teams and Office apps'
}
finally { $hunting.Office['safelinks_by_workload'] = $savedSl }
# Tables the tenant does not have (no Defender for Office 365 Plan 2, no Defender for Cloud Apps): unavailable, not failed
$hunting.OfficeMissing = @('teams_threats', 'teams_post_delivery', 'teams_threat_senders', 'teams_url_domains', 'quarantine_actions', 'quarantine_released', 'quarantine_releasers', 'spo_malware', 'spo_malware_files', 'email_risky_attachments', 'email_risky_attachments_top', 'click_then_endpoint', 'click_then_endpoint_list', 'url_cross_workload', 'policy_changes', 'threat_allowed')
$null = Invoke-GapsioOfficePreviewCollection 6>$null
$ofm = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($ofm.unavailable -eq 15 -and $ofm.errors -eq 1 -and @($ofm.results | Where-Object { $_.status -eq 'unavailable' -and $_.error -match '^The Advanced Hunting table MessageEvents does not exist in this tenant' }).Count -eq 15 -and @($ofm.results | Where-Object key -eq 'threat_allowed')[0].status -eq 'error') "Missing optional tables are 'unavailable' with a calm text; a missing core table stays an error ($($ofm.unavailable)/$($ofm.errors))"
Assert ($null -eq $ofm.summary.teamsThreatsDelivered -and $null -eq $ofm.summary.quarantineThreatsReleased -and $null -eq $ofm.summary.policyWeakened30d -and $null -eq $ofm.summary.spoMalwareDetections -and $null -eq $ofm.summary.crossWorkloadChains -and @($ofm.findings | Where-Object { $_.title.en -match 'Teams message|released from quarantine|policy change\(s\) weakened|SharePoint|24 hours|across both email' }).Count -eq 0) 'Unavailable checks: no numbers, no findings'
Assert (@($ofm.policyChanges.changes).Count -eq 8 -and @($ofm.policyChanges.changes | Where-Object { @($_.weaker).Count -gt 0 }).Count -eq 5) 'Policy change history stays readable when the table is unavailable – but raises no finding from old data'
$hunting.OfficeMissing = @()
$saved = $env:GAPSIO_FEATURES
try {
    $env:GAPSIO_FEATURES = 'indicators'
    $null = Invoke-GapsioOfficePreviewCollection 6>$null
    $of3 = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
    Assert ($of3.errors -eq 1 -and $of3.results[0].key -eq 'hunting' -and @($of3.findings).Count -eq 0) 'Office without the Hunting feature: one clear error, no findings'
}
finally { $env:GAPSIO_FEATURES = $saved }
$null = Invoke-GapsioOfficePreviewCollection 6>$null

Write-Host '== Office policy baseline (Exchange Online admin API, feature exo)' -ForegroundColor Cyan
$mdoBl = Get-Content -Raw (Join-Path $root 'src/functionapp/config/mdo-baseline.json') | ConvertFrom-Json -Depth 32
function New-ExoPolicy {
    # A policy object with every baseline property of a type at the Standard or Strict value, plus overrides
    param([string]$Type, [string]$Level, [hashtable]$Props = @{})
    $o = [ordered]@{}
    foreach ($s in @($mdoBl.settings | Where-Object policyType -eq $Type)) { $o[$s.property] = $(if ($s.op -eq 'empty') { @() } else { $s.$Level }) }
    foreach ($k in $Props.Keys) { $o[$k] = $Props[$k] }
    [pscustomobject]$o
}
$exo = @{ Fail = @{}; Data = @{
        'Get-OrganizationConfig'             = @([pscustomobject]@{ Name = 'contoso.onmicrosoft.com'; AuditDisabled = $true })
        'Get-AcceptedDomain'                 = @([pscustomobject]@{ DomainName = 'contoso.com'; DomainType = 'Authoritative' }, [pscustomobject]@{ DomainName = 'fabrikam.com'; DomainType = 'Authoritative' }, [pscustomobject]@{ DomainName = 'contoso.onmicrosoft.com'; DomainType = 'Authoritative' })
        'Get-MalwareFilterPolicy'            = @((New-ExoPolicy 'AntiMalware' 'strict' @{ Name = 'Default'; IsDefault = $true }), (New-ExoPolicy 'AntiMalware' 'standard' @{ Name = 'Standard Preset Security Policy1700000000000'; RecommendedPolicyType = 'Standard'; EnableFileFilter = $false }))
        'Get-MalwareFilterRule'              = @()
        'Get-HostedContentFilterPolicy'      = @((New-ExoPolicy 'AntiSpam' 'standard' @{ Name = 'Default'; IsDefault = $true }))
        'Get-HostedContentFilterRule'        = @()
        'Get-HostedOutboundSpamFilterPolicy' = @((New-ExoPolicy 'OutboundSpam' 'strict' @{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'On' }))
        'Get-HostedOutboundSpamFilterRule'   = @()
        'Get-AntiPhishPolicy'                = @((New-ExoPolicy 'AntiPhish' 'strict' @{ Name = 'Office365 AntiPhish Default'; IsDefault = $true }), (New-ExoPolicy 'AntiPhish' 'standard' @{ Name = 'Executives'; PhishThresholdLevel = 1; EnableSpoofIntelligence = $false }), (New-ExoPolicy 'AntiPhish' 'standard' @{ Name = 'Strict Preset Security Policy1700000000001'; RecommendedPolicyType = 'Strict' }))
        'Get-AntiPhishRule'                  = @([pscustomobject]@{ Name = 'Executives'; AntiPhishPolicy = 'Executives'; State = 'Enabled'; Priority = 0; SentToMemberOf = @('executives@contoso.com') })
        'Get-SafeLinksPolicy'                = @((New-ExoPolicy 'SafeLinks' 'strict' @{ Name = 'Built-In Protection Policy'; IsBuiltInProtection = $true; AllowClickThrough = $true }), (New-ExoPolicy 'SafeLinks' 'strict' @{ Name = 'Pilot links' }))
        'Get-SafeLinksRule'                  = @([pscustomobject]@{ Name = 'Pilot links'; SafeLinksPolicy = 'Pilot links'; State = 'Disabled'; Priority = 0; RecipientDomainIs = @('contoso.com') })
        'Get-SafeAttachmentPolicy'           = @((New-ExoPolicy 'SafeAttachments' 'strict' @{ Name = 'All attachments' }), (New-ExoPolicy 'SafeAttachments' 'strict' @{ Name = 'Ghost' }))
        'Get-SafeAttachmentRule'             = @([pscustomobject]@{ Name = 'All attachments'; SafeAttachmentPolicy = 'All attachments'; State = 'Enabled'; Priority = 0; RecipientDomainIs = @('contoso.com') }, [pscustomobject]@{ Name = 'Ghost'; SafeAttachmentPolicy = 'Ghost'; State = 'Enabled'; Priority = 1; RecipientDomainIs = @('old-brand.example') })
        'Get-AtpPolicyForO365'               = @((New-ExoPolicy 'AtpGlobal' 'strict' @{ Name = 'Default' }))
        'Get-EOPProtectionPolicyRule'        = @([pscustomobject]@{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; MalwareFilterPolicy = 'Standard Preset Security Policy1700000000000'; RecipientDomainIs = @('contoso.com') }, [pscustomobject]@{ Name = 'Strict Preset Security Policy'; State = 'Enabled'; AntiPhishPolicy = 'Strict Preset Security Policy1700000000001'; SentToMemberOf = @('vip@contoso.com') })
        'Get-ATPProtectionPolicyRule'        = @([pscustomobject]@{ Name = 'Standard Preset Security Policy'; State = 'Disabled'; SafeLinksPolicy = 'Standard Preset Security Policy1700000000002'; SafeAttachmentPolicy = 'Standard Preset Security Policy1700000000003' })
        'Get-TransportRule'                  = @([pscustomobject]@{ Name = 'Disclaimer'; State = 'Enabled'; Mode = 'Enforce'; ApplyHtmlDisclaimerText = 'x' }, [pscustomobject]@{ Name = 'Scanner bypass'; State = 'Enabled'; Mode = 'Enforce'; SetSCL = -1; SenderIpRanges = @('203.0.113.5') }, [pscustomobject]@{ Name = 'Old bypass'; State = 'Disabled'; SetSCL = -1 }, [pscustomobject]@{ Name = 'Skip links test'; State = 'Enabled'; Mode = 'Audit'; SetHeaderName = 'X-MS-Exchange-Organization-SkipSafeLinksProcessing'; SetHeaderValue = '1' })
        'Get-DkimSigningConfig'              = @([pscustomobject]@{ Domain = 'contoso.com'; Enabled = $true }, [pscustomobject]@{ Domain = 'fabrikam.com'; Enabled = $false })
        'Get-ExternalInOutlook'              = @([pscustomobject]@{ Identity = 'contoso'; Enabled = $true })
        'Get-ReportSubmissionPolicy'         = @([pscustomobject]@{ Identity = 'DefaultReportSubmissionPolicy'; EnableReportToMicrosoft = $true })
    }
}
& $mod { param($e) $script:Exo = $e; $script:ExoCalls.Clear() } $exo
& $mod {
    param($A)
    & $A ((Test-GapsioExoCmdletAllowed -Name 'Get-AntiPhishPolicy') -and -not (Test-GapsioExoCmdletAllowed -Name 'Set-AntiPhishPolicy') -and -not (Test-GapsioExoCmdletAllowed -Name 'New-TransportRule') -and -not (Test-GapsioExoCmdletAllowed -Name 'Get-Mailbox') -and -not (Test-GapsioExoCmdletAllowed -Name 'get-antiphishpolicy') -and -not (Test-GapsioExoCmdletAllowed -Name 'Get-AntiPhishPolicy;Remove-AntiPhishPolicy')) 'Exchange Online allow-list: only the listed Get- cmdlets'
    $threw = $null
    foreach ($c in 'Set-OrganizationConfig', 'Remove-TransportRule', 'New-InboxRule', 'Get-Mailbox') { try { $null = Invoke-GapsioExoCommand -Cmdlet $c; $threw = 'no' } catch { if ($_.Exception.Message -notmatch 'read-only') { $threw = $_.Exception.Message } } }
    & $A ($null -eq $threw -and $script:ExoCalls.Count -eq 0) "Exchange Online allow-list rejects write and unlisted cmdlets before any request ($threw)"
    $saved = $env:GAPSIO_EXO_BASE_URL
    try { $env:GAPSIO_EXO_BASE_URL = 'https://evil.example'; $bad = $false; try { $null = Get-GapsioExoBaseUrl } catch { $bad = $true }; $env:GAPSIO_EXO_BASE_URL = 'https://outlook.office365.us/'; & $A ($bad -and (Get-GapsioExoBaseUrl) -eq 'https://outlook.office365.us') 'GAPSIO_EXO_BASE_URL only accepts Exchange Online hosts' }
    finally { $env:GAPSIO_EXO_BASE_URL = $saved }
} ${function:Assert}
$savedFeatures = $env:GAPSIO_FEATURES
try {
    $env:GAPSIO_FEATURES = "$savedFeatures,exo"
    $null = Invoke-GapsioOfficePreviewCollection 6>$null
    $ox = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
    $mrow = @($ox.results | Where-Object key -eq 'mail_policies')[0]
    $ms = $ox.mailPolicySummary
    $exoCalls = @(& $mod { $script:ExoCalls.ToArray() })
    Assert ($mrow.status -eq 'ok' -and $ms.state -eq 'ok' -and $ms.mdo -eq $true -and $ox.errors -eq 0 -and $ox.unavailable -eq 0 -and $ox.warnings.Count -eq 0 -and $ms.learnUrl -match 'learn\.microsoft\.com') "Policy baseline: all cmdlets read, state ok ($($ms.state): $($ms.reason))"
    Assert (@($exoCalls | Where-Object { $_ -notmatch '^Get-' }).Count -eq 0 -and @($exoCalls | Where-Object { $_ -eq 'Get-TransportRule' }).Count -eq 2) 'Only Get- cmdlets were sent; paging follows @odata.nextLink'
    $mp = @($ox.mailPolicies)
    $mal = @($mp | Where-Object { $_.policyType -eq 'AntiMalware' })
    Assert ($mal.Count -eq 4 -and @($mal | Where-Object { $_.result -ne 'strict' -or $_.policy -ne 'Default' }).Count -eq 0) 'Strict default anti-malware policy: every setting meets Strict; the preset policy is not evaluated'
    $spam = @($mp | Where-Object { $_.policyType -eq 'AntiSpam' })
    Assert ($spam.Count -gt 10 -and @($spam | Where-Object result -eq 'below').Count -eq 0 -and @($spam | Where-Object { $_.settingId -eq 'spam-bulkthreshold' -and $_.result -eq 'standard' -and $_.current -eq '6' -and $_.standard -eq '6' -and $_.strict -eq '5' }).Count -eq 1 -and @($spam | Where-Object { $_.settingId -eq 'spam-alloweddomains' -and $_.result -eq 'strict' }).Count -eq 1) 'Standard anti-spam policy: Standard where Strict is stricter, nothing below'
    $ex = @($mp | Where-Object { $_.policy -eq 'Executives' })
    Assert (@($ex | Where-Object result -eq 'below').settingId -join ',' -eq 'ap-threshold,ap-spoofintel' -and @($mp | Where-Object { $_.policy -match 'Preset' }).Count -eq 0 -and @($mp | Where-Object { $_.policy -eq 'Built-In Protection Policy' }).Count -eq 0) 'Custom anti-phish policy with an enabled rule is evaluated; preset and built-in policies are not'
    Assert (@($mp | Where-Object { -not $_.key -or -not $_.fp -or -not $_.label }).Count -eq 0 -and @($mp.key | Select-Object -Unique).Count -eq $mp.Count) 'Policy rows have stable unique keys for change tracking'
    $mf = @($ox.findings | Where-Object category -eq 'MailPolicy')
    $bySub = @{}; foreach ($f in $mf) { $bySub[$f.subject] = $f }
    Assert (@($mf | Where-Object { -not $_.key -or -not $_.fp }).Count -eq 0 -and @($ox.findings | Where-Object category -eq 'Office').Count -eq 14) "MailPolicy findings carry stable keys; the Office findings are unchanged ($($mf.Count): $(@($mf.subject) -join ' / '))"
    Assert ($bySub['mdo.baseline|AntiPhish|Executives'].severity -eq 'High' -and $bySub['mdo.baseline|AntiPhish|Executives'].detail.en -match 'PhishThresholdLevel\): 1' -and $bySub['mdo.baseline|AntiPhish|Executives'].title.de -match 'Executives') 'Finding: policy below Standard, aggregated per policy with the highest severity'
    Assert ($bySub['mdo.transport|Scanner bypass'].severity -eq 'High' -and $bySub['mdo.transport|Scanner bypass'].detail.en -match 'SetSCL -1.+203\.0\.113\.5' -and -not $bySub.ContainsKey('mdo.transport|Old bypass') -and -not $bySub.ContainsKey('mdo.transport|Skip links test') -and -not $bySub.ContainsKey('mdo.transport|Disclaimer')) 'Finding: enabled mail flow rule with SCL -1 (High); disabled and audit-only rules are ignored'
    Assert ($bySub['mdo.autoforward|OutboundSpam|Default'].severity -eq 'High' -and -not $bySub.ContainsKey('mdo.baseline|OutboundSpam|Default') -and @($mp | Where-Object { $_.settingId -eq 'out-autoforward' -and $_.result -eq 'below' }).Count -eq 1) 'Finding: AutoForwardingMode On is High and not counted twice'
    Assert ($bySub['mdo.ruledisabled|SafeLinks|Pilot links'].severity -eq 'Medium' -and $bySub['mdo.nobody|SafeAttachments|Ghost'].severity -eq 'Medium' -and @($mp | Where-Object { $_.policy -in 'Pilot links', 'Ghost' }).Count -eq 0) 'Findings: disabled Safe Links rule and Safe Attachments policy that covers no one (Medium), not evaluated'
    Assert ($bySub['mdo.coverage|SafeLinks'].severity -eq 'Medium' -and $bySub['mdo.coverage.domains|SafeAttachments'].detail.en -match 'fabrikam\.com' -and $bySub['mdo.coverage.domains|SafeAttachments'].detail.en -notmatch 'contoso') 'Findings: Safe Links only built-in protection; Safe Attachments misses an accepted domain'
    Assert ($bySub['mdo.dkim'].severity -eq 'Medium' -and $bySub['mdo.dkim'].detail.en -match '^fabrikam\.com\.' -and $bySub['mdo.auditdisabled'].severity -eq 'High' -and -not $bySub.ContainsKey('mdo.externaltag')) 'Findings: DKIM off for a sending domain (Medium), mailbox auditing off (High)'
    Assert ($ms.counts.below -ge 3 -and $ms.transportBypass -eq 1 -and $ms.dkimDisabled -eq 1 -and $ms.auditDisabled -eq $true -and $ms.reportToMicrosoft -eq $true -and $ms.settings.'ap-threshold'.title.de -and @($ms.policies | Where-Object { $_.policy -eq 'Ghost' -and $_.coversNobody }).Count -eq 1 -and $ms.coverage.SafeLinks -eq 'builtInOnly') 'Policy summary: counts, special checks, settings catalogue and coverage for the portal'
    # Drift: a weaker setting in the next run is a change
    $exo.Data['Get-AntiPhishPolicy'][0].PhishThresholdLevel = 2
    $null = Invoke-GapsioOfficePreviewCollection 6>$null
    $chg = @(($blobs['state/officepreview-changes.json'] | ConvertFrom-Json -Depth 32) | Where-Object { $_.collection -eq 'mailPolicies' -or $_.name -eq 'mailPolicies' -or ([string]($_ | ConvertTo-Json -Depth 5 -Compress)) -match 'PhishThresholdLevel' })
    Assert ($chg.Count -ge 1 -and (($chg | ConvertTo-Json -Depth 6 -Compress) -match 'Office365 AntiPhish Default')) "Weakened policy setting shows up in the change history ($($chg.Count))"
    # 401: the identity lacks Exchange.ManageAsApp or the role – one call, then stop; last values stay visible, marked stale
    & $mod { $script:ExoCalls.Clear() }
    $exo.Fail['*'] = 401
    $null = Invoke-GapsioOfficePreviewCollection 6>$null
    $ou = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
    $urow = @($ou.results | Where-Object key -eq 'mail_policies')[0]
    Assert ($urow.status -eq 'unavailable' -and $urow.error -match 'Exchange\.ManageAsApp' -and $ou.mailPolicySummary.state -eq 'unavailable' -and $ou.errors -eq 0 -and $ou.unavailable -eq 1 -and @($ou.warnings | Where-Object { $_ -match 'Office policy baseline unavailable: HTTP 401' }).Count -eq 1 -and @(& $mod { $script:ExoCalls.ToArray() }).Count -eq 1) 'HTTP 401: section unavailable with reason and warning, no failed run, no further calls'
    Assert ($ou.mailPolicySummary.stale -eq $true -and @($ou.mailPolicies).Count -eq $mp.Count -and @($ou.findings | Where-Object category -eq 'MailPolicy').Count -eq 0) 'Unavailable: last policy values are kept (stale), no findings from old data'
    $exo.Fail.Clear()
    # 403 for one cmdlet: everything else is still evaluated
    $exo.Fail['Get-TransportRule'] = 403
    $null = Invoke-GapsioOfficePreviewCollection 6>$null
    $op = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
    Assert ($op.mailPolicySummary.state -eq 'partial' -and $null -eq $op.mailPolicySummary.transportBypass -and @($op.warnings | Where-Object { $_ -match 'Get-TransportRule' -and $_ -match '403' }).Count -eq 1 -and @($op.findings | Where-Object { $_.subject -like 'mdo.transport*' }).Count -eq 0 -and @($op.findings | Where-Object { $_.subject -eq 'mdo.auditdisabled' }).Count -eq 1 -and @($op.results | Where-Object key -eq 'mail_policies')[0].status -eq 'ok') 'HTTP 403 for one cmdlet: partial with a warning, the rest is evaluated'
    $exo.Fail.Clear()
    # Community edition: policy rows beyond the first ten are masked, but the codes the portal filters on stay
    $cm = & $mod { param($s) Protect-GapsioCommunity -Snapshot $s } $op
    $late = @($cm.mailPolicies)[12]
    Assert ($late.policy -ne @($op.mailPolicies)[12].policy -and $late.result -eq @($op.mailPolicies)[12].result -and $late.settingId -eq @($op.mailPolicies)[12].settingId -and $late.policyType -eq @($op.mailPolicies)[12].policyType) 'Community masking: policy names masked after ten rows, result/setting/type kept'
}
finally { $env:GAPSIO_FEATURES = $savedFeatures }
$null = Invoke-GapsioOfficePreviewCollection 6>$null
$od = $blobs['state/officepreview-latest.json'] | ConvertFrom-Json -Depth 64
Assert ($od.mailPolicySummary.state -eq 'disabled' -and @($od.results | Where-Object key -eq 'mail_policies').Count -eq 0 -and @($od.mailPolicies).Count -eq 0) 'Feature exo off: no Exchange Online call, section disabled'
# Leave the policy baseline in the state (the demo build exports it)
try { $env:GAPSIO_FEATURES = "$savedFeatures,exo"; $null = Invoke-GapsioOfficePreviewCollection 6>$null } finally { $env:GAPSIO_FEATURES = $savedFeatures }

Write-Host '== API' -ForegroundColor Cyan
Add-Type -TypeDefinition 'public class HttpResponseContext { public object StatusCode; public object Body; public string ContentType; public System.Collections.Hashtable Headers; }' -ErrorAction SilentlyContinue
$script:resp = $null
function global:Push-OutputBinding { param($Name, $Value) $global:GapsioTestResp = $Value }
$env:WEBSITE_AUTH_ENABLED = 'True'
function New-Principal { param([string[]]$Roles, [string]$Oid)
    $claims = @(@{ typ = 'http://schemas.microsoft.com/identity/claims/objectidentifier'; val = $Oid }, @{ typ = 'preferred_username'; val = "$Oid@contoso.com" }, @{ typ = 'name'; val = $Oid })
    $claims += @($Roles | ForEach-Object { @{ typ = 'roles'; val = $_ } })
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{ auth_typ = 'aad'; claims = $claims; role_typ = 'roles' } | ConvertTo-Json -Depth 5)))
}
$api = Join-Path $root 'src/functionapp/Api/run.ps1'
$env:PSModulePath = (Join-Path $root 'src/functionapp/Modules') + [IO.Path]::PathSeparator + $env:PSModulePath
function Call { param($Seg, $Method = 'GET', $Principal, $Query = @{}, $Headers = @{}, $Body)
    $h = @{ 'x-ms-client-principal' = $Principal }; foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] }
    & $api -Request ([pscustomobject]@{ Params = @{ segments = $Seg }; Method = $Method; Query = $Query; Headers = $h; Body = $Body }) -TriggerMetadata $null
    $global:GapsioTestResp
}
$adminP = New-Principal -Roles 'Gapsio.Admin' -Oid 'u-alice'
$userP = New-Principal -Roles @() -Oid 'u-hank'
$r = Call 'me' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).isAdmin) 'api/me Admin'
$r = Call 'endpoint' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'Non-admin gets 403 on endpoint'
$r = Call 'endpoint' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).module -eq 'endpoint') 'Admin gets endpoint'
$r = Call 'officepreview' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json -Depth 64).schema -eq 6) 'api/officepreview serves the office snapshot'
$keep = $blobs['state/officepreview-latest.json']; $blobs.Remove('state/officepreview-latest.json'); $blobs['state/office-preview-latest.json'] = '{"version":3,"results":[]}'
$r = Call 'officepreview' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).version -eq 3) 'api/officepreview falls back to the earlier file name until the module has run'
$blobs['state/officepreview-latest.json'] = $keep; $blobs.Remove('state/office-preview-latest.json')
$r = Call 'controls' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'Non-admin gets 403 on the control mapping'
$r = Call 'controls' -Principal $adminP; $cm = $r.Body | ConvertFrom-Json -Depth 16
Assert ([int]$r.StatusCode -eq 200 -and $cm.source -eq 'default' -and (@($cm.frameworks | ForEach-Object id) -join ',') -eq 'iso27001,nis2' -and $cm.note.de) 'api/controls: shipped control mapping (ISO 27001, NIS2)'
$epCats = @(($blobs['state/endpoint-latest.json'] | ConvertFrom-Json -Depth 64).findings | ForEach-Object { "endpoint:$($_.category)" } | Sort-Object -Unique)
$mapped = @($cm.frameworks | ForEach-Object { $_.controls } | ForEach-Object { $_.match } | Sort-Object -Unique)
Assert (@($epCats | Where-Object { $_ -notin $mapped }).Count -eq 0) "Every endpoint finding category is mapped to a control (missing: $(@($epCats | Where-Object { $_ -notin $mapped }) -join ', '))"
Assert (@($cm.frameworks | ForEach-Object { $_.controls } | Where-Object { -not $_.id -or -not $_.title.en -or -not $_.title.de -or -not @($_.match).Count }).Count -eq 0) 'Every control has an ID, a title in both languages and at least one category'
$r = Call 'devices' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'Non-admin gets 403 on devices'
$r = Call 'devices' -Principal $adminP -Query @{ page = '0' }; $pg0 = @($r.Body | ConvertFrom-Json -Depth 64); Assert ([int]$r.StatusCode -eq 200 -and $pg0.Count -eq 5 -and @($pg0 | Where-Object { $_.deviceName -eq 'WIN-01' })[0].checks.TamperProtection) "devices?page=0 returns the stored page ($($pg0.Count))"
$r = Call 'devices' -Principal $adminP -Query @{ page = '7' }; Assert ([int]$r.StatusCode -eq 200 -and $r.Body -eq '[]') 'devices: missing page is an empty list'
$nWin0 = @($ep.devices | Where-Object { $_.deviceName -like 'WIN-0*' }).Count
$r = Call 'devices' -Principal $adminP -Query @{ q = 'win-0' ; size = '1' }; $sr = $r.Body | ConvertFrom-Json -Depth 64
Assert ([int]$r.StatusCode -eq 200 -and $sr.total -eq $nWin0 -and $sr.pages -eq $nWin0 -and @($sr.rows).Count -eq 1 -and $sr.rows[0].checks.TamperProtection -and $null -eq $sr.rows[0].page) "devices search: total=$($sr.total) pages=$($sr.pages) rows=$(@($sr.rows).Count)"
# The portal's server-side list (fleets above 10,000 devices) always sends page and size together with the search
$r = Call 'devices' -Principal $adminP -Query @{ page = '0'; size = '200'; q = 'win-0' }; $sr = $r.Body | ConvertFrom-Json -Depth 64
Assert ([int]$r.StatusCode -eq 200 -and $sr.total -eq $nWin0 -and @($sr.rows).Count -eq $nWin0) "devices search with page=0 and size (as the portal sends it) is a search, not the stored page (total=$($sr.total))"
$r = Call 'devices' -Principal $adminP -Query @{ page = '0'; size = '200' }; $sr = $r.Body | ConvertFrom-Json -Depth 64
Assert ([int]$r.StatusCode -eq 200 -and $sr.total -eq $ep.devicesPages.count -and $null -ne $sr.rows) "devices list without search term (portal, large fleet) returns rows and a total ($($sr.total))"
$r = Call 'devices' -Principal $adminP -Query @{ os = 'Windows11'; issues = '1' }; $sr = $r.Body | ConvertFrom-Json -Depth 64; Assert ($sr.total -ge 1 -and @($sr.rows | Where-Object { $_.os -ne 'Windows11' }).Count -eq 0) "devices search: platform + issues filter ($($sr.total))"
$r = Call 'devices' -Principal $adminP -Query @{ chart = 'TamperProtection|off' }; $sr = $r.Body | ConvertFrom-Json -Depth 64; Assert ($sr.total -eq $ep.deviceStats.charts.TamperProtection.off -and @($sr.rows | Where-Object { $_.checks.TamperProtection -ne 'BAD' }).Count -eq 0) "devices search: chart segment filter ($($sr.total))"
$r = Call 'device' -Principal $adminP -Query @{ id = 'd-win1' }; $dv = ($r.Body | ConvertFrom-Json -Depth 64).device; Assert ([int]$r.StatusCode -eq 200 -and $dv.deviceName -eq 'WIN-01' -and $dv.asr) 'device?id= returns the full device from its page'
$r = Call 'device' -Principal $adminP -Query @{ id = 'nope' }; Assert ([int]$r.StatusCode -eq 404) 'device?id= unknown -> 404'
$r = Call 'coverage' -Principal $adminP -Query @{ page = '0' }; Assert ([int]$r.StatusCode -eq 200 -and @($r.Body | ConvertFrom-Json -Depth 64).Count -eq $ep.coveragePages.count) 'coverage?page=0 returns the stored page'
$r = Call 'access/me' -Principal $userP; $m = $r.Body | ConvertFrom-Json
Assert ([int]$r.StatusCode -eq 200 -and @($m.entitlements | Where-Object { $_.state -eq 'Requestable' }).Count -ge 1 -and @($m.audiences).Count -eq 1) 'My access for Hank (requestable + open package)'
$r = Call 'agents' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).module -eq 'agents') 'Admin gets agents'
$r = Call 'licensing' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).module -eq 'licensing') 'Admin gets licensing'
$r = Call 'licensing' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'Non-admin gets 403 on licensing'
$env:GAPSIO_MODULES = 'endpoint,agents,access'
$r = Call 'licensing' -Principal $adminP; Assert ([int]$r.StatusCode -eq 404) 'licensing route is 404 when the module is not enabled'
$env:GAPSIO_MODULES = 'endpoint,agents,access,licensing'
$r = Call 'changes' -Principal $adminP -Query @{ module = 'agents' }; Assert ([int]$r.StatusCode -eq 200) 'changes?module=agents'
$r = Call 'run' -Method 'POST' -Principal $adminP -Query @{ module = 'endpoint' }; Assert ([int]$r.StatusCode -eq 400) 'POST without X-Gapsio is rejected'
$r = Call 'run' -Method 'POST' -Principal $adminP -Query @{ module = 'endpoint' } -Headers @{ 'X-Gapsio' = '1' }; Assert ([int]$r.StatusCode -eq 202 -and $queue.Count -eq 1) 'POST run creates a queue message'
$r = Call 'run' -Method 'POST' -Principal $adminP -Query @{ module = 'endpoint' } -Headers @{ 'X-Gapsio' = '1' }; Assert ([int]$r.StatusCode -eq 202 -and $queue.Count -eq 1 -and ($r.Body | ConvertFrom-Json).queued -eq $false) 'A second run request within two minutes is not queued again'

Write-Host '== MSP fleet: customer tenants' -ForegroundColor Cyan
$custA = '1a2b3c4d-0000-4000-8000-00000000c0a1'
$fleetSaved = @{}; foreach ($n in 'GAPSIO_TENANTS', 'GAPSIO_DATA_APP_ID', 'GAPSIO_TENANT_NAME', 'GAPSIO_LICENSE_KEY') { $fleetSaved[$n] = [Environment]::GetEnvironmentVariable($n) }
$env:GAPSIO_TENANTS = "$($custA.ToUpperInvariant())=Contoso Ltd|endpoint, agents;`nnot-a-guid=Broken; $($env:GAPSIO_TENANT_ID)=Home again;$custA=Duplicate"
& $mod {
    param($A, $Cust)
    $ts = @(Get-GapsioTenants 3>$null)
    & $A ($ts.Count -eq 1 -and $ts[0].id -eq $Cust -and $ts[0].name -eq 'Contoso Ltd' -and ($ts[0].modules -join ',') -eq 'endpoint,agents') "GAPSIO_TENANTS: GUID normalised, invalid entry, home tenant and duplicate skipped ($(@($ts).Count))"
    $env:GAPSIO_DATA_APP_ID = $null
    $err = $null; try { Set-GapsioTenantContext -TenantId $Cust } catch { $err = $_.Exception }
    & $A ($err -is [System.InvalidOperationException] -and -not (Get-GapsioTenantContext)) 'Customer tenant without the data-access app is refused'
    $env:GAPSIO_DATA_APP_ID = 'data-app-1'
    $err = $null; try { Set-GapsioTenantContext -TenantId '99999999-0000-4000-8000-000000000000' } catch { $err = $_.Exception }
    & $A ($err -is [System.ArgumentException]) 'Unknown tenant is refused'
    $homeId = Get-GapsioSetting -Name 'GAPSIO_TENANT_ID'
    $homeUri = Get-GapsioBlobUri 'state' 'runs.json'
    $env:GAPSIO_LICENSE_KEY = 'GP1.home-key'
    try {
        $null = Set-GapsioTenantContext -TenantId $Cust.ToUpperInvariant()
        & $A ((Get-GapsioSetting -Name 'GAPSIO_TENANT_ID') -eq $Cust -and (Get-GapsioHomeTenantId) -eq $homeId) 'Tenant context: GAPSIO_TENANT_ID follows the context, the home tenant stays known'
        & $A ((Get-GapsioBlobUri 'state' 'runs.json') -like "*/state/tenants/$Cust/runs.json" -and (Get-GapsioBlobUri 'snapshots' 'endpoint/x.json') -like "*/snapshots/tenants/$Cust/endpoint/x.json") 'Tenant context: state and snapshots under tenants/<id>/'
        & $A ((Get-GapsioBlobUri 'state' 'release.json') -like '*/state/release.json' -and (Get-GapsioBlobUri 'config' 'mdav-baseline.json') -like '*/config/mdav-baseline.json') 'Tenant context: update check and config stay shared'
        & $A ((@(Get-GapsioModules) -join ',') -eq 'endpoint,agents') "Tenant context: modules limited to the tenant's list ($(@(Get-GapsioModules) -join ','))"
        & $A (-not (Get-GapsioSetting -Name 'GAPSIO_LICENSE_KEY') -and (Get-GapsioTenantLabel) -eq 'Contoso Ltd') "Tenant context: the home tenant's licence key from the app settings is not offered to a customer"
    }
    finally { $null = Set-GapsioTenantContext -TenantId $null }
    & $A ((Get-GapsioBlobUri 'state' 'runs.json') -eq $homeUri -and (Get-GapsioSetting -Name 'GAPSIO_LICENSE_KEY') -eq 'GP1.home-key') 'Back in the home tenant: unprefixed storage, own licence key'
    $env:GAPSIO_LICENSE_KEY = $null

    # Data-app tokens are cached per tenant (same app, several authorities)
    $calls = [System.Collections.Generic.List[string]]::new()
    function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $Headers)
        $calls.Add([string]$Uri)
        if ($Uri -like '*oauth2/v2.0/token') { return [pscustomobject]@{ access_token = "tok-$(([string]$Uri -split '/')[3])"; expires_in = 3600 } }
        [pscustomobject]@{ access_token = 'mi-assertion'; expires_on = [DateTimeOffset]::UtcNow.AddHours(1).ToUnixTimeSeconds() }
    }
    $savedIe = $env:IDENTITY_ENDPOINT; $env:IDENTITY_ENDPOINT = 'http://mi.local/msi/token'
    try {
        $script:GapsioTokens.Clear()
        $t1 = Get-GapsioToken -Resource 'https://graph.microsoft.com'
        $null = Set-GapsioTenantContext -TenantId $Cust
        $t2 = Get-GapsioToken -Resource 'https://graph.microsoft.com'
        $null = Set-GapsioTenantContext -TenantId $null
        $n = $calls.Count; $t3 = Get-GapsioToken -Resource 'https://graph.microsoft.com'
        & $A ($t1 -eq "tok-$homeId" -and $t2 -eq "tok-$Cust" -and $t3 -eq $t1 -and $calls.Count -eq $n) "Data-app token per tenant authority, cached per tenant ($t1 / $t2)"
    }
    finally { $env:IDENTITY_ENDPOINT = $savedIe; $script:GapsioTokens.Clear(); Remove-Item function:Invoke-RestMethod -ErrorAction SilentlyContinue }

    # Scheduled runs fan out to the customer tenants that have the module
    $before = $script:Queue.Count
    $n1 = Start-GapsioFleetRuns -Module 'agents'
    $msg = $script:Queue[$script:Queue.Count - 1] -replace '^.*<MessageText>|</MessageText>.*$', ''
    $msg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($msg)) | ConvertFrom-Json
    $n2 = Start-GapsioFleetRuns -Module 'access'
    & $A ($n1 -eq 1 -and $n2 -eq 0 -and $script:Queue.Count -eq $before + 1 -and $msg.tenant -eq $Cust -and $msg.module -eq 'agents') 'Fan-out: one queued run per customer tenant with the module, none for modules the tenant does not have'
    $script:Queue.RemoveAt($script:Queue.Count - 1)
} ${function:Assert} $custA

# A queued customer run: data lands under tenants/<id>/, the context does not leak into the next execution
& (Join-Path $root 'src/functionapp/RunOnDemand/run.ps1') -QueueItem (@{ module = 'agents'; tenant = $custA } | ConvertTo-Json -Compress) -TriggerMetadata $null 6>$null 3>$null
$tAgents = $blobs["state/tenants/$custA/agents-latest.json"]
Assert ($tAgents -and ($tAgents | ConvertFrom-Json -Depth 64).module -eq 'agents' -and $blobs["state/tenants/$custA/runs.json"]) 'RunOnDemand: customer tenant run stored under tenants/<id>/'
Assert ($null -eq (& $mod { Get-GapsioTenantContext })) 'RunOnDemand: tenant context cleared after the run'
& (Join-Path $root 'src/functionapp/RunOnDemand/run.ps1') -QueueItem '{"module":"agents","tenant":"99999999-0000-4000-8000-000000000000"}' -TriggerMetadata $null 6>$null 3>$null
Assert (-not ($blobs.Keys | Where-Object { $_ -like '*99999999-0000-4000-8000-000000000000*' })) 'RunOnDemand: unknown tenant is skipped, nothing written'

$tH = @{ 'X-Gapsio-Tenant' = $custA }
$r = Call 'me' -Principal $adminP -Headers $tH; $m = $r.Body | ConvertFrom-Json
Assert ($m.tenantId -eq $custA -and @($m.tenants).Count -eq 2 -and $m.tenants[0].home -and $m.tenants[1].name -eq 'Contoso Ltd' -and (@($m.modules) -join ',') -eq 'endpoint,agents') 'api/me in a customer tenant: tenant ID, tenant list, tenant modules'
$r = Call 'agents' -Principal $adminP -Headers $tH; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json -Depth 64).generatedAt -eq ($tAgents | ConvertFrom-Json -Depth 64).generatedAt) "api/agents with X-Gapsio-Tenant serves the customer's snapshot"
$r = Call 'access' -Principal $adminP -Headers $tH; Assert ([int]$r.StatusCode -eq 404) 'Module not enabled for the customer tenant -> 404'
$r = Call 'agents' -Principal $adminP -Headers @{ 'X-Gapsio-Tenant' = '99999999-0000-4000-8000-000000000000' }; Assert ([int]$r.StatusCode -eq 400) 'Unknown tenant -> 400'
$r = Call 'me' -Principal $adminP -Headers @{ 'X-Gapsio-Tenant' = '99999999-0000-4000-8000-000000000000' }; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).tenantId -eq $env:GAPSIO_TENANT_ID) 'api/me with a stale tenant falls back to the home tenant'
$r = Call 'me' -Principal $userP -Headers $tH; $m = $r.Body | ConvertFrom-Json; Assert ($m.tenantId -eq $env:GAPSIO_TENANT_ID -and $m.tenants -is [array] -and @($m.tenants).Count -eq 0) 'Non-admins never switch tenant and see no tenant list'
Assert ($null -eq (& $mod { Get-GapsioTenantContext })) 'API: tenant context reset after the request'
$r = Call 'fleet' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'Non-admin gets 403 on the fleet overview'
$r = Call 'fleet' -Principal $adminP -Headers $tH; $fl = $r.Body | ConvertFrom-Json -Depth 16
$rowA = $fl.tenants | Where-Object id -eq $custA
Assert ([int]$r.StatusCode -eq 200 -and @($fl.tenants).Count -eq 2 -and $fl.tenants[0].home -and $fl.tenants[0].lastRun -and $rowA.name -eq 'Contoso Ltd' -and @($rowA.runs).Count -eq 1 -and $rowA.runs[0].module -eq 'agents' -and (@($rowA.stale) -join ',') -eq 'endpoint' -and $rowA.license.status -eq 'None') "api/fleet: one row per tenant with latest runs, stale modules and licence (stale: $(@($rowA.stale) -join ','))"
Assert ($null -eq (& $mod { Get-GapsioTenantContext })) 'api/fleet restores the context'
$qBefore = $queue.Count
$r = Call 'run' -Method 'POST' -Principal $adminP -Query @{ module = 'agents' } -Headers @{ 'X-Gapsio' = '1'; 'X-Gapsio-Tenant' = $custA }
$qm = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($queue[$queue.Count - 1] -replace '^.*<MessageText>|</MessageText>.*$', ''))) | ConvertFrom-Json
Assert ([int]$r.StatusCode -eq 202 -and $queue.Count -eq $qBefore + 1 -and $qm.tenant -eq $custA -and $blobs["state/tenants/$custA/run-requested-agents.json"]) 'Run now in a customer tenant queues the run for that tenant (own debounce marker)'
$r = Call 'run' -Method 'POST' -Principal $adminP -Query @{ module = 'agents'; fleet = '1' } -Headers @{ 'X-Gapsio' = '1' }
Assert ([int]$r.StatusCode -eq 202 -and ($r.Body | ConvertFrom-Json).tenants -eq 2 -and $queue.Count -eq $qBefore + 3) 'Run all tenants: home run plus one per customer tenant'
& $mod {
    param($A, $Cust)
    $env:GAPSIO_NOTIFY_WEBHOOK = 'https://example.invalid/hook'; $env:GAPSIO_NOTIFY_MIN_SEVERITY = 'High'; $savedHost = $env:WEBSITE_HOSTNAME; $env:WEBSITE_HOSTNAME = 'gapsio.example'
    $script:posted = $null
    function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $TimeoutSec) $script:posted = $Body | ConvertFrom-Json -Depth 20 }
    try {
        $null = Set-GapsioTenantContext -TenantId $Cust
        $snap = [ordered]@{ findings = @([pscustomobject]@{ key = 'fleet0001'; severity = 'Critical'; category = 'Coverage'; title = (New-GapsioText 'Tenant finding' 'Tenant-Befund') }) }
        $null = Send-GapsioNotification -Module 'endpoint' -Changes @([pscustomobject]@{ collection = 'findings'; change = 'Added'; key = 'fleet0001' }) -Snapshot $snap
        & $A ($script:posted.gapsio.title -like 'Gapsio · Contoso Ltd: 1 new finding*' -and $script:posted.gapsio.tenantId -eq $Cust -and $script:posted.gapsio.portal -eq "https://gapsio.example/?tenant=$Cust#/findings") "Notification names the customer tenant and opens the portal in it ($($script:posted.gapsio.title))"
    }
    finally { $null = Set-GapsioTenantContext -TenantId $null; $env:GAPSIO_NOTIFY_WEBHOOK = $null; $env:GAPSIO_NOTIFY_MIN_SEVERITY = $null; $env:WEBSITE_HOSTNAME = $savedHost; Remove-Item function:Invoke-RestMethod -ErrorAction SilentlyContinue }
} ${function:Assert} $custA
# Weekly report: one report per tenant to the same webhook, tenant name in the title, lock per tenant
$env:GAPSIO_REPORT_WEBHOOK = 'https://example.invalid/report'
& $mod { $script:reportPosts = [System.Collections.Generic.List[object]]::new(); function script:Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $TimeoutSec) $script:reportPosts.Add(($Body | ConvertFrom-Json -Depth 30)) } }
& (Join-Path $root 'src/functionapp/SendReport/run.ps1') -Timer $null 6>$null 3>$null
$rp = @(& $mod { $script:reportPosts })
Assert ($rp.Count -eq 2 -and -not $rp[0].gapsioReport.tenant -and $rp[1].gapsioReport.tenant -eq 'Contoso Ltd' -and $rp[1].gapsioReport.title -match 'Contoso Ltd$' -and $blobs["state/tenants/$custA/report-last.json"] -and $blobs['state/report-last.json']) 'SendReport: home tenant plus one report per customer tenant, tenant name in the title, state per tenant'
& (Join-Path $root 'src/functionapp/SendReport/run.ps1') -Timer $null 6>$null 3>$null
Assert ((& $mod { $script:reportPosts.Count }) -eq 2 -and $null -eq (& $mod { Get-GapsioTenantContext })) 'SendReport: 20-hour lock per tenant, context reset'
& $mod { Remove-Item function:Invoke-RestMethod }
$env:GAPSIO_REPORT_WEBHOOK = $null; $blobs.Remove('state/report-last.json'); $blobs.Remove("state/tenants/$custA/report-last.json")
# Every collection timer fans out to the customer tenants (a new module must not forget it)
$noFanOut = @(Get-ChildItem (Join-Path $root 'src/functionapp') -Directory -Filter 'Collect*' | Where-Object { (Get-Content -Raw (Join-Path $_.FullName 'run.ps1')) -notmatch 'Start-GapsioFleetRuns' } | ForEach-Object Name)
Assert ($noFanOut.Count -eq 0) "Collection timers fan out to customer tenants$(if ($noFanOut) { ': missing in ' + ($noFanOut -join ', ') })"
foreach ($n in $fleetSaved.Keys) { [Environment]::SetEnvironmentVariable($n, $fleetSaved[$n]) }
foreach ($k in @($blobs.Keys | Where-Object { $_ -like 'state/tenants/*' -or $_ -like 'snapshots/tenants/*' })) { $blobs.Remove($k) }

Write-Host '== Change digest (message center)' -ForegroundColor Cyan
# Fictitious message center posts in the layouts Microsoft uses (bracket headings, bold headings, and the headings of posts
# since mid-2026), two of them filed under a service that is not a security product – as found in a real tenant
$mcNow = [DateTime]::UtcNow
function McDay { param([int]$Days) $mcNow.Date.AddDays($Days).AddHours(8).ToString('yyyy-MM-ddTHH:mm:ssZ') }
function McPost { param($Id, $Title, $Services, $Category, $Published, $Body, $ActBy, [switch]$Major, $Tags = @(), $Ends = 120, $Summary)
    [pscustomobject]@{ id = $Id; title = $Title; services = @($Services); category = $Category; severity = 'normal'; tags = @($Tags); isMajorChange = [bool]$Major
        startDateTime = (McDay $Published); lastModifiedDateTime = (McDay $Published); endDateTime = (McDay $Ends); actionRequiredByDateTime = $(if ($null -ne $ActBy) { McDay $ActBy } else { $null })
        details = @($(if ($Summary) { [pscustomobject]@{ name = 'Summary'; value = $Summary } }), [pscustomobject]@{ name = 'RoadmapIds'; value = '490001,490002' }) | Where-Object { $_ }
        body = [pscustomobject]@{ contentType = 'html'; content = $Body } }
}
$fixtures.messages = @(
    (McPost 'MC1200001' 'Microsoft Intune: move to the new Company Portal before support ends' 'Microsoft Intune' 'planForChange' -3 -ActBy 10 -Major -Tags 'Admin impact', 'User impact' -Summary 'Older Company Portal versions stop enrolling devices.' `
        -Body '<p>We are ending support for older versions of the Company Portal app.</p><p>[When this will happen:]</p><p>Support ends on the date named in this post.</p><p>[How this will affect your organization:]</p><p>Devices with an older app can no longer enroll.</p><p>[What you need to do to prepare:]</p><ul><li>Update the app on all devices.</li><li>Tell your helpdesk &amp; users.</li></ul><p>[Compliance considerations:]</p><p>None.</p>'),
    (McPost 'MC1200002' 'Microsoft Defender for Endpoint: retirement of the legacy onboarding package' 'Microsoft Defender for Endpoint', 'Microsoft Defender XDR' 'planForChange' -5 -Major -Tags 'Retirement', 'Admin impact' `
        -Body '<p>The legacy onboarding package is being retired.</p><p><b>When this will happen:</b></p><p>Rollout starts next quarter.</p><p><b>How this affects your organization:</b></p><p>New devices cannot use the old package.</p><p><b>What you can do to prepare:</b></p><p>Switch to the Defender deployment tool.</p>'),
    (McPost 'MC1200003' 'Microsoft Entra: Conditional Access is enforced for agent identities' 'Microsoft Entra' 'planForChange' -20 -ActBy 45 -Tags 'Admin impact' -Body '<p>Policies that target all workload identities will include agent identities.</p><p>[What you need to do to prepare:]</p><p>Review your policies.</p>'),
    (McPost 'MC1200004' 'Microsoft Purview: new alert experience for data loss prevention' 'Microsoft Purview' 'stayInformed' -2 -Tags 'New feature' -Body '<p>A new alert page is rolling out. No action is needed.</p>'),
    (McPost 'MC1200005' 'Microsoft Defender XDR: move custom roles to unified RBAC' 'Microsoft Defender XDR' 'planForChange' -70 -ActBy -5 -Tags 'Admin impact' -Body '<p>Classic roles stop working.</p><p>[What you need to do to prepare:]</p><p>Activate unified RBAC.</p>'),
    (McPost 'MC1200006' 'Microsoft Teams: new meeting recap layout' 'Microsoft Teams' 'stayInformed' -1 -Body '<p>Not a security post.</p>'),
    (McPost 'MC1200007' 'Microsoft Defender for Office 365: quarantine notifications can be delayed' 'Microsoft Defender for Office 365' 'preventOrFixIssue' -4 -Body '<p>Some notifications are delayed. A fix is rolling out.</p>'),
    (McPost 'MC1200008' 'Microsoft Intune: an old post that Microsoft has taken down' 'Microsoft Intune' 'planForChange' -200 -ActBy -150 -Ends -30 -Body '<p>Expired.</p>'),
    (McPost 'MC1200009' 'Microsoft Agent 365: registry shows tools of connected platforms' 'Microsoft Agent 365' 'planForChange' -40 -Body '<p>The registry lists more tools.</p>'),
    (McPost 'MC1200010' '(Updated) Microsoft Agent 365: usage insights for agents in the admin center' 'Microsoft 365 suite' 'stayInformed' -50 `
        -Body '<p><b>[What and Why:]</b></p><p>Admins get usage insights for agents.</p><p><b>[Rollout Schedule:]</b></p><p>General availability: rollout starts next month.</p><p><b>[Impact on Your Organization:]</b></p><p><b>Who is affected:</b></p><p>- Admins who manage agents.</p><p><b>What will happen:</b></p><p>- A new report appears.</p><p><b>[Action Required/Recommendations:]</b></p><p>- Review who can open the report.</p><p>- Inform your admins.</p><p><b>[Compliance considerations:]</b></p><p>None identified.</p>'),
    (McPost 'MC1200011' 'Microsoft Defender for Office 365: new page for email submissions' 'Microsoft Defender XDR' 'stayInformed' -50 -Body '<p>[What and why:]</p><p>The submissions page moves.</p><p>[Schedule]</p><p>Next quarter.</p><p>[Action required, Recommendations:]</p><p>No action is needed.</p>')
)
& $mod {
    param($A)
    $txt = ConvertFrom-GapsioDigestHtml '<p>Intro&nbsp;text.</p><p>[When this will happen:]</p><p>Soon.</p><ul><li>One</li><li>Two &amp; three</li></ul><script>alert(1)</script>'
    & $A ($txt -eq "Intro text.`n[When this will happen:]`nSoon.`n• One`n• Two & three") "Digest: HTML to text keeps paragraphs and list items, drops scripts and entities ($($txt -replace "`n", ' / '))"
    $sec1 = Get-GapsioDigestSections "Intro.`n[When this will happen:]`nNext month.`n[How this will affect your organization:]`nUsers see a prompt.`n[What you need to do to prepare:]`n• Update.`n• Inform.`n[Compliance considerations:]`nNone."
    $sec2 = Get-GapsioDigestSections "Intro.`nWhen this will happen:`nNext month.`nHow this affects your organization:`nUsers see a prompt.`nWhat you can do to prepare:`nUpdate."
    & $A ($sec1.intro -eq 'Intro.' -and $sec1.when -eq 'Next month.' -and $sec1.impact -eq 'Users see a prompt.' -and $sec1.todo -eq "• Update.`n• Inform." -and $sec2.when -eq 'Next month.' -and $sec2.impact -eq 'Users see a prompt.' -and $sec2.todo -eq 'Update.') 'Digest: sections are found with bracket headings and with plain headings; other sections are not mixed in'
    $sec3 = Get-GapsioDigestSections (ConvertFrom-GapsioDigestHtml '<p><b>[What and Why:]</b></p><p>A feature changes.</p><p><b>[Rollout Schedule:]</b></p><p>Late next month.</p><p><b>[Impact on Your Organization:]</b></p><p><b>Who is affected:</b></p><p>- Admins.</p><p><b>What will happen:</b></p><p>- A setting moves.</p><p><b>[Action Required/Recommendations:]</b></p><p>- Review the setting.</p><p><b>[Compliance considerations:]</b></p><p>None.</p>')
    $todoHeads = @('Action required and recommendations:', '[Action Required / Recommendations]', 'Action required, Recommendations:', 'Recommended actions:', '[Action required]') | ForEach-Object { (Get-GapsioDigestSections "Intro.`n$_`nDo it.").todo }
    & $A ($sec3.intro -eq 'A feature changes.' -and $sec3.when -eq 'Late next month.' -and $sec3.impact -eq "Who is affected:`n• Admins.`nWhat will happen:`n• A setting moves." -and $sec3.todo -eq '• Review the setting.' -and (@($todoHeads | Where-Object { $_ -eq 'Do it.' }).Count -eq 5) -and (Get-GapsioDigestSections "x`n[Schedule]`nSoon.`nImpact on your organisation:`nLittle.").when -eq 'Soon.') "Digest: the headings of posts since mid-2026 are read (what and why, rollout schedule, impact, action required); sub-headings stay text, dashes become list items ($($sec3.impact -replace "`n", ' / '))"
    $areas = @(
        (Get-GapsioDigestArea -Services 'Microsoft Defender XDR' -Title '(Updated) Microsoft Defender for Office 365: move messages'),
        (Get-GapsioDigestArea -Services 'Microsoft Purview' -Title 'Microsoft Purview: integration with Entra internet access'),
        (Get-GapsioDigestArea -Services 'Microsoft Defender XDR', 'Microsoft Purview' -Title 'Retirement notice: hunting API'),
        (Get-GapsioDigestArea -Services 'Windows' -Title 'How to use Microsoft Intune to update certificates'),
        (Get-GapsioDigestArea -Services 'Dynamics 365 Apps' -Title 'Business Central: new page'),
        (Get-GapsioDigestArea -Services 'Microsoft 365 Copilot Chat' -Title 'Microsoft 365 Copilot: use Microsoft Agent 365 agents'))
    & $A (($areas -join ',') -eq 'Office,Purview,Purview,Intune,Other,Agents') "Digest: the product the title starts with decides the area, then the services, then a product anywhere in the title ($($areas -join ','))"
    & $A ((Get-GapsioDigestSections 'Just one paragraph without headings.').intro -eq 'Just one paragraph without headings.' -and (Get-GapsioDigestClip ('word ' * 100) 50).Length -le 52 -and (Get-GapsioDigestClip ('word ' * 100) 50).EndsWith(' …')) 'Digest: a post without headings is all introduction; long texts are cut at a word with a mark'
} ${function:Assert}
$savedMods = $env:GAPSIO_MODULES; $env:GAPSIO_MODULES = "$savedMods,digest"
$rd = Invoke-GapsioDigestCollection 6>$null
$dg = $blobs['state/digest-latest.json'] | ConvertFrom-Json -Depth 32
$di = @{}; foreach ($x in $dg.items) { $di[$x.id] = $x }
Assert ($dg.status -eq 'ok' -and @($dg.items).Count -eq 9 -and $dg.summary.posts -eq 11 -and -not $di.ContainsKey('MC1200006') -and -not $di.ContainsKey('MC1200008') -and @($dg.warnings).Count -eq 0) "Digest: only posts about security products that have not expired ($(@($dg.items).Count) of $($dg.summary.posts))"
Assert ($dg.summary.posts -eq @($fixtures.messages).Count -and $di.ContainsKey('MC1200009') -and $fixtures.messagesPrefer -match '^odata\.maxpagesize=\d+$') "Digest: every page of the message center is read, the page size is asked for in the Prefer header (posts $($dg.summary.posts), Prefer '$($fixtures.messagesPrefer)')"
Assert ($di['MC1200001'].action -eq 'ActBy' -and $di['MC1200001'].priority -eq 'High' -and $di['MC1200001'].daysLeft -eq 10 -and $di['MC1200001'].actBy -eq $mcNow.Date.AddDays(10).ToString('yyyy-MM-dd') -and $di['MC1200001'].area -eq 'Intune' -and $di['MC1200001'].isNew -and $di['MC1200001'].summary -eq 'Older Company Portal versions stop enrolling devices.' -and $di['MC1200001'].todo -eq "• Update the app on all devices.`n• Tell your helpdesk & users." -and $di['MC1200001'].when -eq 'Support ends on the date named in this post.' -and (@($di['MC1200001'].roadmapIds) -join ',') -eq '490001,490002') "Digest: deadline in 10 days is High, with Microsoft's summary and its 'what you need to do' section ($($di['MC1200001'].action)/$($di['MC1200001'].priority)/$($di['MC1200001'].daysLeft))"
Assert ($di['MC1200002'].action -eq 'Plan' -and $di['MC1200002'].priority -eq 'Medium' -and $di['MC1200002'].retirement -and $di['MC1200002'].area -eq 'Defender' -and $di['MC1200002'].todo -eq 'Switch to the Defender deployment tool.' -and $di['MC1200002'].impact -eq 'New devices cannot use the old package.') 'Digest: retirement without a deadline is "plan", Medium; sections with bold headings are read'
Assert ($di['MC1200003'].priority -eq 'Medium' -and $di['MC1200003'].area -eq 'Entra' -and $di['MC1200005'].action -eq 'Overdue' -and $di['MC1200005'].daysLeft -eq -5 -and $di['MC1200004'].action -eq 'Info' -and $di['MC1200004'].priority -eq 'Info' -and $di['MC1200007'].action -eq 'Check' -and $di['MC1200007'].area -eq 'Office' -and $di['MC1200009'].action -eq 'Plan' -and $di['MC1200009'].priority -eq 'Low' -and $di['MC1200009'].area -eq 'Agents') 'Digest: deadline in 45 days Medium, passed deadline overdue, information, issue to check, plain plan-for-change Low'
Assert ($di['MC1200010'].area -eq 'Agents' -and $di['MC1200010'].when -eq 'General availability: rollout starts next month.' -and $di['MC1200010'].todo -eq "• Review who can open the report.`n• Inform your admins." -and $di['MC1200010'].impact -match '^Who is affected:' -and $di['MC1200010'].summary -eq 'Admins get usage insights for agents.' -and $di['MC1200011'].area -eq 'Office' -and $di['MC1200011'].when -eq 'Next quarter.' -and $di['MC1200011'].todo -eq 'No action is needed.' -and $dg.summary.areas.Agents -eq 2 -and $dg.summary.areas.Office -eq 2) "Digest: a post Microsoft filed under another service is kept when its title names the product; Defender for Office 365 under Defender XDR counts as Office (areas $(($dg.summary.areas.PSObject.Properties | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', '))"
Assert ($dg.items[0].id -eq 'MC1200001' -and $dg.summary.deadlines -eq 2 -and $dg.summary.nextDeadline -eq $di['MC1200001'].actBy -and $dg.summary.due14d -eq 1 -and $dg.summary.overdue -eq 1 -and $dg.summary.new7d -eq 4 -and $dg.summary.majorChanges -eq 2 -and $dg.summary.areas.Defender -eq 2) "Digest: most urgent post first; summary (deadlines $($dg.summary.deadlines), next $($dg.summary.nextDeadline), new $($dg.summary.new7d), major $($dg.summary.majorChanges))"
$df = @($dg.findings)
Assert ($df.Count -eq 4 -and @($df | Where-Object { $_.category -ne 'ServiceChange' }).Count -eq 0 -and $df[0].severity -eq 'High' -and $df[0].title.en -eq "Microsoft asks for action by $($di['MC1200001'].actBy): Microsoft Intune: move to the new Company Portal before support ends" -and $df[0].detail.en -match 'Microsoft: • Update the app on all devices\.' -and $df[0].detail.de -match 'hat eine Frist' -and @($df | Where-Object { $_.title.en -match '^Deadline passed on' -and $_.severity -eq 'Medium' }).Count -eq 1 -and @($df | Where-Object { $_.title.en -match '^Retirement announced' -and $_.severity -eq 'Low' }).Count -eq 1 -and @($df | Where-Object { $_.title.en -match 'Agent 365|Purview|quarantine' }).Count -eq 0) "Digest findings: deadline (High, Medium), passed deadline, retirement – nothing for information, issues or plain changes ($($df.Count))"
Assert (@(($blobs['state/runs.json'] | ConvertFrom-Json) | Where-Object { $_.module -eq 'digest' }).Count -eq 1 -and $rd.changes -eq 0) 'Digest: the run is in the run index; a first run reports no changes'
# Microsoft moves the deadline and rewords the title: same finding, reported as changed – not as a new one
$keyBefore = $df[0].key
$fixtures.messages[0].title = 'Microsoft Intune: move to the new Company Portal before support ends (updated)'; $fixtures.messages[0].actionRequiredByDateTime = (McDay 30); $fixtures.messages[0].lastModifiedDateTime = (McDay 0)
$rd2 = Invoke-GapsioDigestCollection 6>$null
$dg2 = $blobs['state/digest-latest.json'] | ConvertFrom-Json -Depth 32
$f1 = @($dg2.findings | Where-Object { $_.key -eq $keyBefore })
$dch = @(@($blobs['state/digest-changes.json'] | ConvertFrom-Json -Depth 32) | Select-Object -First ([int]$rd2.changes))
Assert ($f1.Count -eq 1 -and $f1[0].severity -eq 'Medium' -and $f1[0].title.en -match 'updated' -and @($dch | Where-Object { $_.change -eq 'Added' }).Count -eq 0 -and @($dch | Where-Object { $_.change -eq 'Changed' -and $_.collection -eq 'findings' }).Count -eq 1 -and @($dg2.items | Where-Object { $_.id -eq 'MC1200001' })[0].isUpdated) "Digest: a moved deadline changes the finding (High to Medium) under the same key – no second finding ($(@($dch | ForEach-Object { "$($_.collection):$($_.change)" }) -join ', '))"
# The message center cannot be read: the last known posts stay, nothing is reported as removed
$fixtures.messagesDenied = $true
$rd3 = Invoke-GapsioDigestCollection 6>$null 3>$null
$dg3 = $blobs['state/digest-latest.json'] | ConvertFrom-Json -Depth 32
Assert ($dg3.status -eq 'unavailable' -and @($dg3.items).Count -eq 9 -and @($dg3.findings).Count -eq 4 -and $dg3.dataFrom -eq $dg2.dataFrom -and $rd3.changes -eq 0 -and @($dg3.warnings | Where-Object { $_ -match '^Message center \(ServiceMessage\.Read\.All\): HTTP 403' }).Count -eq 1) "Digest: a failed read keeps the last known posts and findings, says since when, and reports no change ($($dg3.status), $(@($dg3.items).Count) posts, $($rd3.changes) changes)"
$fixtures.messagesDenied = $false
# More services by setting; an invalid expression is ignored with a notice
$env:GAPSIO_DIGEST_SERVICES = 'Microsoft Teams'
$null = Invoke-GapsioDigestCollection 6>$null
Assert (@(($blobs['state/digest-latest.json'] | ConvertFrom-Json -Depth 32).items | Where-Object { $_.id -eq 'MC1200006' }).Count -eq 1) 'Digest: GAPSIO_DIGEST_SERVICES adds services'
$env:GAPSIO_DIGEST_SERVICES = '(['
$null = Invoke-GapsioDigestCollection 6>$null 3>$null
$dg4 = $blobs['state/digest-latest.json'] | ConvertFrom-Json -Depth 32
Assert (@($dg4.items).Count -eq 9 -and @($dg4.warnings | Where-Object { $_ -match 'GAPSIO_DIGEST_SERVICES is not a valid regular expression' }).Count -eq 1) 'Digest: an invalid service expression is ignored with a notice'
$env:GAPSIO_DIGEST_SERVICES = $null
$r = Call 'digest' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json -Depth 32).module -eq 'digest') 'api/digest serves the digest to admins'
$r = Call 'digest' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'api/digest: non-admin gets 403'
$env:GAPSIO_MODULES = $savedMods
$r = Call 'digest' -Principal $adminP; Assert ([int]$r.StatusCode -eq 404) 'api/digest is 404 when the module is not enabled'

Write-Host '== Tenant baseline (Entra ID, Secure Score)' -ForegroundColor Cyan
# Fictitious tenant fabrikam.de: one set of policies that meets every check, one that fails them, a 403 on CA
& $mod {
    param($A)
    $roles = @($script:GapsioTenantPrivilegedRoles.Keys)
    $ga = $script:GapsioTenantGlobalAdmin
    $ok = { param($d) [pscustomobject]@{ ok = $true; data = $d; error = $null } }
    $denied = [pscustomobject]@{ ok = $false; data = $null; error = 'HTTP 403 Forbidden (Authorization_RequestDenied)' }
    $ca = { param($name, $state, $cond, $grant)
        [pscustomobject]@{ id = "ca-$($name -replace '\W', '')"; displayName = $name; state = $state
            conditions = [pscustomobject]@{ users = $(if ($cond.users) { $cond.users } else { [pscustomobject]@{ includeUsers = @('All'); excludeUsers = @('b1a7c0de-0000-4000-8000-000000000001'); excludeGroups = @(); includeRoles = @(); excludeRoles = @() } })
                applications = [pscustomobject]@{ includeApplications = @('All') }; clientAppTypes = $(if ($cond.clientAppTypes) { $cond.clientAppTypes } else { @('all') })
                userRiskLevels = @($cond.userRisk | Where-Object { $_ }); signInRiskLevels = @($cond.signInRisk | Where-Object { $_ }); platforms = $null; locations = $null
                authenticationFlows = $(if ($cond.transfer) { [pscustomobject]@{ transferMethods = $cond.transfer } } else { $null }) }
            grantControls = $grant }
    }
    $block = [pscustomobject]@{ operator = 'OR'; builtInControls = @('block'); authenticationStrength = $null }
    $mfa = [pscustomobject]@{ operator = 'OR'; builtInControls = @('mfa'); authenticationStrength = $null }
    $phish = [pscustomobject]@{ operator = 'OR'; builtInControls = @(); authenticationStrength = [pscustomobject]@{ id = '00000000-0000-0000-0000-000000000004'; displayName = 'Phishing-resistant MFA'; allowedCombinations = @('windowsHelloForBusiness', 'fido2', 'x509CertificateMultiFactor') } }
    $passPolicies = @(
        (& $ca 'Block legacy authentication' 'enabled' @{ clientAppTypes = @('exchangeActiveSync', 'other') } $block),
        (& $ca 'Require MFA for all users' 'enabled' @{} $mfa),
        (& $ca 'Phishing-resistant MFA for admins' 'enabled' @{ users = [pscustomobject]@{ includeUsers = @(); includeRoles = $roles; excludeRoles = @() } } $phish),
        (& $ca 'High user risk: password change' 'enabled' @{ userRisk = 'high' } ([pscustomobject]@{ operator = 'AND'; builtInControls = @('mfa', 'passwordChange') })),
        (& $ca 'Sign-in risk: MFA' 'enabled' @{ signInRisk = 'high', 'medium' } $mfa),
        (& $ca 'Block device code flow' 'enabled' @{ transfer = 'deviceCodeFlow,authenticationTransfer' } $block))
    $authz = [pscustomobject]@{ id = 'authorizationPolicy'; allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b'
        defaultUserRolePermissions = [pscustomobject]@{ allowedToCreateApps = $false; allowedToCreateSecurityGroups = $false; allowedToCreateTenants = $false; permissionGrantPoliciesAssigned = @('ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team') } }
    $feat = { param($s, $tgt = 'all_users') [pscustomobject]@{ state = $s; includeTarget = [pscustomobject]@{ targetType = 'group'; id = $tgt } } }
    $amPol = { param($sms, $authFeat, $report)
        [pscustomobject]@{ id = 'authenticationMethodsPolicy'; policyMigrationState = 'migrationComplete'; reportSuspiciousActivitySettings = [pscustomobject]@{ state = $report; includeTarget = [pscustomobject]@{ targetType = 'group'; id = 'all_users' }; voiceReportingCode = 0 }
            authenticationMethodConfigurations = @(
                [pscustomobject]@{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration'; id = 'MicrosoftAuthenticator'; state = 'enabled'; featureSettings = [pscustomobject]@{ displayAppInformationRequiredState = (& $feat $authFeat); displayLocationInformationRequiredState = (& $feat 'enabled') } },
                [pscustomobject]@{ id = 'Sms'; state = $sms }, [pscustomobject]@{ id = 'Voice'; state = 'disabled' }, [pscustomobject]@{ id = 'Fido2'; state = 'enabled' }) }
    }
    $gaRow = { param($id, $type = '#microsoft.graph.user') [pscustomobject]@{ id = "ra-$id"; principalId = $id; roleDefinitionId = $ga; directoryScopeId = '/'; principal = [pscustomobject]@{ '@odata.type' = $type; id = $id; displayName = "Admin $id" } } }
    $srcPass = [pscustomobject]@{
        ca = (& $ok $passPolicies); securityDefaults = (& $ok ([pscustomobject]@{ isEnabled = $false })); authorization = (& $ok $authz)
        adminConsent = (& $ok ([pscustomobject]@{ isEnabled = $true; reviewers = @([pscustomobject]@{ query = '/groups/9a1c0de5-0000-4000-8000-000000000002/transitiveMembers' }) }))
        authMethods = (& $ok (& $amPol 'disabled' 'enabled' 'enabled'))
        globalAdmins = (& $ok @((& $gaRow 'a0000000-0000-4000-8000-000000000001'), (& $gaRow 'a0000000-0000-4000-8000-000000000002')))
        globalAdminsEligible = (& $ok @([pscustomobject]@{ principalId = 'a0000000-0000-4000-8000-000000000003'; roleDefinitionId = $ga }))
    }
    $chk = @(Get-GapsioTenantChecks -Sources $srcPass)
    $by = @{}; foreach ($c in $chk) { $by[$c.checkId] = $c }
    & $A ($chk.Count -eq $script:GapsioTenantCatalog.Count -and $chk.Count -ge 19 -and @($chk | Where-Object { $_.result -ne 'Pass' }).Count -eq 0) "Tenant: a tenant that meets every control passes every check ($(@($chk | Where-Object { $_.result -ne 'Pass' } | ForEach-Object { "$($_.checkId)=$($_.result): $($_.evidence.en)" }) -join ' | '))"
    & $A ($by['tenant.legacy-auth-blocked'].evidence.en -match "'Block legacy authentication' \(excludes 1 user\(s\)\)" -and $by['tenant.legacy-auth-blocked'].references.cis -eq '5.2.2.3' -and $by['tenant.legacy-auth-blocked'].references.scuba -eq 'MS.AAD.1.1v1' -and $by['tenant.legacy-auth-blocked'].learnUrl -match '^https://learn\.microsoft\.com/') 'Tenant: evidence names the enforcing policy and counts its exclusions; CIS and SCuBA references and a Learn link'
    & $A ($by['tenant.global-admin-count'].evidence.en -match '^3 Global Administrator.*2 active.*1 PIM-eligible' -and $by['tenant.device-code-blocked'].result -eq 'Pass' -and $by['tenant.signin-risk-policy'].evidence.en -notmatch 'Medium sign-in risk') "Tenant: Global Administrators count active and PIM-eligible principals; comma-separated transfer methods are split ($($by['tenant.global-admin-count'].evidence.en))"
    & $A (@($chk | Where-Object { -not $_.title.de -or -not $_.rationale.de -or -not $_.fix.de -or -not $_.evidence.de -or $_.key -notmatch '^[0-9a-f]{24}$' }).Count -eq 0 -and @($chk.key | Sort-Object -Unique).Count -eq $chk.Count) 'Tenant: every check has German texts and a unique stable key'
    & $A (@(Get-GapsioTenantFindings -Checks $chk -SecureScore $null).Count -eq 0) 'Tenant: no findings when every check passes'

    # Failing tenant: report-only/disabled policies, open user settings, five Global Administrators, SMS on
    $failPolicies = @(
        (& $ca 'Block legacy authentication' 'enabledForReportingButNotEnforced' @{ clientAppTypes = @('exchangeActiveSync', 'other') } $block),
        (& $ca 'Require MFA for all users' 'disabled' @{} $mfa),
        (& $ca 'MFA or compliant device' 'enabled' @{} ([pscustomobject]@{ operator = 'OR'; builtInControls = @('mfa', 'compliantDevice') })),
        (& $ca 'Block EAS only' 'enabled' @{ clientAppTypes = @('exchangeActiveSync') } $block))
    $authzBad = [pscustomobject]@{ allowInvitesFrom = 'everyone'; guestUserRoleId = 'a0b1b346-4d3e-4e8b-98f8-753987be4970'
        defaultUserRolePermissions = [pscustomobject]@{ allowedToCreateApps = $true; allowedToCreateSecurityGroups = $true; allowedToCreateTenants = $true; permissionGrantPoliciesAssigned = @('ManagePermissionGrantsForSelf.microsoft-user-default-legacy') } }
    $srcFail = [pscustomobject]@{
        ca = (& $ok $failPolicies); securityDefaults = (& $ok ([pscustomobject]@{ isEnabled = $false })); authorization = (& $ok ([pscustomobject]@{ value = @($authzBad) }))
        adminConsent = (& $ok ([pscustomobject]@{ isEnabled = $false; reviewers = @() })); authMethods = (& $ok (& $amPol 'enabled' 'default' 'default'))
        globalAdmins = (& $ok @(1..5 | ForEach-Object { & $gaRow "a0000000-0000-4000-8000-00000000001$_" })); globalAdminsEligible = $denied
    }
    $chkF = @(Get-GapsioTenantChecks -Sources $srcFail)
    $byF = @{}; foreach ($c in $chkF) { $byF[$c.checkId] = $c }
    $notFail = @($chkF | Where-Object { $_.result -ne 'Fail' -and $_.checkId -ne 'tenant.security-defaults' } | ForEach-Object { "$($_.checkId)=$($_.result)" })
    & $A ($notFail.Count -eq 0 -and $byF['tenant.security-defaults'].result -eq 'Pass') "Tenant: a weak tenant fails every check except security defaults vs CA ($($notFail -join ', '))"
    & $A ($byF['tenant.legacy-auth-blocked'].evidence.en -match 'Only Exchange ActiveSync is blocked' -and $byF['tenant.mfa-all-users'].evidence.en -match "Report-only or disabled policies do not count: 'Require MFA for all users' \(disabled\)" -and $byF['tenant.user-risk-policy'].evidence.en -match 'Entra ID P2') "Tenant: report-only and disabled policies are named but not counted; MFA as one alternative of OR does not count ($($byF['tenant.mfa-all-users'].evidence.en))"
    & $A ($byF['tenant.global-admin-count'].evidence.en -match '^5 Global Administrator' -and $byF['tenant.global-admin-count'].evidence.en -match 'PIM-eligible assignments could not be read' -and $byF['tenant.user-consent-restricted'].evidence.en -match 'microsoft-user-default-legacy' -and $byF['tenant.weak-methods-disabled'].evidence.en -eq 'Enabled: Sms.') "Tenant: five Global Administrators fail and the evidence says PIM was not readable; user consent and SMS are named ($($byF['tenant.global-admin-count'].evidence.en))"
    $ff = @(Get-GapsioTenantFindings -Checks $chkF -SecureScore $null)
    & $A ($ff.Count -eq @($chkF | Where-Object result -eq 'Fail').Count -and @($ff | Where-Object { $_.category -ne 'Baseline' }).Count -eq 0 -and @($ff | Where-Object { $_.checkId -eq 'tenant.legacy-auth-blocked' -and $_.severity -eq 'High' }).Count -eq 1 -and @($ff | Where-Object { $_.checkId -eq 'tenant.guest-invites-restricted' -and $_.severity -eq 'Low' }).Count -eq 1 -and $ff[0].severity -eq 'High') 'Tenant: one Baseline finding per failed check, High for legacy auth, Low for guest invites, most severe first'
    $ff2 = @(Get-GapsioTenantFindings -Checks @(Get-GapsioTenantChecks -Sources ([pscustomobject]@{ ca = $srcFail.ca; securityDefaults = $srcFail.securityDefaults; authorization = $srcFail.authorization; adminConsent = $srcFail.adminConsent; authMethods = (& $ok (& $amPol 'enabled' 'enabled' 'default')); globalAdmins = $srcFail.globalAdmins; globalAdminsEligible = $denied })) -SecureScore $null)
    $k1 = @($ff | Where-Object checkId -eq 'tenant.legacy-auth-blocked')[0].key; $k2 = @($ff2 | Where-Object checkId -eq 'tenant.legacy-auth-blocked')[0].key
    & $A ($k1 -and $k1 -eq $k2 -and $k1 -match '^[0-9a-f]{24}$') 'Tenant: the finding key is stable across runs (acceptances survive)'

    # 403 on Conditional Access: Unknown with the reason, never Pass; security defaults on still pass MFA
    $src403 = [pscustomobject]@{ ca = $denied; securityDefaults = $srcPass.securityDefaults; authorization = $denied; adminConsent = $srcPass.adminConsent; authMethods = $denied; globalAdmins = $denied; globalAdminsEligible = $denied }
    $chkU = @(Get-GapsioTenantChecks -Sources $src403)
    $byU = @{}; foreach ($c in $chkU) { $byU[$c.checkId] = $c }
    & $A (@($chkU | Where-Object { $_.result -eq 'Pass' -and $_.checkId -ne 'tenant.admin-consent-workflow' }).Count -eq 0 -and $byU['tenant.legacy-auth-blocked'].result -eq 'Unknown' -and $byU['tenant.legacy-auth-blocked'].evidence.en -match '^Could not read the Conditional Access policies \(Policy\.Read\.All\): HTTP 403' -and $byU['tenant.global-admin-count'].result -eq 'Unknown' -and $byU['tenant.weak-methods-disabled'].result -eq 'Unknown' -and @(Get-GapsioTenantFindings -Checks $chkU -SecureScore $null).Count -eq 0) "Tenant: unreadable sources give Unknown with the reason, never Pass, and no finding ($(@($chkU | Group-Object result | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '))"
    $chkSd = @(Get-GapsioTenantChecks -Sources ([pscustomobject]@{ ca = $denied; securityDefaults = (& $ok ([pscustomobject]@{ isEnabled = $true })); authorization = $denied; adminConsent = $denied; authMethods = $denied; globalAdmins = $denied; globalAdminsEligible = $denied }))
    & $A (@($chkSd | Where-Object { $_.checkId -in 'tenant.mfa-all-users', 'tenant.mfa-admins', 'tenant.security-defaults' -and $_.result -eq 'Pass' }).Count -eq 3 -and @($chkSd | Where-Object checkId -eq 'tenant.phishing-resistant-admins')[0].result -eq 'Unknown') 'Tenant: security defaults on satisfy MFA for users and admins, not phishing-resistant MFA'
} ${function:Assert}

# End to end: Graph replaced in the module scope, Secure Score with a control claimed through a third party
$savedMods = $env:GAPSIO_MODULES; $env:GAPSIO_MODULES = "$savedMods,tenant"
$tnRes = & $mod {
    $origGraph = ${function:Invoke-GapsioGraph}
    try {
        $script:TenantGraphCalls = [System.Collections.Generic.List[string]]::new()
        function script:Invoke-GapsioGraph {
            param([string]$Path, [switch]$Beta, [switch]$All, [hashtable]$Headers)
            $script:TenantGraphCalls.Add($Path)
            $day = { param($n) [DateTime]::UtcNow.Date.AddDays(-$n).ToString('yyyy-MM-ddT00:00:00Z') }
            switch -Regex ($Path) {
                '^identity/conditionalAccess/policies' { throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 for GET https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies :: {"error":{"code":"AccessDenied","message":"You cannot perform the requested operation, required scopes are missing in the token."}}') }
                '^policies/identitySecurityDefaultsEnforcementPolicy' { return [pscustomobject]@{ id = '00000000-0000-0000-0000-000000000005'; isEnabled = $false } }
                '^policies/authorizationPolicy' { return [pscustomobject]@{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3'; defaultUserRolePermissions = [pscustomobject]@{ allowedToCreateApps = $false; allowedToCreateSecurityGroups = $true; allowedToCreateTenants = $false; permissionGrantPoliciesAssigned = @() } } }
                '^policies/adminConsentRequestPolicy' { return [pscustomobject]@{ isEnabled = $true; reviewers = @() } }
                '^policies/authenticationMethodsPolicy' { return [pscustomobject]@{ policyMigrationState = 'migrationInProgress'; reportSuspiciousActivitySettings = [pscustomobject]@{ state = 'enabled'; includeTarget = [pscustomobject]@{ id = 'all_users' } }; authenticationMethodConfigurations = @([pscustomobject]@{ id = 'MicrosoftAuthenticator'; state = 'disabled' }, [pscustomobject]@{ id = 'Sms'; state = 'disabled' }, [pscustomobject]@{ id = 'Voice'; state = 'disabled' }) } }
                "^roleManagement/directory/roleAssignments\?\`$filter=roleDefinitionId eq '62e90394-69f5-4237-9190-012177145e10'&\`$expand=principal" { return @([pscustomobject]@{ principalId = 'a0000000-0000-4000-8000-000000000021'; principal = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; userPrincipalName = 'admin1@fabrikam.de' } }, [pscustomobject]@{ principalId = 'a0000000-0000-4000-8000-000000000022'; principal = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.group'; displayName = 'GA break-glass' } }) }
                '^roleManagement/directory/roleEligibilityScheduleInstances' { throw (New-GapsioHttpException -Status 403 -Message 'HTTP 403 for GET roleEligibilityScheduleInstances :: {"error":{"code":"AadPremiumLicenseRequired"}}') }
                '^security/secureScores\?\$top=30$' {
                    $cs = @([pscustomobject]@{ controlName = 'MFARegistrationV2'; controlCategory = 'Identity'; score = 0 }, [pscustomobject]@{ controlName = 'BlockLegacyAuthentication'; controlCategory = 'Identity'; score = 0 }, [pscustomobject]@{ controlName = 'mdo_safelinksforOfficeApps'; controlCategory = 'Apps'; score = 8 }, [pscustomobject]@{ controlName = 'SelfServicePasswordReset'; controlCategory = 'Identity'; score = 0 }, [pscustomobject]@{ controlName = 'OldControl'; controlCategory = 'Data'; score = 0 })
                    $rows = @(0..9 | ForEach-Object { [pscustomobject]@{ id = "fab_$_"; azureTenantId = '00000000-0000-0000-0000-000000000001'; createdDateTime = (& $day $_); currentScore = 60 - $_; maxScore = 120; activeUserCount = 42; controlScores = $cs; averageComparativeScores = @([pscustomobject]@{ basis = 'AllTenants'; averageScore = 48.5 }, [pscustomobject]@{ basis = 'TotalSeats'; averageScore = 51.25; seatSizeRangeLowerValue = '1'; seatSizeRangeUpperValue = '100' }) } })
                    return [pscustomobject]@{ value = $rows }
                }
                '^security/secureScoreControlProfiles' {
                    return @(
                        [pscustomobject]@{ id = 'MFARegistrationV2'; title = 'Ensure all users can complete multifactor authentication'; maxScore = 9; service = 'AzureAD'; implementationCost = 'Moderate'; userImpact = 'Moderate'; actionUrl = 'https://entra.microsoft.com/'; deprecated = $false; controlStateUpdates = @() },
                        [pscustomobject]@{ id = 'BlockLegacyAuthentication'; title = 'Enable policy to block legacy authentication'; maxScore = 8; service = 'AzureAD'; implementationCost = 'Moderate'; userImpact = 'Moderate'; actionUrl = 'https://entra.microsoft.com/'; deprecated = $false; controlStateUpdates = @([pscustomobject]@{ assignedTo = ''; comment = 'Old note'; state = 'Default'; updatedBy = 'it@fabrikam.de'; updatedDateTime = (& $day 40) }, [pscustomobject]@{ assignedTo = ''; comment = 'Covered by our proxy'; state = 'ThirdParty'; updatedBy = 'it@fabrikam.de'; updatedDateTime = (& $day 3) }) },
                        [pscustomobject]@{ id = 'mdo_safelinksforOfficeApps'; title = 'Ensure Safe Links for Office Apps is enabled'; maxScore = 8; service = 'MDO'; implementationCost = 'Low'; userImpact = 'Low'; actionUrl = 'https://security.microsoft.com/'; deprecated = $false; controlStateUpdates = @([pscustomobject]@{ state = 'thirdParty'; updatedBy = 'mssp@fabrikam.de'; updatedDateTime = (& $day 5) }) },
                        [pscustomobject]@{ id = 'SelfServicePasswordReset'; title = 'Enable self-service password reset'; maxScore = 1; service = 'AzureAD'; implementationCost = 'Low'; userImpact = 'Moderate'; actionUrl = ''; deprecated = $false; controlStateUpdates = @([pscustomobject]@{ state = 'Ignored'; comment = 'Not wanted'; updatedBy = 'ciso@fabrikam.de'; updatedDateTime = (& $day 9) }) },
                        [pscustomobject]@{ id = 'OldControl'; title = 'Retired control'; maxScore = 5; service = 'MIP'; deprecated = $true; controlStateUpdates = @() })
                }
                default { throw "Tenant test: unexpected Graph call $Path" }
            }
        }
        $r = Invoke-GapsioTenantCollection 6>$null 3>$null
        [pscustomobject]@{ run = $r; calls = @($script:TenantGraphCalls); warnings = @(Get-GapsioWarnings) }
    }
    finally { Set-Item function:script:Invoke-GapsioGraph $origGraph }
}
$tn = $blobs['state/tenant-latest.json'] | ConvertFrom-Json -Depth 32
$tnBy = @{}; foreach ($c in @($tn.checks)) { $tnBy[$c.checkId] = $c }
Assert ($tn.module -eq 'tenant' -and @($tn.checks).Count -ge 19 -and $tn.summary.checks -eq @($tn.checks).Count -and -not $tn.summary.sources.ca -and $tn.summary.sources.authorization -and @(($blobs['state/runs.json'] | ConvertFrom-Json) | Where-Object { $_.module -eq 'tenant' }).Count -eq 1) "Tenant: the snapshot is written with summary and sources, the run is in the run index ($($tn.summary.pass)/$($tn.summary.fail)/$($tn.summary.unknown))"
Assert ($tnBy['tenant.legacy-auth-blocked'].result -eq 'Unknown' -and $tnBy['tenant.mfa-all-users'].result -eq 'Unknown' -and $tnBy['tenant.legacy-auth-blocked'].evidence.en -match 'HTTP 403' -and @($tnRes.warnings | Where-Object { $_ -match '^Tenant baseline: Conditional Access policies \(Policy\.Read\.All\)' }).Count -eq 1 -and @($tnRes.warnings | Where-Object { $_ -match 'PIM' }).Count -eq 0) "Tenant: a 403 on Conditional Access makes its checks Unknown with one run notice; missing PIM gives no notice ($(@($tnRes.warnings) -join ' | '))"
Assert ($tnBy['tenant.global-admin-count'].result -eq 'Pass' -and $tnBy['tenant.global-admin-count'].evidence.en -match '1 of them are groups' -and $tnBy['tenant.users-cannot-create-security-groups'].result -eq 'Fail' -and $tnBy['tenant.authenticator-context'].result -eq 'Pass' -and $tnBy['tenant.weak-methods-disabled'].evidence.en -match 'policyMigrationState = migrationInProgress' -and $tnBy['tenant.guest-access-restricted'].evidence.en -match 'Guest User') 'Tenant: roles and authentication methods are evaluated from Graph; groups as Global Administrator and an unfinished policy migration are noted'
Assert (@($tnRes.calls | Where-Object { $_ -match '^(beta/|https://)' }).Count -eq 0 -and @($tnRes.calls | Where-Object { $_ -eq 'security/secureScores?$top=30' }).Count -eq 1) 'Tenant: only v1.0 Graph paths, Secure Score read once with its 30-day history'
$ss = $tn.secureScore
Assert ($ss.status -eq 'ok' -and $ss.currentScore -eq 60 -and $ss.maxScore -eq 120 -and $ss.percent -eq 50 -and $ss.trendDays -eq 10 -and $ss.trendDelta -eq 9 -and @($ss.history).Count -eq 10 -and $ss.history[-1].score -eq 60 -and @($ss.averages | Where-Object { $_.basis -eq 'AllTenants' -and $_.averageScore -eq 48.5 }).Count -eq 1 -and $tn.summary.secureScorePercent -eq 50) "Secure Score: current, maximum, percent, trend over the history and comparison averages ($($ss.currentScore)/$($ss.maxScore), $($ss.percent) %, delta $($ss.trendDelta))"
Assert ((@($ss.topControls | ForEach-Object controlName) -join ',') -eq 'MFARegistrationV2' -and $ss.topControls[0].implementationCost -eq 'Moderate' -and $ss.topControls[0].title -match '^Ensure all users') "Secure Score: open controls by points, without third-party, risk-accepted and deprecated ones ($(@($ss.topControls | ForEach-Object controlName) -join ','))"
$tp = @($tn.findings | Where-Object { $_.checkId -eq 'tenant.securescore-thirdparty' })
$ig = @($tn.findings | Where-Object { $_.checkId -eq 'tenant.securescore-ignored' })
Assert (@($ss.thirdParty).Count -eq 2 -and $ss.thirdPartyPoints -eq 8 -and $tp.Count -eq 1 -and $tp[0].severity -eq 'Medium' -and $tp[0].category -eq 'Baseline' -and $tp[0].title.en -match '2 control\(s\) claimed as resolved through a third party \(8 points\)' -and $tp[0].detail.en -match 'Enable policy to block legacy authentication \(0 pts, by it@fabrikam\.de\)' -and $tp[0].title.de -match 'Drittanbieter') "Secure Score: controls whose latest state is third party (any case) give one Medium finding with the claimed points ($($tp[0].title.en))"
Assert ($ig.Count -eq 1 -and $ig[0].severity -eq 'Low' -and $ss.ignoredPoints -eq 1 -and $ss.ignored[0].stateComment -eq 'Not wanted') 'Secure Score: risk-accepted controls give one Low finding'
$r = Call 'tenant' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json -Depth 32).module -eq 'tenant') 'api/tenant serves the tenant baseline to admins'
$r = Call 'tenant' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'api/tenant: non-admin gets 403'
$env:GAPSIO_MODULES = $savedMods
$r = Call 'tenant' -Principal $adminP; Assert ([int]$r.StatusCode -eq 404) 'api/tenant is 404 when the module is not enabled'
$permModelT = Get-Content -Raw (Join-Path $root 'setup/permissions.json') | ConvertFrom-Json
$tf = @($permModelT.features | Where-Object { $_.id -eq 'Tenant' })
Assert ($tf.Count -eq 1 -and $tf[0].module -eq 'tenant' -and (@($tf[0].permissions.value | Sort-Object) -join ',') -eq 'Policy.Read.All,RoleManagement.Read.Directory,SecurityEvents.Read.All') "Permissions: the Tenant feature grants exactly the read permissions the module uses ($(@($tf[0].permissions.value) -join ', '))"
$cmT = Get-Content -Raw (Join-Path $root 'src/functionapp/config/control-mapping.json') | ConvertFrom-Json
Assert (@($cmT.frameworks | ForEach-Object { $_.controls } | Where-Object { @($_.match) -contains 'tenant:Baseline' } | ForEach-Object id) -join ',' -match 'A\.5\.15.*A\.5\.17.*A\.8\.5|A\.5\.15.*A\.8\.5.*A\.5\.17' ) 'Control mapping: tenant baseline findings map to ISO 27001 A.5.15, A.5.17 and A.8.5'

Write-Host '== Community edition (no licence)' -ForegroundColor Cyan
$r = Call 'me' -Principal $userP; $m = $r.Body | ConvertFrom-Json; Assert ($m.tier -eq 'Community' -and $m.communityRows -eq 10) 'api/me: tier Community with row limit for everyone'
& $mod {
    param($A)
    $items = @(1..25 | ForEach-Object { [pscustomobject]@{ id = "id-$_"; deviceName = "PC-$_"; severity = 'High'; os = 'Windows11'; count = $_; checks = [pscustomobject]@{ TamperProtection = 'GOOD' }; tags = @('a', 'b'); seen = '2026-01-01T00:00:00Z' } })
    $p = @(Protect-GapsioCommunityList -Items $items)
    & $A ($p.Count -eq 25 -and $p[9].deviceName -eq 'PC-10' -and -not $p[9].PSObject.Properties['_masked']) 'Community: first 10 rows untouched'
    $m = $p[10]
    & $A ($m._masked -and $m.deviceName -ne 'PC-11' -and $m.id -ne 'id-11' -and $m.severity -eq 'High' -and $m.os -eq 'Windows11' -and $m.count -eq 11 -and $m.checks.TamperProtection -eq 'GOOD' -and $m.seen -eq '2026-01-01T00:00:00Z' -and @($m.tags)[0] -ne 'a') 'Community: identifiers and tags masked, codes/numbers/dates kept'
    $p2 = @(Protect-GapsioCommunityList -Items $items[10..14] -Offset 10)
    & $A (@($p2 | Where-Object { $_._masked }).Count -eq 5) 'Community: offset counts across pages'
    $snap = [pscustomobject]@{ module = 'x'; summary = [pscustomobject]@{ devices = 25 }; devices = $items; findings = $items[0..2]; warnings = @(1..12 | ForEach-Object { "w$_" }) }
    $c = Protect-GapsioCommunity -Snapshot $snap
    & $A ($c.tier -eq 'Community' -and $c.summary.devices -eq 25 -and @($c.devices | Where-Object { $_._masked }).Count -eq 15 -and @($c.findings | Where-Object { $_._masked }).Count -eq 0 -and $c.warnings[11] -eq 'w12') 'Community snapshot: lists masked beyond 10, summary/warnings complete'
    & $A ((Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'Expired'; daysLeft = -10 })) -eq 'Full' -and (Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'Expired'; daysLeft = -40 })) -eq 'Community' -and (Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'ExpiringSoon' })) -eq 'Full' -and (Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'WrongTenant' })) -eq 'Community') 'Licence tier: grace period after expiry, otherwise Community'
    & $A ((Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'Expired'; daysLeft = -6; plan = 'Monthly' })) -eq 'Full' -and (Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'Expired'; daysLeft = -8; plan = 'Monthly' })) -eq 'Community' -and (Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'Expired'; daysLeft = -29; plan = 'Annual' })) -eq 'Full') 'Licence tier: 7-day grace for Monthly, 30 days for Annual'
    & $A ((Get-GapsioLicenseTier -License ([pscustomobject]@{ status = 'Expired'; daysLeft = -1; plan = 'Trial' })) -eq 'Community' -and (Get-GapsioLicenseWindow -Plan 'Trial' -Kind warn) -eq 7) 'Licence tier: Trial keys have no grace period and a 7-day warning'
} ${function:Assert}
$r = Call 'endpoint' -Principal $adminP; $cs = $r.Body | ConvertFrom-Json -Depth 64; Assert ($cs.tier -eq 'Community' -and $cs.module -eq 'endpoint' -and $cs.summary) 'api/endpoint: Community snapshot keeps summary'
$r = Call 'devices' -Principal $adminP -Query @{ q = '' ; size = '3'; page = '4' }; $sr = $r.Body | ConvertFrom-Json -Depth 64; Assert ($sr.tier -eq 'Community' -and @($sr.rows | Where-Object { -not $_._masked }).Count -eq 0 -or $sr.total -le 12) "devices search: rows beyond 10 masked in Community ($($sr.total))"

# Device search and device pages: real only for the devices the list shows in clear (otherwise a search per name or a
# device link would reveal every device); the assistant is Enterprise only
& $mod { $script:GapsioCommunityRows = 2 }
$firstTwo = @(@($blobs['state/endpoint-devices/0000.json'] | ConvertFrom-Json -Depth 64) | Select-Object -First 2 | ForEach-Object deviceId)
$other = @(@($blobs['state/endpoint-devices/0000.json'] | ConvertFrom-Json -Depth 64) | Select-Object -Skip 2 | ForEach-Object { $_ })[0]
$r = Call 'devices' -Principal $adminP -Query @{ page = '0'; size = '200'; q = [string]$other.deviceName }; $sr = $r.Body | ConvertFrom-Json -Depth 64
Assert ($sr.total -ge 1 -and @($sr.rows | Where-Object { -not $_._masked }).Count -eq 0) "Community: a search for a device beyond the first rows returns it masked ($($other.deviceName))"
$r = Call 'devices' -Principal $adminP -Query @{ page = '0'; size = '200' }; $sr = $r.Body | ConvertFrom-Json -Depth 64
Assert (@($sr.rows | Where-Object { -not $_._masked } | ForEach-Object deviceId | Sort-Object) -join ',' -eq (@($firstTwo | Sort-Object) -join ',')) 'Community: the server-side list shows exactly the first rows of the device list in clear'
$r = Call 'device' -Principal $adminP -Query @{ id = [string]$other.deviceId }; $dv = ($r.Body | ConvertFrom-Json -Depth 64).device
Assert ([int]$r.StatusCode -eq 200 -and $dv._masked -and $dv.deviceName -ne $other.deviceName) 'Community: the device page of a device beyond the first rows is masked'
$r = Call 'device' -Principal $adminP -Query @{ id = [string]$firstTwo[0] }; $dv = ($r.Body | ConvertFrom-Json -Depth 64).device
Assert ([int]$r.StatusCode -eq 200 -and -not $dv._masked -and $dv.deviceId -eq $firstTwo[0]) 'Community: the device page of a device in the clear rows is complete'
& $mod { $script:GapsioCommunityRows = 10 }
$savedAi = @($env:GAPSIO_ASSISTANT, $env:GAPSIO_AI_ENDPOINT, $env:GAPSIO_AI_DEPLOYMENT)
$env:GAPSIO_ASSISTANT = 'true'; $env:GAPSIO_AI_ENDPOINT = 'https://example.openai.azure.com/'; $env:GAPSIO_AI_DEPLOYMENT = 'chat'
$m = (Call 'me' -Principal $adminP).Body | ConvertFrom-Json
$r = Call 'assistant' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body '{"question":"What should I fix first?"}'
Assert ($m.assistant -eq $false -and $m.assistantNeedsLicense -eq $true -and [int]$r.StatusCode -eq 403 -and ($r.Body | ConvertFrom-Json).message -match 'Enterprise') 'Community: the assistant is not offered and its route answers 403 with the reason'
$env:GAPSIO_ASSISTANT, $env:GAPSIO_AI_ENDPOINT, $env:GAPSIO_AI_DEPLOYMENT = $savedAi

Write-Host '== Licence keys' -ForegroundColor Cyan
$licEc = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
$licPem = Join-Path ([IO.Path]::GetTempPath()) "gapsio-lic-$([guid]::NewGuid().ToString('n')).pem"
Set-Content -Path $licPem -Value $licEc.ExportPkcs8PrivateKeyPem() -NoNewline
$licPub = [Convert]::ToBase64String($licEc.ExportSubjectPublicKeyInfo())
$tenant = '00000000-0000-0000-0000-000000000001'
$licTool = Join-Path $root 'build/New-GapsioLicense.ps1'
$k1 = & $licTool -PrivateKeyPath $licPem -TenantId $tenant -Customer 'Contoso GmbH' -Plan Annual -Months 12 -NoLedger 6>$null
$k2 = & $licTool -PrivateKeyPath $licPem -TenantId '11111111-2222-3333-4444-555555555555' -Customer 'Other' -NoLedger 6>$null
$k3 = & $licTool -PrivateKeyPath $licPem -TenantId $tenant -Customer 'Soon' -Plan Pilot -Expires ([DateTime]::UtcNow.AddDays(10).ToString('yyyy-MM-dd')) -NoLedger 6>$null
Assert ((& $licTool -Inspect $k1).cust -eq 'Contoso GmbH') 'Licence tool: inspect shows the payload'
Remove-Item $licPem -Force
& $mod {
    param($A, $Pub, $K1, $K2, $K3, $Tenant)
    $savedPub = $script:GapsioLicensePublicKey
    $script:GapsioLicensePublicKey = $Pub
    & $A ((Test-GapsioLicenseKey -Key $K1 -TenantId $Tenant).status -eq 'Valid') 'Licence: valid key for this tenant'
    & $A ((Test-GapsioLicenseKey -Key $K1 -TenantId $Tenant.ToUpper()).status -eq 'Valid') 'Licence: tenant id compared case-insensitively'
    & $A ((Test-GapsioLicenseKey -Key $K2 -TenantId $Tenant).status -eq 'WrongTenant') 'Licence: key of another tenant'
    $s3 = Test-GapsioLicenseKey -Key $K3 -TenantId $Tenant
    & $A ($s3.status -eq 'ExpiringSoon' -and $s3.daysLeft -ge 10 -and $s3.daysLeft -le 11 -and $s3.plan -eq 'Pilot') "Licence: expiring soon ($($s3.daysLeft) days)"
    & $A ((Test-GapsioLicenseKey -Key $K1 -TenantId $Tenant -Now ([DateTime]::UtcNow.AddMonths(13))).status -eq 'Expired') 'Licence: expired after the expiry date'
    $p = $K1 -split '\.'
    $forged = [Text.Encoding]::UTF8.GetString((ConvertFrom-GapsioBase64Url $p[1])) -replace 'Contoso GmbH', 'Evil Corp'
    $forgedKey = "GP1.$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($forged)).TrimEnd('=').Replace('+','-').Replace('/','_')).$($p[2])"
    & $A ((Test-GapsioLicenseKey -Key $forgedKey -TenantId $Tenant).status -eq 'Invalid') 'Licence: tampered payload is rejected'
    & $A ((Test-GapsioLicenseKey -Key $K1 -TenantId $Tenant -PublicKey $savedPub).status -eq 'Invalid') 'Licence: key signed by another key is rejected'
    & $A ((Test-GapsioLicenseKey -Key 'garbage' -TenantId $Tenant).status -eq 'Invalid' -and (Test-GapsioLicenseKey -Key '' -TenantId $Tenant).status -eq 'None') 'Licence: garbage invalid, empty none'
} ${function:Assert} $licPub $k1 $k2 $k3 $tenant
$r = Call 'me' -Principal $adminP; Assert (($r.Body | ConvertFrom-Json).license.status -eq 'None') 'api/me: no licence yet'
$r = Call 'license' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body (@{ key = $k2 } | ConvertTo-Json); Assert ([int]$r.StatusCode -eq 400) 'api/license: key of another tenant rejected'
$r = Call 'license' -Method 'POST' -Principal $userP -Headers @{ 'X-Gapsio' = '1' } -Body (@{ key = $k1 } | ConvertTo-Json); Assert ([int]$r.StatusCode -eq 403) 'api/license: non-admin gets 403'
$r = Call 'license' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body (@{ key = $k1 } | ConvertTo-Json); Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).status -eq 'Valid') 'api/license: valid key stored'
$r = Call 'me' -Principal $adminP; $lm = ($r.Body | ConvertFrom-Json).license; Assert ($lm.status -eq 'Valid' -and $lm.customer -eq 'Contoso GmbH' -and $lm.plan -eq 'Annual') 'api/me: licence summary for admins'
$r = Call 'me' -Principal $userP; $mu = $r.Body | ConvertFrom-Json; Assert ($null -eq $mu.license -and $mu.tier -eq 'Full') 'api/me: no licence details for users, but tier Full'
$r = Call 'endpoint' -Principal $adminP; Assert ($null -eq ($r.Body | ConvertFrom-Json -Depth 64).tier) 'api/endpoint: licensed snapshot is served unchanged'
$r = Call 'license' -Principal $adminP; Assert (($r.Body | ConvertFrom-Json).source -eq 'Portal' -and ($r.Body | ConvertFrom-Json).setBy -eq 'u-alice@contoso.com') 'api/license: source and who set it'

Write-Host '== Weekly report' -ForegroundColor Cyan
& $mod { param($A)
    $now = [DateTime]::new(2025, 6, 16, 6, 30, 0, [DateTimeKind]::Utc)
    $runs = @(
        @{ module = 'endpoint'; at = $now.AddHours(-3).ToString('o'); findings = @{ Critical = 1; High = 3; Medium = 2; Low = 1 }; warnings = 2 }
        @{ module = 'agents'; at = $now.AddHours(-60).ToString('o'); findings = @{ Critical = 0; High = 1; Medium = 0; Low = 0 }; warnings = 0 }
        @{ module = 'endpoint'; at = $now.AddDays(-6).ToString('o'); findings = @{ Critical = 9; High = 9; Medium = 9; Low = 9 }; warnings = 0 }
        @{ module = 'endpoint'; at = $now.AddDays(-7).AddHours(-1).ToString('o'); findings = @{ Critical = 0; High = 2; Medium = 2; Low = 1 }; warnings = 0 }
        @{ module = 'endpoint'; at = $now.AddDays(-14).ToString('o'); findings = @{ Critical = 5; High = 5; Medium = 5; Low = 5 }; warnings = 0 })
    $latest = @{ endpoint = [pscustomobject]@{ findings = @(
                [pscustomobject]@{ key = 'k1'; severity = 'Critical'; title = (New-GapsioText 'Tamper protection off' 'Manipulationsschutz aus') }
                [pscustomobject]@{ key = 'k2'; severity = 'High'; title = 'ASR rule missing' }
                [pscustomobject]@{ key = 'k3'; severity = 'High'; title = 'Accepted risk' }
                [pscustomobject]@{ key = 'k5'; severity = 'Medium'; title = 'Medium thing' }) } }
    $changes = @{ endpoint = @(
            [pscustomobject]@{ at = $now.AddDays(-1).ToString('o'); collection = 'findings'; key = 'k1'; change = 'Added' }
            [pscustomobject]@{ at = $now.AddDays(-2).ToString('o'); collection = 'findings'; key = 'k9'; change = 'Removed' }
            [pscustomobject]@{ at = $now.AddDays(-2).ToString('o'); collection = 'findings'; key = 'k2'; change = 'Changed' }
            [pscustomobject]@{ at = $now.AddDays(-3).ToString('o'); collection = 'devices'; key = 'd1'; change = 'Added' }
            [pscustomobject]@{ at = $now.AddDays(-9).ToString('o'); collection = 'findings'; key = 'k8'; change = 'Added' }) }
    $acc = @(
        [pscustomobject]@{ key = 'k3'; module = 'endpoint'; title = 'Accepted risk'; owner = 'alice@contoso.com'; expires = $now.AddDays(5).ToString('yyyy-MM-dd') }
        [pscustomobject]@{ key = 'k4'; module = 'endpoint'; title = 'Lapsed exception'; owner = 'alice@contoso.com'; expires = $now.AddDays(-3).ToString('yyyy-MM-dd') }
        [pscustomobject]@{ key = 'k6'; module = 'endpoint'; title = 'Later'; owner = 'alice@contoso.com'; expires = $now.AddDays(60).ToString('yyyy-MM-dd') }
        [pscustomobject]@{ key = 'k7'; module = 'endpoint'; title = 'Revoked'; owner = 'alice@contoso.com'; expires = $now.AddDays(-30).ToString('yyyy-MM-dd'); revokedAt = $now.AddDays(-40).ToString('o') })
    $asg = @([pscustomobject]@{ key = 'k2'; assignee = [pscustomobject]@{ type = 'user'; displayName = 'Bob'; mail = 'bob@contoso.com' } })
    $common = @{ Modules = @('endpoint', 'agents', 'access'); Runs = $runs; Latest = $latest; Changes = $changes; Acceptances = $acc; Assignments = $asg; License = ([pscustomobject]@{ status = 'ExpiringSoon'; plan = 'Annual'; expires = $now.AddDays(10).ToString('yyyy-MM-dd'); daysLeft = 10 }); Release = ([pscustomobject]@{ latest = '99.0.0'; url = 'https://github.com/example/releases/tag/v99.0.0' }); CurrentVersion = '1.0.0'; Now = $now; Portal = 'https://gapsio.example/#/report' }
    $r = New-GapsioReport @common -Tier Full -Lang en
    $ep = $r.modules | Where-Object { $_.module -eq 'endpoint' }
    & $A ($ep.open.Critical -eq 1 -and $ep.previous.High -eq 2 -and $ep.delta.Critical -eq 1 -and $ep.delta.High -eq 1 -and $ep.delta.Low -eq 0) 'Report: open findings now vs. the last run at least 7 days ago'
    & $A ($ep.new -eq 1 -and $ep.resolved -eq 1 -and $r.totals.new -eq 1 -and $r.totals.resolved -eq 1) 'Report: new/resolved findings in the period (other collections, Changed and older entries ignored)'
    & $A ($r.totals.open.High -eq 4 -and $r.totals.delta.High -eq 2 -and $r.totals.warnings -eq 2) 'Report: totals over all modules and run warnings'
    & $A (@($r.top).Count -eq 2 -and $r.top[0].severity -eq 'Critical' -and $r.top[0].title -eq 'Tamper protection off' -and $r.top[1].assignee -eq 'Bob' -and -not ($r.top | Where-Object { $_.title -eq 'Accepted risk' })) 'Report: top High/Critical findings without accepted ones, with assignee'
    & $A ($r.totals.unassignedHigh -eq 1) 'Report: unassigned High/Critical counted'
    & $A ($r.acceptances.expiringCount -eq 1 -and $r.acceptances.expiring[0].title -eq 'Accepted risk' -and $r.acceptances.expiredCount -eq 1 -and $r.acceptances.expired[0].title -eq 'Lapsed exception') 'Report: acceptances expiring within 14 days and expired ones (revoked ignored)'
    & $A ((@($r.stale) -join ',') -eq 'AI agents,Access' -and ($r.modules | Where-Object { $_.module -eq 'agents' }).stale -and -not $ep.stale -and ($r.attention -match 'more than 48 hours')) 'Report: modules without a run for more than 48 h (or never) are stale and flagged'
    & $A ($r.license.attention -and $r.update.available -and $r.update.latest -eq '99.0.0' -and ($r.attention -match '99\.0\.0')) 'Report: licence expiring soon and available update flagged'
    $de = New-GapsioReport @common -Tier Full -Lang de
    & $A ($de.title -eq 'Gapsio-Wochenbericht' -and $de.top[0].title -eq 'Manipulationsschutz aus' -and $de.period.text -match '^09\.06\.2025') 'Report: German texts and dates'
    $c = New-GapsioReport @common -Tier Community -Lang en
    $cj = Get-GapsioReportPayloadJson -Report $c
    & $A ($c.countsOnly -and @($c.top).Count -eq 0 -and @($c.acceptances.expiring).Count -eq 0 -and $c.acceptances.expiringCount -eq 1 -and $c.totals.open.High -eq 4 -and @($c.notes).Count -eq 1) 'Report: Community edition has counts only'
    & $A ($cj -notmatch 'Tamper protection|ASR rule missing|Accepted risk|Lapsed exception' -and $cj -match 'counts only') 'Report: Community payload contains no finding titles and says so'

    $p = ConvertTo-GapsioReportPayload -Report $r
    $card = $p.attachments[0]
    & $A ($p.type -eq 'message' -and $card.contentType -eq 'application/vnd.microsoft.card.adaptive' -and $card.content.version -eq '1.4' -and $card.content.actions[0].type -eq 'Action.OpenUrl' -and $card.content.actions[0].url -eq 'https://gapsio.example/#/report' -and $p.gapsioReport.kind -eq 'weeklyReport') 'Report payload: Teams adaptive card 1.4 with portal link and gapsioReport object'
    & $A (@($card.content.body | Where-Object { $_.type -eq 'FactSet' }).Count -ge 1 -and @($card.content.body | Where-Object { $_.type -eq 'ColumnSet' }).Count -ge 3) 'Report payload: FactSet and ColumnSet layout'
    $many = @(1..300 | ForEach-Object { [pscustomobject]@{ key = "x$_"; severity = 'High'; title = ('Very long finding title ' * 20) + $_ } })
    $bigAcc = @(1..200 | ForEach-Object { [pscustomobject]@{ key = "a$_"; module = 'endpoint'; title = ('Long acceptance title ' * 20); owner = 'alice@contoso.com'; expires = $now.AddDays(3).ToString('yyyy-MM-dd') } })
    $big = New-GapsioReport @common -Tier Full -Lang de -Latest @{ endpoint = [pscustomobject]@{ findings = $many } } -Acceptances $bigAcc
    $bj = Get-GapsioReportPayloadJson -Report $big
    $bo = $bj | ConvertFrom-Json -Depth 30
    & $A ([Text.Encoding]::UTF8.GetByteCount($bj) -lt 28000 -and @($bo.gapsioReport.top).Count -le 5 -and @($bo.gapsioReport.acceptances.expiring).Count -le 10 -and $bo.gapsioReport.acceptances.expiringCount -eq 200) "Report payload: lists trimmed below the Teams size limit ($([Text.Encoding]::UTF8.GetByteCount($bj)) bytes)"

    # Sending: off by default, https only, 'notify' reuses the notification webhook, idempotent within 20 hours
    $env:GAPSIO_REPORT_WEBHOOK = $null; $env:GAPSIO_NOTIFY_WEBHOOK = $null
    $script:reportPosts = [System.Collections.Generic.List[object]]::new()
    function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $TimeoutSec) $script:reportPosts.Add([pscustomobject]@{ Uri = $Uri; Body = $Body }) }
    & $A ((Send-GapsioReport).result -eq 'disabled' -and $script:reportPosts.Count -eq 0) 'Report: off without GAPSIO_REPORT_WEBHOOK'
    $env:GAPSIO_REPORT_WEBHOOK = 'http://insecure.example/report'
    Reset-GapsioWarnings
    & $A ((Send-GapsioReport).result -eq 'invalid' -and $script:reportPosts.Count -eq 0 -and @(Get-GapsioWarnings | Where-Object { $_ -match 'https' }).Count -eq 1) 'Report: http webhook refused with a warning'
    $env:GAPSIO_REPORT_WEBHOOK = 'notify'; $env:GAPSIO_NOTIFY_WEBHOOK = 'https://example.invalid/notify?sig=secret'
    $s1 = Send-GapsioReport -Now $now
    & $A ($s1.result -eq 'sent' -and $script:reportPosts.Count -eq 1 -and $script:reportPosts[0].Uri -eq 'https://example.invalid/notify?sig=secret' -and ($script:reportPosts[0].Body | ConvertFrom-Json -Depth 30).gapsioReport.kind -eq 'weeklyReport') "Report: 'notify' reuses the notification webhook"
    $s2 = Send-GapsioReport -Now $now.AddHours(19)
    & $A ($s2.result -eq 'skipped' -and $script:reportPosts.Count -eq 1) 'Report: a second scheduled send within 20 hours is skipped'
    $s3 = Send-GapsioReport -Force -Trigger test -By 'alice@contoso.com' -Now $now.AddHours(19)
    & $A ($s3.result -eq 'sent' -and $script:reportPosts.Count -eq 2 -and $s3.lastScheduledAt -eq $s1.at) 'Report: test send with -Force is sent and keeps the schedule marker'
    $s4 = Send-GapsioReport -Now $now.AddHours(21)
    & $A ($s4.result -eq 'sent' -and $script:reportPosts.Count -eq 3) 'Report: next scheduled send after 20 hours'
    function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $TimeoutSec) throw "Response status code does not indicate success: 404 (Not Found) for $Uri" }
    Reset-GapsioWarnings
    $s5 = Send-GapsioReport -Force -Trigger test
    & $A ($s5.result -eq 'failed' -and $s5.error -notmatch 'secret' -and $s5.error -match '<webhook>' -and @(Get-GapsioWarnings).Count -eq 1) 'Report: webhook error recorded without the URL'
    $st = Get-GapsioReportStatus
    & $A ($st.configured -and $st.source -eq 'notify' -and $st.schedule -eq '0 30 6 * * 1' -and $st.last.result -eq 'failed' -and (ConvertTo-GapsioUtc $st.last.lastScheduledAt) -eq (ConvertTo-GapsioUtc $s4.at) -and (($st | ConvertTo-Json -Depth 5) -notmatch 'example\.invalid')) 'Report status: settings and last result without the webhook URL'
    Remove-Item function:Invoke-RestMethod
} ${function:Assert}
$last = $blobs['state/report-last.json']
Assert ($last -and $last -notmatch 'example\.invalid|secret' -and ($last | ConvertFrom-Json -Depth 30).report.kind -eq 'weeklyReport') 'Report: state/report-last.json stores the sent report, never the webhook URL'
$r = Call 'report' -Principal $userP; Assert ([int]$r.StatusCode -eq 403) 'api/report: non-admin gets 403'
$r = Call 'report' -Principal $adminP -Query @{ lang = 'de' }; $rb = $r.Body | ConvertFrom-Json -Depth 30
Assert ([int]$r.StatusCode -eq 200 -and $rb.status.configured -and $rb.preview.kind -eq 'weeklyReport' -and $rb.preview.lang -eq 'de' -and @($rb.preview.modules).Count -ge 1 -and $r.Body -notmatch 'example\.invalid') 'api/report: status and preview from the current state'
$r = Call 'report/send' -Method 'POST' -Principal $adminP; Assert ([int]$r.StatusCode -eq 400) 'api/report/send: POST without X-Gapsio is rejected'
$r = Call 'report/send' -Method 'POST' -Principal $userP -Headers @{ 'X-Gapsio' = '1' }; Assert ([int]$r.StatusCode -eq 403) 'api/report/send: non-admin gets 403'
& $mod { $script:reportPosts = [System.Collections.Generic.List[object]]::new(); function script:Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $TimeoutSec) $script:reportPosts.Add($Body) } }
$r = Call 'report/send' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' }
Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).result -eq 'sent' -and (& $mod { $script:reportPosts.Count }) -eq 1 -and ($blobs['state/report-last.json'] | ConvertFrom-Json).by -eq 'u-alice@contoso.com') 'api/report/send: test report sent by the admin'
$r = Call 'report/send' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' }
Assert ([int]$r.StatusCode -eq 429 -and (& $mod { $script:reportPosts.Count }) -eq 1) 'api/report/send: a second click within two minutes is not sent again'
& $mod { Remove-Item function:Invoke-RestMethod }
$env:GAPSIO_REPORT_WEBHOOK = $null
$blobs.Remove('state/report-requested.json')
$r = Call 'report/send' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' }; Assert ([int]$r.StatusCode -eq 400) 'api/report/send: 400 while the report is off'
$env:GAPSIO_NOTIFY_WEBHOOK = $null; $blobs.Remove('state/report-last.json')
& $mod { param($Pub) $script:GapsioLicensePublicKey = $Pub } $licPub

Write-Host '== Public demo: pseudonymisation' -ForegroundColor Cyan
. (Join-Path $root 'build/Protect-GapsioDemoData.ps1')
$asrGuid = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
$real = @{
    me = @{ upn = 'max.mustermann@fabrikam.de'; tenantId = '11111111-2222-3333-4444-555555555555' }
    endpoint = @{
        devices = @(@{ deviceId = 'aabbccddeeff00112233445566778899aabbccdd'; deviceName = 'DE-MUC-LT-0042.corp.fabrikam.de'; aadDeviceId = '0f0f0f0f-1111-2222-3333-444444444444'; lastUser = 'FABRIKAM\max.mustermann'; deviceGroup = 'Munich Laptops'; avSignatureVersion = '1.421.123.0'; ip = '10.20.30.40' })
        findings = @(@{ title = @{ en = 'Local exclusion on DE-MUC-LT-0042.corp.fabrikam.de'; de = 'Lokale Exclusion auf DE-MUC-LT-0042.corp.fabrikam.de' }; key = 'abcdef0123456789' })
        localExclusions = @(@{ value = 'C:\Users\max.mustermann\AppData\Local\Tool'; addedBy = @{ account = 'max.mustermann@fabrikam.de'; commandLine = 'powershell.exe Add-MpPreference -ExclusionPath C:\Users\max.mustermann\AppData -Server 10.20.30.40' } })
        policyExclusions = @(@{ policyName = 'Fabrikam - Defender AV Windows'; assignments = @('Group: GRP-Fabrikam-Clients', 'All devices'); asrRule = $asrGuid })
        agents = @(@{ name = 'HR Assistant'; publisher = 'fabrikam.onmicrosoft.com'; owner = 'erika.musterfrau@fabrikam.de' })
    }
}
$mp = Protect-GapsioDemoData -Data $real -DenyTerms @('Fabrikam') -KeepGuids @($asrGuid)
$js = $real | ConvertTo-Json -Depth 20 -Compress
$leaks = @(Test-GapsioDemoLeaks -Json $js -Mapper $mp -DenyTerms @('Fabrikam'))
Assert ($leaks.Count -eq 0) "Demo: no leaks after pseudonymisation ($($leaks -join ' | '))"
Assert ($js -notmatch '(?i)fabrikam|mustermann|musterfrau|DE-MUC|10\.20\.30\.40|0f0f0f0f|aabbccddeeff|Munich') "Demo: names, people, IPs and IDs replaced ($js)"
$d0 = $real.endpoint.devices[0]
Assert ($real.endpoint.findings[0].title.en -match [regex]::Escape($d0.deviceName.Split('.')[0])) 'Demo: device name replaced consistently in free text'
Assert ($d0.avSignatureVersion -eq '1.421.123.0' -and $real.endpoint.policyExclusions[0].asrRule -eq $asrGuid -and $real.endpoint.findings[0].key -eq 'abcdef0123456789') 'Demo: versions, Microsoft IDs and keys kept'
Assert ($real.endpoint.localExclusions[0].value -match '^C:\\Users\\user\d+\\AppData' -and $d0.ip -match '^(192\.0\.2|198\.51\.100|203\.0\.113)\.') 'Demo: profile paths and IPs pseudonymised'
Assert (@(Test-GapsioDemoLeaks -Json '{"a":"max@fabrikam.de","b":"10.1.2.3"}' -DenyTerms @('Fabrikam')).Count -ge 3) 'Demo: leak check catches e-mail, IP and deny term'

Write-Host '== Graph v1.0 first with beta fallback' -ForegroundColor Cyan
& $mod {
    param($A)
    $saved = $script:GapsioV1Unavailable.Clone(); $script:GapsioV1Unavailable.Clear()
    $script:v1Calls = [System.Collections.Generic.List[string]]::new()
    function Invoke-GapsioGraph { param($Path, [switch]$Beta, [switch]$All, $Headers)
        $script:v1Calls.Add("$(if ($Beta) { 'beta' } else { 'v1' }):$Path")
        if ($Path -like 'betaonly/*' -and -not $Beta) { throw 'Resource not found for the segment' }
        if ($Path -like 'broken/*') { throw 'Forbidden' }
        @([pscustomobject]@{ id = 'x'; api = $(if ($Beta) { 'beta' } else { 'v1' }) })
    }
    $r = Invoke-GapsioGraphV1First -Path 'stable/items?$select=id' -All -Context 't'
    & $A ($r[0].api -eq 'v1' -and $script:v1Calls.Count -eq 1) 'v1.0 is used when it works'
    $r = Invoke-GapsioGraphV1First -Path 'betaonly/items' -All -Context 't'
    & $A ($r[0].api -eq 'beta') 'Falls back to beta when v1.0 fails'
    $n = $script:v1Calls.Count
    $r = Invoke-GapsioGraphV1First -Path "betaonly/items('abc')/settings" -All -Context 't'
    & $A ($r[0].api -eq 'beta' -and $script:v1Calls.Count -eq $n + 1) 'Fallback is remembered per endpoint (no second v1.0 attempt)'
    Reset-GapsioWarnings
    $r = Invoke-GapsioGraphV1First -Path 'broken/items' -Context 'Broken endpoint'
    & $A ($null -eq $r -and @(Get-GapsioWarnings | Where-Object { $_ -like 'Broken endpoint*' }).Count -eq 1) 'Both failing: $null and one warning'
    Remove-Item function:Invoke-GapsioGraph
    $script:GapsioV1Unavailable.Clear(); foreach ($k in $saved.Keys) { $script:GapsioV1Unavailable[$k] = $saved[$k] }
} ${function:Assert}

Write-Host '== Update rings (unit)' -ForegroundColor Cyan
& $mod {
    param($A)
    $devs = @{}
    1..12 | ForEach-Object { $d = New-GapsioDevice -Id "r$_" -Name "RING-$_" -Os 'Windows11'; $d.avPlatformVersion = '4.18.25090.1'; $devs["r$_"] = $d }
    $sv = { param($id, $v) [pscustomobject]@{ definitionId = "device_vendor_msft_policy_config_defender_$id"; value = "device_vendor_msft_policy_config_defender_${id}_$v"; assignments = @('All devices'); policyId = 'p1'; policyName = 'Ring policy' } }
    $u = @(Get-GapsioUpdateFindings -Devices $devs -SettingValues @())
    & $A (@($u | Where-Object { $_.title.en -eq 'No Defender update rings defined' }).Count -eq 1) 'Rings: none configured with 12 devices'
    $u = @(Get-GapsioUpdateFindings -Devices $devs -SettingValues @((& $sv 'platformupdateschannel' 5), (& $sv 'engineupdateschannel' 6), (& $sv 'securityintelligenceupdateschannel' 5), (& $sv 'disablegradualrelease' 1)))
    & $A (@($u | Where-Object { $_.title.en -match 'without a pilot group' }).Count -eq 1) 'Rings: Broad only -> no pilot'
    & $A (@($u | Where-Object { $_.title.en -match 'Critical' }).Count -eq 1) 'Rings: critical channel flagged'
    & $A (@($u | Where-Object { $_.title.en -match 'Broad channel' }).Count -eq 1) 'Rings: SI broad flagged'
    & $A (@($u | Where-Object { $_.title.en -match 'Gradual release disabled' }).Count -eq 1) 'Rings: gradual release off'
    $u = @(Get-GapsioUpdateFindings -Devices $devs -SettingValues @((& $sv 'platformupdateschannel' 3)))
    & $A (@($u | Where-Object { $_.title.en -match 'rings' }).Count -eq 0) 'Rings: pilot channel present -> no ring finding'
    $devs['r1'].avPlatformVersion = '4.18.24110.1'; $devs['r2'].avPlatformVersion = '4.18.25010.1'; $devs['r3'].avPlatformVersion = '4.18.25050.1'
    $u = @(Get-GapsioUpdateFindings -Devices $devs -SettingValues @())
    & $A (@($u | Where-Object { $_.title.en -match 'supported window' -and $_.severity -eq 'High' -and $_.deviceName -eq 'RING-1' }).Count -eq 1) 'Platform: 10 months behind -> High'
    & $A (@($u | Where-Object { $_.title.en -match 'sprawl' }).Count -eq 1) 'Platform: 4 releases across 12 devices -> sprawl'
} ${function:Assert}

Write-Host '== December 2026 additions: Linux desktops, update channels, endpoint health, agent roles, device code, software compliance (unit)' -ForegroundColor Cyan
& $mod {
    param($A)
    # Linux desktops count as clients for licensing
    & $A ((Test-GapsioServerDevice ([pscustomobject]@{ DeviceType = 'Server'; OSPlatform = 'Linux' })) -eq $true) 'Licensing: Linux server stays server'
    & $A ((Test-GapsioServerDevice ([pscustomobject]@{ DeviceType = 'Workstation'; OSPlatform = 'Linux' })) -eq $false) 'Licensing: Linux workstation -> client'
    & $A ((Test-GapsioServerDevice ([pscustomobject]@{ DeviceType = ''; OSPlatform = 'Linux'; OSDistribution = 'Ubuntu'; OSVersion = '24.04' }) -IntuneEnrolled) -eq $false) 'Licensing: Intune-enrolled Linux -> client'
    & $A ((Test-GapsioServerDevice ([pscustomobject]@{ DeviceType = ''; OSPlatform = 'Linux'; OSDistribution = 'RedHat'; OSVersion = '9.4' })) -eq $true) 'Licensing: unmanaged Linux without hint -> server'
    & $A ((Test-GapsioServerDevice ([pscustomobject]@{ DeviceType = 'Workstation'; OSPlatform = 'Windows11' })) -eq $false) 'Licensing: Windows client unchanged'

    # Effective update channels
    $devs = @{}
    1..12 | ForEach-Object { $d = New-GapsioDevice -Id "c$_" -Name "CH-$_" -Os 'Windows11'; $d.avPlatformVersion = '4.18.25090.1'; $d.avPlatformRing = 'Broad'; $devs["c$_"] = $d }
    $srv = New-GapsioDevice -Id 's1' -Name 'SRV-FS01' -Os 'WindowsServer2022'; $srv.avPlatformVersion = '4.18.25090.1'; $srv.avPlatformRing = 'Beta'; $devs['s1'] = $srv
    $u = @(Get-GapsioUpdateFindings -Devices $devs -SettingValues @())
    & $A (@($u | Where-Object { $_.subject -eq 'upd|early-servers' -or $_.title.en -match 'early' -and $_.detail.en -match 'SRV-FS01' }).Count -ge 1) 'Channels: server on Beta flagged'
    & $A (@($u | Where-Object { $_.detail.en -match 'pilot' -and $_.title.en -match '%|share|large' }).Count -eq 0) 'Channels: small pilot -> no pilot-large'
    1..6 | ForEach-Object { $devs["c$_"].avPlatformRing = '3' }
    $u = @(Get-GapsioUpdateFindings -Devices $devs -SettingValues @())
    & $A (@($u | Where-Object { $_.severity -eq 'Low' -and $_.title.en -match 'pilot channels cover 54 %' }).Count -eq 1) 'Channels: half the fleet on Preview -> pilot too large'

    # Endpoint health aggregate
    $h = @{}
    $mk = { param($id, $sensor, $sig, $eng, $rtp) $d = New-GapsioDevice -Id $id -Name $id.ToUpper() -Os 'Windows11'; $d.lastSeen = [DateTime]::UtcNow.AddDays(-1).ToString('o'); $d.sensorHealth = $sensor; $d.signatureUpToDate = $sig; $d.engineUpToDate = $eng; if ($rtp) { $d.checks['RealtimeProtection'] = $rtp }; $h[$id] = $d }
    & $mk 'ok1' 'Active' 'true' 'true' 'GOOD'
    & $mk 'one' 'Inactive' 'true' 'true' 'GOOD'
    & $mk 'two' 'Inactive' 'false' 'true' 'GOOD'
    $hf = @(Get-GapsioHygieneFindings -Devices $h -Facts $null -Asr $null | Where-Object { $_.title.en -match 'unhealthy on several fronts' })
    & $A ($hf.Count -eq 1 -and $hf[0].deviceCount -eq 1 -and $hf[0].detail.en -match 'TWO' -and $hf[0].detail.en -notmatch 'ONE \(' -and $hf[0].severity -eq 'Medium') 'Health: two failing signals -> Medium, single signal ignored'
    & $mk 'rtp' 'Active' 'false' 'true' 'BAD'
    $hf = @(Get-GapsioHygieneFindings -Devices $h -Facts $null -Asr $null | Where-Object { $_.title.en -match 'unhealthy on several fronts' })
    & $A ($hf.Count -eq 1 -and $hf[0].severity -eq 'High') 'Health: real-time protection off -> High'

    # Agents: standing privileged roles, device code flow, software compliance, platform category
    $script:graphCalls = @()
    function Invoke-GapsioGraph {
        param([string]$Path, [switch]$All, [switch]$Beta)
        $script:graphCalls += $Path
        if ($Path -like 'roleManagement/directory/roleDefinitions*') { return @([pscustomobject]@{ id = '62e90394-69f5-4237-9190-012177145e10'; templateId = '62e90394-69f5-4237-9190-012177145e10'; displayName = 'Global Administrator'; isPrivileged = $true }, [pscustomobject]@{ id = 'r-reader'; displayName = 'Directory Readers'; isPrivileged = $false }, [pscustomobject]@{ id = 'r-sec'; displayName = 'Security Administrator'; isPrivileged = $null }) }
        if ($Path -like 'roleManagement/directory/roleAssignmentScheduleInstances*') { return @([pscustomobject]@{ principalId = 'ai-1'; roleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'; assignmentType = 'Assigned'; endDateTime = $null }, [pscustomobject]@{ principalId = 'ai-2'; roleDefinitionId = 'r-sec'; assignmentType = 'Activated'; endDateTime = '2026-12-08T00:00:00Z' }, [pscustomobject]@{ principalId = 'ai-2'; roleDefinitionId = 'r-reader'; assignmentType = 'Assigned' }, [pscustomobject]@{ principalId = 'someone-else'; roleDefinitionId = 'r-sec'; assignmentType = 'Assigned' }) }
        if ($Path -like 'deviceManagement/compliancePolicies*') { return @([pscustomobject]@{ id = 'cp1'; name = 'Win - restricted AI agents'; assignments = @(); settings = @([pscustomobject]@{ settingInstance = [pscustomobject]@{ settingDefinitionId = 'device_vendor_msft_compliance_restrictedsoftware_entries'; value = '{11111111-2222-3333-4444-555555555555}' } }) }, [pscustomobject]@{ id = 'cp2'; name = 'Win - baseline'; assignments = @([pscustomobject]@{ id = 'x' }); settings = @([pscustomobject]@{ settingInstance = [pscustomobject]@{ settingDefinitionId = 'device_vendor_msft_compliance_bitlocker' } }) }) }
        throw "unexpected $Path"
    }
    Reset-GapsioWarnings
    $roles = Get-GapsioAgentDirectoryRoles -PrincipalIds @('ai-1', 'ai-2')
    & $A ($script:GapsioAgentRolesStatus -eq 'Available' -and -not $roles.ContainsKey('someone-else')) 'Roles: schedule instances read, other principals ignored'
    & $A (@($roles['ai-1'] | Where-Object { $_.role -eq 'Global Administrator' -and $_.privileged -and $_.standing -and $_.permanent }).Count -eq 1) 'Roles: permanent Global Administrator is standing'
    & $A (@($roles['ai-2'] | Where-Object { $_.privileged -and $_.standing }).Count -eq 0) 'Roles: PIM-activated Security Administrator is not standing, Directory Readers not privileged'
    & $A ((Get-GapsioAgentDirectoryRoles -PrincipalIds @()).Count -eq 0 -and $script:GapsioAgentRolesStatus -eq 'NotNeeded') 'Roles: nothing to read without agents'
    $sw = @(Get-GapsioSoftwareCompliance)
    & $A ($sw.Count -eq 1 -and $sw[0].name -eq 'Win - restricted AI agents' -and -not $sw[0].assigned -and $sw[0].entries -eq 1) 'Software compliance: restricted-software policy found, unassigned'
    Remove-Item function:Invoke-GapsioGraph

    $cloudAgent = { param($id, $roleRows) [pscustomobject]@{ name = "Agent $id"; agentType = 'Cloud'; agentId = $id; agentEnabled = $true; sponsors = @('s'); caIdentity = [pscustomobject]@{ status = 'Protected'; policies = @() }; directoryRoles = @($roleRows); endpoints = @(); highRiskPermissions = @() } }
    $af = @(Get-GapsioAgentFindings -Agents @((& $cloudAgent 'ai-1' $roles['ai-1']), (& $cloudAgent 'ai-2' $roles['ai-2'])) -PolicySummary @([pscustomobject]@{ state = 'Enabled'; targets = @([pscustomobject]@{ code = 'AllAgentIdentities' }) }) -SecurityDefaults $false)
    & $A (@($af | Where-Object { $_.category -eq 'AgentPermissions' -and $_.severity -eq 'Critical' -and $_.title.en -match 'standing privileged Entra role: Agent ai-1' }).Count -eq 1) 'Roles finding: Global Administrator -> Critical'
    & $A (@($af | Where-Object { $_.title.en -match 'standing privileged Entra role: Agent ai-2' }).Count -eq 0) 'Roles finding: PIM activation not flagged'

    $local = [pscustomobject]@{ name = 'Claude Code'; agentType = 'Local'; defenderAgentId = 'l1'; autoApprove = $false; trustedProcess = $true; mcpServers = @(); user = 'u'; device = [ordered]@{ id = 'd1'; name = 'PC-1'; os = 'Windows11'; tamper = 'GOOD'; localExclusions = 0; runtimeProtection = 'Block' } }
    $dcBlock = [pscustomobject]@{ displayName = 'Block device code'; state = 'enabled'; conditions = [pscustomobject]@{ users = [pscustomobject]@{ includeUsers = @('All') }; authenticationFlows = [pscustomobject]@{ transferMethods = 'deviceCodeFlow' } }; grantControls = [pscustomobject]@{ builtInControls = @('block') } }
    $dcRo = [pscustomobject]@{ displayName = 'Block device code (test)'; state = 'enabledForReportingButNotEnforced'; conditions = $dcBlock.conditions; grantControls = $dcBlock.grantControls }
    $dc = { param($pols) @(Get-GapsioAgentFindings -Agents @($local) -PolicySummary @() -SecurityDefaults $false -CaPolicies $pols | Where-Object { $_.title.en -match 'Device code flow' }) }
    & $A ((& $dc @()).Count -eq 1 -and (& $dc @())[0].severity -eq 'Medium') 'Device code: no blocking policy -> Medium'
    & $A ((& $dc @($dcRo))[0].severity -eq 'Low') 'Device code: report-only only -> Low'
    & $A ((& $dc @($dcBlock)).Count -eq 0) 'Device code: enabled block policy -> no finding'
    & $A (@(Get-GapsioAgentFindings -Agents @($local) -PolicySummary @() -SecurityDefaults $false | Where-Object { $_.title.en -match 'Device code flow' }).Count -eq 0) 'Device code: CA not read -> no finding'
    $swf = { param($sw) @(Get-GapsioAgentFindings -Agents @($local) -PolicySummary @() -SecurityDefaults $false -SoftwareCompliance $sw | Where-Object { $_.title.en -match 'software compliance' }) }
    & $A ((& $swf $sw).Count -eq 1 -and (& $swf $sw)[0].detail.en -match 'not assigned') 'Software compliance: unassigned policy -> finding'
    & $A ((& $swf @([pscustomobject]@{ name = 'x'; assigned = $true; entries = 2 })).Count -eq 0) 'Software compliance: assigned policy -> no finding'

    & $A ((Get-GapsioAgentPlatformCategory -Platform 'AWS Bedrock AgentCore' -AgentType 'Cloud') -eq 'ThirdParty') 'Platform category: AWS Bedrock AgentCore -> ThirdParty'
    & $A ((Get-GapsioAgentPlatformCategory -Platform 'Databricks on Azure' -AgentType 'Cloud') -eq 'ThirdParty') 'Platform category: Databricks on Azure -> ThirdParty'
    & $A ((Get-GapsioAgentPlatformCategory -Platform 'Microsoft Foundry' -AgentType 'Cloud') -eq 'Microsoft') 'Platform category: Foundry -> Microsoft'

    # Post-Ignite 2026 / v0.12.0 checks: ClickFix platform readiness, Windows Server central management, Multi Admin Approval, Entra Hard Deletion Protection
    $cfDevs = @{
        'c-old' = $( $d = New-GapsioDevice -Id 'c-old' -Name 'PC-OLD' -Os 'Windows11'; $d.avPlatformVersion = '4.18.25090.1'; $d )
        'c-new' = $( $d = New-GapsioDevice -Id 'c-new' -Name 'PC-NEW' -Os 'Windows11'; $d.avPlatformVersion = '4.18.26090.1'; $d )
    }
    $cfF = @(Get-GapsioUpdateFindings -Devices $cfDevs -SettingValues @() | Where-Object { $_.title.en -match 'ClickFix' })
    & $A ($cfF.Count -eq 1 -and $cfF[0].deviceCount -eq 1 -and $cfF[0].detail.en -match 'PC-OLD' -and $cfF[0].detail.en -notmatch 'PC-NEW' -and $cfF[0].severity -eq 'Medium') 'Updates: ClickFix platform < 4.18.2608 flagged (Medium at >=25%)'

    $maaNone = [pscustomobject]@{ status = 'ok'; policies = @() }
    $maaOk = [pscustomobject]@{ status = 'ok'; policies = @([pscustomobject]@{ id = 'm1'; displayName = 'Protect security'; policyType = 'role'; approvers = @('g1') }) }
    $maaDenied = [pscustomobject]@{ status = 'no-permission'; policies = @() }
    & $A (@(Get-GapsioMultiAdminApprovalFindings -Maa $maaNone -HasDefenderPolicies $true).Count -eq 1) 'MAA: no policy protecting security/roles -> Medium finding'
    & $A (@(Get-GapsioMultiAdminApprovalFindings -Maa $maaOk -HasDefenderPolicies $true).Count -eq 0) 'MAA: covering policy -> 0 findings'
    & $A (@(Get-GapsioMultiAdminApprovalFindings -Maa $maaDenied -HasDefenderPolicies $true).Count -eq 0) 'MAA: missing permission -> 0 findings'

    $hdOpen = @{ 'ai-1' = $false }; $hdDone = @{ 'ai-1' = $true }
    $hdAg = & $cloudAgent 'ai-1' $roles['ai-1']
    & $A (@(Get-GapsioAgentFindings -Agents @($hdAg) -PolicySummary @([pscustomobject]@{ state = 'Enabled'; targets = @([pscustomobject]@{ code = 'AllAgentIdentities' }) }) -SecurityDefaults $false -HardDeletion $hdOpen | Where-Object { $_.title.en -match 'Hard Deletion Protection' -and $_.severity -eq 'Medium' }).Count -eq 1) 'HardDeletion: privileged agent without protection -> Medium finding'
    & $A (@(Get-GapsioAgentFindings -Agents @($hdAg) -PolicySummary @([pscustomobject]@{ state = 'Enabled'; targets = @([pscustomobject]@{ code = 'AllAgentIdentities' }) }) -SecurityDefaults $false -HardDeletion $hdDone | Where-Object { $_.title.en -match 'Hard Deletion Protection' }).Count -eq 0) 'HardDeletion: enabled -> 0 findings'
} ${function:Assert}

Write-Host '== Inventory hygiene (unit)' -ForegroundColor Cyan
& $mod {
    param($A)
    $devs = @{}
    $mk = { param($id, $name, $os, $grp, $aad, $mb) $d = New-GapsioDevice -Id $id -Name $name -Os $os; $d.deviceGroup = $grp; $d.aadDeviceId = $aad; $d.managedBy = $mb; $devs[$id] = $d }
    & $mk 'a' 'PC-1' 'Windows11' 'Clients' 'aad-1' 'Intune'
    & $mk 'a-old' 'PC-1' 'Windows11' 'Clients' 'aad-1' 'Intune'
    & $mk 'b' 'pc-2.contoso.local' 'Windows11' 'Clients' $null 'MicrosoftDefenderForEndpoint'
    & $mk 'b2' 'PC-2' 'Windows11' 'Clients' $null 'ConfigMgr'
    & $mk 'c' 'KIOSK-1' 'Windows11' 'UnassignedGroup' $null 'Unknown'
    & $mk 'd' 'MAC-1' 'macOS' '' $null 'Unknown'
    $sv = @([pscustomobject]@{ definitionId = 'x'; value = 'x_1'; assignments = @('All'); policyId = 'p'; policyName = 'P' })
    $i = @(Get-GapsioInventoryFindings -Devices $devs -SettingValues $sv -Asr $null)
    & $A (@($i | Where-Object { $_.title.en -eq '2 onboarded device(s) not in any device group' -and $_.detail.en -match 'KIOSK-1' -and $_.detail.en -match 'MAC-1' }).Count -eq 1) 'Inventory: ungrouped (empty + UnassignedGroup)'
    & $A (@($i | Where-Object { $_.title.en -eq 'Duplicate device records: PC-1' }).Count -eq 1) 'Inventory: duplicate by Entra device ID'
    & $A (@($i | Where-Object { $_.title.en -match 'Duplicate device records: pc-2' }).Count -eq 1) 'Inventory: duplicate by short name, case/FQDN-insensitive'
    & $A (@($i | Where-Object { $_.title.en -match 'without a management channel' -and $_.detail.en -match 'KIOSK-1' -and $_.detail.en -notmatch 'MAC-1' }).Count -eq 1) 'Inventory: unmanaged Windows only'
    $devs.Remove('c'); $devs.Remove('d'); $devs.Remove('a-old'); $devs.Remove('b2')
    $i = @(Get-GapsioInventoryFindings -Devices $devs -SettingValues $sv -Asr $null)
    & $A ($i.Count -eq 0) 'Inventory: clean fleet -> nothing'
    $devs['srv'] = $( $s = New-GapsioDevice -Id 'srv' -Name 'SRV-LEGACY' -Os 'WindowsServer2022'; $s.deviceGroup = 'Server'; $s.managedBy = 'ConfigMgr'; $s )
    $iSrv = @(Get-GapsioInventoryFindings -Devices $devs -SettingValues $sv -Asr $null | Where-Object { $_.title.en -match 'not centrally managed via Intune' })
    & $A ($iSrv.Count -eq 1 -and $iSrv[0].deviceCount -eq 1 -and $iSrv[0].detail.en -match 'SRV-LEGACY') 'Inventory: Windows Server managed outside Intune/SSM flagged'
    $devs.Remove('srv')
    $devs['a'].deviceGroup = ''; $devs['b'].deviceGroup = ''
    $i = @(Get-GapsioInventoryFindings -Devices $devs -SettingValues $sv -Asr $null)
    & $A (@($i | Where-Object { $_.title.en -match 'device group' }).Count -eq 0) 'Inventory: no groups used at all -> no ungrouped finding'
} ${function:Assert}

Write-Host '== Response readiness (unit)' -ForegroundColor Cyan
& $mod {
    param($A, $T)
    $act = { param($type, $status, $dev, $daysAgo, $who, $cmds) [pscustomobject]@{ id = [guid]::NewGuid().ToString(); type = $type; status = $status; requestor = $who; deviceId = $dev; deviceName = $dev; at = (& $T $daysAgo); updated = (& $T $daysAgo); commands = @($cmds) } }
    $al = { param($sev, $status, $inv, $dev, $daysAgo) [pscustomobject]@{ id = [guid]::NewGuid().ToString(); title = "Alert on $dev"; severity = $sev; status = $status; investigationState = $inv; deviceId = $dev; deviceName = $dev; at = (& $T $daysAgo); assignedTo = $null } }
    $facts = [pscustomobject]@{
        actions = @(
            (& $act 'Isolate' 'Succeeded' 'PC-ISO' 20 'ir@contoso.com' @()),
            (& $act 'Isolate' 'Succeeded' 'PC-FREED' 20 'ir@contoso.com' @()), (& $act 'Unisolate' 'Succeeded' 'PC-FREED' 15 'ir@contoso.com' @()),
            (& $act 'Isolate' 'Succeeded' 'PC-FRESH' 2 'ir@contoso.com' @()),
            (& $act 'LiveResponse' 'Succeeded' 'PC-LR' 5 'alice@contoso.com' @('GetFile', 'RunScript')),
            (& $act 'RunAntiVirusScan' 'Failed' 'PC-A' 3 'x' @()), (& $act 'RunAntiVirusScan' 'TimeOut' 'PC-B' 3 'x' @()), (& $act 'CollectInvestigationPackage' 'Pending' 'PC-C' 4 'x' @())
        )
        alerts  = @(
            (& $al 'High' 'InProgress' 'PendingApproval' 'PC-WAIT' 3),
            (& $al 'Medium' 'InProgress' 'PendingApproval' 'PC-NEWWAIT' 0),
            (& $al 'High' 'New' 'Benign' 'PC-OLD' 10), (& $al 'Low' 'New' 'Benign' 'PC-LOW' 10), (& $al 'High' 'New' 'Benign' 'PC-RECENT' 2),
            (& $al 'High' 'Resolved' 'Remediated' 'PC-DONE' 10)
        )
    }
    $r = @(Get-GapsioResponseFindings -Facts $facts -WindowsDevices 50)
    & $A (@($r | Where-Object { $_.category -ne 'Response' }).Count -eq 0) 'Response: all findings in category Response'
    & $A (@($r | Where-Object { $_.title.en -eq '1 automated investigation(s) waiting for approval' -and $_.severity -eq 'High' -and $_.detail.en -match 'PC-WAIT' -and $_.detail.en -notmatch 'PC-NEWWAIT' }).Count -eq 1) 'Response: pending approval older than a day only'
    & $A (@($r | Where-Object { $_.title.en -eq '1 alert(s) untouched for 7+ days' -and $_.detail.en -match 'PC-OLD' }).Count -eq 1) 'Response: stale New alerts (Medium+, 7+ days), Low and recent ignored'
    & $A (@($r | Where-Object { $_.title.en -eq 'Device isolated for more than 7 days' }).Count -eq 1 -and @($r | Where-Object { $_.deviceName -eq 'PC-ISO' }).Count -eq 1) 'Response: forgotten isolation only (released and fresh ones ignored)'
    & $A (@($r | Where-Object { $_.title.en -eq '3 response action(s) failed or stuck' }).Count -eq 1) 'Response: failed/timeout/pending counted'
    & $A (@($r | Where-Object { $_.title.en -match 'live response session\(s\) ran or uploaded scripts' -and $_.detail.en -match 'alice@contoso.com' }).Count -eq 1) 'Response: live response with RunScript'
    & $A (@($r | Where-Object { $_.title.en -eq 'Response capabilities never used in 90 days' }).Count -eq 0) 'Response: capabilities were exercised -> no readiness finding'
    $r2 = @(Get-GapsioResponseFindings -Facts ([pscustomobject]@{ actions = @(); alerts = @() }) -WindowsDevices 50)
    & $A ($r2.Count -eq 1 -and $r2[0].title.en -eq 'Response capabilities never used in 90 days') 'Response: nothing in 90 days on 50 devices -> readiness finding'
    & $A (@(Get-GapsioResponseFindings -Facts ([pscustomobject]@{ actions = @(); alerts = @() }) -WindowsDevices 10).Count -eq 0) 'Response: small fleet -> no readiness finding'
    & $A (@(Get-GapsioResponseFindings -Facts $null -WindowsDevices 50).Count -eq 0) 'Response: feature off -> nothing'
} ${function:Assert} ${function:T}

Write-Host '== Permission usage and coverage (unit)' -ForegroundColor Cyan
& $mod {
    param($A, $T)
    $r = Resolve-GapsioXdrPermission -Action 'microsoft.xdr/secops/securitydata/liveresponse-advanced/manage'
    & $A ($r.id -eq 'lr-advanced' -and $r.highImpact) 'Permission catalog: advanced live response, high impact'
    & $A ((Resolve-GapsioXdrPermission -Action 'microsoft.xdr/secops/securitydata/alerts/manage').id -eq 'alerts' -and -not (Resolve-GapsioXdrPermission -Action 'microsoft.xdr/secops/securitydata/alerts/manage').highImpact) 'Permission catalog: alerts (manage), not high impact'
    & $A ((Resolve-GapsioXdrPermission -Action 'microsoft.xdr/configuration/security/read').id -eq 'read') 'Permission catalog: read action'
    & $A ((Resolve-GapsioXdrPermission -Action 'microsoft.xdr/securityposture/posturemanagement/exceptionhandling/manage').id -eq 'posture') 'Permission catalog: posture management'
    $o = Resolve-GapsioXdrPermission -Action 'microsoft.xdr/secops/newthing/manage'
    & $A ($o.id -eq 'other:secops/newthing/manage' -and @($o.requires).Count -eq 0) 'Permission catalog: unknown action gets its own entry without a source'

    $saved = $env:GAPSIO_FEATURES
    try {
        $env:GAPSIO_FEATURES = 'hunting'   # response off -> no MDE calls
        $recs = @(
            [pscustomobject]@{ operation = 'SetAdvancedFeatures'; userPrincipalName = 'carol@contoso.com'; createdDateTime = (& $T 3) },
            [pscustomobject]@{ operation = 'AddIndicator'; userPrincipalName = 'carol@contoso.com'; createdDateTime = (& $T 4) },
            [pscustomobject]@{ operation = 'EditRole'; userPrincipalName = 'carol@contoso.com'; createdDateTime = (& $T 40) }
        )
        $u = Get-GapsioPermissionUsage -AuditRecords $recs -AuditState 'ok' -Days 30
        & $A ($u.sources.actions -eq 'off' -and $u.sources.alerts -eq 'off' -and $u.sources.audit -eq 'ok') 'Permission usage: response off, audit ok'
        & $A (@($u.rows | Where-Object permissionId -eq 'coresettings').Count -eq 1 -and @($u.rows | Where-Object permissionId -eq 'detectiontuning').Count -eq 1 -and @($u.rows | Where-Object permissionId -eq 'authorization').Count -eq 0) 'Permission usage: settings and indicators mapped, 40-day-old record ignored'
        $u2 = Get-GapsioPermissionUsage -AuditRecords $recs -AuditState 'running' -Days 30
        & $A (@($u2.rows).Count -eq 0 -and $u2.sources.audit -eq 'running') 'Permission usage: audit records ignored until the query finished'

        $roles = @([pscustomobject]@{ id = 'r1'; actions = @('microsoft.xdr/configuration/security/manage', 'microsoft.xdr/configuration/authorization/manage', 'microsoft.xdr/secops/securitydata/response/manage', 'microsoft.xdr/secops/securitydata/filecollection/manage') })
        $ent = [pscustomobject]@{ principalId = 'p1'; principalType = 'user'; upn = 'Carol@contoso.com'; displayName = 'Carol'; roleId = 'r1'; role = 'R1'; state = 'Active'; privileged = $true; usage = 'Used'; lastUsed = (& $T 1) }
        $c = @(Get-GapsioPermissionCoverage -Entitlements @($ent) -Roles $roles -Usage $u.rows -Sources $u.sources)
        $by = @{}; foreach ($x in $c) { $by[$x.permissionId] = $x }
        & $A ($c.Count -eq 4 -and $by['coresettings'].status -eq 'Used' -and $by['coresettings'].reason -eq 'activity') 'Coverage: settings change = used (UPN case-insensitive)'
        & $A ($by['authorization'].status -eq 'Unused' -and $by['authorization'].reason -eq 'checked') 'Coverage: audit read, no role change in 30 days = unused'
        & $A ($by['response'].status -eq 'NotMeasurable' -and $by['response'].reason -eq 'off.actions') 'Coverage: response feature off = not measurable, not unused'
        & $A ($by['filecollection'].status -eq 'NotMeasurable' -and $by['filecollection'].reason -eq 'noSource') 'Coverage: no API for file collection = not measurable'
        $c3 = @(Get-GapsioPermissionCoverage -Entitlements @($ent) -Roles $roles -Usage @() -Sources ([pscustomobject]@{ actions = 'ok'; alerts = 'ok'; audit = 'started' }))
        & $A (@($c3 | Where-Object { $_.permissionId -eq 'authorization' -and $_.status -eq 'NotMeasurable' -and $_.reason -eq 'started.audit' }).Count -eq 1) 'Coverage: audit query only started = not measurable yet'
        $c4 = @(Get-GapsioPermissionCoverage -Entitlements @($ent) -Roles $roles -Usage @() -Sources ([pscustomobject]@{ actions = 'failed'; alerts = 'ok'; audit = 'ok' }))
        & $A (@($c4 | Where-Object { $_.permissionId -eq 'response' -and $_.reason -eq 'failed.actions' }).Count -eq 1) 'Coverage: failed source = not measurable'
        $f = @(Get-GapsioPermissionUsageFindings -Coverage $c -Entitlements @($ent))
        & $A ($f.Count -eq 1 -and $f[0].severity -eq 'Medium' -and $f[0].detail.en -match 'Authorization \(manage\)' -and $f[0].detail.en -notmatch 'File collection|Response|Core security') 'Finding lists only provably unused permissions'
        $entR = [pscustomobject]@{ principalId = 'p2'; principalType = 'user'; upn = 'x@contoso.com'; displayName = 'X'; roleId = 'r1'; role = 'R1'; state = 'Eligible'; privileged = $true; usage = 'Used' }
        & $A (@(Get-GapsioPermissionUsageFindings -Coverage @(Get-GapsioPermissionCoverage -Entitlements @($entR) -Roles $roles -Usage @() -Sources $u.sources) -Entitlements @($entR)).Count -eq 0) 'No finding for eligible-only permissions'
    }
    finally { $env:GAPSIO_FEATURES = $saved }

    # Paging: nextLink is followed on Microsoft hosts only (the bearer token must not leave Microsoft)
    $orig = ${function:script:Invoke-GapsioRest}
    try {
        $script:calls = 0
        ${function:script:Invoke-GapsioRest} = { param([string]$Uri, [string]$Resource) $script:calls++; [pscustomobject]@{ value = @([pscustomobject]@{ id = $script:calls }); '@odata.nextLink' = 'https://evil.example.net/api/alerts?$skip=1' } }
        $m = Get-GapsioMdeItems -Path 'alerts' -Context 'Test paging'
        & $A ($m.ok -eq $false -and @($m.items).Count -eq 1 -and $script:calls -eq 1) 'Paging: link to a foreign host is not followed and marks the source failed'
        $script:calls = 0
        ${function:script:Invoke-GapsioRest} = { param([string]$Uri, [string]$Resource) $script:calls++; if ($script:calls -eq 1) { [pscustomobject]@{ value = @(1); '@odata.nextLink' = 'https://api.securitycenter.microsoft.com/api/alerts?$skip=1' } } else { [pscustomobject]@{ value = @(2) } } }
        $m = Get-GapsioMdeItems -Path 'alerts' -Context 'Test paging'
        & $A ($m.ok -and @($m.items).Count -eq 2) 'Paging: Microsoft nextLink followed'
    }
    finally { ${function:script:Invoke-GapsioRest} = $orig }
} ${function:Assert} ${function:T}

Write-Host '== Posture checks (unit)' -ForegroundColor Cyan
& $mod {
    param($A)
    $sv = { param($pol, $def, $val, $assign, $kind = 'choice', $plat = 'Windows') [pscustomobject]@{ policyId = $pol; policyName = "Policy $pol"; platform = $plat; definitionId = $def; value = $val; display = $null; kind = $kind; group = ''; assignments = @($assign) } }
    $asr = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockexecutionofpotentiallyobfuscatedscripts'
    # No device data: overlap judged by the assignment texts
    $c = @(Get-GapsioPolicyConflicts -SettingValues @((& $sv 'a' $asr "${asr}_block" 'All devices'), (& $sv 'b' $asr "${asr}_audit" 'Group: Pilot')) -Devices @{} -Targets @{})
    & $A ($c.Count -eq 1 -and $c[0].isAsrRule -and $c[0].setting -like 'ASR:*' -and $null -eq $c[0].devices -and $c[0].overlap -eq 'Assignment' -and (@($c[0].values | ForEach-Object value) -join ',') -eq 'audit,block') 'Conflict without device data: ASR rule, "All devices" overlaps every group'
    $cf = @(Get-GapsioPolicyConflictFindings -Conflicts $c)
    & $A ($cf.Count -eq 1 -and $cf[0].detail.en -match 'left out of the merged rule set') 'Conflict finding explains the ASR merge behaviour'
    & $A (@(Get-GapsioPolicyConflicts -SettingValues @((& $sv 'a' $asr "${asr}_block" 'Group: Ring 1'), (& $sv 'b' $asr "${asr}_audit" 'Group: Ring 2')) -Devices @{} -Targets @{}).Count -eq 0) 'Different groups (rings): no conflict'
    & $A (@(Get-GapsioPolicyConflicts -SettingValues @((& $sv 'a' $asr "${asr}_block" 'All devices'), (& $sv 'b' $asr "${asr}_audit" 'Excluded: Servers')) -Devices @{} -Targets @{}).Count -eq 0) 'A policy with only an exclusion group is not assigned: no conflict'
    & $A (@(Get-GapsioPolicyConflicts -SettingValues @((& $sv 'a' 'x_excl' 'C:\a' 'All devices' 'simple'), (& $sv 'b' 'x_excl' 'C:\b' 'All devices' 'simple')) -Devices @{} -Targets @{}).Count -eq 0) 'Text values (lists such as exclusions) are not compared'
    & $A (@(Get-GapsioPolicyConflicts -SettingValues @((& $sv 'a' 'x_n' '1' 'All devices' 'simple'), (& $sv 'a' 'x_n' '2' 'All devices' 'simple'), (& $sv 'b' 'x_n' '3' 'All devices' 'simple')) -Devices @{} -Targets @{}).Count -eq 0) 'A setting repeated inside one policy is a list entry and ignored'
    & $A (@(Get-GapsioPolicyConflicts -SettingValues @((& $sv 'a' 'x_n' '1' 'All devices' 'simple' 'Windows'), (& $sv 'b' 'x_n' '2' 'All devices' 'simple' 'macOS')) -Devices @{} -Targets @{}).Count -eq 0) 'Different platforms never conflict'
    # With devices: the policies must reach the same device
    $devs = @{ d1 = @{ deviceId = 'd1'; deviceName = 'PC-1'; os = 'Windows11'; aadDeviceId = $null; lastUser = $null; clientVersion = '10.8470.1.1' }; d2 = @{ deviceId = 'd2'; deviceName = 'MAC-1'; os = 'macOS'; aadDeviceId = $null; lastUser = $null; clientVersion = '101.25' } }
    $all = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
    $c2 = @(Get-GapsioPolicyConflicts -SettingValues @((& $sv 'a' 'x_n' '1' 'All devices' 'simple'), (& $sv 'b' 'x_n' '2' 'All devices' 'simple')) -Devices $devs -Targets @{ a = $all; b = $all })
    & $A ($c2.Count -eq 1 -and $c2[0].devices -eq 1 -and $c2[0].deviceNames[0] -eq 'PC-1') 'Conflict with device data counts Windows devices only for a Windows policy'

    # Attack disruption: version comparison and "not measurable"
    $saved = $env:GAPSIO_FEATURES
    try {
        $env:GAPSIO_FEATURES = 'indicators'
        $r = Get-GapsioDisruptionReadiness -Devices $devs -Coverage @()
        & $A (@($r.checks | Where-Object { $_.status -eq 'NotMeasurable' }).Count -eq 6 -and $r.eventsStatus -eq 'off' -and @(Get-GapsioDisruptionFindings -Readiness $r).Count -eq 0) 'Disruption without Hunting: nothing is claimed'
        & $A ($null -eq (Get-GapsioDetectionRules)) 'Detection rules: feature off returns nothing'
        $dc = Get-GapsioDeviceControl -SettingValues @() -Devices $devs -Targets @{}
        & $A ($dc.usage -eq 'off' -and @(Get-GapsioDeviceControlFindings -DeviceControl $dc).Count -eq 0) 'Device control without Hunting: no usage data, no finding'
    }
    finally { $env:GAPSIO_FEATURES = $saved }
    $script:Hunt.MdiMissing = $true
    try {
        $r = Get-GapsioDisruptionReadiness -Devices $devs -Coverage @()
        & $A (@($r.checks | Where-Object id -eq 'sense')[0].status -eq 'OK' -and @($r.checks | Where-Object id -eq 'sense')[0].total -eq 1) 'Sense 10.8470.x meets the minimum; macOS agent versions are not compared'
        & $A (@($r.checks | Where-Object id -eq 'mdi')[0].status -eq 'Review' -and @(Get-GapsioWarnings | Where-Object { $_ -match 'IdentityDirectoryEvents' }).Count -eq 0) 'Missing Defender for Identity table: "review", not a run warning'
    }
    finally { $script:Hunt.MdiMissing = $false }
    # Exploitable vulnerabilities: missing tables, truncation, bounded findings, feature off
    $vdevs = Get-GapsioDeviceStates
    $w0 = @(Get-GapsioWarnings).Count
    $script:Hunt.CvesMissing = $true
    try {
        $vx = Get-GapsioVulnerabilityFacts -Devices $vdevs
        & $A ($vx.state -eq 'unavailable' -and $vx.reason -eq 'TableMissing' -and @($vx.items).Count -eq 0 -and @(Get-GapsioVulnerabilityFindings -Facts $vx).Count -eq 0 -and @(Get-GapsioWarnings)[-1] -match 'table DeviceTvmSoftwareVulnerabilitiesKB does not exist in this tenant' -and @(Get-GapsioWarnings).Count -eq $w0 + 1) 'Vulnerability tables missing: unavailable with a calm notice, no finding, no failure'
    }
    finally { $script:Hunt.CvesMissing = $false }
    $savedLimit = $env:GAPSIO_CVE_LIMIT; $savedMax = $env:GAPSIO_CVE_FINDINGS
    try {
        $env:GAPSIO_CVE_LIMIT = '3'
        $vx = Get-GapsioVulnerabilityFacts -Devices $vdevs
        & $A ($vx.state -eq 'ok' -and $vx.truncated -and @($vx.items).Count -eq 3 -and $vx.limit -eq 3 -and $vx.totalCves -eq 5) 'More rows than GAPSIO_CVE_LIMIT: list cut and marked truncated'
        & $A ((@($script:HuntQueries | Where-Object { $_ -match '// GapsioCves' })[-1]) -match 'take 4' -and (@($script:HuntQueries | Where-Object { $_ -match '// GapsioCveDevices' })[-1]) -match 'dynamic\(\["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004"\]\)') 'Query takes limit + 1; device query asks only for the listed CVEs'
        $env:GAPSIO_CVE_LIMIT = $null; $env:GAPSIO_CVE_FINDINGS = '1'
        $vf = @(Get-GapsioVulnerabilityFindings -Facts (Get-GapsioVulnerabilityFacts -Devices $vdevs))
        & $A ($vf.Count -eq 3 -and $vf[0].subject -eq 'vuln|CVE-2099-0001' -and @($vf | Where-Object { $_.subject -eq 'vuln|high-tail' -and $_.title.en -match '^1 further' -and $_.detail.en -match 'CVE-2099-0002' }).Count -eq 1 -and @($vf | Where-Object { $_.subject -eq 'vuln|medium-tail' }).Count -eq 1) 'Findings bounded by GAPSIO_CVE_FINDINGS: the long tail is aggregated per severity'
    }
    finally { $env:GAPSIO_CVE_LIMIT = $savedLimit; $env:GAPSIO_CVE_FINDINGS = $savedMax }
    $saved = $env:GAPSIO_FEATURES
    try {
        $env:GAPSIO_FEATURES = 'indicators'
        $vx = Get-GapsioVulnerabilityFacts -Devices $vdevs
        & $A ($vx.state -eq 'off' -and $vx.reason -eq 'NoHunting' -and @(Get-GapsioVulnerabilityFindings -Facts $vx).Count -eq 0) 'Vulnerabilities without the Hunting feature: off, nothing claimed'
    }
    finally { $env:GAPSIO_FEATURES = $saved }
    # A device that only the configuration assessment still lists (no DeviceInfo in the lookback) is "not reporting"
    $savedTvm = $script:Hunt.Tvm
    $script:Hunt.Tvm = @($savedTvm) + [pscustomobject]@{ DeviceId = 'd-old1'; DeviceName = 'OLD-01'; OSPlatform = 'Windows11'; ConfigurationId = 'scid-91'; IsApplicable = $true; IsCompliant = $false }
    try {
        $ds = Get-GapsioDeviceStates
        & $A ($ds['d-old1'].reporting -eq $false -and $ds['d-win1'].reporting -eq $true -and -not $ds['d-old1'].lastSeen) 'Device listed by the configuration assessment only is not reporting; devices with DeviceInfo are'
        $cv = @(Get-GapsioCoverage -Devices $ds)
        & $A (@($cv | Where-Object { $_.deviceId -eq 'd-old1' -and $_.status -eq 'SensorInactive' }).Count -eq 1 -and $ds['d-old1'].lastSeen) 'Not reporting device is a coverage gap (once) and gets its last report time from the 30-day view'
        $fs = @((New-GapsioFinding -Severity 'High' -Category 'Device' -Title (New-GapsioText 'x' 'x') -Detail (New-GapsioText 'x' 'x') -Recommendation (New-GapsioText 'x' 'x') -Subject 'bm' -DeviceId 'd-old1' -DeviceName 'OLD-01'),
            (New-GapsioFinding -Severity 'High' -Category 'Device' -Title (New-GapsioText 'x' 'x') -Detail (New-GapsioText 'x' 'x') -Recommendation (New-GapsioText 'x' 'x') -Subject 'bm' -DeviceId 'd-win1' -DeviceName 'WIN-01'),
            (New-GapsioFinding -Severity 'High' -Category 'Baseline' -Title (New-GapsioText 'x' 'x') -Detail (New-GapsioText 'x' 'x') -Recommendation (New-GapsioText 'x' 'x') -Subject 'b'))
        Set-GapsioStaleFindings -Findings $fs -Devices $ds
        & $A ($fs[0].stale -eq $true -and -not $fs[1].PSObject.Properties['stale'] -and -not $fs[2].PSObject.Properties['stale'] -and $fs[0].severity -eq 'High') 'Findings of a not reporting device are marked as last known state, severity unchanged'
        $only = @{ 'd-old1' = $ds['d-old1'] }
        $r = Get-GapsioDisruptionReadiness -Devices $only -Coverage @()
        & $A (@($r.checks | Where-Object id -eq 'sense')[0].status -eq 'NotMeasurable' -and @($r.checks | Where-Object id -eq 'sense')[0].detail.en -match 'None of the 1 Windows device\(s\) reported in the last 7 days' -and @($r.checks | Where-Object id -eq 'sense')[0].detail.de -match 'Keines der 1 Windows') 'Sense check says why it cannot be measured'
        $script:Hunt.DeviceInfoFail = $true
        $before = @(Get-GapsioWarnings).Count
        $ds2 = Get-GapsioDeviceStates 3>$null
        & $A (@($ds2.Values | Where-Object { $null -ne $_.reporting }).Count -eq 0 -and $ds2.ContainsKey('d-old1') -and @(Get-GapsioWarnings).Count -gt $before) 'DeviceInfo did not answer: no device is called not reporting'
        & $A (@(Get-GapsioCoverage -Devices $ds2 | Where-Object { $_.deviceId -eq 'd-old1' }).Count -eq 0) 'DeviceInfo did not answer: no coverage gap is claimed for listed devices'
    }
    finally { $script:Hunt.Tvm = $savedTvm; $script:Hunt.DeviceInfoFail = $false }
    # A tenant without agents: no finding about an agent without a name
    & $A (@(Get-GapsioAgentFindings -Agents $null -PolicySummary @() -SecurityDefaults $false).Count -eq 0 -and @(Get-GapsioAgentFindings -Agents @() -PolicySummary @() -SecurityDefaults $true).Count -eq 0) 'Agents: no agents, no findings (no finding for an empty entry)'
    # Passive mode: Windows explains the registration, macOS/Linux the enforcement level; no empty brackets
    $pm = { param($os, $av, $mode = '1') $d = New-GapsioDevice -Id 'p1' -Name 'P-1' -Os $os; $d.avMode = $mode; $d.avModeText = 'Passive'; $d.thirdPartyAv = @($av)
        @(Get-GapsioEndpointFindings -Devices @{ p1 = $d } -PolicyExclusions @() -LocalExclusions @() -Indicators @() -Baseline @() -SettingValues @() -Asr ([pscustomobject]@{ rules = @() }) -LinuxEvents @() -Policies @() | Where-Object { $_.title.en -eq 'Microsoft Defender Antivirus in passive mode' })[0] }
    $pl = & $pm 'Linux' @(); $pw = & $pm 'Windows11' @(); $pw3 = & $pm 'Windows11' @('Contoso EDR'); $pm3 = & $pm 'macOS' @('Contoso EDR')
    & $A ($pl.severity -eq 'Critical' -and $pl.detail.en -match 'configured enforcement level' -and $pl.detail.en -notmatch '\(\)|Defendnot|EDR in block mode' -and $pl.recommendation.en -match 'real_time' -and $pl.detail.de -match 'Erzwingungsstufe' -and $pl.recommendation.de -match 'real_time') 'Passive mode on Linux: explains the enforcement level, no empty brackets, no Windows-only causes'
    & $A ($pw.detail.en -match 'Defendnot' -and $pw.detail.en -match 'ForceDefenderPassiveMode' -and $pw3.detail.en -match 'the other product \(Contoso EDR\) misses' -and $pw3.detail.en -notmatch 'ForceDefenderPassiveMode' -and $pm3.detail.en -match 'Another product is installed: Contoso EDR\.' -and $pl.key -eq (& $pm 'Linux' @('x')).key) 'Passive mode on Windows keeps its explanation; a known other product is named; the finding key does not depend on the text'
    # Office policy changes: which values count as weakening
    $w = { param($family, $cmdlet, $settings) @(Get-GapsioOfficePolicyWeakening -Family $family -Cmdlet $cmdlet -Settings $settings | ForEach-Object { $_.id }) -join ',' }
    & $A ((& $w 'AntiSpam' 'Set-HostedContentFilterPolicy' ([ordered]@{ HighConfidencePhishAction = 'MoveToJmf'; PhishSpamAction = 'Quarantine'; SpamAction = 'AddXHeader'; PhishZapEnabled = '$false' })) -eq 'hcPhishNotQuarantined,spamStaysInInbox,zapOff') 'Anti-spam: high confidence phish not quarantined, spam left in the inbox, ZAP off'
    & $A ((& $w 'AntiSpam' 'Set-HostedContentFilterPolicy' ([ordered]@{ HighConfidencePhishAction = 'Quarantine'; PhishSpamAction = 'Quarantine'; SpamAction = 'MoveToJmf'; ZapEnabled = 'True'; AllowedSenders = '' })) -eq '') 'Anti-spam: recommended values are not weakening'
    & $A ((& $w 'SafeLinks' 'New-SafeLinksPolicy' ([ordered]@{ EnableSafeLinksForTeams = 'False'; DoNotRewriteUrls = 'intranet.example/*' })) -eq 'safeLinksOff,safeLinksExcluded' -and (& $w 'SafeAttachments' 'Set-SafeAttachmentPolicy' ([ordered]@{ Action = 'Block'; Enable = 'True' })) -eq '') 'Safe Links and Safe Attachments rules'
    & $A ((& $w 'AllowBlockList' 'New-TenantAllowBlockListItems' ([ordered]@{ ListType = 'Url'; Block = 'True' })) -eq '' -and (& $w 'AllowBlockList' 'New-TenantAllowBlockListItems' ([ordered]@{ ListType = 'Url'; Allow = 'True' })) -eq 'allowEntry') 'Tenant Allow/Block List: block entries are fine, allow entries are not'
    & $A ((& $w 'TransportRule' 'Set-TransportRule' ([ordered]@{ SetHeaderName = 'X-MS-Exchange-Organization-SkipSafeLinksProcessing'; SetHeaderValue = '1' })) -eq 'safeBypassHeader' -and (& $w 'TransportRule' 'Remove-TransportRule' ([ordered]@{ SetSCL = '-1' })) -eq '' -and (& $w 'TransportRule' 'New-TransportRule' ([ordered]@{ SetSCL = '6' })) -eq '') 'Transport rules: bypass header and SCL -1 only on New/Set'
    & $A ((& $w 'Teams' 'Set-TeamsProtectionPolicy' ([ordered]@{ ZapEnabled = 'False' })) -eq 'teamsZapOff' -and (& $w 'PresetPolicies' 'Disable-EOPProtectionPolicyRule' ([ordered]@{})) -eq 'ruleDisabled' -and (& $w 'Dkim' 'Set-DkimSigningConfig' ([ordered]@{ Enabled = 'True' })) -eq '' -and (& $w 'AdvancedDelivery' 'New-SecOpsOverridePolicy' ([ordered]@{})) -eq 'filterBypass') 'Teams ZAP, preset policies, DKIM, advanced delivery'
    & $A ((Get-GapsioOfficePolicyFamily 'Set-AtpPolicyForO365') -eq 'GlobalSettings' -and (Get-GapsioOfficePolicyFamily 'New-QuarantinePolicy') -eq 'QuarantinePolicy' -and (Get-GapsioOfficePolicyFamily 'Set-Mailbox') -eq 'Other' -and $script:GapsioOfficePolicyChangesQuery -match 'TeamsProtectionPolicy\|' -and $script:GapsioOfficePolicyChangesQuery -notmatch 'Get-') 'Policy families from the cmdlet noun; the query covers every family'
    # Device control is not supported on servers: USB use there is listed but not a finding
    $dcs = [pscustomobject]@{ usage = 'ok'; summary = @{ assignedPolicies = 0 }; devices = @([pscustomobject]@{ deviceName = 'SRV-1'; mounts = 4; hasPolicy = $false; supported = $false }) }
    & $A (@(Get-GapsioDeviceControlFindings -DeviceControl $dcs).Count -eq 0) 'USB on a server: no device control finding'
    $dcc = [pscustomobject]@{ usage = 'ok'; summary = @{ assignedPolicies = 0 }; devices = @([pscustomobject]@{ deviceName = 'PC-1'; mounts = 4; hasPolicy = $false; supported = $true }) }
    & $A (@(Get-GapsioDeviceControlFindings -DeviceControl $dcc)[0].detail.en -match 'No such policy is assigned in Intune at all') 'No device control policy at all is called out'
    & $A (@(Get-GapsioDetectionRuleFindings -Detections ([pscustomobject]@{ status = 'failed'; rules = @() })).Count -eq 0) 'Detection rules could not be read: no findings'
} ${function:Assert}

Write-Host '== macOS/Linux platform (unit)' -ForegroundColor Cyan
& $mod {
    param($A)
    $devs = @{}
    $mk = { param($id, $os, $ver, $mb, $checks) $d = New-GapsioDevice -Id $id -Name $id -Os $os; $d.agentVersion = $ver; $d.managedBy = $mb; foreach ($k in $checks.Keys) { $d.checks[$k] = $checks[$k] }; $devs[$id] = $d }
    & $mk 'MAC-A' 'macOS' '101.2510.0001' 'Intune' @{ FullDiskAccess = 'GOOD'; SystemExtensions = 'GOOD' }
    & $mk 'MAC-B' 'macOS' '101.2503.0002' 'Jamf' @{ FullDiskAccess = 'BAD'; SystemExtensions = 'GOOD' }
    & $mk 'MAC-C' 'macOS' '101.2509.0001' 'Jamf' @{ FullDiskAccess = 'GOOD'; SystemExtensions = 'BAD' }
    & $mk 'LNX-A' 'Linux' '101.2509.0000' $null @{}
    & $mk 'LNX-B' 'Linux' '101.2406.0000' $null @{}
    & $mk 'WIN-A' 'Windows11' $null 'Intune' @{}
    $pols = @([pscustomobject]@{ id = 'p1'; name = 'Mac AV'; platforms = 'macOS' })
    $r = @(Get-GapsioPlatformFindings -Devices $devs -Policies $pols)
    & $A (@($r | Where-Object { $_.category -ne 'Platform' }).Count -eq 0) 'Platform: all findings in category Platform'
    & $A (@($r | Where-Object { $_.title.en -eq 'Defender on macOS without Full Disk Access' -and $_.deviceName -eq 'MAC-B' -and $_.severity -eq 'High' }).Count -eq 1) 'Platform: Full Disk Access missing on MAC-B only'
    & $A (@($r | Where-Object { $_.title.en -match 'system extensions not approved' -and $_.deviceName -eq 'MAC-C' }).Count -eq 1) 'Platform: system extensions on MAC-C only'
    & $A (@($r | Where-Object { $_.title.en -eq '1 macOS device(s) with a Defender agent 6+ months behind' -and $_.detail.en -match 'MAC-B \(101.2503.0002\)' -and $_.detail.en -match '101.2510.0001' }).Count -eq 1) 'Platform: macOS agent 7 months behind newest'
    & $A (@($r | Where-Object { $_.title.en -eq '1 Linux device(s) with a Defender agent 6+ months behind' -and $_.detail.en -match 'auditd' }).Count -eq 1) 'Platform: Linux agent old, auditd note for < 101.2408'
    & $A (@($r | Where-Object { $_.title.en -eq '2 Linux device(s) without an Intune Defender policy' -and $_.severity -eq 'Medium' -and $_.detail.en -match 'mdatp_managed.json' }).Count -eq 1) 'Platform: Linux without policy'
    & $A (@($r | Where-Object { $_.title.en -match 'macOS device\(s\) without an Intune Defender policy' }).Count -eq 0) 'Platform: macOS has a policy -> no finding'
    $r2 = @(Get-GapsioPlatformFindings -Devices $devs -Policies @())
    $m = @($r2 | Where-Object { $_.title.en -eq '3 macOS device(s) without an Intune Defender policy' })
    & $A ($m.Count -eq 1 -and $m[0].severity -eq 'Medium' -and $m[0].detail.en -match '2 of them are managed outside Intune \(Jamf\)') 'Platform: macOS without policy, mixed management -> Medium with Jamf note'
    $devs['MAC-A'].managedBy = 'Jamf'
    $r3 = @(Get-GapsioPlatformFindings -Devices $devs -Policies @())
    & $A (@($r3 | Where-Object { $_.title.en -eq '3 macOS device(s) without an Intune Defender policy' -and $_.severity -eq 'Low' }).Count -eq 1) 'Platform: all Macs on Jamf -> Low'
    & $A (@(Get-GapsioPlatformFindings -Devices @{ w = $devs['WIN-A'] } -Policies @()).Count -eq 0) 'Platform: Windows-only fleet -> nothing'
} ${function:Assert}

Write-Host '== Assistant (unit)' -ForegroundColor Cyan
$aiEnv = @{}; foreach ($n in 'GAPSIO_ASSISTANT', 'GAPSIO_AI_ENDPOINT', 'GAPSIO_AI_DEPLOYMENT', 'GAPSIO_AI_EMBEDDING_DEPLOYMENT', 'GAPSIO_MODULES') { $aiEnv[$n] = [Environment]::GetEnvironmentVariable($n) }
$env:GAPSIO_ASSISTANT = 'true'; $env:GAPSIO_AI_ENDPOINT = 'https://oai.contoso.example/'; $env:GAPSIO_AI_DEPLOYMENT = 'chat'; $env:GAPSIO_AI_EMBEDDING_DEPLOYMENT = ''
$env:GAPSIO_MODULES = 'endpoint,agents,access,licensing,officepreview'
# Admin views of the portal navigation (www/app.js) – the assistant may only link to views it knows
$navSource = Get-Content (Join-Path $root 'src/functionapp/www/app.js') -Raw
$navBlock = [regex]::Match($navSource, '(?s)const NAV = \[(.*?)\n  \];').Groups[1].Value
$navViews = @([regex]::Matches($navBlock, "items: \[([^\]]+)\]") | ForEach-Object { $_.Groups[1].Value -split ',' } | ForEach-Object { $_.Trim().Trim("'") } | Where-Object { $_ })
& $mod {
    param($A, $navViews)
    $origSend = ${function:Send-GapsioOpenAIRequest}; $origToken = ${function:Get-GapsioToken}
    $script:AiQueue = [System.Collections.Generic.List[object]]::new(); $script:AiBodies = [System.Collections.Generic.List[object]]::new()
    function script:Get-GapsioToken { param($Resource) 'test-token' }
    function script:Send-GapsioOpenAIRequest { param($Uri, $Token, $Json, $TimeoutSec) $script:AiBodies.Add(($Json | ConvertFrom-Json -Depth 20)); $next = $script:AiQueue[0]; $script:AiQueue.RemoveAt(0); $next }
    # Shapes as Azure OpenAI returns them: a final answer has no tool_calls property at all
    $answer = { param($text) @{ ok = $true; data = ('{"model":"m","usage":{"prompt_tokens":100,"completion_tokens":20},"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":' + ($text | ConvertTo-Json) + ',"refusal":null,"annotations":[]}}]}' | ConvertFrom-Json) } }
    $toolCall = @{ ok = $true; data = ('{"model":"m","usage":{"prompt_tokens":100,"completion_tokens":20},"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"refusal":null,"annotations":[],"tool_calls":[{"id":"call_1","type":"function","function":{"name":"search_findings","arguments":"{\"severity\":\"Critical\",\"limit\":3}"}}]}}]}' | ConvertFrom-Json) }
    $limit = { param($retry) @{ ok = $false; status = 429; retryAfter = $retry; message = 'Your requests to chat for gpt-4.1-mini in swedencentral have exceeded token rate limit.' } }
    $ask = { $e = $null; $r = $null; try { $r = Invoke-GapsioAssistant -Question 'Which devices have tamper protection off?' -Lang 'en' -User 'admin@contoso.com' } catch { $e = [string]$_.Exception.Message }; @{ r = $r; e = $e } }
    try {
        $script:AiQueue.Add((& $answer '{"answer":"Two devices.","links":[{"view":"#/officechanges","label":"Policy changes"},{"view":"#/nope","label":"x"}],"sources":["snapshot"]}'))
        $x = & $ask
        & $A (-not $x.e -and $x.r.answer -eq 'Two devices.' -and @($x.r.tools).Count -eq 0 -and @($x.r.links).Count -eq 1 -and $x.r.links[0].view -eq '#/officechanges') "Direct answer without a tool call is returned (was a crash); only known views are linked ($($x.e))"
        & $A ($script:AiBodies[0].messages[0].content -match '#/officequarantine => ' -and $script:AiBodies[0].messages[0].content -match 'Module officepreview: snapshot of \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC summary=' -and @($script:AiBodies[0].tools).Count -ge 5 -and $script:AiBodies[0].response_format.type -eq 'json_object') 'The model gets the view list, the module summaries with unambiguous dates and the tools; answers are requested as JSON'

        $script:AiBodies.Clear(); $script:AiQueue.Add($toolCall); $script:AiQueue.Add((& $answer '{"answer":"Found.","links":[],"sources":["snapshot"]}'))
        $x = & $ask
        & $A (-not $x.e -and $x.r.answer -eq 'Found.' -and @($x.r.tools).Count -eq 1 -and $x.r.tools[0].name -eq 'search_findings' -and $x.r.tools[0].ok -and $script:AiBodies.Count -eq 2 -and @($script:AiBodies[1].messages | Where-Object role -eq 'tool').Count -eq 1 -and $x.r.usage.prompt -eq 200) "Tool call, then the answer: the tool runs once and its result goes back to the model ($($x.e))"

        $script:AiQueue.Add((& $limit 0)); $script:AiQueue.Add((& $answer '{"answer":"Late.","links":[],"sources":[]}'))
        $x = & $ask
        & $A (-not $x.e -and $x.r.answer -eq 'Late.' -and $script:AiQueue.Count -eq 0) "Rate limit with a short wait is retried once ($($x.e))"

        $script:AiQueue.Add((& $limit 0)); $script:AiQueue.Add((& $limit 0))
        $x = & $ask
        & $A ($x.e -match "^Azure OpenAI rate limit: the deployment 'chat' has too few tokens per minute" -and $x.e -match 'raise the capacity' -and $x.e -match 'exceeded token rate limit\.\]$' -and $script:AiQueue.Count -eq 0) 'Rate limit twice: one clear message that says what to do'

        $script:AiQueue.Add((& $limit 55))
        $sw = [System.Diagnostics.Stopwatch]::StartNew(); $x = & $ask
        & $A ($x.e -match '^Azure OpenAI rate limit' -and $script:AiQueue.Count -eq 0 -and $sw.Elapsed.TotalSeconds -lt 10) 'Rate limit with a long wait: no retry, no waiting'

        $script:AiQueue.Add(@{ ok = $false; status = 404; retryAfter = $null; message = 'The API deployment for this resource does not exist.' })
        $x = & $ask
        & $A ($x.e -eq 'Azure OpenAI chat/completions failed: The API deployment for this resource does not exist.') 'Other errors keep the message of the service'

        # --- answers the model cuts short or leaves empty ---
        $script:AiQueue.Add(@{ ok = $true; data = ('{"model":"m","choices":[{"finish_reason":"content_filter","message":{"role":"assistant","content":null}}]}' | ConvertFrom-Json) })
        $x = & $ask
        & $A ($x.e -match '^The model returned no answer \(finish reason: content_filter\)') 'No answer from the model is an error with the reason, not an empty reply'
        $script:AiQueue.Add(@{ ok = $true; data = ('{"model":"m","choices":[{"finish_reason":"length","message":{"role":"assistant","content":"{\"answer\":\"First line.\\nSecond li"}}]}' | ConvertFrom-Json) })
        $x = & $ask
        & $A (-not $x.e -and $x.r.answer -eq "First line.`nSecond li …" -and @($x.r.links).Count -eq 0) "An answer cut off at the token limit shows its text, not raw JSON ($($x.r.answer))"
        $script:AiBodies.Clear(); $script:AiQueue.Add($toolCall); $script:AiQueue.Add((& $answer '{"answer":"x","links":[],"sources":[]}'))
        $null = & $ask
        & $A (@($script:AiBodies | Where-Object { $_.response_format.type -ne 'json_object' }).Count -eq 0 -and @($script:AiBodies[1].messages | Where-Object role -eq 'tool')[0].content -match '"state=last known|"total":') 'Every round asks for JSON; the tool result is passed on'

        # --- what the model sees: dates, devices, findings ---
        & $A ((ConvertTo-GapsioAssistantTime '11/02/2026 00:43:59') -eq '2026-11-02 00:43 UTC' -and (ConvertTo-GapsioAssistantTime ([datetime]::new(2026, 11, 2, 0, 43, 59, [DateTimeKind]::Utc))) -eq '2026-11-02 00:43 UTC' -and (ConvertTo-GapsioAssistantTime '2026-11-02T00:43:59.15Z') -eq '2026-11-02 00:43 UTC' -and $null -eq (ConvertTo-GapsioAssistantTime $null) -and $null -eq (ConvertTo-GapsioAssistantTime '')) 'Dates for the model are always yyyy-MM-dd HH:mm UTC (no month/day confusion)'
        $dv = ConvertTo-GapsioAssistantDevice -Device ([ordered]@{ deviceId = 'x1'; deviceName = 'PC-1'; os = 'Windows11'; osVersion = ''; lastUser = $null; lastSeen = '11/02/2026 00:43:59'; reporting = 'False'; avModeText = 'Active'; checks = [ordered]@{ TamperProtection = 'BAD'; RealtimeProtection = 'GOOD'; NetworkProtection = 'BAD' }; asrBelowMinimum = 18; localExclusions = 0; localExclusionsHighRisk = $false })
        & $A ($dv.reporting -like 'not reporting*' -and $dv.lastSeen -eq '2026-11-02 00:43 UTC' -and ($dv.failedChecks -join ',') -eq 'TamperProtection,NetworkProtection' -and $dv.asrRulesBelowTarget -eq 18 -and $dv.localExclusions -eq 0 -and -not $dv.Contains('osVersion') -and -not $dv.Contains('lastUser') -and -not $dv.Contains('exposure')) 'Device record for the model: real field names, failed checks, not-reporting marker, empty values left out'
        & $A ((ConvertTo-GapsioAssistantDevice -Device ([pscustomobject]@{ deviceId = 'x2'; deviceName = 'PC-2'; reporting = $true; checks = [pscustomobject]@{ TamperProtection = 'GOOD' } })).reporting -eq 'reporting' -and (ConvertTo-GapsioAssistantDevice -Device ([pscustomobject]@{ deviceId = 'x3'; reporting = $null })).reporting -eq 'unknown') 'Device record: reporting and unknown'
        $ft = New-GapsioFinding -Severity 'High' -Category 'Device' -Title (New-GapsioText 'Tamper Protection not active' 'Tamper Protection nicht aktiv') -Detail (New-GapsioText ('d' * 300) 'x') -Recommendation (New-GapsioText 'Turn it on.' 'Einschalten.') -Subject 'tp' -DeviceId 'x1' -DeviceName 'PC-1'
        $ft | Add-Member -NotePropertyName stale -NotePropertyValue $true
        $full = Get-GapsioAssistantFindingText -Finding $ft -Lang 'en'; $brief = Get-GapsioAssistantFindingText -Finding $ft -Lang 'en' -Short
        & $A ($full -match 'state=last known \(the device is not reporting\)' -and $full -match 'fix=Turn it on\.' -and $full -match 'subject=tp' -and $brief -notmatch 'fix=|subject=' -and $brief -match 'detail=d{160}…' -and (Get-GapsioAssistantFindingText -Finding $ft -Lang 'de') -match 'Tamper Protection nicht aktiv') 'Finding line: last-known-state marker, short form for the context, language'
        $ctx = Get-GapsioAssistantContext -Question 'Why is WIN-01 flagged?' -Lang 'en'
        & $A ($ctx.Length -le 12600 -and $ctx.IndexOf("Devices matching 'WIN-01'") -gt 0 -and $ctx.IndexOf("Devices matching 'WIN-01'") -lt $ctx.IndexOf('Top findings (') -and $ctx -match '"deviceName":"WIN-01","os":"Windows11"' -and $ctx -match 'Top findings \(\d+ of \d+, highest severity first; use search_findings' -and $ctx -notmatch '\d{2}/\d{2}/\d{4}') "Context: the devices the question names come before the findings, whole lines only, within the budget ($($ctx.Length) characters)"
        $sd = Invoke-GapsioAssistantTool -Name 'search_devices' -Arguments ([pscustomobject]@{ query = 'WIN-01' }) -Lang 'en'
        & $A ($sd.returned -eq 1 -and $sd.devices[0].deviceName -eq 'WIN-01' -and $sd.devices[0].os -eq 'Windows11' -and $sd.devices[0].Contains('failedChecks') -and $sd.devices[0].reporting -eq 'reporting') 'Tool search_devices returns the compact device record'
        $gd = Invoke-GapsioAssistantTool -Name 'get_device' -Arguments ([pscustomobject]@{ name = 'WIN-01' }) -Lang 'en'
        & $A ($gd.device -match '"deviceName":"WIN-01"' -and $gd.device -notmatch '\d{2}/\d{2}/\d{4} \d{2}:' -and $gd.device -notmatch '"_filter"|"fp":') 'Tool get_device: stored record without internal fields and without culture-formatted dates'
        # A name that is also the start of other names (WIN-01, WIN-010): the exact match wins
        $origSearch = ${function:Search-GapsioDevices}
        try {
            function script:Search-GapsioDevices { param([string]$Query, [switch]$IssuesOnly, [int]$Page, [int]$Size) [ordered]@{ total = 2; rows = @([pscustomobject]@{ deviceId = 'd-x10'; deviceName = 'WIN-010' }, [pscustomobject]@{ deviceId = 'd-win1'; deviceName = 'WIN-01' }) } }
            $gd = Invoke-GapsioAssistantTool -Name 'get_device' -Arguments ([pscustomobject]@{ name = 'WIN-01' }) -Lang 'en'
            & $A ($gd.device -match '"deviceName":"WIN-01"' -and $gd.device -notmatch 'WIN-010') 'Tool get_device: the exact name wins when the search also finds longer names'
        }
        finally { ${function:script:Search-GapsioDevices} = $origSearch }

        # --- live tools: a failed query is an error, an empty tenant is not "healthy" ---
        $tl = Invoke-GapsioAssistantTool -Name 'tenant_live_summary' -Arguments ([pscustomobject]@{}) -Lang 'en'
        & $A ($tl.note -match '^NO onboarded device reported in the last 7 days' -and $tl.source -match 'last 7 days') 'Live summary without reporting devices says so instead of showing empty numbers'
        $origHunt = ${function:Invoke-GapsioHunting}
        function script:Invoke-GapsioHunting { param($Query, $Timespan) throw [System.Exception]::new('HTTP 500 for POST runHuntingQuery :: test') }
        try {
            $tl = Invoke-GapsioAssistantTool -Name 'tenant_live_summary' -Arguments ([pscustomobject]@{}) -Lang 'en'
            $dl = Invoke-GapsioAssistantTool -Name 'device_live_status' -Arguments ([pscustomobject]@{ deviceName = 'WIN-01' }) -Lang 'en'
            & $A ($tl.devices.error -match '^This live query failed: HTTP 500' -and $tl.alerts.error -and $tl.topFailedSecureConfiguration.error -and -not $tl.Contains('note') -and $dl.device.error -match '^This live query failed:' -and $dl.alertsLast7d.error -and -not $dl.Contains('note')) 'A failed live query is reported as failed for that part – not as "nothing found"'
        }
        finally { Set-Item function:script:Invoke-GapsioHunting $origHunt }
        & $A ((Invoke-GapsioAssistantTool -Name 'device_live_status' -Arguments ([pscustomobject]@{ deviceName = 'x"; drop' }) -Lang 'en').error -eq 'invalid device name') 'Live device status rejects names that are not host names'

        # --- links ---
        $views = @($script:GapsioAssistantViews | ForEach-Object { $_.view }) + @('device', 'devices')
        $lk = { param($v) Resolve-GapsioAssistantLink -View $v -Allowed $views }
        & $A ((& $lk '#/device?id=d-win1') -eq 'device?id=d-win1' -and (& $lk '#/device?id=WIN-01') -eq 'devices?q=WIN-01' -and (& $lk 'devices?id=d-win1') -eq 'device?id=d-win1' -and (& $lk '/devices?q=WIN') -eq 'devices?q=WIN' -and (& $lk '#/device') -eq 'devices') 'Device links: an ID that exists opens the device, a name becomes a search, the wrong route is corrected'
        & $A ((& $lk '#/findings') -eq 'findings' -and (& $lk '#/officequarantine') -eq 'officequarantine' -and $null -eq (& $lk '#/nope') -and $null -eq (& $lk '#/findings"><script>') -and $null -eq (& $lk 'https://evil.example/') -and $null -eq (& $lk '')) 'Other links: known views only, nothing that is not a route'

        # --- knowledge index ---
        $kc = @(Get-GapsioKnowledgeSources)
        $asrChunk = @($kc | Where-Object { $_.title -like '*Attack surface reduction (ASR) rules*' })
        & $A (@($kc | Where-Object { $_.source -eq 'config/mdav-baseline.json' }).Count -ge 60 -and @($kc | Where-Object { $_.title -eq 'Baseline › Tamper Protection enabled (Windows)' -and $_.text -match 'Why: Tamper Protection prevents' -and $_.text -match 'DE: Tamper Protection verhindert' -and $_.text -match 'How to fix:' }).Count -eq 1) "Knowledge: every baseline check is a section with its rationale and fix in both languages ($(@($kc | Where-Object { $_.source -eq 'config/mdav-baseline.json' }).Count))"
        & $A ($asrChunk.Count -eq 1 -and @($asrChunk[0].text -split "`n" | Where-Object { $_ -like '- *minimum *' }).Count -eq @($script:GapsioAsrRules).Count -and $asrChunk[0].text -match '- Block abuse of exploited vulnerable signed drivers: minimum Block') 'Knowledge: one section lists all ASR rules with their expected mode'
        & $A (@('docs/office-preview.md', 'docs/licensing.md', 'docs/compliance.md', 'docs/purview-preview.md', 'docs/installation.md', 'docs/agents.md') | Where-Object { $src = $_; -not @($kc | Where-Object { $_.source -eq $src }).Count } | Measure-Object | ForEach-Object { $_.Count -eq 0 }) 'Knowledge: the module pages (Office, Licensing, Purview, Agents), compliance and installation are included'

        $env:GAPSIO_AI_EMBEDDING_DEPLOYMENT = 'embed'
        $script:GapsioAssistantIndexCache = $null; $script:Blobs.Remove('state/assistant-index.json') | Out-Null
        $script:EmbedCalls = 0; $script:EmbedFail = $true
        function script:Send-GapsioOpenAIRequest {
            param($Uri, $Token, $Json, $TimeoutSec)
            if ($Uri -notmatch '/embeddings\?') { $script:AiBodies.Add(($Json | ConvertFrom-Json -Depth 20)); $next = $script:AiQueue[0]; $script:AiQueue.RemoveAt(0); return $next }
            $script:EmbedCalls++
            if ($script:EmbedFail) { return @{ ok = $false; status = 429; retryAfter = 55; message = 'Requests to the Embeddings_Create Operation have exceeded token rate limit.' } }
            # three dimensions: is the text about tamper protection, about quarantine, or about something else
            $inputs = @(($Json | ConvertFrom-Json).input)
            $data = for ($i = 0; $i -lt $inputs.Count; $i++) { $t = [string]$inputs[$i]; [pscustomobject]@{ index = $i; embedding = @($(if ($t -match '(?i)tamper') { 1.0 } else { 0.0 }), $(if ($t -match '(?i)quarantine') { 1.0 } else { 0.0 }), 0.2) } }
            @{ ok = $true; data = [pscustomobject]@{ data = @($data) } }
        }
        $ix = Update-GapsioAssistantIndex 3>$null
        $kw = @(Search-GapsioKnowledge -Query 'tamper protection' -Top 3 3>$null)
        & $A ($ix.embedded -eq $false -and $ix.embedError -match 'rate limit' -and $ix.count -eq $kc.Count -and $kw.Count -eq 3 -and $kw[0].title -match 'Tamper' -and $script:Blobs.ContainsKey('state/assistant-index.json')) "Embedding fails (rate limit): the index is built without vectors and the search answers by keywords ($($kw[0].title))"
        $n = $script:EmbedCalls; $null = Update-GapsioAssistantIndex 3>$null; $script:GapsioAssistantIndexCache = $null; $null = Update-GapsioAssistantIndex 3>$null
        & $A ($script:EmbedCalls -eq $n) 'A keyword-only index is kept for a while – the embedding is not retried on every question'
        $script:EmbedFail = $false; $script:EmbedCalls = 0
        $ix = Update-GapsioAssistantIndex -Force
        $sem = @(Search-GapsioKnowledge -Query 'Why is tamper protection needed?' -Top 3)
        $semQ = @(Search-GapsioKnowledge -Query 'quarantine' -Top 2)
        & $A ($ix.embedded -eq $true -and -not $ix.embedError -and $script:EmbedCalls -le [Math]::Ceiling($kc.Count / 64) + 2 -and $sem.Count -eq 3 -and @($sem | Where-Object { $_.title -notmatch 'Tamper' -and $_.text -notmatch '(?i)tamper' }).Count -eq 0 -and $sem[0].score -gt 0.9 -and $semQ[0].text -match '(?i)quarantine') "Embedding works: semantic search finds the sections by meaning, in a handful of requests ($($script:EmbedCalls) calls, top: $($sem[0].title))"
        $n = $script:EmbedCalls; $script:Blobs.Remove('state/assistant-index.json') | Out-Null; $null = Search-GapsioKnowledge -Query 'tamper' -Top 1
        & $A ($script:EmbedCalls -eq $n + 1) 'The index is kept in memory: a search embeds the question only and does not load or rebuild the index'
        $stored = $null; $script:GapsioAssistantIndexCache = $null
        $null = Update-GapsioAssistantIndex -Force; $stored = $script:Blobs['state/assistant-index.json'] | ConvertFrom-Json
        $script:GapsioAssistantIndexCache = $null; $n = $script:EmbedCalls
        $fromBlob = @(Search-GapsioKnowledge -Query 'tamper' -Top 1)
        & $A ($stored.embedded -eq $true -and $stored.count -eq $kc.Count -and $fromBlob[0].score -gt 0.9 -and $script:EmbedCalls -eq $n + 1) 'A new worker loads the stored index instead of embedding everything again'
        $env:GAPSIO_AI_EMBEDDING_DEPLOYMENT = ''; $script:GapsioAssistantIndexCache = $null

        & $A ((Get-GapsioAssistantSnapshotName -Module 'purviewpreview') -eq 'purview-preview-latest.json' -and (Get-GapsioAssistantSnapshotName -Module 'officepreview') -eq 'officepreview-latest.json') 'Snapshot names per module'
        $known = @($script:GapsioAssistantViews | ForEach-Object { $_.view })
        $unknown = @($navViews | Where-Object { $_ -notin $known -and $_ -notin 'mine', 'purviewdevices', 'purviewlicensing', 'purviewaccess', 'purviewhunting' })
        & $A ($navViews.Count -ge 25 -and $unknown.Count -eq 0) "The assistant knows every admin view of the portal navigation (missing: $($unknown -join ', '))"
    }
    finally { Set-Item function:script:Send-GapsioOpenAIRequest $origSend; Set-Item function:script:Get-GapsioToken $origToken }
} ${function:Assert} $navViews
# The HTTP route: admins only, POST with the request header, JSON in and out
$origAi = & $mod { @{ send = ${function:Send-GapsioOpenAIRequest}; token = ${function:Get-GapsioToken} } }
& $mod {
    function script:Get-GapsioToken { param($Resource) 'test-token' }
    function script:Send-GapsioOpenAIRequest { param($Uri, $Token, $Json, $TimeoutSec) @{ ok = $true; data = ('{"model":"m","usage":{"prompt_tokens":10,"completion_tokens":2},"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"answer\":\"Hello.\",\"links\":[{\"view\":\"#/findings\",\"label\":\"Findings\"}],\"sources\":[\"snapshot\"]}"}}]}' | ConvertFrom-Json) } }
}
try {
    $askBody = @{ question = 'Hello'; history = @(@{ role = 'user'; content = 'earlier' }, @{ role = 'assistant'; content = 'reply' }); lang = 'de' } | ConvertTo-Json -Depth 5
    $r = Call 'assistant' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body $askBody
    $rb = $r.Body | ConvertFrom-Json
    Assert ([int]$r.StatusCode -eq 200 -and $rb.answer -eq 'Hello.' -and $rb.links[0].view -eq '#/findings' -and $rb.sources[0] -eq 'snapshot' -and $rb.usage.prompt -eq 10) "api/assistant answers an admin's question as JSON ($([int]$r.StatusCode))"
    $r = Call 'assistant' -Method 'POST' -Principal $adminP -Body $askBody; Assert ([int]$r.StatusCode -eq 400) 'api/assistant without the request header is rejected'
    $r = Call 'assistant' -Method 'POST' -Principal $userP -Headers @{ 'X-Gapsio' = '1' } -Body $askBody; Assert ([int]$r.StatusCode -eq 403) 'api/assistant is for admins only'
    $r = Call 'assistant' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body '{"question":"   "}'; Assert ([int]$r.StatusCode -eq 400) 'api/assistant rejects an empty question'
    $r = Call 'me' -Principal $adminP; Assert (($r.Body | ConvertFrom-Json).features.assistant -eq $true -or ($r.Body | ConvertFrom-Json).assistant -eq $true) 'api/me tells the portal that the assistant is on'
    $env:GAPSIO_ASSISTANT = 'false'
    $r = Call 'assistant' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body $askBody; Assert ([int]$r.StatusCode -eq 404) 'api/assistant answers 404 when the assistant is switched off'
}
finally { & $mod { param($o) Set-Item function:script:Send-GapsioOpenAIRequest $o.send; Set-Item function:script:Get-GapsioToken $o.token } $origAi }
# The doc pages the assistant searches are copies of docs/ – they must not drift
$global:LASTEXITCODE = 0
$syncOut = & (Join-Path $root 'build/Sync-GapsioKnowledge.ps1') -Check 6>&1
Assert ($LASTEXITCODE -eq 0) "The assistant's doc copies match docs/ ($syncOut)"
foreach ($n in $aiEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $aiEnv[$n]) }

Write-Host '== Versions and update check' -ForegroundColor Cyan
& $mod {
    param($A)
    & $A ((Get-GapsioVersion) -eq (Get-Module Gapsio).Version.ToString()) 'Get-GapsioVersion = ModuleVersion of Gapsio.psd1'
    & $A ((Compare-GapsioVersion 'v0.10.0' '0.9.3') -eq 1 -and (Compare-GapsioVersion '0.4.0' 'v0.4.0') -eq 0 -and (Compare-GapsioVersion '0.4.0-rc.1' '0.4.1') -eq -1) 'Compare-GapsioVersion handles v prefix, numeric order and pre-release suffix'
    $env:GAPSIO_UPDATE_CHECK = $null; $env:GAPSIO_UPDATE_REPOSITORY = 'OWNER/gapsio'
    & $A ($null -eq (Update-GapsioReleaseInfo -Force)) 'Update check skipped while the repository is a placeholder'
    $env:GAPSIO_UPDATE_REPOSITORY = 'contoso/gapsio'; $env:GAPSIO_UPDATE_CHECK = 'false'
    & $A ($null -eq (Update-GapsioReleaseInfo -Force)) 'GAPSIO_UPDATE_CHECK=false disables the update check'
    $env:GAPSIO_UPDATE_CHECK = $null
    $script:ghCalls = 0
    function Invoke-RestMethod { param($Uri, $Headers, $TimeoutSec) $script:ghCalls++; [pscustomobject]@{ tag_name = 'v9.9.9'; html_url = 'https://github.com/contoso/gapsio/releases/tag/v9.9.9'; published_at = '2026-11-01T00:00:00Z'; uri = $Uri } }
    $u = Update-GapsioReleaseInfo -Force
    & $A ($u.available -and $u.latest -eq '9.9.9' -and $u.current -eq (Get-GapsioVersion)) "Newer release detected ($($u.latest))"
    $u2 = Update-GapsioReleaseInfo
    & $A ($script:ghCalls -eq 1 -and $u2.latest -eq '9.9.9') 'Release info is cached for a day (no second GitHub call)'
    Remove-Item function:Invoke-RestMethod
    $env:GAPSIO_UPDATE_REPOSITORY = $null; $env:GAPSIO_UPDATE_CHECK = 'false'
} ${function:Assert}
$r = Call 'me' -Principal $adminP; $me = $r.Body | ConvertFrom-Json
Assert ($me.version -and $me.update.available -and $me.update.latest -eq '9.9.9') 'api/me returns version and update info for admins'
$r = Call 'me' -Principal $userP; $me = $r.Body | ConvertFrom-Json
Assert ($null -eq $me.update) 'api/me hides update info from non-admins'
$tmpZip = Join-Path ([IO.Path]::GetTempPath()) "gapsio-pkg-$([guid]::NewGuid().ToString('n')).zip"
& (Join-Path $root 'build/New-GapsioPackage.ps1') -OutFile $tmpZip 6>$null | Out-Null
Assert ((Get-GapsioPackageVersion -Path $tmpZip) -eq (Import-PowerShellDataFile (Join-Path $root 'src/functionapp/Modules/Gapsio/Gapsio.psd1')).ModuleVersion) 'Get-GapsioPackageVersion reads the version from the function package'
Remove-Item $tmpZip -Force
$exp = [DateTime]::UtcNow.AddDays(14).ToString('yyyy-MM-dd')
$r = Call 'acceptances' -Method 'POST' -Principal $adminP -Body (@{ key = 'abcd1234'; kind = 'exclusion'; module = 'endpoint'; title = 'powershell.exe'; justification = 'Required by the build agent until Q3'; owner = 'Build team'; expires = $exp } | ConvertTo-Json)
Assert ([int]$r.StatusCode -eq 400) 'POST acceptances without X-Gapsio is rejected'
$r = Call 'acceptances' -Method 'POST' -Principal $userP -Headers @{ 'X-Gapsio' = '1' } -Body '{}'
Assert ([int]$r.StatusCode -eq 403) 'Non-admin cannot accept risks'
$r = Call 'acceptances' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body (@{ key = 'abcd1234'; kind = 'exclusion'; module = 'endpoint'; title = 'powershell.exe'; justification = 'Required by the build agent until Q3'; owner = 'Build team'; expires = $exp } | ConvertTo-Json)
Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).acceptance.acceptedBy -eq 'u-alice@contoso.com') "POST acceptances stores the acceptance ($($r.StatusCode))"
$r = Call 'acceptances' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body '{"key":"abcd1234","justification":"x","owner":"y","expires":"2099-01-01"}'
Assert ([int]$r.StatusCode -eq 400) 'Invalid acceptance -> 400'
$r = Call 'acceptances' -Principal $adminP; $acc = ($r.Body | ConvertFrom-Json).acceptances
Assert (@($acc | Where-Object { $_.key -eq 'abcd1234' -and $_.active }).Count -eq 1) 'GET acceptances with active flag'
$r = Call 'acceptances/revoke' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body '{"key":"abcd1234"}'
$r = Call 'acceptances' -Principal $adminP; $acc = ($r.Body | ConvertFrom-Json).acceptances
Assert (@($acc | Where-Object { $_.key -eq 'abcd1234' -and -not $_.active -and $_.revokedBy }).Count -eq 1) 'Revoke via API'
$r = Call 'acceptances' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body (@{ key = 'abcd1234'; kind = 'exclusion'; module = 'endpoint'; title = 'powershell.exe'; justification = 'Permanent: signed build tooling'; owner = 'Build team'; expires = $null } | ConvertTo-Json)
Assert ([int]$r.StatusCode -eq 200 -and $null -eq ($r.Body | ConvertFrom-Json).acceptance.expires) 'POST acceptances: unlimited exception (expires null)'
$r = Call 'acceptances' -Principal $adminP; $acc = ($r.Body | ConvertFrom-Json).acceptances
Assert (@($acc | Where-Object { $_.key -eq 'abcd1234' -and $_.active -and $null -eq $_.expires }).Count -eq 1) 'GET acceptances: unlimited exception is active'
$r = Call 'directory/search' -Principal $userP -Query @{ q = 'Ali' }; Assert ([int]$r.StatusCode -eq 403) 'directory/search: admins only'
$r = Call 'directory/search' -Principal $adminP -Query @{ q = 'Ali' }; $ds = $r.Body | ConvertFrom-Json
Assert ([int]$r.StatusCode -eq 200 -and @($ds.results).Count -eq 1 -and $ds.results[0].type -eq 'user' -and $ds.results[0].mail -eq 'alice@contoso.com') "directory/search finds Alice ($($r.Body))"
$r = Call 'directory/search' -Principal $adminP -Query @{ q = 'Helpdesk' }; $ds = $r.Body | ConvertFrom-Json
Assert (@($ds.results).Count -eq 2 -and @($ds.results | Where-Object { $_.type -eq 'group' }).Count -eq 2) 'directory/search finds groups'
$r = Call 'assignments' -Method 'POST' -Principal $adminP -Body '{"key":"abcd1234","assignee":{"type":"email","mail":"ops@contoso.com"}}'
Assert ([int]$r.StatusCode -eq 400) 'POST assignments without X-Gapsio is rejected'
$r = Call 'assignments' -Method 'POST' -Principal $userP -Headers @{ 'X-Gapsio' = '1' } -Body '{}'; Assert ([int]$r.StatusCode -eq 403) 'Non-admin cannot assign'
$r = Call 'assignments' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body (@{ key = 'abcd1234'; kind = 'exclusion'; module = 'endpoint'; title = 'powershell.exe'; assignee = @{ type = 'group'; id = 'g1'; displayName = 'Helpdesk-Team' }; note = 'Review' } | ConvertTo-Json)
Assert ([int]$r.StatusCode -eq 200 -and ($r.Body | ConvertFrom-Json).assignment.assignee.type -eq 'group' -and ($r.Body | ConvertFrom-Json).assignment.assignedBy -eq 'u-alice@contoso.com') "POST assignments stores the assignment ($($r.Body))"
$r = Call 'assignments' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body '{"key":"abcd1234","assignee":{"type":"email","mail":"nope"}}'; Assert ([int]$r.StatusCode -eq 400) 'Invalid assignee -> 400'
$r = Call 'assignments' -Principal $adminP; Assert (@(($r.Body | ConvertFrom-Json).assignments | Where-Object { $_.key -eq 'abcd1234' }).Count -eq 1) 'GET assignments'
$r = Call 'assignments/clear' -Method 'POST' -Principal $adminP -Headers @{ 'X-Gapsio' = '1' } -Body '{"key":"abcd1234"}'
$r = Call 'assignments' -Principal $adminP; Assert ([int]$r.StatusCode -eq 200 -and @(($r.Body | ConvertFrom-Json).assignments | Where-Object { $_.key -eq 'abcd1234' }).Count -eq 0) 'Clear assignment via API'
$r = Call 'acceptances/log' -Principal $adminP; $lg = $r.Body | ConvertFrom-Json
Assert ($lg[0].action -eq 'unassign' -and $lg[1].action -eq 'assign' -and $lg[1].assignee.displayName -eq 'Helpdesk-Team') 'Audit log via API includes assign/unassign'
$env:GAPSIO_MODULES = $null
$r = Call 'access' -Principal $adminP; Assert ([int]$r.StatusCode -eq 404) 'Default: access module off -> 404'
$r = Call 'access/me' -Principal $userP; Assert ([int]$r.StatusCode -eq 404) 'Default: my access off -> 404'
$r = Call 'me' -Principal $adminP; $me = $r.Body | ConvertFrom-Json; Assert ((@($me.modules) -join ',') -eq 'endpoint,agents') "Default modules endpoint,agents, is $(@($me.modules) -join ',')"
$queue.Clear(); $r = Call 'run' -Method 'POST' -Principal $adminP -Query @{ module = 'access' } -Headers @{ 'X-Gapsio' = '1' }; $qm = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(([xml]$queue[0]).QueueMessage.MessageText)) | ConvertFrom-Json; Assert ($qm.module -eq 'all') 'Disabled module becomes all'
$histBefore = @($blobs['state/endpoint-changes.json'] | ConvertFrom-Json -Depth 64).Count
$res = Invoke-GapsioCollection -Module 'all' 6>$null 3>$null; Assert ((@($res | ForEach-Object module) -join ',') -eq 'endpoint,agents') "all = enabled modules only, is $(@($res | ForEach-Object module) -join ',')"
$histAfter = @($blobs['state/endpoint-changes.json'] | ConvertFrom-Json -Depth 64).Count
Assert ($histBefore -ge 2 -and $histAfter -ge $histBefore) "Change history survives further runs regardless of culture ($histBefore -> $histAfter, culture $([Globalization.CultureInfo]::CurrentCulture.Name))"
& $mod {
    param($A)
    $saved = [Globalization.CultureInfo]::CurrentCulture
    [Globalization.CultureInfo]::CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('de-DE')
    try {
        $dt = ('{"at":"2026-10-30T22:47:14.0000000Z"}' | ConvertFrom-Json).at
        & $A ($dt -is [datetime] -and (ConvertTo-GapsioUtc $dt).Hour -eq 22) 'ConvertTo-GapsioUtc: deserialized DateTime kept as UTC under de-DE'
        & $A ((ConvertTo-GapsioUtc '2026-10-30').Day -eq 30 -and (Test-GapsioAcceptanceActive ([pscustomobject]@{ expires = '2099-10-30' }))) 'ConvertTo-GapsioUtc / acceptance expiry: ISO date culture-independent'
    }
    finally { [Globalization.CultureInfo]::CurrentCulture = $saved }
} ${function:Assert}
# Findings rollup: the same per-device finding on more devices than the threshold becomes one finding
& $mod {
    param($A)
    $many = @(1..250 | ForEach-Object { New-GapsioFinding -Severity 'High' -Category 'Device' -Title (New-GapsioText "Tamper Protection off on PC-$_" "Tamper Protection aus auf PC-$_") -Detail (New-GapsioText "PC-$_ reports BAD." "PC-$_ meldet BAD.") -Recommendation (New-GapsioText 'Fix' 'Beheben') -Subject 'tamper-off' -DeviceId "d$_" -DeviceName "PC-$_" })
    $few = @(1..3 | ForEach-Object { New-GapsioFinding -Severity 'Medium' -Category 'Device' -Title (New-GapsioText "Local exclusion on PC-$_" "Lokale Exclusion auf PC-$_") -Detail (New-GapsioText 'x' 'x') -DeviceId "d$_" -DeviceName "PC-$_" })
    $global = New-GapsioFinding -Severity 'Critical' -Category 'Policy' -Title (New-GapsioText 'Cloud protection off' 'Cloud-Schutz aus') -Detail (New-GapsioText 'x' 'x')
    $m = @(Merge-GapsioDeviceFindings -Findings ($many + $few + @($global)) -Threshold 200)
    $roll = @($m | Where-Object { $_.deviceCount })
    & $A ($m.Count -eq 5 -and $roll.Count -eq 1 -and $roll[0].deviceCount -eq 250 -and @($roll[0].deviceSample).Count -eq 25) "Rollup: 250 + 3 + 1 findings -> 5 (rolled $($roll.Count), count $($roll[0].deviceCount))"
    & $A ($roll[0].title.en -eq 'Tamper Protection off on 250 devices' -and $roll[0].title.de -eq 'Tamper Protection aus auf 250 Geräten' -and $roll[0].severity -eq 'High' -and -not $roll[0].deviceId) "Rollup: title with device count ($($roll[0].title.en))"
    & $A ($roll[0].detail.en -match '250 devices are affected' -and $roll[0].detail.en -match 'and 225 more') 'Rollup: detail with sample and remainder'
    $m2 = @(Merge-GapsioDeviceFindings -Findings ($many + $few + @($global)) -Threshold 300)
    & $A ($m2.Count -eq 254 -and $m2[0].severity -eq 'Critical') 'Rollup: below the threshold findings stay per device (sorted by severity)'
    $k1 = $roll[0].key; $m3 = @(Merge-GapsioDeviceFindings -Findings ($many | Select-Object -First 220) -Threshold 200); & $A ($m3[0].key -eq $k1 -and $m3[0].fp -ne $roll[0].fp) 'Rollup: stable key, fingerprint follows the count'
} ${function:Assert}
# Paged collections: pages of GAPSIO_PAGE_SIZE, index, fingerprints, stale pages removed
& $mod {
    param($A)
    $env:GAPSIO_PAGE_SIZE = '2000'
    $items = @(1..4500 | ForEach-Object { [pscustomobject]@{ deviceId = "x$_"; deviceName = "PC-$('{0:D5}' -f $_)"; key = "k$_"; fp = "f$_"; checks = [ordered]@{ A = 'GOOD'; B = 'BAD' }; lastSeen = [datetime]::new(2026, 1, 2, 3, 4, 5, [DateTimeKind]::Utc) } })
    $m = Write-GapsioPagedCollection -Module 'unit' -Name 'devices' -Items $items -IndexColumns @('deviceId', 'deviceName', 'checks', 'lastSeen') -At 't1'
    & $A ($m.pages -eq 3 -and $m.count -eq 4500 -and $script:Blobs.ContainsKey('state/unit-devices/0002.json') -and @($script:Blobs['state/unit-devices/0002.json'] | ConvertFrom-Json).Count -eq 500) "Paged: 4500 items -> 3 pages (pages=$($m.pages))"
    $idx = @(Get-GapsioPagedIndex -Module 'unit' -Name 'devices')
    & $A ($idx.Count -eq 4500 -and $idx[2100].page -eq '1' -and $idx[0].checks -eq 'A=GOOD;B=BAD' -and $idx[0].lastSeen -eq '2026-01-02T03:04:05.0000000Z') "Paged: index rows with page and flattened values ($($idx.Count), page=$($idx[2100].page))"
    $one = Get-GapsioPagedItem -Module 'unit' -Name 'devices' -Property 'deviceId' -Value 'x4321'
    & $A ($one.deviceName -eq 'PC-04321') 'Paged: item lookup via index'
    & $A (@($script:Blobs['state/unit-devices-fp.json'] | ConvertFrom-Json).Count -eq 4500) 'Paged: fingerprint list'
    $m2 = Write-GapsioPagedCollection -Module 'unit' -Name 'devices' -Items @($items | Select-Object -First 10) -IndexColumns @('deviceId') -At 't2'
    & $A ($m2.pages -eq 1 -and -not $script:Blobs.ContainsKey('state/unit-devices/0001.json') -and -not $script:Blobs.ContainsKey('state/unit-devices/0002.json')) 'Paged: stale pages of the previous run removed'
    & $A (@(Get-GapsioPagedIndex -Module 'unit' -Name 'devices').Count -eq 10) 'Paged: index cache refreshed by snapshot time'
    $m3 = Write-GapsioPagedCollection -Module 'unit' -Name 'empty' -Items @() -At 't3'
    & $A ($m3.pages -eq 0 -and $m3.count -eq 0 -and @(Get-GapsioPagedCollection -Module 'unit' -Name 'empty').Count -eq 0) 'Paged: empty collection'
    $env:GAPSIO_PAGE_SIZE = $null
} ${function:Assert}
# Advanced Hunting sharding: result sets at the 100k-row limit are counted and re-run in hash shards
& $mod {
    param($A)
    $calls = [System.Collections.Generic.List[string]]::new()
    $script:GapsioHuntingRowLimit = 1000
    $orig = ${function:Invoke-GapsioHunting}
    ${function:Invoke-GapsioHunting} = {
        param([string]$Query, [string]$Timespan = 'P30D')
        $calls.Add($Query)
        if ($Query -match '\| summarize Rows = count\(\)$') { return @([pscustomobject]@{ Rows = 2500 }) }
        if ($Query -match '\| where hash\(DeviceId, (\d+)\) == (\d+)$') { $n = [int]$Matches[1]; $i = [int]$Matches[2]; return @(0..($n * 100) | Where-Object { ($_ % $n) -eq $i } | ForEach-Object { [pscustomobject]@{ DeviceId = "d$_" } }) }
        if ($Query -match '\| take 10$') { return @(1..10 | ForEach-Object { [pscustomobject]@{ DeviceId = "d$_" } }) }
        @(1..1000 | ForEach-Object { [pscustomobject]@{ DeviceId = "d$_" } })
    }
    try {
        Reset-GapsioWarnings
        $rows = Invoke-GapsioHuntingSharded -Query "DeviceInfo`n| project DeviceId" -Context 'test' 6>$null
        & $A ($calls.Count -eq 1 + 1 + 4) "Sharding: 1 probe + 1 count + 4 shards for 2500 rows, got $($calls.Count) calls"
        & $A ($calls[1] -like "*`n| summarize Rows = count()") 'Sharding: count query appended'
        & $A ($calls[2] -like "DeviceInfo`n| project DeviceId`n| where hash(DeviceId, 4) == 0") 'Sharding: shard predicate appended to the original query'
        & $A (@($rows).Count -eq 401 -and @($rows | Select-Object -ExpandProperty DeviceId -Unique).Count -eq 401) "Sharding: shards concatenated without duplicates ($(@($rows).Count))"
        & $A (@(Get-GapsioWarnings).Count -eq 0) 'Sharding: no warning when shards are complete'
        $small = Invoke-GapsioHuntingSharded -Query "DeviceInfo | take 10" -Context 'test'; & $A ($calls.Count -eq 7) 'Sharding: queries below the limit run once'
        $script:GapsioHuntingRowLimit = 101; $calls.Clear(); Reset-GapsioWarnings
        ${function:Invoke-GapsioHunting} = { param([string]$Query, [string]$Timespan) $calls.Add($Query); if ($Query -match 'summarize Rows') { return @([pscustomobject]@{ Rows = 150 }) }; @(1..101 | ForEach-Object { [pscustomobject]@{ DeviceId = "d$_" } }) }
        $null = Invoke-GapsioHuntingSharded -Query 'DeviceInfo' -Context 'probe' 6>$null 3>$null
        & $A (@(Get-GapsioWarnings | Where-Object { $_ -like 'probe: shard * still hit the 101-row limit*' }).Count -eq 2) 'Sharding: warning when a shard is still truncated'
    }
    finally { ${function:Invoke-GapsioHunting} = $orig; $script:GapsioHuntingRowLimit = 100000 }
    $t0 = [DateTime]::UtcNow; $script:GapsioHuntingCalls.Clear(); 1..5 | ForEach-Object { Wait-GapsioHuntingBudget }
    & $A ($script:GapsioHuntingCalls.Count -eq 5 -and ([DateTime]::UtcNow - $t0).TotalSeconds -lt 2) 'Hunting budget: no pause below the per-minute limit'
    $script:GapsioHuntingCalls.Clear()
} ${function:Assert}
$env:GAPSIO_MODULES = 'endpoint,agents,access'
$env:WEBSITE_AUTH_ENABLED = $null
$r = Call 'me' -Principal $adminP; Assert ([int]$r.StatusCode -eq 503) 'Without enabled authentication: 503 (header is not trusted)'

# ---- Office preview: anti-phish drift (settings history + outcome correlation) ----
Write-Host 'Anti-phish drift'
$apParams = ConvertFrom-GapsioAntiPhishParams -Json (@(@{Name = 'Identity'; Value = 'P' }, @{Name = 'PhishThresholdLevel'; Value = '3' }, @{Name = 'ExcludedDomains'; Value = @('a.com', 'b.com') }) | ConvertTo-Json -Compress)
Assert ($apParams.Count -eq 2 -and $apParams['PhishThresholdLevel'] -eq '3' -and $apParams['ExcludedDomains'] -eq 'a.com;b.com') 'Anti-phish: audit parameters parsed, noise dropped, arrays flattened'
Assert ((Get-GapsioAntiPhishChangeDirection -Name 'PhishThresholdLevel' -Before '3' -After '1') -eq 'weaker') 'Anti-phish: threshold 3→1 is weaker'
Assert ((Get-GapsioAntiPhishChangeDirection -Name 'PhishThresholdLevel' -Before '2' -After '4') -eq 'stronger') 'Anti-phish: threshold 2→4 is stronger'
Assert ((Get-GapsioAntiPhishChangeDirection -Name 'TargetedUserProtectionAction' -Before 'Quarantine' -After 'MoveToJmf') -eq 'weaker') 'Anti-phish: Quarantine→MoveToJmf is weaker'
Assert ((Get-GapsioAntiPhishChangeDirection -Name 'EnableSpoofIntelligence' -Before 'True' -After 'False') -eq 'weaker') 'Anti-phish: disabling spoof intelligence is weaker'
Assert ((Get-GapsioAntiPhishChangeDirection -Name 'ExcludedDomains' -Before 'a.com' -After 'a.com;b.com') -eq 'weaker') 'Anti-phish: more exclusions is weaker'
Assert ((Test-GapsioAntiPhishPolicyMatch -AuditName 'Office365 AntiPhish Default' -EventPolicy 'Office365 AntiPhish Default (Default)') -and -not (Test-GapsioAntiPhishPolicyMatch -AuditName 'Strict' -EventPolicy 'Standard Preset')) 'Anti-phish: policy name matching tolerates suffixes'
& (Get-Module Gapsio) {
    param($A)
    $origHunt = ${function:Invoke-GapsioOfficeHunting}; $origGet = ${function:Get-GapsioBlob}; $origSet = ${function:Set-GapsioBlob}
    try {
        $script:apBlobs = @{}
        ${function:Get-GapsioBlob} = { param($Container, $Name) $script:apBlobs[$Name] }
        ${function:Set-GapsioBlob} = { param($Container, $Name, $Object, $Depth = 32, $ContentType) $script:apBlobs[$Name] = ($Object | ConvertTo-Json -Depth 16 | ConvertFrom-Json -Depth 16) }
        $script:apBase = [datetime]::UtcNow.Date
        ${function:Invoke-GapsioOfficeHunting} = {
            param($Query, $Context, $Timespan)
            if ($Context -like '*changes*') {
                return @(
                    [pscustomobject]@{ Timestamp = $script:apBase.AddDays(-20); ActionType = 'New-AntiPhishPolicy'; Policy = 'Strict Phish'; Actor = 'admin@x'; Result = 'True'; Params = (@(@{Name = 'Name'; Value = 'Strict Phish' }, @{Name = 'PhishThresholdLevel'; Value = '3' }, @{Name = 'TargetedUserProtectionAction'; Value = 'Quarantine' }) | ConvertTo-Json -Compress) },
                    [pscustomobject]@{ Timestamp = $script:apBase.AddDays(-10); ActionType = 'Set-AntiPhishPolicy'; Policy = 'Strict Phish'; Actor = 'admin@x'; Result = 'True'; Params = (@(@{Name = 'Identity'; Value = 'Strict Phish' }, @{Name = 'PhishThresholdLevel'; Value = '1' }) | ConvertTo-Json -Compress) })
            }
            $rows = @()
            for ($i = 29; $i -ge 0; $i--) {
                $d = $script:apBase.AddDays(-$i); $del = if ($i -le 10) { 8 } else { 2 }
                $rows += [pscustomobject]@{ day = $d; Policy = 'Strict Phish'; Method = 'Filter'; Outcome = 'Delivered'; Confidence = 'Normal'; events = $del }
                $rows += [pscustomobject]@{ day = $d; Policy = 'Strict Phish'; Method = 'Impersonation'; Outcome = 'Quarantine'; Confidence = 'High'; events = 5 }
            }
            $rows
        }
        $r1 = Update-GapsioOfficeAntiPhishHistory
        & $A (@($r1.rows).Count -eq 2 -and @($r1.rows | Where-Object status -eq 'ok').Count -eq 2) 'Anti-phish: two probe rows ok'
        & $A (@($r1.findings | Where-Object id -eq 'office.antiphish_weakened').Count -eq 1) 'Anti-phish: weakened finding when threshold is lowered'
        & $A (@($r1.findings | Where-Object id -eq 'office.antiphish_delivery_up').Count -eq 1) 'Anti-phish: delivered-up finding when delivered share rises ≥10 pp after the change'
        $eff = @($r1.antiphish.effects | Where-Object cmdlet -eq 'Set-AntiPhishPolicy')[0]
        & $A ($eff.scope -eq 'policy' -and $eff.before.deliveredPct -lt $eff.after.deliveredPct -and $eff.deliveredDelta -gt 10) "Anti-phish: before/after window computed per policy ($($eff.before.deliveredPct) → $($eff.after.deliveredPct))"
        $cur = @($r1.antiphish.periods | Where-Object current)[0]
        & $A ($cur.threshold -eq '1' -and @($r1.antiphish.periods).Count -eq 3) "Anti-phish: setting periods split at changes, current threshold 1 ($(@($r1.antiphish.periods).Count) periods)"
        & $A ($r1.antiphish.policies[0].settings.PhishThresholdLevel.value -eq '1' -and $r1.antiphish.policies[0].settings.TargetedUserProtectionAction.value -eq 'Quarantine') 'Anti-phish: last known settings carry over unchanged values'
        & $A (@($r1.antiphish.matrix).Count -eq 2) 'Anti-phish: policy × method matrix'
        $h1 = $script:apBlobs['office-antiphish-history.json']
        $r2 = Update-GapsioOfficeAntiPhishHistory
        $h2 = $script:apBlobs['office-antiphish-history.json']
        & $A (@($h1.changes).Count -eq 2 -and @($h2.changes).Count -eq 2 -and @($h2.daily).Count -eq @($h1.daily).Count) 'Anti-phish: re-run merges history without duplicates'
        & $A ($r2.rows[0].result[0].newChanges -eq 0 -and $h2.since -eq $h1.since) 'Anti-phish: second run adds no new changes and keeps history start'
        $getOk = ${function:Get-GapsioBlob}
        ${function:script:Get-GapsioBlob} = { param($Container, $Name) if ($Name -eq 'office-antiphish-history.json') { throw '503 storage unavailable' }; & $getOk -Container $Container -Name $Name }
        $null = Update-GapsioOfficeAntiPhishHistory 3>$null
        ${function:script:Get-GapsioBlob} = $getOk
        & $A ($script:apBlobs['office-antiphish-history.json'] -eq $h2) 'Anti-phish: a failed history read leaves the stored history untouched'
    }
    finally { ${function:Invoke-GapsioOfficeHunting} = $origHunt; ${function:Get-GapsioBlob} = $origGet; ${function:Set-GapsioBlob} = $origSet }
} ${function:Assert}

Write-Host '== Agent 365 Ignite 2026 & Intune filter checks (unit)' -ForegroundColor Cyan
& $mod {
    param($A, $Root)
    # 1) Custom security attribute evaluation for Conditional Access filters
    $attrs = [pscustomobject]@{ Agents = [pscustomobject]@{ Approved = 'true'; Tier = 'Prod' } }
    & $A ((Test-GapsioCustomAttributeRule -Rule 'CustomSecurityAttribute.Agents.Approved -eq "true"' -Attributes $attrs) -eq $true) 'CSA: -eq true matches'
    & $A ((Test-GapsioCustomAttributeRule -Rule 'servicePrincipal.customSecurityAttributes.Agents.Approved -eq "false"' -Attributes $attrs) -eq $false) 'CSA: -eq false does not match'
    & $A ((Test-GapsioCustomAttributeRule -Rule 'CustomSecurityAttribute.Agents.Tier -in ["Prod", "Staging"]' -Attributes $attrs) -eq $true) 'CSA: -in matches'
    & $A ((Test-GapsioCustomAttributeRule -Rule 'CustomSecurityAttribute.Agents.Approved -eq "true" -and CustomSecurityAttribute.Agents.Tier -ne "Dev"' -Attributes $attrs) -eq $true) 'CSA: -and compound rule'
    & $A ($null -eq (Test-GapsioCustomAttributeRule -Rule 'CustomSecurityAttribute.Agents.Approved -eq "true"' -Attributes $null)) 'CSA: missing attributes stays unknown ($null)'

    $caFlt = [pscustomobject]@{ id = 'ca-flt'; displayName = 'Approved Agents'; state = 'enabled'; conditions = [pscustomobject]@{ clientApplications = [pscustomobject]@{ agentIdServicePrincipalFilter = [pscustomobject]@{ mode = 'include'; rule = 'CustomSecurityAttribute.Agents.Approved -eq "true"' } } } }
    $cMatch = Get-GapsioAgentCaCoverage -Policies @($caFlt) -Kind Identity -Ids @('ai-1') -DirectId 'ai-1' -SecurityDefaults $false -CustomAttributes $attrs
    $cMiss = Get-GapsioAgentCaCoverage -Policies @($caFlt) -Kind Identity -Ids @('ai-2') -DirectId 'ai-2' -SecurityDefaults $false -CustomAttributes ([pscustomobject]@{ Agents = [pscustomobject]@{ Approved = 'false' } })
    & $A ($cMatch.status -eq 'Protected' -and $cMatch.policies[0].via -eq 'AttributeFilter') "CSA CA include match -> Protected (is $($cMatch.status))"
    & $A ($cMiss.status -eq 'NotCovered') "CSA CA include mismatch -> NotCovered (is $($cMiss.status))"

    # 2) Dynamic Agent Risk, High-Risk Permissions, Stale Agents, MCP Inventory, Local+Entra Cross-Match, Platform Category
    & $A ((Get-GapsioAgentPlatformCategory -Platform 'Salesforce Agentforce' -AgentType 'Cloud') -eq 'ThirdParty') 'Platform category: Salesforce Agentforce -> ThirdParty'
    & $A ((Get-GapsioAgentPlatformCategory -Platform 'Copilot Studio' -AgentType 'Cloud') -eq 'Microsoft') 'Platform category: Copilot Studio -> Microsoft'
    & $A ((Get-GapsioAgentPlatformCategory -Platform 'Local' -AgentType 'Local') -eq 'Local') 'Platform category: Local -> Local'

    $dir = [pscustomobject]@{
        Blueprints = @()
        BlueprintPrincipals = @()
        Identities = @(
            [pscustomobject]@{ id = 'ai-risk'; appId = 'app-risk'; displayName = 'Bedrock Sales Agent'; accountEnabled = $true; createdDateTime = [DateTime]::UtcNow.AddDays(-90).ToString('o'); sponsors = @([pscustomobject]@{ displayName = 'Alice'; userPrincipalName = 'alice@fabrikam.de' }) },
            [pscustomobject]@{ id = 'ai-loc'; appId = 'app-loc'; displayName = 'Claude Code'; accountEnabled = $true; createdDateTime = [DateTime]::UtcNow.AddDays(-10).ToString('o'); sponsors = @([pscustomobject]@{ displayName = 'Bob'; userPrincipalName = 'bob@fabrikam.de' }) }
        )
        Users = @()
    }
    $aiInfo = @(
        [pscustomobject]@{ AgentId = 'mde-1'; Name = 'Bedrock Sales Agent'; Platform = 'Amazon Bedrock'; EntraAgentId = 'ai-risk'; Guardrails = '[]'; McpServers = '[{"name":"LegacyMCP","endpoint":"http://mcp.fabrikam.de/sse"}]'; IsLocal = $false },
        [pscustomobject]@{ AgentId = 'mde-2'; Name = 'Claude Code'; Platform = 'Local'; EntraAgentId = 'ai-loc'; IsLocal = $true; Vendor = 'Anthropic'; LocalDeviceId = 'dev-1'; LocalDeviceName = 'PC-DEV1'; LocalOs = 'Windows11'; LocalUser = 'bob@fabrikam.de'; AutoApprove = 'false'; TrustedProcess = 'true'; LocalMcps = '[{"name":"fs","commandName":"npx","commandArgs":["-y","@mcp/fs"]}]' },
        [pscustomobject]@{ AgentId = 'mde-3'; Name = 'GitHub Copilot CLI'; Platform = 'Local'; IsLocal = $true; Vendor = 'GitHub'; LocalDeviceId = 'dev-1'; LocalDeviceName = 'PC-DEV1'; LocalOs = 'Windows11'; LocalUser = 'bob@fabrikam.de'; AutoApprove = 'false'; TrustedProcess = 'true'; LocalMcps = '[]' }
    )
    $caAll = [pscustomobject]@{
        SecurityDefaults = $false
        Policies = @([pscustomobject]@{ id = 'ca-all'; displayName = 'All Agents'; state = 'enabled'; conditions = [pscustomobject]@{ clientApplications = [pscustomobject]@{ includeAgentIdServicePrincipals = @('All') } }; grantControls = [pscustomobject]@{ builtInControls = @('block'); operator = 'OR' } })
    }
    $risky = @{ 'ai-risk' = [pscustomobject]@{ riskLevel = 'high'; riskState = 'atRisk'; riskDetail = 'anomalousToken'; updated = [DateTime]::UtcNow.ToString('o') } }
    $perms = @{ 'ai-risk' = [pscustomobject]@{ permissions = @([pscustomobject]@{ permission = 'Mail.ReadWrite'; kind = 'Application'; highRisk = $true }); highRisk = @('Mail.ReadWrite') } }
    $act = @{ 'ai-risk' = [DateTime]::UtcNow.AddDays(-75).ToString('o'); 'ai-loc' = [DateTime]::UtcNow.AddDays(-2).ToString('o') }
    $epDevs = @{ 'dev-1' = [pscustomobject]@{ deviceId = 'dev-1'; deviceName = 'PC-DEV1'; os = 'Windows11'; avModeText = 'Active'; checks = [ordered]@{ TamperProtection = 'GOOD' }; localExclusions = 0; aiAgentProtection = 'Block'; aiAgentNetworkInspection = 'Audit'; mxcContainment = 'Configured' } }

    $inv = @(Get-GapsioAgentInventory -Directory $dir -Registry @() -AgentsInfo $aiInfo -Ca $caAll -EndpointDevices $epDevs -RiskyAgents $risky -AgentPermissions $perms -AgentActivity $act)
    $rAg = @($inv | Where-Object { $_.agentId -eq 'ai-risk' })[0]
    $lAg = @($inv | Where-Object { $_.agentId -eq 'ai-loc' })[0]
    & $A ($rAg.platformCategory -eq 'ThirdParty' -and $rAg.riskLevel -eq 'high' -and $rAg.highRiskPermissions -contains 'Mail.ReadWrite' -and $rAg.inactiveDays -ge 74) 'Cloud agent enriched with 3rd-party category, dynamic risk, high-risk perms and inactivity'
    & $A ($lAg.agentType -eq 'Local' -and $lAg.agentId -eq 'ai-loc' -and $lAg.caIdentity.status -eq 'Protected' -and $lAg.device.mxcContainment -eq 'Configured' -and $lAg.device.networkInspection -eq 'Audit') 'Local agent with Entra Agent ID keeps both device/MXC/networkInspection context and CA coverage'

    $mcps = @(Get-GapsioMcpInventory -Agents $inv)
    & $A ($mcps.Count -eq 2 -and @($mcps | Where-Object { $_.unencrypted }).Count -eq 1 -and @($mcps | Where-Object { $_.unpinned }).Count -eq 1) 'Aggregated MCP inventory detects unencrypted HTTP and unpinned local MCP'

    $polSum = @(Get-GapsioAgentPolicySummary -Policies $caAll.Policies -Agents $inv)
    $af = @(Get-GapsioAgentFindings -Agents $inv -PolicySummary $polSum -SecurityDefaults $false -McpInventory $mcps -ActivityChecked $true -InactiveDays 60)
    & $A (@($af | Where-Object { $_.category -eq 'AgentRisk' -and $_.severity -eq 'Critical' }).Count -eq 1) 'Finding: high-risk agent without risk-based CA -> Critical'
    & $A (@($af | Where-Object { $_.category -eq 'AgentPermissions' -and $_.severity -eq 'High' }).Count -eq 1) 'Finding: high-risk permissions + 0 guardrails -> High'
    & $A (@($af | Where-Object { $_.category -eq 'Accountability' -and $_.title.en -match 'inactive for' }).Count -eq 1) 'Finding: enabled agent inactive >60 days -> Medium'
    & $A (@($af | Where-Object { $_.category -eq 'McpServer' -and $_.severity -eq 'High' }).Count -eq 1) 'Finding: unencrypted HTTP remote MCP server -> High'
    & $A (@($af | Where-Object { $_.title.en -match 'supported local AI agent.*without an Entra Agent ID' }).Count -eq 1) 'Finding: supported local agent (GitHub Copilot CLI) without Entra Agent ID'

    # 3) AiAgentNetworkInspection & MXC containment in Set-GapsioDeviceAiAgentProtection
    $d1 = New-GapsioDevice -Id 'd1' -Name 'WIN-1' -Os 'Windows11'
    $d2 = New-GapsioDevice -Id 'd2' -Name 'MAC-1' -Os 'macOS'
    $devs2 = @{ 'd1' = $d1; 'd2' = $d2 }
    $sv2 = @(
        [pscustomobject]@{ policyId = 'p1'; policyName = 'AI Net'; platform = 'Windows'; definitionId = 'device_vendor_msft_defender_configuration_aiagentnetworkinspection'; value = '1'; display = 'Block'; assignments = @('All devices') },
        [pscustomobject]@{ policyId = 'p2'; policyName = 'MXC'; platform = 'Windows'; definitionId = 'device_vendor_msft_policy_config_executioncontainer_isolation'; value = '1'; display = 'Enabled'; assignments = @('All devices') }
    )
    $t2 = @{
        'p1' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
        'p2' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
    }
    $rtRes = Set-GapsioDeviceAiAgentProtection -SettingValues $sv2 -Devices $devs2 -Targets $t2
    & $A ($d1.aiAgentNetworkInspection -eq 'Block' -and $d1.mxcContainment -eq 'Configured' -and $d2.mxcContainment -eq 'NotSupported' -and $rtRes.networkInspection.devices.Block -eq 1 -and $rtRes.mxc.devices.Configured -eq 1) 'AiAgentNetworkInspection and MXC containment tracked per Windows device'

    # 4) Intune assignment filter awareness in policy conflicts
    $svFlt = @(
        [pscustomobject]@{ policyId = 'pa'; policyName = 'Corp'; platform = 'Windows'; kind = 'choice'; definitionId = 'device_vendor_msft_policy_config_defender_allowbehaviormonitoring'; value = '1'; display = 'Enabled'; assignments = @('All devices') },
        [pscustomobject]@{ policyId = 'pb'; policyName = 'Kiosk'; platform = 'Windows'; kind = 'choice'; definitionId = 'device_vendor_msft_policy_config_defender_allowbehaviormonitoring'; value = '0'; display = 'Disabled'; assignments = @('All devices') }
    )
    $tOpp = @{
        'pa' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget'; deviceAndAppManagementAssignmentFilterId = 'flt-1'; deviceAndAppManagementAssignmentFilterType = 'exclude' } })
        'pb' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget'; deviceAndAppManagementAssignmentFilterId = 'flt-1'; deviceAndAppManagementAssignmentFilterType = 'include' } })
    }
    $cOpp = @(Get-GapsioPolicyConflicts -SettingValues $svFlt -Devices $devs2 -Targets $tOpp)
    & $A ($cOpp.Count -eq 0) 'Intune filters: opposite include/exclude on same filter ID is not a conflict'

    $tOne = @{
        'pa' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget'; deviceAndAppManagementAssignmentFilterId = 'flt-1'; deviceAndAppManagementAssignmentFilterType = 'include' } })
        'pb' = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
    }
    $fMap = @{ 'flt-1' = [pscustomobject]@{ id = 'flt-1'; name = 'Laptops'; platform = 'windows10AndLater'; rule = '(device.model -contains "ThinkPad")' } }
    $cOne = @(Get-GapsioPolicyConflicts -SettingValues $svFlt -Devices $devs2 -Targets $tOne -AssignmentFilters $fMap)
    & $A ($cOne.Count -eq 1 -and $cOne[0].filtered -eq $true -and $cOne[0].filters[0].name -eq 'Laptops') 'Intune filters: partially filtered conflict is flagged with filter name'

    # 5) ISO 27001 / NIS2 control mapping includes purviewpreview, digest, licensing and new agent categories
    $cm = Get-Content -Raw (Join-Path $Root 'src/functionapp/config/control-mapping.json') | ConvertFrom-Json
    $allMatches = @($cm.frameworks | ForEach-Object { $_.controls } | ForEach-Object { $_.match })
    & $A (($allMatches -contains 'purviewpreview:purview') -and ($allMatches -contains 'licensing:Licensing') -and ($allMatches -contains 'digest:ServiceChange') -and ($allMatches -contains 'agents:AgentRisk') -and ($allMatches -contains 'agents:AgentPermissions') -and ($allMatches -contains 'agents:McpServer')) 'Control mapping covers purviewpreview, licensing, digest and new agent categories'
    $nis2Ids = @(@($cm.frameworks | Where-Object { $_.id -eq 'nis2' }).controls | ForEach-Object id)
    & $A (($nis2Ids -contains '(a)') -and ($nis2Ids -contains '(d)') -and ($nis2Ids -contains '(i)')) 'Control mapping covers NIS2 Art. 21(2)(a), (d) and (i)'
} ${function:Assert} $root

Write-Host '== Purview deterministic keys, setup aliases, assistant frontmatter & SEO invariants (unit)' -ForegroundColor Cyan
& $mod {
    param($A, $Root)
    # 1) Invoke-GapsioPurviewPreviewCollection deterministic finding keys + BehaviorInfo alert tuning
    $origGraph = ${function:Invoke-GapsioGraph}
    $origHunt = ${function:Invoke-GapsioHunting}
    $origFeat = $env:GAPSIO_FEATURES
    try {
        $env:GAPSIO_FEATURES = 'core,hunting,purviewpreview'
        function script:Invoke-GapsioGraph {
            param([string]$Path, [switch]$Beta, [switch]$All, [hashtable]$Headers)
            if ($Path -eq 'subscribedSkus') {
                return @([pscustomobject]@{ skuPartNumber = 'SPE_E5'; capabilityStatus = 'Enabled'; consumedUnits = 10; prepaidUnits = [pscustomobject]@{ enabled = 12 }; servicePlans = @([pscustomobject]@{ servicePlanName = 'MICROSOFTENDPOINTDLP'; provisioningStatus = 'Success' }) })
            }
            if ($Path -like 'users?*') { return [pscustomobject]@{ '@odata.count' = 10 } }
            if ($Path -like 'roleManagement/directory/roleAssignments*17315797*') {
                return @([pscustomobject]@{ id = 'ra-1'; principal = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Clara Compliance'; userPrincipalName = 'clara@fabrikam.de'; accountEnabled = $true } })
            }
            if ($Path -like 'roleManagement/*') { return @() }
            if ($Path -like '*sensitivityLabels*') {
                return @([pscustomobject]@{ id = 'lbl-1'; name = 'Confidential'; description = 'Internal'; sensitivity = 10; isActive = $true; contentFormats = @('file', 'email') })
            }
            return @()
        }
        function script:Invoke-GapsioHunting {
            param([string]$Query, [string]$Timespan)
            if ($Query -match 'project DeviceId, DeviceName = tolower') {
                return @(
                    [pscustomobject]@{ DeviceId = 'd1'; DeviceName = 'pc-01.fabrikam.de'; OSPlatform = 'Windows11'; OSVersion = '10.0.26100'; LastSeen = [DateTime]::UtcNow.ToString('o') },
                    [pscustomobject]@{ DeviceId = 'd2'; DeviceName = 'pc-02.fabrikam.de'; OSPlatform = 'Windows11'; OSVersion = '10.0.26100'; LastSeen = [DateTime]::UtcNow.ToString('o') }
                )
            }
            if ($Query -match 'RecordType\) == 63' -and $Query -match 'by Device') {
                return @([pscustomobject]@{ Device = 'pc-01.fabrikam.de'; events = 14; LastEvent = [DateTime]::UtcNow.ToString('o'); operations = @('FileCopiedToRemovableMedia') })
            }
            if ($Query -match 'summarize overrides = count') {
                return @([pscustomobject]@{ User = 'user1@fabrikam.de'; overrides = 3; operations = @('FileCopiedToRemovableMedia'); justifications = @('Customer export'); LastEvent = [DateTime]::UtcNow.ToString('o') })
            }
            if ($Query -match 'BehaviorEntities') {
                return @([pscustomobject]@{ ActionType = 'DlpPolicyMatch'; Categories = 'DataLossPrevention'; behaviors = 5; devices = 1; users = 1; LastEvent = [DateTime]::UtcNow.ToString('o') })
            }
            return @()
        }
        $pv1 = Invoke-GapsioPurviewPreviewCollection
        $pv2 = Invoke-GapsioPurviewPreviewCollection
        & $A ($pv1.findings.Count -ge 4 -and $pv1.summary.dlpBehaviors -eq 5 -and $pv1.summary.silentDevices -eq 1) 'Purview collector computes silent devices and DLP behaviors'
        $badKeys = @($pv1.findings | Where-Object { -not $_.key -or $_.key -notmatch '^[0-9a-f]{24}$' -or -not $_.fp -or $_.fp -notmatch '^[0-9a-f]{24}$' -or -not $_.label -or $_.state -ne $_.severity })
        & $A ($badKeys.Count -eq 0) 'Purview findings carry deterministic key, fp, label and severity state'
        $k1 = ($pv1.findings | ForEach-Object { "$($_.key)|$($_.fp)" }) -join ';'
        $k2 = ($pv2.findings | ForEach-Object { "$($_.key)|$($_.fp)" }) -join ';'
        & $A ($k1 -eq $k2) 'Purview finding keys and fingerprints are deterministic across runs'
        & $A (@($pv1.findings | Where-Object { $_.id -eq 'purview.dlp_alert_tuning_behaviors' }).Count -eq 1) 'Purview emits dlp_alert_tuning_behaviors when BehaviorInfo > 0 and AlertInfo == 0'
    }
    finally {
        Set-Item function:script:Invoke-GapsioGraph $origGraph
        Set-Item function:script:Invoke-GapsioHunting $origHunt
        $env:GAPSIO_FEATURES = $origFeat
    }

    # 2) Assistant strips YAML frontmatter and links to the existing MCP tab and Purview subviews
    $kChunks = @(Get-GapsioKnowledgeSources)
    $leakedFm = @($kChunks | Where-Object { $_.text -match '(?m)^---\s*$' -and $_.text -match '(?m)^description:\s*' })
    & $A ($leakedFm.Count -eq 0) 'Knowledge chunks strip YAML frontmatter cleanly'
    $knownViews = @($script:GapsioAssistantViews | ForEach-Object { $_.view })
    & $A (($knownViews -contains 'agents?tab=mcp') -and ($knownViews -contains 'purviewdevices') -and ($knownViews -contains 'purviewhunting')) 'Assistant knows the Agents MCP tab and Purview sub-views'
    & $A ((Resolve-GapsioAssistantLink -View '#/agents?tab=mcp' -Allowed $knownViews) -eq 'agents?tab=mcp' -and $null -eq (Resolve-GapsioAssistantLink -View '#/agentmcp' -Allowed $knownViews)) 'Assistant preserves the MCP tab query and rejects the nonexistent agentmcp route'
} ${function:Assert} $root

# 3) Setup aliases (Purview + Office), Demo Purview data & Docs SEO frontmatter invariants
& {
    . (Join-Path $root 'setup/GapsioSetup.ps1')
    $resolved = @(Resolve-GapsioFeatures -Features @('Hunting', 'Office', 'Purview'))
    Assert (($resolved -contains 'OfficePreview') -and ($resolved -contains 'PurviewPreview')) 'Setup Resolve-GapsioFeatures resolves both Office and Purview aliases'
}
& {
    . (Join-Path $root 'build/Get-GapsioPreviewDemoData.ps1')
    $demoPreview = Get-GapsioPreviewDemoData -Now ([DateTime]::UtcNow)
    $demoPvFindings = @($demoPreview.purviewpreview.findings)
    Assert ($demoPvFindings.Count -ge 4 -and @($demoPvFindings | Where-Object { -not $_.key -or $_.key -notmatch '^[0-9a-f]{24}$' -or -not $_.fp -or $_.fp -notmatch '^[0-9a-f]{24}$' -or $_.state -ne $_.severity }).Count -eq 0 -and $demoPreview.purviewpreview.summary.dlpBehaviors -gt 0) 'Demo Purview preview data carries deterministic keys and BehaviorInfo telemetry'
    Assert (@($demoPvFindings | Where-Object { $_.id -in 'purview.dlp_behaviors_unmonitored', 'purview.dlp_alert_tuning_behaviors' }).Count -eq 0 -and @($demoPreview.purviewpreview.results | Where-Object { $_.key -eq 'dlp_alerts' }).result.Count -gt 0) 'Demo keeps DLP alerts and behavior telemetry without an impossible alert-tuning finding'
}
& {
    $docFiles = @(Get-ChildItem -Path (Join-Path $root 'docs') -Recurse -Filter '*.md')
    $titles = @{}; $descs = @{}; $missingFm = @()
    foreach ($df in $docFiles) {
        $raw = Get-Content -LiteralPath $df.FullName -Raw
        if ($raw -notmatch '(?s)\A---\r?\n(.*?)\r?\n---\r?\n') { $missingFm += $df.Name; continue }
        $fm = $Matches[1]
        $t = if ($fm -match '(?m)^title:\s*(.+)$') { $Matches[1].Trim().Trim('"', "'") } else { '' }
        $d = if ($fm -match '(?m)^description:\s*(.+)$') { $Matches[1].Trim().Trim('"', "'") } else { '' }
        if (-not $t -or -not $d) { $missingFm += $df.Name; continue }
        $titles[$t] = ($titles[$t] -as [int]) + 1
        $descs[$d] = ($descs[$d] -as [int]) + 1
    }
    $dupTitles = @($titles.GetEnumerator() | Where-Object { $_.Value -gt 1 })
    $dupDescs = @($descs.GetEnumerator() | Where-Object { $_.Value -gt 1 })
    Assert ($docFiles.Count -ge 26 -and $missingFm.Count -eq 0 -and $dupTitles.Count -eq 0 -and $dupDescs.Count -eq 0) "All $($docFiles.Count) docs Markdown pages have unique SEO title and description frontmatter"
    foreach ($p in @('overrides/main.html', 'docs/llms.txt', 'docs/assets/social-preview.png', 'docs/assets/favicon.svg')) {
        Assert (Test-Path -LiteralPath (Join-Path $root $p)) "SEO/docs asset exists: $p"
    }
}
& {
    $qaScript = Join-Path $root 'tools/Invoke-GapsioQuickAudit.ps1'
    Assert (Test-Path -LiteralPath $qaScript) 'Quick Audit script exists: tools/Invoke-GapsioQuickAudit.ps1'
    . $qaScript -NoRun

    # All-null inputs degrade gracefully to skipped with zero findings
    $emptyRep = Get-QuickAuditFindings
    Assert ($emptyRep.total -eq 0 -and @($emptyRep.checks | Where-Object { $_.status -eq 'skipped' }).Count -eq 4) 'Quick Audit marks all checks skipped when permissions/data are absent'

    # Full analysis path
    $samplePolicies = @(
        @{
            name     = 'Bad Policy <script>alert(1)</script>'
            settings = @(
                @{
                    settingInstance = @{
                        settingDefinitionId          = 'device_vendor_msft_policy_config_defender_excludedpaths'
                        simpleSettingCollectionValue = @(
                            @{ value = 'C:\*' }
                            @{ value = 'powershell.exe' }
                        )
                    }
                }
                @{
                    settingInstance = @{
                        settingDefinitionId         = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules'
                        groupSettingCollectionValue = @(
                            @{
                                children = @(
                                    @{ choiceSettingValue = @{ value = 'asr_rule_audit' } }
                                )
                            }
                        )
                    }
                }
            )
        }
    )
    $sampleCa = @(
        @{
            displayName   = 'All Users Unprotected'
            state         = 'enabled'
            conditions    = @{ users = @{ includeUsers = @('All'); excludeUsers = @(); excludeGroups = @() } }
            grantControls = @{ builtInControls = @('mfa') }
        }
        @{
            displayName = 'Report Only Test'
            state       = 'enabledForReportingButNotEnforced'
            conditions  = @{}
        }
    )
    $sampleGa = @(1..5 | ForEach-Object { @{ id = "ga-$_" } })
    $sampleSa = @(1..4 | ForEach-Object { @{ id = "sa-$_" } })
    $sampleHunting = @{
        tamperOff         = 2
        passiveMode       = 1
        clickFixOutdated  = 3
        mdoThreatsInInbox = 4
        dlpBehaviors      = 5
        dlpAlerts         = 0
    }
    $rep = Get-QuickAuditFindings -Policies $samplePolicies -CaPolicies $sampleCa -GlobalAdminAssignments $sampleGa -SecurityAdminAssignments $sampleSa -Hunting $sampleHunting
    $ids = @($rep.findings | ForEach-Object { $_.id })
    foreach ($expectedId in @('qa.broad_exclusions', 'qa.local_admin_merge', 'qa.asr_audit_or_off', 'qa.ca_device_code', 'qa.ca_legacy_auth', 'qa.ca_admin_phish_resistant', 'qa.ca_report_only', 'qa.ca_no_breakglass', 'qa.standing_ga', 'qa.standing_secadmin', 'qa.tamper_off', 'qa.passive_mode', 'qa.clickfix_outdated', 'qa.mdo_inbox', 'qa.dlp_behaviors')) {
        Assert ($ids -contains $expectedId) "Quick Audit detects finding $expectedId"
    }
    $htmlEn = ConvertTo-QuickAuditHtml -Report $rep -Lang en -TenantHint 'Contoso <script>'
    $htmlDe = ConvertTo-QuickAuditHtml -Report $rep -Lang de -TenantHint 'Contoso <script>'
    Assert ($htmlEn -match '&lt;script&gt;alert\(1\)&lt;/script&gt;' -and $htmlEn -notmatch '<script>alert\(1\)</script>') 'Quick Audit EN HTML escapes untrusted script tags'
    Assert ($htmlEn -match 'Top 5 Priority Actions' -and $htmlDe -match 'Top-5-Handlungsempfehlungen') 'Quick Audit renders EN and DE Top-5 sections'
}

if ($OutDir) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    foreach ($k in 'state/digest-latest.json', 'state/tenant-latest.json', 'state/agents-latest.json', 'state/access-latest.json', 'state/licensing-latest.json', 'state/officepreview-latest.json', 'state/endpoint-changes.json', 'state/runs.json', 'state/acceptances.json', 'state/acceptances-log.json') { $blobs[$k] | Set-Content -Path (Join-Path $OutDir (Split-Path $k -Leaf)) -Encoding utf8 }
    # The demo is static: the paged device collections are written inline again
    (Get-EpSnapshot) | ConvertTo-Json -Depth 64 -Compress | Set-Content -Path (Join-Path $OutDir 'endpoint-latest.json') -Encoding utf8
    (Call 'access/me' -Principal $userP) | Out-Null
}

Write-Host ''
Write-Host "Result: $script:passed passed, $script:failed failed" -ForegroundColor ($(if ($script:failed) { 'Red' } else { 'Green' }))
if ($script:failed) { exit 1 }
