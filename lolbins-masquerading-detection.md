# LOLBins Masquerading Detection Rule

## Description

Detects execution of common Windows LOLBins (rundll32, regsvr32, cmd, powershell) from non-standard paths.

## Detection Logic

```
(
  (
    src.process.image.name = "rundll32.exe" AND
    NOT src.process.image.path matches "(?i)\\\\windows\\\\system32\\\\rundll32\\.exe|\\\\windows\\\\syswow64\\\\rundll32\\.exe"
  )
  OR
  (
    src.process.image.name = "regsvr32.exe" AND
    NOT src.process.image.path matches "(?i)\\\\windows\\\\system32\\\\regsvr32\\.exe|\\\\windows\\\\syswow64\\\\regsvr32\\.exe"
  )
  OR
  (
    src.process.image.name = "cmd.exe" AND
    NOT src.process.image.path matches "(?i)\\\\windows\\\\system32\\\\cmd\\.exe"
  )
  OR
  (
    src.process.image.name = "powershell.exe" AND
    NOT src.process.image.path matches "(?i)\\\\windows\\\\system32\\\\windowsPowerShell\\\\v1\\.0\\\\powershell\\.exe"
  )
)
```

## MITRE ATT&CK Mapping

* T1218 - Signed Binary Proxy Execution
* T1036 - Masquerading

## Author

Ranjitha S R
