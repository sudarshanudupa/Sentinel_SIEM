$ErrorActionPreference = "Stop"

function Send-LogFile($SourceType, $SourceName, $Path) {
  $records = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
  $body = @{
    source_type = $SourceType
    source_name = $SourceName
    records = $records
  } | ConvertTo-Json -Depth 20

  Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/api/ingest/bulk" -ContentType "application/json" -Body $body
}

Send-LogFile "auth" "linux-auth" "sample-logs/auth/brute_force.json"
Send-LogFile "firewall" "edge-fw-01" "sample-logs/firewall/blocked_connections.json"
Send-LogFile "suricata" "suricata-eve" "sample-logs/suricata/eve.json"
