# nemIISploit lab - first-logon setup for the Windows Server 2019 eval VHD.
# Installs IIS + ASP.NET Framework, keeps the box unpatched, and opens HTTP
# so the host can reach it through the QEMU hostfwd (127.0.0.1:8080 -> 80).
Start-Transcript -Path C:\setup-lab.log -Append

Write-Host "[lab] installing IIS + ASP.NET 4.x ..."
Install-WindowsFeature -Name Web-Server, Web-Asp-Net45, Web-Net-Ext45,
    Web-ISAPI-Ext, Web-ISAPI-Filter -IncludeManagementTools | Out-Null

Write-Host "[lab] disabling Windows Update (lab must stay unpatched) ..."
Stop-Service wuauserv -ErrorAction SilentlyContinue
Set-Service wuauserv -StartupType Disabled

Write-Host "[lab] disabling firewall for lab access ..."
netsh advfirewall set allprofiles state off | Out-Null

Write-Host "[lab] publishing starter page ..."
Set-Content -Path C:\inetpub\wwwroot\index.html -Value '<h1>nemIISploit lab - unpatched IIS</h1>'

Write-Host "[lab] listing WinSxS carriers (compare with the tool corpus) ..."
Get-ChildItem C:\Windows\WinSxS -Directory -Filter '*netfx*aspnet_webadmin*' |
    Select-Object -ExpandProperty Name |
    Tee-Object -FilePath C:\winsxs-carriers.txt

Write-Host "[lab] recording .NET build ..."
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release |
    Tee-Object -FilePath C:\lab-ready.txt
Add-Content -Path C:\lab-ready.txt -Value (Get-Date).ToString('o')

Write-Host "[lab] done - IIS is listening on port 80."
Stop-Transcript
