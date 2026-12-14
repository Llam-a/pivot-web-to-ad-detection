# Screenshots

Ảnh chụp thật từ buổi làm (13/12/2026), được chèn vào [README chính](../README.md).

| File | Nội dung | Mục README |
|---|---|---|
| `01-cmdi-cred-tren-dvwa.png` | trang DVWA hiện `username / password / domain` của svc-backup | 2 |
| `02-auditd-execve-cat-cred.png` | auditd EXECVE: `sh`, `ping`, `ls`, `cat smb-backup.cred` | 3 (WEB01-D2) |
| `03-noi-access-auditd.png` | nối `WEB: POST từ .50` + `AUDIT: ...` theo thời gian | 2 |
| `04-nxc-pwned-ws01.png` | NetExec `[+] ... (Pwn3d!)` trên WS01 | 2 |
| `05-4624-svc-backup.png` | 4624 của svc-backup từ .50 trên DC01/WS01/WS02 | 3 (PIVOT-D1) |
| `06-triggered-alerts.png` | Triggered Alerts: PIVOT-D1, WEB01-D2, WEB01-D1 (High) | 3 |
| `07a-false-positive-git-execve.png` | EXECVE `git -c safe.directory=* log -1` | 4.3 |
| `07b-false-positive-git-access-log.png` | access log `GET /dvwa/setup.php` cùng giờ | 4.3 |
