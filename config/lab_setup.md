# Chuẩn bị lab — cấu hình sai cố ý (mô phỏng thực tế)

Các bước này tạo ra điều kiện cho chuỗi tấn công. Đây là cấu hình **cố tình để yếu**, không phải khuyến nghị bảo mật.

## 1. Tạo service account (trên DC01)

```powershell
New-ADUser -Name "svc-backup" `
  -SamAccountName "svc-backup" `
  -UserPrincipalName "svc-backup@lab.internal" `
  -AccountPassword (ConvertTo-SecureString "Bkp#Web01-2026" -AsPlainText -Force) `
  -Enabled $true `
  -PasswordNeverExpires $true `
  -Description "Backup service account - web01"
```
- Mật khẩu mạnh, nhưng `PasswordNeverExpires` — sai lầm phổ biến với service account.
- **Lưu ý:** gõ mật khẩu thẳng trong lệnh PowerShell sẽ bị PowerShell Script Block Logging (4104) ghi lại dạng chữ thường nếu đã bật GPO logging.

## 2. Cấp quyền admin cục bộ trên WS01 (trên WS01)

```powershell
Add-LocalGroupMember -Group "Administrators" -Member "LAB\svc-backup"
net localgroup Administrators   # kiem tra (dung net localgroup, khong dung Get-LocalGroupMember)
```
- **Chỉ** cấp trên WS01, không cấp WS02/DC01 — để chuỗi đi đúng: có WS01 rồi mới dump LSASS lấy tài khoản khác.
- Tài khoản backup có quyền admin trên máy nó backup là cấu hình rất hay gặp ngoài đời.

## 3. Đặt file credential trên web01 (trên web01)

```bash
sudo mkdir -p /opt/backup

sudo tee /opt/backup/smb-backup.cred > /dev/null <<'EOF'
username=svc-backup
password=Bkp#Web01-2026
domain=LAB
EOF

sudo tee /opt/backup/backup.sh > /dev/null <<'EOF'
#!/bin/bash
# Backup DVWA len share cua WS01
mount -t cifs //192.168.48.101/backup /mnt/backup -o credentials=/opt/backup/smb-backup.cred
tar czf /mnt/backup/dvwa-$(date +%F).tgz /var/www/html/DVWA
umount /mnt/backup
EOF

sudo chmod 644 /opt/backup/smb-backup.cred   # LOI: 644 cho www-data doc duoc (dung phai la 600)
sudo chmod 755 /opt/backup/backup.sh
```
- Lỗi mấu chốt: file credential để quyền `644` → user `www-data` của Apache đọc được.
- Kiểm tra: `sudo -u www-data cat /opt/backup/smb-backup.cred` phải in ra nội dung.

## 4. Cài auditd + rule FIM trên web01 (trước khi tấn công)

Xem `config/web01_auditd.rules`.
