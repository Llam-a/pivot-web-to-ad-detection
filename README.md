# Pivot Web → AD: Command Injection → lạm dụng service account

Nối một web server công khai với Active Directory thành **một chuỗi tấn công liền mạch**: khai thác Command Injection trên web01, đọc file credential của một service account bị để sót, rồi dùng chính tài khoản đó để có quyền admin trên máy trạm domain WS01. Chuỗi này lấp mắt xích "attacker vào WS01 bằng cách nào" mà lab LSASS → Pass-the-Hash trước đó phải giả định.

> **English summary.** A cross-platform pivot chain, built and detected end-to-end in a Splunk home lab. From Kali, OS command injection (T1190) on an Apache/DVWA host (web01) reads a world-readable service-account credential file (T1552.001); the stolen valid account (T1078) then grants local admin on an AD workstation (WS01), chaining into an existing LSASS → Pass-the-Hash scenario. Two detections were written and verified as scheduled alerts with positive and negative tests: **WEB01-D2** catches the injection at the OS layer via auditd `execve` (Apache access logs omit POST bodies), using `auid` to separate web-triggered processes from admin activity and tuning a real false positive (DVWA calling `git` on `setup.php`); **PIVOT-D1** flags the service account authenticating from any IP other than its own host. Key SOC findings are documented below. All figures are from real runs in the lab — nothing here is design-only.

---

## 1. Mô hình

```
Kali 192.168.48.50 (attacker)
   │  (1) Command Injection qua DVWA
   ▼
web01 192.168.48.40  ──> cat /opt/backup/smb-backup.cred  (lộ svc-backup)
   │                      auditd (index=linux)  →  alert WEB01 - D2
   │  (2) dùng credential svc-backup
   ▼
WS01 192.168.48.101 (Pwn3d!)  ──> 4624 (index=wineventlog)  →  alert PIVOT - D1
   │
   ▼  nối thẳng vào chuỗi LSASS → Pass-the-Hash (repo lsass-pth-detection-lab)
DC01 192.168.48.10 / WS02 192.168.48.102 : credential hợp lệ, chưa có quyền admin

Splunk Enterprise: SPL01 192.168.48.20
```

Lab phẳng (VMware NAT, cùng dải `192.168.48.0/24`). Ngoài đời web01 sẽ nằm trong DMZ — xem phần Giới hạn.

Chuẩn bị lab (cấu hình sai cố ý): xem [`config/lab_setup.md`](config/lab_setup.md).

---

## 2. Chuỗi tấn công (đã chạy thật)

| Bước | Hành động (từ Kali) | Bằng chứng |
|---|---|---|
| 1 | Command Injection qua DVWA (`127.0.0.1; whoami` … `; cat .../smb-backup.cred`) | 6 POST từ `.50`, auditd ghi `whoami/ls/cat` |
| 2 | Lấy được `svc-backup / Bkp#Web01-2026 / LAB` | file credential hiện trên trang DVWA |
| 3 | `nxc smb` thử 3 máy bằng credential đó | WS01 `Pwn3d!`; WS02, DC01 chỉ `[+]` (không admin) |

**Bước 2 – credential hiện ngay trên trang DVWA** sau khi chèn `; cat /opt/backup/smb-backup.cred`:

![Credential svc-backup lộ trên trang DVWA](screenshots/01-cmdi-cred-tren-dvwa.png)

**Bước 3 – dùng credential đó từ Kali:** WS01 báo `(Pwn3d!)` (admin cục bộ):

![NetExec Pwn3d trên WS01](screenshots/04-nxc-pwned-ws01.png)

Nối 2 nguồn log theo thời gian (access log biết *ai gửi*, auditd biết *lệnh gì chạy*):
```spl
(index=web host=web01 sourcetype=access_combined method=POST uri_path="/dvwa/vulnerabilities/exec/")
OR (index=linux host=web01 sourcetype=linux_audit type=SYSCALL key=www_exec)
| eval nguon=if(sourcetype="access_combined", "WEB: POST tu ".clientip, "AUDIT: ".comm)
| table _time nguon
| sort _time
```

![Nối access log (WEB: POST từ .50) với auditd (AUDIT: sh/ping/cat) theo thời gian](screenshots/03-noi-access-auditd.png)

---

## 3. Detection đã triển khai (Scheduled Alert, test đầu-cuối)

Cả hai: cron `*/5 * * * *`, Time Range `-5m@m → now`, trigger **Once**, throttle 60s, severity **High**. Đã xác nhận kêu thật trong Triggered Alerts (WEB01-D2 lúc 19:30, PIVOT-D1 lúc 20:05).

| Alert | Nguồn | Bắt gì | File |
|---|---|---|---|
| **WEB01 - D2** | `index=linux` (auditd) | lệnh lạ do `www-data` chạy | [detections/WEB01-D2_command_injection.spl](detections/WEB01-D2_command_injection.spl) |
| **PIVOT - D1** | `index=wineventlog` (4624) | svc-backup đăng nhập từ IP ≠ web01 | [detections/PIVOT-D1_svc-backup-ip-la.spl](detections/PIVOT-D1_svc-backup-ip-la.spl) |

Rule auditd cho WEB01-D2: [config/web01_auditd.rules](config/web01_auditd.rules).

**WEB01-D2 – bằng chứng ở tầng OS:** auditd thấy `sh → ping` (chức năng ping của trang) rồi `ls`, `cat /opt/backup/smb-backup.cred` do `www-data` chạy:

![auditd EXECVE thấy lệnh cat file credential](screenshots/02-auditd-execve-cat-cred.png)

**PIVOT-D1 – bằng chứng ở tầng domain:** `svc-backup` đăng nhập (4624) từ `192.168.48.50` (Kali, không phải web01 `.40`) vào cả 3 máy:

![4624 của svc-backup từ IP lạ trên DC01, WS01, WS02](screenshots/05-4624-svc-backup.png)

**Cả hai alert kêu thật** trong Triggered Alerts (WEB01-D1 là alert SQLi của lab trước):

![Triggered Alerts: PIVOT-D1, WEB01-D2, WEB01-D1](screenshots/06-triggered-alerts.png)

---

## 4. Bài học / phát hiện (đã kiểm chứng)

**4.1.** Access log **không** ghi body POST → command injection phải bắt bằng auditd `execve`, không phải access log.

**4.2.** `auid=4294967295` (unset, dạng số) tách lệnh do Apache sinh ra khỏi lệnh admin test bằng `sudo` (`auid=1000`).

**4.3.** False positive thật: `setup.php` của DVWA tự chạy `git -c safe.directory=* log -1` dưới quyền `www-data`. Chỉ lộ khi chạy rule trên dữ liệu thật rồi điều tra. Đã loại bằng `NOT comm IN (... "git")`; đánh đổi: bỏ qua `git` chạy qua injection.

EXECVE của `git`:

![auditd EXECVE git -c safe.directory=* log -1](screenshots/07a-false-positive-git-execve.png)

Access log cùng giây: `GET /dvwa/setup.php`:

![Access log GET setup.php trùng giờ với git](screenshots/07b-false-positive-git-access-log.png)

**4.4.** `ElevatedToken` **không** đáng tin để xác định admin — DC01 báo `%%1842` (Yes) dù svc-backup không phải admin trên DC01. Dùng `Pwn3d!` của NetExec + kiểm tra nhóm Administrators.

**4.5.** Kết nối bị firewall chặn **không** để lại 4625 (chưa tới bước xác thực). Chỉ lần thành công mới có 4624.

**4.6.** **4776 trên DC** thấy toàn bộ việc dùng NTLM: số 4776 = tổng số lần đăng nhập ở mọi máy, kể cả khi log máy đích thiếu.

**4.7.** Thiếu 4672 do audit "Special Logon" chưa bật trên WS01 (`auditpol /get /subcategory:"Special Logon"` → `No Auditing`). "Không có event" có thể do chưa bật audit.

**4.8.** Độ trễ log Windows ~1.2s (đo bằng `lag=_indextime-_time`) → giữ alert theo `_time`. Nhưng cửa sổ `-5m@m` vẫn có **điểm mù log-trễ** về lý thuyết; nếu log hay trễ, chuyển sang lọc `_index_earliest`.

**4.9.** REST cho thấy cấu hình được **lưu**, không phải cấu hình đang **hiệu lực**: alert trigger Once vẫn hiện `alert.suppress.fields` còn sót nhưng Splunk bỏ qua.

---

## 5. Giới hạn

- **Lab mạng phẳng.** web01 nói thẳng được với DC/WS. Ngoài đời web01 ở DMZ, attacker phải pivot qua web01 (proxy/tunnel) → khi đó IP nguồn đăng nhập là `.40`, và logic PIVOT-D1 cần đổi lại.
- **WS01 chốt sai firewall profile thành Public sau sleep/khởi động** (NLA không liên lạc được DC đúng lúc), chặn port 445. Xảy ra 2 lần; biện pháp tạm là restart WS01. Hạn chế hạ tầng (VMware NAT + máy hay sleep), không phải lỗi detection.
- **WEB01-D2 chỉ thấy lệnh tạo tiến trình mới.** Builtin của shell (`echo`, `$(< /etc/passwd)`) không gọi `execve` nên không bị thấy.
- Baseline ngắn, một chuỗi tấn công, chưa có nhiễu nền dài ngày.

---

## 6. ATT&CK

| Tactic | Technique | Ở đâu trong chuỗi |
|---|---|---|
| Initial Access | T1190 — Exploit Public-Facing Application | Command Injection trên DVWA/web01 |
| Credential Access | T1552.001 — Credentials in Files | file `smb-backup.cred` để sót trên web01 |
| Lateral Movement / Persistence | T1078 — Valid Accounts | dùng svc-backup đăng nhập WS01 |

Có quyền admin trên WS01 là bàn đạp nối sang chuỗi T1003.001 (LSASS) → T1021.002 (Pass-the-Hash).

---

## 7. Liên quan

Repo này nối hai kịch bản đã làm riêng trong cùng home lab (Splunk + Active Directory), cùng máy `web01` và `WS01`:

- Trước chuỗi: [dvwa-sqli-detection-lab](https://github.com/Llam-a/dvwa-sqli-detection-lab) — cùng web01/DVWA, lỗ hổng SQL Injection (WEB01-D1). Repo này khai thác lỗ hổng khác trên cùng máy: Command Injection.
- Sau chuỗi: [lsass-pth-detection-lab](https://github.com/Llam-a/lsass-pth-detection-lab) — từ máy trạm đã bị chiếm: dump LSASS → Pass-the-Hash. Quyền admin trên WS01 ở repo này là điểm bắt đầu giả định của repo đó.
