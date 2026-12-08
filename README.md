# Crash_protect

ระบบตรวจจับและกู้เครื่องค้างบน Windows — ไม่ต้องกดปุ่ม power ค้างอีก

---

# 🛑 เบรกฉุกเฉิน

**ถ้าระบบทำอะไรไม่ถูกใจ — สั่งให้หยุดทันที:**

```powershell
New-Item C:\ProgramData\CrashProtect\DISABLE -ItemType File
```

ไม่ต้อง admin · ไม่ต้องถอน · ไม่ต้อง restart อะไร · **หยุดภายใน 1 วินาที**

watchdog ตรวจไฟล์นี้**ทุกรอบของลูป และก่อนทุกขั้นของ ladder**
([`Governor.CheckArmed`](src/Common/Governor.cs)) ถ้ามีอยู่ มันจะไม่ลงมือทำอะไรเลย
แต่ยังเฝ้าดูและบันทึก flight log ต่อ

**สำคัญ: หยุดได้แม้ ladder เริ่มไปแล้ว** — ถ้าคุณได้ยิน beep ของขั้น 1 แล้วค่อยกดเบรก
มันจะเลิกกลางคัน ไม่ไล่ต่อไปจนถึง reboot ทดสอบจริงแล้ว:

```
22:08:29  step 3 ทำงาน
22:08:30  recovery abandoned at step 3: kill switch present   ← เลิกทันที
          (ไม่ไปถึงขั้น 4 ฆ่าโปรแกรม และขั้น 5 reboot)
```

**เปิดกลับ** — ลบไฟล์ทิ้ง:
```powershell
Remove-Item C:\ProgramData\CrashProtect\DISABLE
```

### วิธีอื่นที่ได้ผลเหมือนกัน

| ทำอะไร | คำสั่ง | ต้อง admin |
|---|---|---|
| หยุดชั่วคราว (แนะนำ) | `New-Item C:\ProgramData\CrashProtect\DISABLE -ItemType File` | ไม่ |
| กลับไปโหมดเฝ้าดูเฉย ๆ | แก้ `config.json` เป็น `"mode": "Observe"` | ไม่ |
| ปิดเฉพาะขั้นที่ไม่ชอบ | แก้ `config.json` ให้ขั้นนั้น `"enabled": false` | ไม่ |
| หยุด service | `Stop-Service CrashProtect` | ใช่ |
| ถอนออกทั้งหมด | ดับเบิลคลิก `Uninstall.cmd` (คืนค่า registry ให้ด้วย) | ใช่ (ขอ UAC เอง) |
| ปิดถาวรผ่าน registry | `HKLM\SOFTWARE\CrashProtect\Enabled` = `0` | ใช่ |

การแก้ `config.json` มีผลทันทีโดยไม่ต้อง restart — service เฝ้าดูไฟล์อยู่

### ถ้าหน้าจอค้างจนพิมพ์คำสั่งไม่ได้

เบรกฉุกเฉินข้างบนใช้ไม่ได้ตอนนั้น — ต้องรอให้ ladder ทำงาน หรือใช้
Right-Ctrl + Scroll Lock (ดูข้อ 3 — **คีย์บอร์ดในตัวเครื่องนี้ใช้ไม่ได้ ต้องเสียบ USB**)
หรือกดปุ่ม power ค้างเป็นทางสุดท้าย

---

## 1. ผลวิเคราะห์เครื่องนี้ (จาก Windows log จริง)

เครื่องนี้ **ไม่ได้ BSOD** — มันค้างตายสนิท และต้นเหตุคือ **GPU engine timeout**

### เหตุการณ์ 4 พ.ย. 2026

| เวลา | หลักฐาน |
|---|---|
| 22:03:39 | `LiveKernelEvent 0x141` VIDEO_ENGINE_TIMEOUT_DETECTED → `WATCHDOG-20261104-2203.dmp` |
| 22:05:42 | restart — `winsrvext/100`: `RadeonSoftware.exe` ถ่วง shutdown 5,062 ms |
| 22:06:22 | boot → log เงียบหลัง **22:16:47** (เงียบ 12 นาที) → บังคับปิด |
| 22:28:55 | boot → log เงียบหลัง **22:36:16** (เงียบ 2 นาที) → บังคับปิด |
| 22:38:12 | boot → log เงียบหลัง **22:40:15** (เงียบ 4 นาที) → บังคับปิด |
| 22:44:27 | boot → GPU hang อีกครั้ง 22:47 แต่รอบนี้รอด |
| 23:15:18 | restart ปกติ → เสถียรตั้งแต่นั้น |
| **5 พ.ย. 09:37** | ค้างอีกขณะใช้ `blender-5.3.0-candidate` → `0x1a8` + `0x1b8` + WER `Critical_DWM` |

### ข้อสรุป

1. **ไม่ใช่ BSOD** — `Kernel-Power 41` ทุกครั้งมี `BugcheckCode = 0`, ไม่มี minidump,
   event log หยุดกลางคัน = kernel ไม่ได้ bugcheck มันแค่หยุดทำงาน
2. **ต้นเหตุคือกราฟิก** — GPU watchdog hang ซ้ำ 7 ครั้งตั้งแต่ ก.ค. 2026
   บนเครื่อง hybrid graphics **AMD Radeon 680M** + **RTX 3050 Ti**
3. **เคส 5 พ.ย. kernel ยังไม่ตาย** (uptime ต่อเนื่อง) แค่ DWM/กราฟิกค้าง
   → **นี่คือเหตุผลที่ระบบนี้กู้ได้จริง**
4. **ไม่ใช่ฮาร์ดแวร์เสีย** — ไม่มี WHEA error เลย, SSD ทั้งสองลูก Healthy
5. ไดรเวอร์ที่ควรดู: `aksdf`/`hardlock`/`aksfridge` (SafeNet ปี **2017**),
   `WinRing0` (มาจาก **NoteBook FanControl**), `AMDRyzenMasterDriver`, `Nahimic`

รันซ้ำได้เอง: `.\bin\crashprotect.exe analyze --since 2026-11-01`

---

## 2. เริ่มใช้งาน

### วิธีที่ง่ายที่สุด: ดับเบิลคลิก `Install.cmd`

มันขอสิทธิ์ admin เอง (UAC), build ให้ถ้า `bin\` ยังว่าง, แล้ว **copy ไฟล์ที่จำเป็นไปที่
`C:\Program Files\Crash_protect`** และลงทะเบียน service จากที่นั่น

**หลังติดตั้งเสร็จ โฟลเดอร์ที่คุณรัน `Install.cmd` ลบได้ทันที** ระบบไม่พึ่งมันอีก

ถอนด้วย `Uninstall.cmd` ที่อยู่ใน `C:\Program Files\Crash_protect` ซึ่งลบ service, task,
ไฟล์ที่ติดตั้ง และคืนค่า registry ให้ด้วย

> **ดับเบิลคลิก `install.ps1` ตรง ๆ ไม่ทำงาน** — Windows เปิดไฟล์ `.ps1` ในโปรแกรมแก้ไข
> และเมนู "Run with PowerShell" ก็ไม่ยกสิทธิ์เป็น admin สคริปต์จะหยุดที่ด่านตรวจสิทธิ์ของตัวเอง

#### ทำไมต้อง copy ไม่ลงทะเบียนจากที่เดิม

`binPath` ของ service เป็น path เต็มและถาวร ถ้าชี้ไปที่โฟลเดอร์บน Desktop:

1. **ย้าย/เปลี่ยนชื่อ/ลบโฟลเดอร์ = ระบบตาย** โดยไม่มีอะไรบอก
2. path มีชื่อ user อยู่ → **ติดตั้งเครื่องอื่นด้วยวิธีเดิมไม่ได้**
3. **ช่องโหว่ยกระดับสิทธิ์** — service รันเป็น LocalSystem และโหลด `CrashProtect.Common.dll`
   จากโฟลเดอร์นั้น ถ้าโฟลเดอร์เขียนได้โดย user ธรรมดา ใครก็เอา DLL ปลอมไปวางแล้วได้สิทธิ์ SYSTEM

#### แค่ย้ายมา Program Files ยังไม่พอ — CREATOR OWNER

`C:\Program Files` มี ACE นี้อยู่: `CREATOR OWNER:(OI)(CI)(IO)(F)` แปลว่า **ใครสร้างโฟลเดอร์
คนนั้นได้ Full control** และสืบทอดลงไปทุกไฟล์ข้างใน

ตัวติดตั้งรันแบบ elevated แต่ยังเป็น**บัญชีคน** ไม่ใช่ SYSTEM โฟลเดอร์ที่สร้างจึงได้
`USER\<ชื่อ>:(F)` ติดมาด้วย — และบัญชีนั้นใช้สิทธิ์นี้ได้**โดยไม่ต้องยก UAC อีก**

วัดจริงบน Windows 11 หลังติดตั้งครั้งแรก: process ที่ไม่ elevated **สร้างไฟล์ใน
`C:\Program Files\Crash_protect` ได้** → เอา `CrashProtect.Common.dll` ปลอมไปวาง
รอ service start รอบหน้า ก็ได้สิทธิ์ SYSTEM **คือช่องเดิมที่การย้ายโฟลเดอร์ตั้งใจจะปิด**

`install.ps1` จึงตั้ง ACL เองเสมอ ไม่ว่าจะติดตั้งที่ไหน:

```
icacls DIR /setowner *S-1-5-32-544 /T      ← owner เป็น Administrators
icacls DIR /reset /T                       ← ล้าง ACE เฉพาะตัวของลูกให้สืบทอดอย่างเดียว
icacls DIR /inheritance:r /grant:r ...     ← Admin+SYSTEM เขียนได้ · Users รันได้เท่านั้น
```

**`/setowner` ไม่ใช่พิธีกรรม** — owner มีสิทธิ์ `WRITE_DAC` ติดตัวเสมอไม่ว่า DACL จะเขียนว่าอะไร
ถ้า owner ยังเป็นบัญชีผู้ใช้ เขาก็แค่แก้ ACL คืนแล้วเขียนได้อยู่ดี

> **กับดัก `icacls` ที่ทำให้ติดตั้งพังมาแล้ว 1 รอบ** — `(OI)(CI)` เป็น flag บอกว่า*ลูก*ควรได้สิทธิ์อะไร
> ไม่ใช่ว่าตัวมันเองให้สิทธิ์อะไร ใส่ `/T` ลงไปด้วย icacls จะเอา ACE ชุดนี้ไปแปะบน**ไฟล์**
> ซึ่งกลายเป็น ACE แบบ inherit-only ที่**ไม่ให้สิทธิ์อะไรกับไฟล์นั้นเลย** ผลคือไบนารีที่เพิ่ง copy ไป
> อ่านไม่ได้แม้แต่โดย installer เอง ถูกคือตั้งที่โฟลเดอร์อย่างเดียว **ไม่ใส่ `/T`** แล้วให้ลูกสืบทอด
>
> ตอนนี้มีขั้นพิสูจน์หลังตั้ง ACL: เปิดไฟล์อ่านจริง + อ่าน ACL กลับมาตรวจว่าไม่มีใครนอก
> Administrators / SYSTEM / TrustedInstaller เขียนได้ ถ้าพลาดจะย้อนกลับไปใช้ ACL ที่สืบทอดมาทันที

### ติดตั้งบนเครื่องอื่น

```powershell
.\Package.ps1
```

สร้าง `dist\Crash_protect-Setup\` (~580 KB, 17 ไฟล์) และไฟล์ zip ของมัน ข้างในมี
binary ที่ build แล้ว + สคริปต์ติดตั้ง/ถอน + `config.json` + README + ไฟล์
`อ่านก่อน-READ-ME-FIRST.txt` ภาษาไทย

บนเครื่องปลายทาง:

1. copy โฟลเดอร์ (หรือแตก zip) ไว้ที่ไหนก็ได้ — USB, เดสก์ท็อป, share
2. ดับเบิลคลิก **`Install.cmd`** → กด Yes ตอน UAC
3. รีสตาร์ท 1 ครั้ง
4. ดับเบิลคลิก **`Status.cmd`** ใน `C:\Program Files\Crash_protect` เพื่อดูว่าทำงานอยู่

**ไม่ต้องลงอะไรเพิ่มบนเครื่องปลายทาง** — binary เป็น .NET Framework 4.8 ซึ่งมีมาในตัว
Windows 10/11 ทุกเวอร์ชันที่ยัง support อยู่ และแพ็กเกจไม่มีขั้นตอน compile เลย

> แพ็กเกจ**ไม่มี** `src\` กับ `build.ps1` ติดไปด้วย ซึ่งจงใจ — `uninstall.ps1` ใช้สองอย่างนี้
> เป็นสัญญาณว่า "นี่คือ source checkout ไม่ใช่สำเนาที่ติดตั้ง" แล้ว**ไม่กล้าลบทิ้ง**
> กันกรณีมีคนเผลอรัน `Uninstall.cmd` ในโฟลเดอร์ต้นฉบับ

### หรือทำเองทีละขั้น

```powershell
# 1. build (ไม่ต้องลง .NET SDK — ใช้คอมไพเลอร์ที่มาในตัว Windows)
.\build.ps1

# 2. ดูผลวิเคราะห์ก่อน (ไม่ต้อง admin, ไม่แก้อะไรเลย)
.\bin\crashprotect.exe analyze --since 2026-11-01

# 3. ดูไดรเวอร์เสี่ยง (ไม่แก้อะไร)
.\bin\crashprotect.exe advise

# 4. ติดตั้ง (ต้องเปิด PowerShell แบบ Run as administrator)
.\install.ps1 -Harden -Tdr

# 5. เช็กว่าทำงาน — ใช้ไบนารีที่ติดตั้งแล้ว ไม่ใช่ใน bin\
& "$env:ProgramFiles\Crash_protect\crashprotect.exe" status
```

หลัง `install.ps1` ระบบจะอยู่ใน **โหมด Observe** คือตรวจจับและบันทึกแต่**ไม่แตะอะไรเลย**
ใช้งานปกติ 1-2 วัน ถ้าไม่มี false alarm ค่อยเปลี่ยนเป็น `Recover`

#### สวิตช์ของ `install.ps1`

| สวิตช์ | ทำอะไร |
|---|---|
| `-InstallDir <path>` | เปลี่ยนที่ติดตั้ง (ค่าเริ่มต้น `C:\Program Files\Crash_protect`) |
| `-InPlace` | ลงทะเบียนจากโฟลเดอร์ปัจจุบันโดยไม่ copy — **สำหรับ dev เท่านั้น** ดูเหตุผลข้างบน |
| `-Refresh` | เอาไบนารีที่ build ใหม่ไปทับของที่ติดตั้งแล้วและรีสตาร์ท โดยไม่แตะ service registration หรือ `config.json` — `Rebuild.cmd` ใช้ตัวนี้ |
| `-Harden` `-Tdr` `-NoFastStartup` | ใส่ค่า registry (ข้อ 3 และ 8) |
| `-Recover` | ติดตั้งเข้าโหมด Recover ทันที — ไม่แนะนำ |

> **`Rebuild.cmd` สำคัญขึ้นหลังเปลี่ยนมา copy** — เมื่อ service รันจาก `C:\Program Files`
> การ build ในโฟลเดอร์นี้เฉย ๆ จะไม่มีผลกับตัวที่กำลังทำงาน **และไม่มีอะไรเตือน**
> ซึ่งแย่กว่า build error เพราะทุกอย่างดูเหมือนปกติ `Rebuild.cmd` จึง build แล้วเรียก
> `install.ps1 -Refresh` ต่อให้ในคำสั่งเดียว

---

## 3. สิ่งที่สำคัญที่สุด: ปุ่มหนีฉุกเฉิน

`install.ps1 -Harden` เปิดค่า `CrashOnCtrlScroll` ของ Windows ให้

> ### เมื่อเครื่องค้าง: **กด Right-Ctrl ค้างไว้ แล้วกด Scroll Lock 2 ครั้ง**

Windows จะ bugcheck `0xE2 MANUALLY_INITIATED_CRASH` **โดยตั้งใจ** →
flush ดิสก์ → เขียน dump → reboot เอง

ต่างจากกดปุ่ม power ค้างคือ **ไม่ตัดไฟดิบ** และ**ได้ dump มาวิเคราะห์**

นี่คือทางหนีเดียวที่ใช้ได้เมื่อ kernel หยุด schedule แล้ว ซึ่งซอฟต์แวร์ใด ๆ ก็ช่วยไม่ได้
ต้อง reboot 1 ครั้งหลังติดตั้งปุ่มนี้จึงจะใช้ได้

### ⚠️ คีย์บอร์ดในตัวของเครื่องนี้ส่ง Scroll Lock ไม่ได้

ทดสอบด้วย `GetAsyncKeyState` สามรอบ หลายสิบชุดปุ่ม — **ไม่พบ Scroll Lock (VK 0x91) เลย**
ชั้น Fn ของเครื่องนี้แมปไปที่ `F1` เปล่า ๆ, ปุ่มสื่อ, `Insert` เปล่า ๆ และ `Fn+P` → `LWin+P`

แปลว่า `CrashOnCtrlScroll` **ยังไม่มีผลกับคีย์บอร์ดในตัว** ทางออก:

- **เสียบคีย์บอร์ด USB ที่มีปุ่ม `ScrLk` แยก** — โค้ดตั้งค่าที่ `kbdhid` ไว้แล้วจึงใช้ได้ทันที
- การ remap ด้วย registry `Scancode Map` **ไม่ช่วย** เพราะ `kbdclass` ซึ่งใช้แมปนั้นอยู่
  *เหนือ* `i8042prt`/`kbdhid` ที่เป็นตัวเฝ้าสแกนโค้ดและสั่ง bugcheck — ไดรเวอร์ชั้นล่าง
  จะยังเห็นปุ่มเดิม

**แต่สำหรับอาการของเครื่องนี้ ยังไม่จำเป็น:** log ชี้ว่าเป็น GPU/DWM ค้างแต่ kernel ยังมีชีวิต
(5 พ.ย. 09:37 uptime เดินต่อไม่สะดุด) ซึ่งขั้น 5 จัดการได้เองและทดสอบของจริงผ่านแล้ว
ปุ่มนี้เป็น backstop ของกรณีที่ kernel หยุดจัดคิว ซึ่งยังไม่เคยปรากฏในบันทึกของเครื่องนี้

ส่วน **dump settings** ที่ `harden` ตั้งให้ (`CrashDumpEnabled` `3` → `7`) ได้ผลแน่นอน
ไม่ขึ้นกับปุ่มใด ๆ

---

## 4. ระบบทำงานอย่างไร

### ปัญหาหลักของการตรวจจับ

จะรู้ได้อย่างไรว่า "จอค้าง" ไม่ใช่ "เครื่องว่าง"? ถ้าเขียน timestamp จาก thread ธรรมดา
มันจะยังเขียนได้ตลอดแม้จอค้าง — ตรวจไม่เจออะไรเลย

### คำตอบ: heartbeat ที่ขึ้นกับกราฟิกจริง

```
┌─ session 0 (LocalSystem) ──────────┐      ┌─ session 1 (ผู้ใช้) ────────────┐
│  CrashProtectSvc.exe               │      │  CrashProtectAgent.exe          │
│   • flight recorder 1 Hz (flush)   │◀─────│   • message loop จริง            │
│   • อ่าน heartbeat                  │ MMF  │   • DwmFlush()  ← block ถ้า DWM  │
│   • เฝ้า LiveKernelReports\         │      │   • BitBlt 1x1 จากจอ ← block     │
│   • GPU Engine counters (PDH)      │      │     ถ้าไดรเวอร์จอค้าง            │
│   • governor + recovery ladder     │      │   • เขียน timestamp เมื่อ "ผ่าน"  │
└────────────────────────────────────┘      └─────────────────────────────────┘
```

`DwmFlush()` block จนกว่า compositor จะ present เสร็จ และ `BitBlt` 1×1 จากหน้าจอ
ต้องผ่านไดรเวอร์จอ — **ทั้งสองค้างตามกราฟิก** ดังนั้นถ้ากราฟิกค้าง heartbeat จะหยุด

Agent บันทึก 2 timestamp: `ProbeEnter` (ก่อนเรียก) และ `LastGood` (หลังสำเร็จ)
ความต่างระหว่างสองค่านี้แยกแยะได้ว่า:

| อาการ | ProbeEnter | LastGood | ความหมาย |
|---|---|---|---|
| ปกติ / เครื่องว่าง | สด | สด | กราฟิกยังดี |
| **agent ติดในกราฟิก** | **สด** | **ค้าง** | **← นี่คือเครื่องค้างจริง** |
| agent ตาย | ค้าง | ค้าง | ไม่มีสัญญาณ (ไม่สรุปว่าค้าง) |

### timestamp ที่สามของ agent: `PumpAlive`

สองค่าข้างบนยังไม่พอ — มันแยก "จอค้าง" จาก "**ทั้ง process ถูก Windows สั่งหยุด**" ไม่ได้
ตอนปิดฝาโน้ตบุ๊กหรือเข้า Modern Displayed Standby บางแบบ Windows จะ **suspend** ตัว agent
ทั้ง 2 timestamp ค้างพร้อมกัน `process` ยังอยู่ `deskBlocked` เป็น `false` (เพราะ agent
เขียนธงบอกไม่ได้แล้ว) — จากฝั่ง service หน้าตาเหมือนเครื่องค้างทุกจุด

**เรื่องนี้เกิดจริงเมื่อ 17 พ.ย. 2026 14:07:52 และระบบ reboot เครื่องทิ้งโดยไม่มีอะไรเสีย** (ดูข้อ 11)

ตัวแยกคือ thread ที่ชื่อ `PumpWatcherLoop` ซึ่ง**มีอยู่แล้ว** — มันวนทุก 1 วินาที ยิง
`SendMessageTimeout` ไปที่หน้าต่างของ agent เองจาก thread อื่น ของเดิมเขียนแค่ "ใช้เวลากี่ ms"
ตอนนี้ให้มัน**ประทับเวลาด้วย** (ที่ offset 72 ที่เว้นว่างไว้)

thread นี้อยู่นอก message loop แต่อยู่ใน process เดียวกัน ดังนั้น:

| | probe | PumpAlive | ความหมาย |
|---|---|---|---|
| ปกติ | สด | สด | กราฟิกดี |
| **message loop ค้าง** | **ค้าง** | **สด** | **← ค้างจริง: process วิ่ง แต่ UI thread ไม่ปั๊ม message** |
| **ทั้ง process ถูก freeze** | **ค้าง** | **ค้าง** | **← ปิดฝา / standby — ไม่ทำอะไร** |
| agent ตาย | ค้าง | ไม่มีค่า | ไม่มีสัญญาณ |

ตัวที่วัดคือ **`PumpAlive − LastGood`** ไม่ใช่ "`PumpAlive` เก่ากี่วินาทีแล้ว" — ถ้าเทียบกับ
นาฬิกาต้องมีหน้าต่างผ่อนผัน และทุกหน้าต่างคือช่วงเวลาที่ process ถูก freeze แล้วยังดูเหมือนวิ่งอยู่
เทียบ 2 timestamp กันเองไม่ต้องมีหน้าต่างเลย: ค้างจริง → ค่านี้โตไม่จำกัด · ถูก freeze → ค้างใกล้ศูนย์ตลอดกาล

นอกจากนี้เส้นทาง "heartbeat ค้างเฉย ๆ" (ไม่ได้ติดอยู่ใน probe) ต้องมีสัญญาณยืนยันจากที่อื่นด้วย
อย่างน้อย 1 อย่าง: `smMs < 0` (ยิง message ข้าม thread ไปหา UI ของตัวเองแล้ว timeout)
หรือ `dwm.exe` ไม่ตอบ message ของ service — ลำพัง "heartbeat หยุด" ไม่พอให้ยิง ladder

### Recovery ladder

| ขั้น | ทำอะไร | รอ | หมายเหตุ |
|---|---|---|---|
| 1 | เขียน Event Log + `Beep()` | 5s | beep ดังได้แม้จอตาย |
| 2 | kill `dwm.exe` | 10s | Windows สร้างใหม่เอง จอกระพริบ ~1s |
| 3 | disable/enable อุปกรณ์การ์ดจอ (PnP) | 15s | NVIDIA ก่อน แล้ว AMD |
| 4 | kill process ที่กิน GPU สูงสุด | 10s | มี `neverKill` กันพลาด |
| 5 | `InitiateSystemShutdownEx(force)` | 60s | flush ดิสก์ก่อนรีสตาร์ท |

แต่ละขั้นจะทำ**เฉพาะเมื่อขั้นก่อนหน้าหมดเวลารอแล้วยังไม่หาย**
ถ้าหายกลางทาง ระบบหยุดทันทีและบันทึกว่าขั้นไหนช่วยได้

ถ้าหมดทั้ง 5 ขั้นแล้วยังค้าง = kernel ตายจริง → ต้องใช้ปุ่มหนีในข้อ 3

### Governor — ตัวกันระบบทำร้ายเครื่อง

เพราะระบบนี้มีอำนาจ reboot เอง จึงมีตัวกันหลายชั้น:

- **`mode: Observe`** — ค่าเริ่มต้น ตรวจจับและบันทึกว่า*จะ*ทำอะไร แต่ไม่ทำ
- **kill switch** — สร้างไฟล์ `C:\ProgramData\CrashProtect\DISABLE` → หยุดทันที
  (หรือ `HKLM\SOFTWARE\CrashProtect\Enabled = 0`) เช็กทุกรอบของลูป **และก่อนทุกขั้นของ
  ladder** จึงหยุดได้แม้เริ่มกู้ไปแล้ว — ดู [🛑 เบรกฉุกเฉิน](#-เบรกฉุกเฉิน) บนสุดของไฟล์
- **cooldown ยกเว้นขั้น 1** — ขั้นหนัก ๆ ห้ามทำซ้ำรัว ๆ แต่ขั้น 1 (log + beep) ไม่ถูกจำกัด
  เพราะ beep คือสัญญาณเดียวที่คนหน้าจอค้างรับรู้ได้
- **boot-loop breaker** — ถ้ามี dirty shutdown ≥ 2 ครั้งใน 30 นาที → **ปลดอาวุธตัวเอง**
  (ถ้าไม่มีตัวนี้ สถานการณ์แบบ 4 พ.ย. จะกลายเป็น reboot วนไม่จบ)
- **rate limit** — reboot อัตโนมัติไม่เกิน 1 ครั้ง/ชม. และ 3 ครั้ง/วัน (จำข้ามการ reboot)
- **uptime floor** — ไม่ทำอะไรใน 180 วินาทีแรกหลัง boot

### Flight recorder

เขียน 1 บรรทัด JSON ทุกวินาที แล้ว `FlushFileBuffers` ทันที — **รอดแม้ตัดไฟ**
นี่คือจุดสำคัญ เพราะวันที่ 4 พ.ย. Windows event log หายไปทั้งช่วงก่อนค้าง

เก็บ: CPU, RAM, GPU ต่อ adapter, top-5 process ที่กิน GPU, อายุ heartbeat,
เวลา DwmFlush/BitBlt, สถานะ dwm, สถานะ ladder

**วิธีอ่าน 3 field ที่ตัดสินทุกอย่าง** — `hbAge` (probe สำเร็จล่าสุด), `probeAge`
(เข้า probe ล่าสุด), `pumpAge` (thread นอก message loop วิ่งล่าสุด):

| เห็นแบบนี้ | แปลว่า |
|---|---|
| ทั้งสามต่ำ | ปกติ |
| `pumpAge` ต่ำ แต่ `hbAge` ไต่ขึ้น | **message loop ค้าง = ค้างจริง** |
| `pumpAge` ไต่ขึ้น**พร้อม** `hbAge` ห่างกันคงที่ | ทั้ง process ถูก freeze — ปิดฝา / standby |
| `probeAge` ต่ำกว่า `hbAge` อยู่ค่าคงที่ | ถูก freeze กลางคัน probe (ไม่ใช่กราฟิกค้าง) |
| `deskBlocked:true` | ล็อกจอ / UAC — probe รันไม่ได้ ไม่สรุปอะไร |

```json
{"ts":"2026-11-05T07:21:10.492Z","up":54326,"cpu":4.5,"memAvailMB":11425,
 "hbAge":0.5,"probeAge":0.5,"pumpAge":0.7,"dwmMs":1,"bltMs":6,"dwmOk":true,
 "gpu":[{"luid":"0x00000000_0x000125F1","pct":10.6,"max3d":6.1}],
 "gproc":[{"pid":2388,"name":"dwm","pct":6.1,"eng":"3D"}],"streak":0,"state":"idle"}
```

---

## 5. คำสั่ง

```
crashprotect analyze [--since yyyy-MM-dd] [--out FILE] [--verbose] [--no-report]
    วิเคราะห์ย้อนหลัง: unexpected shutdown, ช่วงเงียบก่อนค้าง, live kernel event,
    dump, WHEA/ดิสก์ เขียนรายงาน Markdown ไว้ที่ reports\

crashprotect status [--watch]
    ดูสด: อายุ heartbeat, เวลา DwmFlush/BitBlt, GPU ต่อ adapter/process, governor

crashprotect harden [--apply] [--rollback] [--tdr] [--no-fast-startup]
    เปิด/ปิดปุ่มหนีและค่า dump   (ไม่ใส่ argument = แสดงสถานะ)

crashprotect advise [--all]
    รายงานไดรเวอร์เสี่ยง — ไม่แตะอะไร

crashprotect test --simulate ui-stall | gpu-watchdog  [--clear]
    ซ้อม ladder โดยไม่ต้องรอเครื่องค้างจริง

crashprotect flight [--tail N]
    ดู flight recorder ล่าสุด

crashprotect selftest
    ตรวจ logic ที่ทดสอบด้วยมือไม่ได้: เพดาน reboot, ตัว parse log, neverKill,
    การ marshal token ของขั้น reboot  ไม่แตะอะไร (187 checks)

crashprotect selftest --privileged [--agent] [--shutdown] [--gpu <ชื่อการ์ด>]
    ทดสอบ 3 เส้นทางที่ต้องมีสิทธิ์จริง ไม่สั่งอะไรเลยถ้าไม่ระบุว่าจะทดสอบตัวไหน
      --shutdown  สั่ง reboot อีก 60 วินาที แล้วยกเลิกทันที — เครื่องไม่ reboot
      --agent     สตาร์ท agent ผ่าน WTSQueryUserToken (ต้องเป็น LocalSystem)
      --gpu       disable/enable การ์ดจอที่ชื่อตรงกับข้อความ (จออาจดับ 2-5 วินาที)
    ใช้ผ่าน .\tools\Test-Privileged.ps1 ได้ ซึ่งมี -AsSystem ให้รันเป็น LocalSystem
    จริงผ่าน scheduled task ชั่วคราว
```

เพิ่ม `--local` ได้ทุกคำสั่ง เพื่อทดสอบคู่กับ `CrashProtectSvc.exe --console --local`
โดยไม่ต้อง admin (ใช้ชื่อ shared memory แบบ session-local)

---

## 6. เปลี่ยนจาก Observe → Recover

แก้ `C:\ProgramData\CrashProtect\config.json`:

```json
{ "mode": "Recover" }
```

ไม่ต้อง restart service — มันอ่านไฟล์ซ้ำเองเมื่อไฟล์เปลี่ยน

**แนะนำให้เปิดขั้นทีละขั้น** ครั้งแรก ๆ โดยตั้ง `enabled: false` ที่ขั้นที่ยังไม่อยากให้ทำ
แล้วซ้อมด้วย `crashprotect test --simulate ui-stall`

### config.json

| key | ค่าเริ่ม | ความหมาย |
|---|---|---|
| `mode` | `Observe` | `Observe` \| `Recover` |
| `uiStallSeconds` | 8 | heartbeat เก่ากว่านี้ = น่าสงสัย |
| `consecutiveStallSamples` | 15 | ต้องน่าสงสัยติดกันกี่ครั้งจึงยืนยัน |
| `minUptimeBeforeActionSeconds` | 180 | ไม่ทำอะไรช่วงเพิ่ง boot |
| `ladder.stepN.enabled` | true | เปิด/ปิดแต่ละขั้น |
| `ladder.stepN.waitSeconds` | 5/10/15/10/60 | รอผลก่อนขึ้นขั้นถัดไป |
| `ladder.step3_resetGpu.adapters` | `auto` | `auto` \| `all` \| ข้อความบางส่วนของชื่อการ์ด |
| `neverKill` | ดูไฟล์ | ชื่อ process ที่ขั้น 4 ห้ามฆ่า — ลิสต์นี้**แทนที่**ค่าเริ่มต้น ลบชื่อออกแล้วมีผลจริง ยกเว้น process ที่ตายแล้วเซสชันจบ (`csrss`, `winlogon`, `wininit`, `smss`, `services`, `lsass`, `System`, `Registry`) และตัวโปรแกรมเอง 2 ตัว ซึ่งกันไว้ตลอดและลบไม่ได้ |
| `rebootLimits.perHour` / `perDay` | 1 / 3 | เพดาน reboot อัตโนมัติ |
| `bootLoopBreaker` | 2 / 30 | dirty shutdown กี่ครั้ง ในกี่นาที จึงปลดอาวุธ |
| `flightLog.retentionDays` | 14 | เก็บ flight log กี่วัน |

---

## 7. Event Log

ดูได้ใน Event Viewer → Windows Logs → Application → source `CrashProtect`

| ID | ความหมาย |
|---|---|
| 1000 / 1001 | service เริ่ม / หยุด |
| 1002 | โหลด config ใหม่ |
| 2001 | **ยืนยันว่าเครื่องค้าง** |
| 2002 | กลับมาปกติแล้ว |
| 3001-3005 | ladder ขั้น 1-5 ทำงาน |
| 3000 | โหมด Observe — บันทึกว่า*จะ*ทำอะไร |
| 4000 | ขั้นนั้นถูกกั้น — ปิดไว้ใน config, ยังไม่พ้น uptime floor, หรือติด cooldown |
| 4001 | kill switch กั้นไว้ — ทั้งตอนก่อนเริ่มกู้ และตอนเลิกกลางคัน (`recovery abandoned at step N`) |
| 4002 | boot-loop breaker กั้นไว้ |
| 4003 | ติดเพดาน reboot |
| 5000 | พบ dirty shutdown ตอน boot |

---

## 8. แก้ที่ต้นเหตุ (ระบบนี้ไม่ทำให้ — ต้องตัดสินใจเอง)

เรียงตามโอกาสช่วยได้มากที่สุด:

1. **อัปเดตไดรเวอร์ AMD Radeon 680M** — ของเดิม `32.0.21043.12001` ลงวันที่ 29 พ.ค. 2026
   (เก่า ~5 เดือน) ใช้ตัวติดตั้งจาก AMD โดยตรง ไม่ใช่ Windows Update
   NVIDIA `32.0.16.1714` (17 ก.ย. 2026) ค่อนข้างใหม่แล้ว
2. **อัปเดต BIOS** — `JNCN52WW V2.12` ลงวันที่ 10/2024 ผ่าน Lenovo Vantage
   ไฟร์มแวร์แพลตฟอร์มมีผลกับการสลับ iGPU/dGPU โดยตรง
3. **แยกให้ได้ว่า GPU ตัวไหนค้าง** ใน Blender:
   - Cycles → ตั้งเป็น CUDA หรือ OptiX (บังคับใช้ RTX)
   - หรือบังคับให้ Blender ใช้ dGPU อย่างเดียวใน Windows Graphics Settings
   - หรือทดสอบด้วย iGPU อย่างเดียว
   ถ้าค้างเฉพาะค่าใดค่าหนึ่ง นั่นชี้ตัวการได้ทันที
4. **ถอนไดรเวอร์เสี่ยง** — ดู `crashprotect advise` ถอน**ทีละตัว** และเว้นหลายวัน
   ไม่งั้นจะไม่รู้ว่าตัวไหนมีผล
   - **NoteBook FanControl** โหลด `WinRing0` ซึ่งเข้าถึง MSR/IO port ตรง
     และเป็นต้นเหตุเครื่องค้างที่รู้จักกันดี (CVE-2020-14979)
   - **SafeNet Sentinel** (`aksdf`/`hardlock`/`aksfridge`) ปี 2017 ถอนได้ถ้าไม่ใช้ dongle
   - **AMD Ryzen Master**, **Nahimic**
5. **ปิด Fast Startup** — `install.ps1 -NoFastStartup`
6. **`TdrDelay` = 10** (`-Tdr`) — ให้ GPU มีเวลาฟื้น 10 วินาทีแทน 2 วินาที
   ข้อเสีย: ตอนค้างจริงจะหน่วงนานขึ้นก่อนระบบตัดสินว่าค้าง

---

## 9. ข้อจำกัดที่ต้องรู้

- **ถ้า kernel ค้างสนิท ซอฟต์แวร์กู้ไม่ได้** — ไม่มีโปรแกรมใดใน user mode ทำได้
  นั่นคือเหตุผลที่ต้องมีปุ่ม Right-Ctrl + Scroll Lock (ข้อ 3)
- **ขั้น 3 จะทำให้จอดับ 2-5 วินาที** เพราะมันถอดและใส่อุปกรณ์การ์ดจอกลับ
  ถ้า enable กลับไม่สำเร็จ ระบบจะ log แบบ ERROR และขึ้นขั้นต่อไป (ไม่เงียบ)
- **ไม่สามารถชี้ได้ว่า LUID ไหนคือการ์ดไหน** — การ map LUID จาก perf counter
  ไปหา device ต้องใช้ D3DKMT ซึ่งไม่ใช่ API สาธารณะ
  `adapters: "auto"` จึง reset ทุกตัว (discrete ก่อน) ถ้าต้องการเจาะจง
  ให้ใส่ชื่อการ์ดบางส่วนใน config
- **ช่วง "เงียบ" ในรายงานแม่นระดับหลายสิบวินาที** เพราะ event log flush เป็นชุด
- **ต้อง admin** สำหรับ: อ่าน `LiveKernelReports`, สร้าง shared memory แบบ Global,
  reset การ์ดจอ, reboot

---

## 10. โครงสร้างโค้ด

```
build.ps1              คอมไพล์ด้วย csc.exe ในตัว Windows (C# 5, ไม่ต้องลง SDK)
install.ps1            copy ไป Program Files แล้วลง service + logon task
uninstall.ps1          ถอน + ลบโฟลเดอร์ที่ติดตั้ง (-Rollback คืน registry, -PurgeData ลบข้อมูล)
Package.ps1            สร้าง dist\Crash_protect-Setup\ + zip สำหรับติดตั้งเครื่องอื่น
config.json            ค่าตั้งต้น (ตัวที่ใช้จริงอยู่ใน ProgramData)

Install.cmd            ดับเบิลคลิกได้ ยก UAC เอง → install.ps1 -Harden -Tdr
Uninstall.cmd          ดับเบิลคลิกได้ ยก UAC เอง → uninstall.ps1 -Rollback
Rebuild.cmd            build แล้ว -Refresh ตัวที่ติดตั้งอยู่ ในคำสั่งเดียว
Status.cmd             ดับเบิลคลิกได้ ไม่ต้อง admin → crashprotect status

src/Common/            ใช้ร่วมกันทั้ง 3 exe
  Analyzer.cs          correlate event log + WER + dump + flight log
  Report.cs            เรนเดอร์เป็น terminal และ Markdown
  LiveKernelCodes.cs   dedupe LiveKernelEvent ตามชื่อไฟล์ dump + แปลรหัส
  EventLogx.cs         อ่าน event log ด้วย XPath
  FlightLog.cs         flight recorder (เขียน + อ่าน)
  GpuSampler.cs        GPU Engine counters ผ่าน PDH
  Heartbeat.cs         สัญญา shared memory ระหว่าง agent กับ service
  DeviceApi.cs         SetupAPI/CfgMgr32 สำหรับ reset การ์ดจอ
  Native.cs            P/Invoke
  Config.cs            โหลด config + reload อัตโนมัติ
  StateStore.cs        state.json (นับ reboot ข้ามการ reboot)
  Governor.cs          kill switch, boot-loop breaker, rate limit
  HangDetector.cs      รวมสัญญาณ → ยืนยันว่าค้าง (guard: deskBlocked, PumpAlive, corroboration)
  LiveKernelWatcher.cs เฝ้า LiveKernelReports\
  SessionLauncher.cs   สตาร์ท agent ในเซสชันผู้ใช้ (กัน agent ตายแล้วตาบอด)
  Paths.cs             ทุก path ที่ระบบใช้ — BinDir มาจากตำแหน่งของ exe ที่รัน

  ห้าไฟล์ล่างนี้อยู่ใน Common ไม่ใช่ Service เพื่อให้ selftest และ CLI เรียกได้

src/Service/
  Program.cs           ServiceBase host + โหมด --console
  Watchdog.cs          ลูปหลัก + recovery เป็น state machine
  RecoveryLadder.cs    ขั้น 1-5

src/Agent/
  GraphicsLiveness.cs  DwmFlush + BitBlt — ตัวพิสูจน์ว่ากราฟิกยังเดิน
  Program.cs           hidden window + message loop + pump watcher thread

src/Cli/               analyze / status / harden / advise / test / flight
  SelfTest.cs          assertion ของ logic ที่ทดสอบด้วยมือไม่ได้ ไม่ใช้ test framework
```

ข้อมูล runtime อยู่ที่ `C:\ProgramData\CrashProtect\`:
`flight\`, `reports\`, `state.json`, `rollback.json`, `service.log`, `DISABLE`

---

## 11. ผลทดสอบ

| # | สิ่งที่ทดสอบ | ผล |
|---|---|---|
| A | build ด้วยคอมไพเลอร์ในตัว Windows ไม่ต้องลงอะไร | ผ่าน — 4 ไฟล์ใน `bin\` |
| B | analyzer ตรงกับที่วิเคราะห์มือ | ผ่าน — 3 hard hang, ช่วงเงียบ 12m07s / 1m56s / 4m12s, GPU event ครบ |
| C | heartbeat agent ↔ service | ผ่าน — DwmFlush 1ms, BitBlt 6ms, probe seq เดินหน้า |
| E | ซ้อม ladder ทั้ง 5 ขั้นในโหมด Observe | ผ่าน — ลำดับและเวลาถูก, step 3 เลือก NVIDIA ก่อน AMD, step 4 ข้าม dwm |
| G | kill switch | ผ่าน — ยืนยันว่าค้างแล้วแต่ไม่ทำอะไร |
| G | boot-loop breaker | ผ่าน — นับได้ 3 เหตุการณ์ (ไม่ใช่ 6) แล้วปลดอาวุธ |
| J | `selftest` | ผ่าน — 101 checks และ**พิสูจน์ด้วย mutation test 10 แบบ** ว่าจับ bug ได้จริง: off-by-one เพดาน reboot (รายชั่วโมง/รายวัน), เมิน `neverKill: []`, config ลบ kill floor ได้, parse ชื่อ dump ด้วยปฏิทินพุทธ, WER retry ไม่ dedupe, GPU parser เอา engine ตัวสุดท้าย, `TOKEN_PRIVILEGES` มีฟิลด์แปลกปลอม, ถอดการยกเว้น cooldown ของขั้น 1, และ**ถอด `CharSet.Unicode` ของ `STARTUPINFO`** |
| U | guard กัน bug ที่ร้ายแรงที่สุดถอยหลัง | ผ่าน — `selftest` สแกนทุก struct ที่**ถูกส่งเข้า P/Invoke จริง** (ไม่ใช่แค่ "มี string") แล้วบังคับว่าต้อง `CharSet.Unicode` ตอนนี้ bug ตัวที่ต้องรันเป็น LocalSystem จึงจะเห็น ถูกจับได้ในชุดเทสต์ที่ไม่ต้อง UAC |
| V | ล็อกจอจริง (Win+L) | ผ่าน — `deskBlocked` ขึ้นแค่ **3 วินาทีหัวท้าย** ตอนสลับ desktop ระหว่างล็อก 3 นาที probe ทำงานปกติ `seq` เดินต่อ 181 ครั้ง `streak`=0 ตลอด (`DwmFlush` ขึ้นไป 200-500ms เพราะ DWM ลด refresh — ยังห่าง threshold 8 วินาที 15 เท่า) |
| W | **เบรกฉุกเฉินหยุด ladder กลางคัน** | ผ่าน (หลังแก้ bug) — เดิม `CheckArmed` ถูกเรียกแค่ตอน `BeginRecovery` ส่วน `AdvanceRecovery` ที่ไล่ขั้น 2→5 **ไม่เคยเช็ก kill switch เลย** แปลว่าพอ ladder เริ่มแล้วกดเบรกไม่ได้ มันจะ reboot อยู่ดี แก้ให้เช็กก่อนทุกขั้น ทดสอบจริง: สร้าง `DISABLE` ตอน ladder อยู่ขั้น 3 → `recovery abandoned at step 3` ไม่ไปถึงขั้น 4-5 |
| O | beep ตอนค้างซ้ำติด ๆ กัน | ผ่าน (หลังแก้) — cooldown 30 วินาทีเคยกลืนขั้น 1 ทำให้ค้างรอบที่สองใน 30 วินาทีเงียบสนิท ตอนนี้ขั้น 1 ได้รับการยกเว้น เพราะมันแค่ log + beep และ beep คือสัญญาณเดียวที่คนหน้าจอค้างรับรู้ได้ |
| N | P/Invoke ของขั้น reboot | ผ่าน — `TOKEN_PRIVILEGES` ขนาด 16 ไบต์ถูกต้อง และเปิด `SeShutdownPrivilege` ได้จริง (เส้นทางนี้ซ้อมไม่ได้เพราะต้อง reboot จริง) |
| K | ค้างครั้งที่สองติดกัน | ผ่าน — ค้างอีก 10 วินาทีหลัง ladder หมดขั้น → step 1 ทำงานทันที (ก่อนแก้จะเงียบ 120 วินาที) |
| L | สิทธิ์โฟลเดอร์หลังติดตั้ง | ผ่าน — `icacls` ให้ Users ได้ `Modify` → สร้าง `DISABLE` / `SIMULATE` / เขียน reports ได้แบบไม่ต้อง admin |
| M | `analyze` กรองตามช่วงเวลา | ผ่าน — นับ 5 เหตุการณ์ในช่วง และแยก 6 เหตุการณ์เก่าออกไม่ให้ปนตัวเลข |

| P | **`InitiateSystemShutdownEx` ของจริง** | ผ่าน — รันแบบ elevated: `SeShutdownPrivilege` เปิดได้, API รับคำสั่ง, `AbortSystemShutdown` ยกเลิกสำเร็จ, Windows บันทึก event 1074 + 1075 และ**เครื่องไม่ reboot** (uptime ต่อเนื่อง) |
| Q | reason code ใน event 1074 | ผ่าน (หลังแก้ 2 รอบ) — การทดสอบจับได้ว่า Windows log ว่า *"No title for this reason could be found"* ทั้ง `2:1\|PLANNED` และ `5:6` เพราะไม่อยู่ในตาราง reason ของเครื่อง เปลี่ยนเป็น `0:5` → **"Other Failure: System Unresponsive"** ตรงกับสถานการณ์และอ่านออก |
| R | **`CM_Disable/Enable_DevNode` ของจริง** | ผ่าน — reset RTX 3050 Ti จริง ใช้เวลา 4,464 ms, การ์ดกลับมา enabled, จอไม่กระพริบ, ไม่มี TDR event, GPU ทั้งสองตัวสถานะ OK |
| S | **`SessionLauncher.Launch` ของจริง** | ผ่าน (หลังแก้ bug) — รันเป็น `NT AUTHORITY\SYSTEM` จาก session 0 แล้วสตาร์ท agent เข้า session 1 ได้ถูกต้อง |
| T | `install.ps1` / `uninstall.ps1` ไม่ตายกลางทาง | ผ่าน (หลังแก้ bug) — ดูด้านล่าง |
| **I** | **🔴 GPU hang จริงในโหมด Recover** | **ยังไม่เคยเกิด** — ตั้งแต่ติดตั้ง 5 พ.ย. ถึง 24 พ.ย. ไม่มี live kernel dump ใหม่เลยสักไฟล์ (ใหม่สุดยังเป็น `WATCHDOG-20261105-0937`) ทั้งที่ 4-5 พ.ย. เกิดวันละหลายรอบ ตัวแปรที่เปลี่ยนคือ `TdrDelay 2→10` / `TdrDdiDelay 5→20` · **ยังสรุปไม่ได้** เพราะของเดิมก็เคยเงียบเป็นเดือน (ก.ค. → ส.ค. → พ.ย.) |
| **X** | **🔴 ยิงจริงครั้งแรก — และมันผิด (17 พ.ย. 14:07)** | **ไม่ผ่าน** — ปิดฝาโน้ตบุ๊ก → Modern Standby suspend agent → heartbeat ค้าง 245 วินาที → `streak` ถึง 15 → ladder วิ่งครบ ฆ่า dwm, reset การ์ดจอทั้ง 2 ใบ, **reboot เครื่องขณะฝาปิด** · guard ทุกตัวอ่านว่าปกติ: `agentAlive=true`, `deskBlocked=false` (agent ถูก freeze จึงเขียนธงไม่ได้), `dwmOk=true` ตลอด 245 วินาที · **การ reboot เองทำงานถูกต้องสมบูรณ์** — 6006 → 109 → 6005 ไม่มี Event 41 ไม่มี 6008 ผิดแค่ "ตัวตัดสินใจว่าควรยิงเมื่อไหร่" |
| **Y** | **ปิดฝา/suspend ไม่ถูกตีความว่าค้างอีก** | ผ่าน — เพิ่ม timestamp `PumpAlive` จาก thread นอก message loop · **ซ้อมด้วย `NtSuspendProcess`**: 12 วินาที → `pumpAge` ไต่ขึ้นพร้อม `hbAge` ห่างคงที่ 0.24s `streak`=0 (build เก่าจะเริ่มนับตั้งแต่วินาทีที่ 8) · 40 วินาที = 2 เท่าของหน้าต่างยืนยัน → `hbAge` แตะ 39.88s `streak`=**0 ทุก sample** event log ว่าง |
| **Y2** | **🟢 พับจอจริง — ซ้ำเหตุการณ์ 17 พ.ย. เป๊ะ ๆ** | ผ่าน — 24 พ.ย. 11:47:30 พับฝา (Kernel-Power 506 `Reason: Lid`) ทิ้งไว้ **3 นาที 36 วินาที** · `hbAge` แตะ **215.03s** (27 เท่าของ threshold, 11 เท่าของหน้าต่างยืนยัน) `pumpAge` ไต่ขึ้นพร้อมกัน **ห่างคงที่ 0.48s ตลอด** `dwmOk=true` ตลอด (เหมือน 17 พ.ย.) `smMs=469` ค้าง ไม่ใช่ `-1` → **ทั้ง pump guard และ corroboration เห็นตรงกันว่าไม่ใช่การค้าง** · `streak`=**0 ทุก sample** `state` non-idle = **0** event log **ว่างเปล่า** ladder ไม่ถูกเรียกเลย · ทดสอบโดยปิดขั้น 5 ไว้ชั่วคราวเป็นตาข่าย แล้วเปิดกลับ |
| **Y3** | **กลไกของ 17 พ.ย. — ยืนยันได้แล้ว** | ก่อนหน้านี้สรุปไม่ได้ว่า Windows **suspend ทั้ง process** หรือ **แค่ไม่ยิง timer แต่ message loop ยังปั๊ม** เพราะ build เก่าไม่มี timestamp ของ pump ให้ดู (`smMs` ค้างที่ `0` อ่านได้ทั้งสองแบบ) ถ้าเป็นแบบที่สอง pump guard จะกันไม่ได้เลย · การพับจอจริงตอบจบ: ทั้งสอง timestamp แช่แข็งในวินาทีเดียวกัน = **suspend ทั้ง process** ซึ่งเป็นสิ่งที่ guard นี้วัด |
| **Z** | **ล็อกจอ + dwm ไม่ตอบ = bug เดิมที่ไม่มีใครเห็น** | ผ่าน (หลังแก้) — test ตัวใหม่ทำให้ build ที่คิดว่าถูกแล้ว**ตก** เผยว่าบล็อก `!sample.DwmResponding` อยู่**นอก** if/else chain จึงข้าม guard ทุกตัว แปลว่า **ตั้งแต่วันแรก: ล็อกจอทิ้งไว้จนกว่า dwm จะไปอยู่เฉย ๆ ก็ยิง ladder ได้** ไม่เกี่ยวกับ 17 พ.ย. เลย แก้ด้วย `explained` flag แล้ว |
| **AA** | **รีวิวจากคนนอก (30 พ.ย.)** | มีคนทดสอบสำเนา `D:\Crash_protect` แยกต่างหาก เขียน unit test ของตัวเอง 127 checks และรายงาน 5 ข้อ · ตรวจกับโค้ดชุดนี้แล้ว: **จริง 4 ข้อ แก้แล้วทั้งหมด** · อีก 1 ข้อ (lock screen + `dwm` ไม่ตอบ) **เราแก้ไปก่อนแล้วเมื่อ 24 พ.ย.** ด้วย `explained` gate — สำเนาของเขาเก่ากว่า (`selftest` ของเขา 107 checks ของเรา 119 ตอนนั้น) |
| **AB** | WER `ReportCount` นับซ้ำ | แก้แล้ว — `FromWerEvents` วนทุก regex match แล้วบวกทุกครั้ง WER หนึ่งฉบับที่ระบุชื่อ dump 2 ที่ (บรรทัด bucket + รายการไฟล์ที่อัปโหลด) จึงถูกนับเป็น 2 เปลี่ยนไปวนชื่อแบบ distinct · **ข้อควรรู้: บนเครื่องนี้ผลไม่เปลี่ยนเลย** เทียบ `analyze --verbose` ไบนารีเก่า/ใหม่ได้ตัวเลขเท่ากันทุกบรรทัด (538/318/309/300) เพราะ WER ที่นี่ระบุชื่อครั้งเดียวต่อ event — เป็นบั๊กที่พิสูจน์ด้วย test ไม่ใช่ด้วยข้อมูลสนาม |
| **AC** | **step 4 ฆ่าตาม PID โดยไม่ตรวจซ้ำ** | แก้แล้ว — เขาจัดไว้ระดับ "ต่ำ" แต่ผมคิดว่าสูงกว่านั้น: step 4 คือขั้นเดียวที่**ทำลายงานที่ยังไม่เซฟ** และ PID ที่ใช้มาจาก GPU sample ก่อนหน้าหลายวินาที Windows แจก PID ซ้ำได้ · `neverKill` เดิมถูกเช็กกับ**ชื่อที่ sample ไว้** ซึ่งไม่ป้องกันอะไรเลยถ้า PID เปลี่ยนเจ้าของ · ย้าย logic ไป `KillGuard` ใน Common (เพื่อให้ `selftest` เรียกได้ เหมือนที่เคยทำกับ Governor/HangDetector) แล้วอ่านชื่อจาก process จริงก่อนฆ่า + เช็ก `neverKill` กับชื่อนั้น |
| **AD** | `FlightReader.Range` / plural | แก้แล้ว — `Range` เคย `return` ทันทีเมื่อครบ `max` ข้ามการ sort ทำให้ window ที่ยาวเกิน 2000 samples เรียงผิดเมื่อวันนั้นมีไฟล์ sibling · และ `1 WHEA entries` → `1 WHEA entry` |
| **AE** | `selftest` + mutation หลังรอบนี้ | **131 checks** (จาก 119) · mutation **4 จาก 4 ถูกจับ**: ย้อนบั๊ก WER (2 FAIL), ถอดการเช็กชื่อใน `KillGuard` (2 FAIL), ถอดการเช็ก `neverKill` กับชื่อจริง (1 FAIL), ทำให้ `KillGuard` ปฏิเสธทุกอย่าง (1 FAIL — ตัวนี้สำคัญ เพราะ guard ที่ปฏิเสธหมดคือ step 4 ที่พัง ไม่ใช่ step 4 ที่ปลอดภัย) |
| **BA** | **รีวิวจากคนนอก รอบ 2 (7 ธ.ค.)** | คุณภาพสูงกว่ารอบแรกมาก มี file:line และ reproduction จริง · ตรวจกับโค้ดเองแล้ว **จริงเกือบทุกข้อที่ตรวจสอบได้** แก้ไป 13 จุด |
| **BB** | **🔴 C1 — rollback.json เขียน HKLM ที่ไหนก็ได้** | แก้แล้ว — `Rollback()` รับ `key`/`name` จากไฟล์ตรง ๆ เช็กแค่ไม่ว่าง ไฟล์อยู่ใน ProgramData ที่ user เขียนได้ และ rollback รันด้วยสิทธิ์ admin ตอน uninstall → **อะไรก็ตามที่รันในสิทธิ์ผู้ใช้ รอให้คุณ uninstall แล้วได้เขียน HKLM ด้วยสิทธิ์ admin** · ไม่ต้องมีบัญชีที่สอง · แก้ด้วย allowlist 8 รายการจาก `Items()` ไม่ต้องแตะ ACL |
| **BC** | **🔴 C4 — recursive delete ไม่มี guard** | แก้แล้ว — `Remove-Item -Recurse -Force` 6 จุดใน `build.ps1`/`Package.ps1`/`Release.ps1` รับ path จาก caller โดยไม่ตรวจ `.\Release.ps1 -OutDir .` ลบทั้ง repo ได้ · เพิ่ม `tools\SafeRemove.ps1` ปฏิเสธ drive root, โฟลเดอร์โปรเจกต์, Program Files, ProgramData, Desktop, reparse point และโฟลเดอร์ที่มีของอยู่แต่ไม่มี marker · ทดสอบ 8 เคสอันตราย ปฏิเสธครบ |
| **BD** | **C3 — TOCTOU ตอนฆ่า process** | แก้แล้ว — เดิมตรวจแล้วปิด handle แล้วเปิด PID ใหม่เพื่อฆ่า · `KillGuard.TryHold` คืน handle ที่ตรวจแล้วโดยยังเปิดอยู่ Windows ไม่ reuse PID ขณะมี handle ค้าง → ปิดช่องแทนที่จะแค่ทำให้แคบลง · เพิ่ม `WaitForExit` + ยืนยันว่าตายจริง |
| **BE** | **R1 — reboot ไม่ fail closed** | แก้แล้ว — `StateStore.Save` คืน `void` และกลืน exception ทุกตัว ถ้าเขียน `state.json` ไม่ได้ เครื่องจะ reboot แล้วกลับมาพร้อมประวัติว่าง = เพดาน/ชั่วโมงหายตอนที่ต้องการที่สุด · ตอนนี้ **จองโควตาก่อน ถ้าเขียนไม่ลงดิสก์จะไม่ reboot** และคืนโควตาถ้า Windows ปฏิเสธ |
| **BF** | **R3 — เช็กเบรกฉุกเฉินติดกับการกระทำ** | แก้แล้ว — เพิ่ม `ArmedNow()` เรียกทันทีก่อน `p.Kill()` ของ step 4, ก่อน `InitiateSystemShutdownEx` และ **ก่อน fallback `NtShutdownSystem`** ซึ่งเดิมหลุดการตรวจทั้งหมด |
| **BG** | **R5 R6 R4 R10 — config/state validation** | แก้แล้ว — `waitSeconds` clamp 1-3600 (เดิมรับ `int.MaxValue` = จอดบันไดไว้ 68 ปี) · `RebootsBetween` มีขอบบน (เดิม timestamp อนาคต 1 รายการปิดการ reboot อัตโนมัติถาวร) · `neverKill` ผิดชนิดถูกปฏิเสธ (เดิม `"neverKill": "dwm"` **ลบการป้องกันทั้งหมด**) · `ConfigWatcher` เทียบ SHA-256 ของเนื้อหา (เดิมดู mtime+ขนาด และ `Observe`/`Recover` ยาว 7 ตัวเท่ากัน) |
| **BH** | **R11 R8 N1 N2 N3** | แก้แล้ว — `Tail(count<=0)` คืนลิสต์ว่างแทนโยน exception · `SessionContaining` ตรวจแบบ strict ก่อนค่อยใช้ lead 90 วินาที (เดิมเหตุการณ์ใน 90 วินาทีสุดท้ายของ session ถูกยกไปให้ boot ถัดไป) · `return r.DirtyCount > 0 ? 0 : 0` · README 101→187 · dispose base registry key |
| **BI** | `selftest` + mutation หลังรอบนี้ | **187 checks** (จาก 131) · mutation **ทุกตัวถูกจับ** รวมถึงตัวที่รายงานพิสูจน์ว่าหลุด: **กลับเงื่อนไข `DISABLE` → 6 FAIL** (เดิมผ่านหมด 131 checks) · ถอด allowlist จาก loop ที่เขียน registry → 7 FAIL · ถอด guard `Tail` → selftest ตายด้วย `ArgumentException` · ถอด clamp/ขอบบน/ตรวจชนิด → FAIL ทุกตัว |
| **BJ** | **สองรอบที่ test ของผมเองตื้นไป** | ครั้งแรกทดสอบ `IsManaged()` ตรง ๆ แต่ไม่ได้ทดสอบว่า `Rollback()` เรียกใช้ → mutation ที่ลบการเรียกออกรอด · แก้โดยแยก loop ให้รับ writer/deleter เป็น argument แล้วทดสอบด้วย fake ที่บันทึกว่าอะไรจะถึง registry บ้าง · ครั้งที่สองไม่มี test ของ `Tail` เลย |

| **J+** | `selftest` หลังแก้ | ผ่าน — **119 checks** (จาก 107) และ **mutation test 5 จาก 5 ถูกจับได้**: ถอด pump guard (2 FAIL), ย้าย guard ไปหลัง `StuckInsideProbe` (1 FAIL), ถอด corroboration (1 FAIL), วัด lead เทียบนาฬิกาแทนเทียบ `LastGood` (2 FAIL), ถอด `explained` gate (2 FAIL) |

> **ลำดับของ guard เป็นเรื่องความถูกต้อง ไม่ใช่สไตล์** — `PumpAlive` ต้องเช็ก**ก่อน** `StuckInsideProbe`
> เพราะ process ที่ถูก freeze ในจังหวะระหว่างเขียน `ProbeEnter` กับ `LastGood` จะค้างในสภาพ
> `ProbeEnter` ใหม่กว่า `LastGood` ถาวร ซึ่งเป็นลายนิ้วมือที่ `StuckInsideProbe` มองหาเป๊ะ ๆ
> (เห็นของจริงแล้วเมื่อ 6 พ.ย. 00:34 — ต่างกันคงที่ 2.17 วินาที) สลับลำดับกันแล้วปิดฝา
> จะกลายเป็น "กราฟิกค้าง" ตลอดเวลาที่ฝายังปิด · mutation M2 ตรึงข้อนี้ไว้

**ยังไม่ได้ทดสอบ** (ต้องให้คุณรันเอง):

- **D** รัน Observe 24-48 ชม. ระหว่างใช้งานจริง (เกม, Blender, sleep/resume, ล็อกจอ,
  ต่อ/ถอดจอนอก) → `reports\` ไม่ควรมี verdict ว่าค้าง ถ้ามีให้จูน `uiStallSeconds`
- **F** ladder ทำจริงทีละขั้น ในโหมด `Recover` — เปิดทีละขั้น ปิดงานที่ยังไม่เซฟก่อน
  โดยเฉพาะขั้น 3 (จอดับชั่วครู่) และขั้น 5 (reboot จริง)
- **H** ปุ่ม Right-Ctrl + Scroll Lock ×2 → ต้องได้ BSOD `0xE2` + dump + reboot เอง
  **ตั้งใจให้ crash ปิดงานทั้งหมดก่อนทดสอบ**
- **I** รอ GPU hang ครั้งถัดไปจริง — ย้ายขึ้นไปในตารางแล้ว: 19 วันยังไม่เกิดอีกเลย

ติดตั้งยังต้องทำเอง เพราะต้อง UAC: `.\install.ps1 -Harden -Tdr`
