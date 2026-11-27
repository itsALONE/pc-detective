# PC DETECTIVE X V7 — Bilingual User Guide & Troubleshooting Handbook (EN / AR)

---

## English Guide

### 1. Safe First-Launch & Security Architecture
- **Standard User by Default (`asInvoker`):** Launch **PC DETECTIVE X V7** normally with zero UAC prompts. All 15 Detective diagnostic tabs, PresentMon FPS sessions, Smart Hardware Detection, Tweak Detective, Dry Run previews, and the isolated Optimizer Simulation Sandbox run without administrator privileges and make **zero** Windows writes.
- **Protected `Program Files` Boundary:** Privileged Recovery commands (enumerating/creating Windows System Restore points, inspecting/rolling back protected journals) require `pc-detective-x.exe`, `pcdx-optimizer-worker.exe`, and `pcdx-emergency-recovery.exe` to be installed inside hardened `C:\Program Files\PC Detective X` via the unified V7 installer.
- **Zero Kernel Drivers & Zero Permanent Services:** V7 installs no kernel drivers and runs no background optimizer services.

### 2. Keyboard Navigation & Accessibility
- **`Alt+1` .. `Alt+7`** (in Optimizer workspace, when not typing in a text box): switch directly between `Tweaks`, `Gaming Profiles`, `Before & After`, `Health Check`, `Smart Hardware`, `Tweak Detective`, and `Dry Run & Review`.
- **`F5`**: refresh the read-only Windows system scan (Optimizer) or refresh Recovery status & install-boundary check (Recovery).
- **Language & RTL Toggle:** Switch between English (`LTR`) and Arabic (`RTL`) anytime from the top bar without restarting.

### 3. Standalone Emergency Recovery CLI (No GUI & No Restore Point Needed)
Even if the main GUI cannot open — or after uninstalling while recovery records remain — use `pcdx-emergency-recovery.exe` (located in `C:\Program Files\PC Detective X\` or preserved in `C:\ProgramData\PCDetectiveX\EmergencyRecovery\`):
```powershell
# Read-only inspection of the protected v2 recovery store (zero writes)
pcdx-emergency-recovery.exe inspect-v2 "C:\ProgramData\PCDetectiveX\Recovery"

# Read-only Windows System Protection status probe
pcdx-emergency-recovery.exe probe-system-protection
```

### 4. Troubleshooting Common Messages
| Message / Symptom | Cause | Safe Resolution |
|---|---|---|
| **`Portable / Dev Location — Install to Protected Program Files for UAC Actions`** | Running outside hardened `C:\Program Files\PC Detective X` (e.g., extracted zip/dev build). | Install using `PCDetectiveX-7.0.0-rc1-Setup.exe` (or re-run Setup in Repair mode) so `SE_DACL_PROTECTED` ACLs are applied. |
| **`Administrator approval (UAC) was cancelled — zero system changes were made`** | Clicked **No / Cancel** on Windows UAC prompt (`ERROR_CANCELLED / 1223`). | Expected safe behavior; retry when ready to approve UAC. |
| **`Active game or anti-cheat detected`** | A game or anti-cheat process/driver (`ROB RUN`, `EasyAntiCheat`, `Vanguard`, `FACEIT`, `BattlEye`) is active. | Close all games and wait for anti-cheat drivers to unload before installing or running Recovery commands. |
| **`System Protection is disabled on C:`** | Windows System Protection is turned off. | Enable System Protection in Windows (`SystemPropertiesProtection.exe`) if you want restore points; PC DETECTIVE X never enables it silently. |
| **`Windows System Restore frequency limit skipped creation`** | Windows limits restore points to 1 per 24 hours by default. | Wait for Windows' cooldown window; PC DETECTIVE X never modifies `SystemRestorePointCreationFrequency`. Emergency rollback & Undo Last NEVER need a new restore point. |
| **`External modification or newer transaction conflict detected`** | Another tool or Windows changed the target setting after PCDX recorded it. | Review the live setting in **Tweak Detective**; PCDX refuses to silently overwrite third-party changes. |
| **`Pending Recovery — Retry Available` (`RollingBack`)** | A prerequisite (such as a deleted custom power plan) prevented rollback completion. | Restore the missing prerequisite, click **Refresh System State**, then click **Retry Pending Rollback**. |

---

## الدليل العربي الموجز واستكشاف الأخطاء وإصلاحها

### 1. التشغيل الآمن وبنية الصلاحيات
- **مستخدم قياسي افتراضياً (`asInvoker`):** يعمل التطبيق الرئيسي وجميع التبويبات التشخيصية الـ 15 وجلسات `PresentMon` ومحقق التعديلات والمعاينة الجافة وصندوق المحاكاة المعزول بدون أي نافذة `UAC` وبدون أي تعديل حقيقي على ويندوز.
- **حد التثبيت المحمي في `Program Files`:** تتطلب أوامر الاسترداد المصعّدة وجود الملفات داخل `C:\Program Files\PC Detective X` بصلاحيات `NTFS` محصّنة (`SE_DACL_PROTECTED`) عبر المثبّت الموحد لـ V7.
- **بدون تعريفات نواة وبدون خدمات دائمة:** لا يثبّت الإصدار V7 أي تعريف نواة ولا يسجّل أي خدمة خلفية دائمة.

### 2. اختصارات لوحة المفاتيح وسهولة الوصول
- **`Alt+1` إلى `Alt+7`** (داخل مساحة المحسّن عند عدم الكتابة في حقل نصي): التنقل السريع بين `التحسينات`، `ملفات الألعاب`، `قبل وبعد الأداء`، `فحص السلامة`، `كشف العتاد الذكي`، `محقق التعديلات`، و`المعاينة الجافة والمراجعة`.
- **`F5`**: تحديث فحص النظام للقراءة فقط (في المحسّن) أو تحديث حالة الاسترداد وفحص حد التثبيت (في الاسترداد).

### 3. الاسترداد الطارئ المستقل بدون واجهة رسومية
إذا تعذّر تشغيل الواجهة الرئيسية — أو بعد إلغاء التثبيت مع وجود سجلات استرداد محفوظة — تبقى أداة `pcdx-emergency-recovery.exe` متاحة داخل `C:\Program Files\PC Detective X\` أو في النسخة المحفوظة داخل `C:\ProgramData\PCDetectiveX\EmergencyRecovery\`، ولا تتطلب أبداً إنشاء نقطة استعادة جديدة.

### 4. حل الرسائل والأخطاء الشائعة
- **«تشغيل محمول/تطويري — يلزم التثبيت في Program Files المحمي لأوامر UAC»:** شغّل مثبّت V7 (أو أعد تشغيله بوضع الإصلاح) لتطبيق صلاحيات `NTFS` المحصّنة تلقائياً.
- **«تم إلغاء تفويض المسؤول (UAC) — لم يتم إجراء أي تغيير على النظام»:** رسالة أمان طبيعية عند اختيار «لا» في نافذة UAC؛ لم يُعدّل أي شيء على جهازك.
- **«تم رصد لعبة أو نظام مكافحة غش نشط»:** أغلق اللعبة وتأكد من توقف مضاد الغش قبل التثبيت أو تنفيذ أوامر الاسترداد.
- **«حماية النظام معطّلة» أو «حد تكرار نقاط الاستعادة (24 ساعة)»:** لا يتجاوز التطبيق قيود ويندوز الرسمية أبداً؛ بينما لا يحتاج **التراجع عن آخر تحسين** أو **الاسترداد الطارئ** إلى إنشاء نقطة استعادة جديدة مطلقاً.
- **«استرداد معلّق — يمكن إعادة المحاولة»:** يحدث مثلاً إذا حُذفت خطة طاقة مخصصة؛ أعد الخطة أو حدّث حالة النظام ثم اضغط **إعادة محاولة الاسترداد المعلّق**.
