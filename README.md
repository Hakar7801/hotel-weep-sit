# Aegis Palace — Secure Hotel Management System
**نظام إدارة فندقي متكامل آمن مبني وفق منهجية Secure SDLC**

نظام إدارة فندقي متكامل مبني بإطار **Django 6 + Django REST Framework** مع قاعدة بيانات محلية (**SQLite3** جاهزة للتشغيل الفوري، مع قابلية التحويل إلى **PostgreSQL** في الإنتاج عبر Docker/Kubernetes) وتصميم عصري داكن (Obsidian & Champagne Gold) يدعم اللغة العربية بالكامل.

---

## 1. الأنظمة الفرعية الستة (6 Integrated Subsystems)
1. **نظام الحجز والمدفوعات (`Booking & Payment`)**: حجز إلكتروني وهاتفي، احتساب الأسعار والضرائب (15%) من الخادم فقط، أكواد خصم (`AEGIS20`, `VIP15`)، فواتير إلكترونية موقعة رقمياً بـ `HMAC-SHA256`، وبوابات دفع (`Stripe`, `PayPal`) متوافقة مع `PCI-DSS` دون تخزين CVV أو PAN.
2. **نظام التسكين وإدارة الغرف والأقفال الذكية (`Check-in/Check-out & Smart Locks`)**: تتبع فوري لحالة الغرف (`AVAILABLE`, `OCCUPIED`, `MAINTENANCE`)، إصدار مفاتيح `QR` و `NFC` محدودة الصلاحية، فرض تسوية المستحقات قبل المغادرة (`Forced Business Logic` + مشغلات قاعدة البيانات `Triggers`)، وإلغاء فوري للمفاتيح عند المغادرة.
3. **نظام المطاعم والبوفيه ونقاط البيع (`Restaurant & POS`)**: طلب الطعام من الغرف أو نقطة البيع، إدارة المخزون بقيود تمنع الرصيد السالب، وترحيل الفواتير تلقائياً لحساب النزيل.
4. **نظام الخدمات الإضافية (`Additional Services`)**: المغاسل، الجاكوزي، النقل الفاخر، والترفيه مع الترحيل التلقائي لفاتورة الغرفة.
5. **نظام الموظفين والصلاحيات (`Staff RBAC & Shifts`)**: 7 أدوار وظيفية (`ADMIN`, `SECURITY_OFFICER`, `MANAGER`, `RECEPTIONIST`, `RESTAURANT_STAFF`, `HOUSEKEEPING`, `GUEST`)، جدولة الورديات، وسجل تدقيق غير قابل للإنكار.
6. **نظام التقارير ومركز العمليات الأمنية (`Executive Reports & SOC`)**: لوحة تقارير مالية وإشغالية برسوم بيانية، تصدير CSV محمي من Formula Injection، ومركز SOC فوري للتحقق من سلسلة التجزئة واختبار حارس `SSRF`.

---

## 2. الميزات الأمنية المطبقة (Security Controls)
- **التشفير والمصادقة (OWASP #2 & #7)**:
  - تشفير البيانات الحساسة (`phone`, `national_id`, `mfa_secret`) بمعيار **AES-256-GCM** مع اشتقاق مفاتيح **HKDF-SHA256**.
  - تجزئة كلمات المرور بخوارزمية **Argon2id** (`Argon2PasswordHasher`).
  - المصادقة الثنائية **TOTP MFA** (RFC 6238) مع رمز QR.
  - رموز **JWT** قصيرة الأمد (15 دقيقة Access + تدوير Refresh مع Blacklist).
  - قفل الحساب التلقائي (**Account Lockout**) بعد 5 محاولات فاشلة وتفعيل **CAPTCHA** بعد محاولتين.
- **التحكم بالوصول ومنع التلاعب (OWASP #1, #3, #4)**:
  - تطبيق صارم لـ **RBAC** و **Least Privilege** في الواجهات والـ API.
  - منع ثغرات **IDOR** عبر نمط **Proxy (`SensitiveResourceProxy`)** مع إخفاء البيانات (**Data Masking**).
  - حماية من **SQL Injection** (ORM Parameterized Queries)، و **XSS** (Auto-escaping + `django-csp` Strict CSP)، و **CSRF**.
  - فرض قواعد العمل في محرك قاعدة البيانات عبر **SQLite/PostgreSQL Triggers & CheckConstraints**.
- **التدقيق وسلامة البيانات والشبكة (OWASP #8, #9, #10 & DoS)**:
  - سجل تدقيق تسلسلي موقع بـ **HMAC-SHA256** (`AuditLog`) لاكتشاف أي تعديل غير مصرح به.
  - تقييد معدل الطلبات (**Rate Limiting**: 100 طلب/دقيقة في `/api/`).
  - حارس **SSRF Whitelist** لمنع استهداف الشبكة الداخلية أو Metadata (`169.254.169.254`).
  - نسخ احتياطية مشفرة لقاعدة البيانات (`backup_db` / `restore_db` بـ AES-256-GCM) والتحقق من سلامة الكود (`verify_integrity`).
- **أنماط التصميم الآمن (`security_suite/patterns/`)**:
  - `Proxy` (`proxy.py`) • `Factory` (`factory.py`) • `Singleton` (`singleton.py`) • `Adapter` (`adapter.py`).

---

## 3. التشغيل السريع محلياً (Local SQLite Setup)
```powershell
# 1. تفعيل البيئة الافتراضية
.\.venv\Scripts\Activate.ps1

# 2. تطبيق التهجير وبناء الجداول والمشغلات (Triggers)
python manage.py migrate

# 3. تعبئة البيانات التجريبية (غرف، موظفين، نزلاء، قوائم، تنبيهات)
python manage.py seed_hotel

# 4. تجميع الملفات الثابتة
python manage.py collectstatic --noinput

# 5. تشغيل الخادم المحلي
python manage.py runserver
```
افتح المتصفح على: `http://127.0.0.1:8000` (ولوحة الإدارة الكاملة على `http://127.0.0.1:8000/admin/`).

### الحسابات التجريبية الجاهزة (Demo Accounts)
| الدور (Role) | اسم المستخدم | كلمة المرور | الصلاحية |
|---|---|---|---|
| System Admin | `admin_aegis` | `Aegis@Admin2026!` | صلاحية كاملة + Django Admin |
| Security Officer | `sec_officer` | `Aegis@Sec2026!` | مركز SOC + سجلات التدقيق |
| Hotel Manager | `hotel_mgr` | `Aegis@Mgr2026!` | التقارير + التسكين + الموظفون |
| Receptionist | `reception_1` | `Aegis@Rec2026!` | التسكين والمغادرة والأقفال |
| Restaurant POS | `chef_pos` | `Aegis@Pos2026!` | المطعم والمخزون |
| VIP Guest | `guest_vip` | `Guest@Pass2026!` | الحجز والدفع والخدمات |

---

## 4. أوامر الاختبار والفحص الأمني والنسخ الاحتياطي
```powershell
# تشغيل جميع اختبارات الأعمال والاختراق (OWASP & PenTest)
pytest -v

# التحليل الثابت للكود (SAST)
bandit -r hotel_core security_suite hotel_ops -ll

# إنشاء نسخة احتياطية مشفرة (AES-256-GCM) من قاعدة البيانات المحلية
python manage.py backup_db

# فك تشفير واستعادة النسخة الاحتياطية مع التحقق من السلامة
python manage.py restore_db backups\<filename>.sqlite3.enc --out backups\restored.sqlite3

# توقيع والتحقق من سلامة ملفات الكود (Code Integrity)
python manage.py verify_integrity --generate
python manage.py verify_integrity
```

---

## 5. دليل التعديل والتخصيص (How to Customize)
- **تغيير الإعدادات والمفاتيح وقواعد الأمان**: عدّل `.env` (انسخه من `.env.example`) أو `hotel_core/settings.py`.
- **تعديل الجداول أو إضافة حقول**: عدّل `hotel_ops/models.py` أو `security_suite/models.py` ثم شغّل `python manage.py makemigrations && python manage.py migrate`.
- **تعديل منطق التسعير، الضريبة (15%)، أو التسكين**: عدّل `hotel_ops/services.py`.
- **تعديل التصميم والألوان والواجهات**: عدّل `static/css/style.css` والقوالب في `templates/`.
- **تعديل البيانات دون كود**: افتح `http://127.0.0.1:8000/admin/` بحساب `admin_aegis` لتعديل الغرف، الأكواد، القوائم، الخدمات، الحجوزات، والمستخدمين.

---

## 6. الإضافات والخطوات اليدوية المطلوبة للنشر الإنتاجي والتسليم الأكاديمي
1. **إعداد ملف الأسرار `.env`**: انسخ `.env.example` إلى `.env` واستبدل `DJANGO_SECRET_KEY` و `FIELD_ENCRYPTION_KEY` و `AUDIT_HMAC_KEY` بمفاتيح عشوائية عالية العشوائية، واضبط `DJANGO_ENV=production` و `DJANGO_DEBUG=False` عند النشر.
2. **ربط بوابات الدفع الفعلية**: أضف مفاتيح `STRIPE_API_KEY` و `PAYPAL_CLIENT_ID` الحقيقية وفعّل استدعاءات SDK الرسمية داخل `security_suite/patterns/adapter.py`.
3. **شهادات HTTPS / TLS 1.3**: عند النشر عبر Docker + Nginx (`nginx/nginx.conf`)، ثبّت شهادة TLS (مثل Let's Encrypt) على المنفذ 443.
4. **أدوات الفحص والتسليمات الأكاديمية الخارجية**:
   - تصدير مخطط التهديدات من **Microsoft Threat Modeling Tool** بصيغة PDF.
   - تشغيل **SonarQube** و **OWASP Dependency-Check** و **OWASP ZAP** / **Burp Suite** أثناء التشغيل وتصدير تقاريرها ولقطات الشاشة.
   - رفع الكود على **GitHub** (بعد إضافة رابط الـ remote) وتصوير **الفيديو التوضيحي** (10–15 دقيقة) وفق الدليل الموجود في `docs/06_Presentation_and_Demo_Guide.md`.

---

## 7. هيكل التوثيق الكامل (`docs/`)
- `docs/01_Security_Requirements_and_Stakeholders.md` — المرحلة الأولى: المتطلبات الأمنية وأصحاب المصلحة
- `docs/02_Secure_Architecture_and_STRIDE.md` — المرحلة الثانية: المخططات المعمارية، STRIDE، أنماط التصميم، ودليل TMT
- `docs/03_Security_Testing_SAST_DAST_PenTest.md` — المرحلة الرابعة: نتائج SAST و DAST واختبارات الاختراق
- `docs/04_Incident_Response_and_Patch_Management.md` — المرحلة السادسة: خطة الاستجابة للحوادث (سيناريو 500 بطاقة) وإدارة الترقيعات
- `docs/05_Technical_Report_Complete.md` — التقرير الفني الشامل (8 أقسام + مراجع IEEE/APA)
- `docs/06_Presentation_and_Demo_Guide.md` و `docs/Aegis_Palace_Presentation.pptx` — العرض التقديمي ودليل الفيديو التوضيحي
