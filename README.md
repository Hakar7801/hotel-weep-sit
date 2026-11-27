# Aegis Palace — Secure Hotel Management System (نظام إدارة فندقي متكامل آمن)

[![DevSecOps CI](https://img.shields.io/badge/DevSecOps-SAST%20%7C%20DAST%20%7C%20Pytest-gold)](#)
[![Security](https://img.shields.io/badge/Security-OWASP%20Top%2010%20%7C%20PCI--DSS%20%7C%20GDPR-emerald)](#)
[![Framework](https://img.shields.io/badge/Backend-Django%206%20%2B%20DRF%20%2B%20JWT-blue)](#)

نظام إدارة فندقي متكامل مبني وفق دورة حياة التطوير الآمن (**Secure SDLC**) باستخدام **Python / Django** وواجهة فندقية فاخرة بتصميم زجاجي داكن (Obsidian & Champagne Gold).

---

## الأنظمة الفرعية الستة (6 Integrated Subsystems)
1. **Booking & Payment System (`/rooms/`, `/bookings/`)**: حجز إلكتروني وهاتفي، تسعير حصري من الخادم، أكواد خصم محققة، فواتير إلكترونية موقعة بـ **HMAC-SHA256**، وتكامل PCI-DSS عبر Stripe/PayPal دون تخزين CVV.
2. **Check-in / Check-out & Smart Lock (`/frontdesk/`)**: تسكين ومغادرة مع **Forced Business Logic** (رفض المغادرة بوجود مستحقات)، مفاتيح رقمية ذكية (QR / NFC) محدودة الصلاحية وإلغاء فوري عند المغادرة.
3. **Restaurant & Buffet POS (`/restaurant/`)**: طلب الطعام من الغرف ونقاط بيع المطعم، إدارة المخزون بقيود قاعدة بيانات تمنع الرصيد السالب، وترحيل تلقائي لفاتورة النزيل.
4. **Additional Services (`/services/`)**: المغاسل، الجاكوزي والسبا، النقل والرحلات، والترفيه مع ربط إلزامي بحساب النزيل.
5. **Staff Management & RBAC (`/staff-shifts/`, `/admin-users/`)**: 7 أدوار وظيفية صارمة، جدولة الورديات، إدارة كاملة للمستخدمين للأدمن، وتعديل الحساب الشخصي للمستخدم لنفسه فقط (`/account/profile/`).
6. **Reporting, CMS & Real-Time SOC (`/admin-dashboard/`, `/site-control/`, `/soc/`)**: لوحة تحكم مالية وإشغالية، تصدير CSV محمي من Formula Injection، تحكم كامل للأدمن في اسم الموقع والخدمات والغرف والقوائم، ومركز مراقبة أمني (SOC) بسجل تدقيق متسلسل.

---

## الميزات الأمنية المطبقة
- **OWASP Top 10 Protection**:
  - `Broken Access Control`: RBAC صارم + منع IDOR عبر `SensitiveResourceProxy`.
  - `Cryptographic Failures`: **AES-256-GCM** لتشفير الهوية والجوال وأسرار MFA، **Argon2id** لكلمات المرور، و**HMAC-SHA256** للفواتير وسجل التدقيق.
  - `Injection`: Django ORM Parameterized Queries + DB `CheckConstraint` & SQL Triggers + CSV Formula neutralization.
  - `Authentication Failures`: TOTP **MFA**, **JWT** قصير العمر (15 دقيقة)، **Account Lockout** بعد 5 محاولات، و**CAPTCHA** بعد محاولتين.
  - `SSRF`: فحص النطاقات عبر Whitelist ومنع عناوين الشبكة الداخلية و`169.254.169.254`.
- **Secure Design Patterns**: `Singleton`, `Factory`, `Proxy`, `Adapter` في `security_suite/patterns/`.

---

## كيفية التشغيل محلياً
```powershell
cd C:\Users\Lenovo\.gemini\antigravity\scratch\secure-hotel-system
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py seed_hotel
.\.venv\Scripts\python.exe manage.py runserver
```
ثم افتح المتصفح على: `http://127.0.0.1:8000/`

### التشغيل عبر Docker Compose (Production Isolated Networks)
```bash
cp .env.example .env
docker compose up --build -d
```

---

## طريقة الاختبار والفحص الأمني
```powershell
.\.venv\Scripts\pytest.exe
.\.venv\Scripts\bandit.exe -r hotel_core security_suite hotel_ops -ll
```

---

## هيكل الوثائق والتسليمات (`docs/`)
- [TECHNICAL_REPORT.md](docs/TECHNICAL_REPORT.md) — التقرير الفني الشامل (8 أقسام + المراجع)
- [01_SECURITY_REQUIREMENTS.md](docs/01_SECURITY_REQUIREMENTS.md) — المرحلة 1: المتطلبات الأمنية وCIA Triad
- [02_ARCHITECTURE_AND_STRIDE.md](docs/02_ARCHITECTURE_AND_STRIDE.md) — المرحلة 2: المخططات المعمارية ونمذجة STRIDE
- [03_THREAT_MODEL.tm7](docs/03_THREAT_MODEL.tm7) — نموذج التهديدات بصيغة Microsoft Threat Modeling Tool
- [04_SECURITY_TESTING_REPORT.md](docs/04_SECURITY_TESTING_REPORT.md) — المرحلة 4: تقارير الاختبار والتحقق الأمني
- [05_INCIDENT_RESPONSE_AND_PATCH_PLAN.md](docs/05_INCIDENT_RESPONSE_AND_PATCH_PLAN.md) — المرحلة 6: خطة الاستجابة للحوادث (سيناريو 500 بطاقة) وإدارة الترقيعات
- [Secure_Hotel_Presentation.pptx](docs/Secure_Hotel_Presentation.pptx) — العرض التقديمي (24 شريحة)
- [DEMO_VIDEO_SCRIPT.md](docs/DEMO_VIDEO_SCRIPT.md) — سيناريو الفيديو التوضيحي (10–15 دقيقة)
