# المرحلة الثانية: التصميم الآمن ونمذجة التهديدات (Secure Design & Threat Modeling)

## 1. المخططات المعمارية الآمنة (Secure Architecture Diagrams)

### أ. مخطط البنية الكلية للنظام (High-Level Architecture & Defense in Depth)
```mermaid
flowchart TB
    Client["Guest / Staff Browser & Mobile"] -->|TLS 1.3 + CSP| WAF["DMZ: Nginx Reverse Proxy + Rate Limiter + WAF"]
    WAF -->|Internal app_net| App["Application Layer: Django 6 + DRF + RBAC + Security Middleware"]
    App -->|Proxy / Factory / Adapter| Biz["Business Logic: Forced Checkout, Server Pricing, Smart Lock"]
    Biz -->|data_net Isolated| DB[("PostgreSQL 16 + AES-256 PII + DB Triggers")]
    Biz -->|data_net Isolated| Redis[("Redis Cache & Session Store")]
    Biz -->|SSRF Whitelist HTTPS| Ext["External Payment Gateways (Stripe / PayPal)"]
    App -->|JSON Logs| SOC["ELK / Splunk + Real-Time SOC Dashboard"]
```

### ب. مخطط تدفق البيانات (Data Flow Diagram - DFD) ونقاط التشفير
```mermaid
flowchart LR
    U["User Input"] -->|"1. HTTPS + CSRF + Input Validation"| Auth["Auth & MFA Gate (Argon2id + TOTP)"]
    Auth -->|"2. JWT / HttpOnly Session"| Proxy["SensitiveResourceProxy (RBAC + IDOR Check)"]
    Proxy -->|"3. AES-256-GCM Encrypt/Decrypt"| DB[("Encrypted PII & Signed Invoices")]
    Proxy -->|"4. Sanitized Log + HMAC Chain"| Audit[("Immutable AuditLog")]
    Pay["Payment Checkout"] -->|"5. Transient CVV (Never Stored)"| Adapter["Stripe/PayPal Adapter"]
```

### ج. مخطط الشبكة الأمني (Network Security Architecture)
```mermaid
flowchart LR
    Internet((Internet)) --> DMZ["dmz_net: Nginx (Ports 80/443)"]
    DMZ -->|Only Port 8000| AppNet["app_net (internal: true): Django/Gunicorn"]
    AppNet -->|Only 5432 & 6379| DataNet["data_net (internal: true): PostgreSQL + Redis"]
```

---

## 2. نمذجة التهديدات باستخدام منهجية STRIDE لجميع الأنظمة الفرعية

| النظام الفرعي | نوع التهديد (STRIDE) | الوصف | التأثير المحتمل | استراتيجية التخفيف المطبقة في الكود |
| :--- | :--- | :--- | :--- | :--- |
| **1. الحجز والمدفوعات** | Tampering | تعديل السعر أو الخصم من المتصفح | خسائر مالية | التسعير من الخادم + `PAYMENT_TAMPERING_DETECTED` + HMAC-SHA256 |
| **1. الحجز والمدفوعات** | Information Disclosure | تسريب بيانات بطاقات الائتمان | مخالفة PCI-DSS | `Adapter Pattern` بدون تخزين CVV/PAN + Masking |
| **1. الحجز والمدفوعات** | Denial of Service | إغراق API الحجز بطلبات وهمية | توقف الخدمة | Rate Limiting (100 req/min) + Nginx `limit_req` |
| **2. التسكين والأقفال** | Spoofing | استخدام مفتاح غرفة منتهي أو ملغى | دخول غير مصرح للغرف | رموز QR/NFC محدودة الوقت + إلغاء فوري عند Check-out |
| **2. التسكين والأقفال** | Tampering | محاولة المغادرة بدون تسوية الفاتورة | تملص مالي | Forced Business Logic + DB Trigger `trg_prevent_unpaid_checkout` |
| **3. المطاعم وPOS** | Tampering | إنقاص المخزون لقيمة سالبة أو تعديل السعر | فساد بيانات المخزون | `CheckConstraint(stock_qty >= 0)` + DB Trigger + ربط إلزامي بالحساب |
| **4. الخدمات الإضافية** | Repudiation | إنكار النزيل أو الموظف طلب الخدمة | نزاعات مالية | `AuditLog` متسلسل التوقيع + تحديث الفاتورة الموقعة فوراً |
| **5. الموظفون والصلاحيات** | Elevation of Privilege | موظف استقبال يحاول دخول صفحة الأدمن/SOC | اختراق إداري | `@require_roles` + `RoleBasedPermission` + تنبيه SOC فوري |
| **6. التقارير وSOC** | Information Disclosure | كشف بيانات النزلاء أو حقن CSV | تسريب PII / RCE عبر Excel | `SensitiveResourceProxy` Masking + `_csv_safe_cell` |

---

## 3. أنماط التصميم الآمن المطبقة (Secure Design Patterns)

1. **Proxy Pattern** (`security_suite/patterns/proxy.py` — `SensitiveResourceProxy`): يتحكم بالوصول لبيانات النزلاء والحجوزات، يطبق IDOR Check، يخفي الحقول لغير المخولين، ويسجل كل قراءة.
2. **Factory Pattern** (`security_suite/patterns/factory.py` — `SecureEntityFactory`): ينشئ مفاتيح الأقفال الذكية الموقعة، التواقيع الرقمية للفواتير، وتنبيهات SOC بشكل موحد.
3. **Singleton Pattern** (`security_suite/patterns/singleton.py` — `SecurityConfigVault`, `DatabaseConnectionManager`): نسخة وحيدة آمنة الخيوط (Thread-safe) لإعدادات السياسات الأمنية ومراقبة اتصال قاعدة البيانات.
4. **Adapter Pattern** (`security_suite/patterns/adapter.py` — `StripePaymentAdapter`, `PayPalPaymentAdapter`, `SmartLockHardwareAdapter`): عزل التكامل الخارجي مع بوابات الدفع وأجهزة IoT مع فرض قواعد PCI-DSS.
