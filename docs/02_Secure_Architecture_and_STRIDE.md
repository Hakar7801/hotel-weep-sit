# المرحلة الثانية: التصميم الآمن ونمذجة التهديدات (Secure Design & Threat Modeling)

## 1. المخططات المعمارية الآمنة (Secure Architecture Diagrams)

### 1.1 مخطط البنية الكلية للنظام (High-Level Architecture & Defense in Depth)
```mermaid
flowchart TB
    subgraph Boundary1["نقطة الفصل الأمني 1: الحافة والشبكة (Edge / DMZ)"]
        Client["المتصفح / تطبيق النزيل / API Client"] -->|HTTPS TLS 1.3| WAF["Nginx Reverse Proxy + Rate Limiter (100 req/m, Login 10 req/m)"]
    end

    subgraph Boundary2["نقطة الفصل الأمني 2: طبقة العرض والسياسات (Presentation Layer)"]
        WAF --> MW["Django Security, CSP, CSRF, X-Frame DENY & RateLimit Middleware"]
        MW --> Views["Views & DRF API (JWT + Session + TOTP MFA + RBAC)"]
    end

    subgraph Boundary3["نقطة الفصل الأمني 3: طبقة منطق الأعمال والأنماط الآمنة (Business Logic Layer)"]
        Views --> Proxy["Proxy Pattern: SensitiveResourceProxy (Anti-IDOR + Masking)"]
        Views --> Services["hotel_ops.services (Server Pricing & Forced Check-Out)"]
        Services --> Adapter["Adapter Pattern: Stripe / PayPal / Smart Lock IoT"]
        Services --> Factory["Factory Pattern: SecureEntityFactory (QR/NFC & Alerts)"]
        Views --> Singleton["Singleton Pattern: SecurityConfigVault & DB Manager"]
    end

    subgraph Boundary4["نقطة الفصل الأمني 4: طبقة البيانات والتخزين (Data Access Layer)"]
        Services --> Crypto["CryptoEngine: AES-256-GCM + HMAC-SHA256 + Argon2id"]
        Crypto --> DB[("SQLite3 محلي / PostgreSQL 16 + DB Triggers & CheckConstraints")]
        MW --> Redis[("Redis Cache / Rate Limit & JWT Blacklist")]
        Services --> Audit[("Chained AuditLog + ELK / Splunk JSON Logs")]
    end
```

---

### 1.2 مخطط تدفق البيانات (Data Flow Diagram - DFD)
```mermaid
flowchart LR
    Guest["النزيل / الموظف"] -->|"1. بيانات الدخول + MFA + CAPTCHA"| AuthGate["بوابة التحقق والمصادقة (Argon2id + TOTP + Lockout)"]
    AuthGate -->|"2. جلسة HttpOnly أو JWT (15m)"| RBAC["بوابة التفويض RBAC + Proxy IDOR Check"]
    RBAC -->|"3. طلب حجز / دفع (بدون تخزين CVV)"| ServerCalc["حساب السعر والضريبة في الخادم + Payment Adapter"]
    ServerCalc -->|"4. تشفير PII بـ AES-256-GCM"| EncDB[("قاعدة البيانات المحلية / PostgreSQL")]
    ServerCalc -->|"5. توقيع الفاتورة بـ HMAC-SHA256"| InvoiceStore[("سجل الفواتير المحمي")]
    RBAC -->|"6. التسكين والمغادرة"| LockEngine["إصدار/إلغاء فوري لـ QR/NFC + DB Trigger Check"]
    LockEngine -->|"7. سجل تدقيق تسلسلي HMAC"| SOC["مركز العمليات الأمنية SOC + Filebeat/ELK"]
```

---

### 1.3 مخطط الشبكة الأمني (Network Security Architecture)
يعكس تكوين `docker-compose.yml` و `k8s/network-policy.yaml` عزل الشبكات إلى ثلاث مناطق معزولة:
```mermaid
flowchart LR
    Internet((الإنترنت)) -->|HTTPS 443 / HTTP 80| DMZ["DMZ Network: aegis_nginx_dmz (Read-Only FS, Rate Limit)"]
    DMZ -->|"App Internal Net (Port 8000 فقط)"| APP["App Zone: aegis_django_app (Non-Root, cap_drop ALL)"]
    APP -->|"Data Internal Net (No External Access)"| DB[("Data Zone: PostgreSQL 16 (5432)")]
    APP -->|"Data Internal Net"| REDIS[("Data Zone: Redis 7 (6379)")]
    APP -.->|"Whitelist HTTPS Only (SSRF Guard)"| EXT["Stripe / PayPal APIs"]
```
- **قواعد الجدار الناري وعزل الشبكات**:
  - شبكة `app_net` و `data_net` مضبوطتان كـ `internal: true` في Docker Compose.
  - لا يمكن لطبقة DMZ (`nginx`) الاتصال مباشرة بقاعدة البيانات أو Redis.
  - سياسة `k8s/network-policy.yaml` تمنع أي اتصال وارد لقاعدة البيانات إلا من حاوية التطبيق فقط.

---

## 2. نمذجة التهديدات باستخدام منهجية STRIDE على جميع الأنظمة الفرعية

| النظام الفرعي | S - الانتحال (Spoofing) | T - التلاعب (Tampering) | R - الإنكار (Repudiation) | I - إفشاء المعلومات (Info Disclosure) | D - حجب الخدمة (DoS) | E - رفع الصلاحيات (Elevation of Privilege) |
|---|---|---|---|---|---|---|
| **1. الحجز والمدفوعات** | انتحال حساب نزيل عبر تخمين كلمة المرور -> **التخفيف**: Argon2id + Lockout + CAPTCHA + TOTP MFA + JWT قصير العمر | تعديل السعر أو الفاتورة من العميل أو القاعدة -> **التخفيف**: Server-side pricing + رفض اختلاف السعر + HMAC-SHA256 على الفاتورة | إنكار النزيل أو الموظف تنفيذ الحجز أو الدفع -> **التخفيف**: تسجيل تسلسلي في `AuditLog` مع IP وتوقيع HMAC | تسريب بيانات البطاقات أو الهوية -> **التخفيف**: Zero CVV/PAN storage + Tokenization + AES-256-GCM + Data Masking | إغراق نقاط الحجز والـ API -> **التخفيف**: Rate Limiting (100/min API, 10/min Login) | وصول نزيل لفاتورة نزيل آخر (IDOR) -> **التخفيف**: `SensitiveResourceProxy.authorize_booking_access` |
| **2. التسكين والأقفال الذكية** | استخدام مفتاح QR/NFC مزور أو مسروق -> **التخفيف**: توقيع `qr_payload` بـ HMAC-SHA256 وصلاحية زمنية محدودة | تمرير مغادرة دون سداد المستحقات -> **التخفيف**: Forced Business Logic + SQLite/PG Trigger `trg_prevent_unpaid_checkout` | إنكار محاولة فتح باب غرفة -> **التخفيف**: سجل غير قابل للتعديل `SmartLockLog` لكل محاولة فتح (ناجحة أو مرفوضة) | كشف رموز القفل في السجلات -> **التخفيف**: حفظ `token_hash` وتنقية السجلات عبر `sanitize_dict_for_logs` | تكرار تجربة مفاتيح على القفل -> **التخفيف**: تسجيل المحاولات الفاشلة وإطلاق `SecurityAlert` HIGH | موظف عادي أو نزيل ينفذ check-in/out -> **التخفيف**: `@require_roles` و `RoleBasedPermission` |
| **3. المطاعم والبوفيه (POS)** | تسجيل طلب باسم غرفة أو موظف آخر -> **التخفيف**: التحقق من الجلسة/JWT وربط `ordered_by` بالمستخدم المصادق | تعديل أسعار القائمة أو المخزون لسالب -> **التخفيف**: أسعار الخادم فقط + `CheckConstraint` (`price > 0`, `stock >= 0`) + Trigger | إنكار إضافة طلب على حساب الغرفة -> **التخفيف**: `AuditLog` (`RESTAURANT_ORDER_POSTED`) + ربط تلقائي بالفاتورة | تسريب بيانات النزلاء عبر واجهة المطبخ -> **التخفيف**: عرض رقم الغرفة والاسم فقط دون PII | إرسال كميات ضخمة أو طلبات متكررة -> **التخفيف**: تحديد الكمية (1–20) + Rate Limit + حجز ذري للمخزون | نزيل يحاول زيادة المخزون (`restock`) -> **التخفيف**: التحقق الصارم من دور `is_pos_staff` |
| **4. الخدمات الإضافية** | حجز خدمة على غرفة نزيل آخر -> **التخفيف**: `SensitiveResourceProxy` يفرض الملكية أو صلاحية الاستقبال | تعديل سعر الجاكوزي/النقل من الطلب -> **التخفيف**: قراءة `unit_price` من الكتالوج في الخادم فقط | إنكار طلب خدمة ترفيه أو نقل -> **التخفيف**: `AuditLog` (`ADDITIONAL_SERVICE_BILLED`) | تسريب ملاحظات النزلاء الحساسة -> **التخفيف**: وصول مقيد بالملكية و HTTPS | حجز متكرر لاستنفاد المواعيد -> **التخفيف**: تحديد الكمية (1–10) و Rate Limiting | تنفيذ عمليات إدارية عبر نموذج الخدمات -> **التخفيف**: Input Validation و CSRF |
| **5. الموظفون والصلاحيات** | انتحال هوية مسؤول لتعيين موظف -> **التخفيف**: TOTP MFA + Session `cycle_key()` | تغيير سجل الورديات أو الصلاحيات صمتاً -> **التخفيف**: `UniqueConstraint` + `AuditLog` + تنبيه فوري عند تغيير الدور | إنكار موظف لتعديل صلاحية -> **التخفيف**: `ROLE_CHANGED` مسجل في سلسلة HMAC غير القابلة للإنكار | تسريب كلمات مرور الموظفين أو هواتفهم -> **التخفيف**: Argon2id + AES-256-GCM + Masking | هجمات Brute Force على حسابات الموظفين -> **التخفيف**: Account Lockout (15 دقيقة) + CAPTCHA | مدير فندق أو استقبال يغير صلاحيته لـ ADMIN -> **التخفيف**: حصر `change_role` بدور `ADMIN` فقط |
| **6. التقارير ومركز SOC** | وصول غير مصرح لواجهة SOC أو Alerts API -> **التخفيف**: `@require_roles({"ADMIN","SECURITY_OFFICER","MANAGER"})` | تعديل سجل التدقيق لإخفاء اختراق -> **التخفيف**: Chained `prev_hash` + `record_hash` HMAC (كشف التلاعب فوراً) | إنكار إغلاق تنبيه أمني -> **التخفيف**: تسجيل `resolved_by` و `resolved_at` و `SOC_ALERT_RESOLVED` | حقن صيغ Excel (CSV Injection) أو SSRF -> **التخفيف**: `_csv_safe_cell` + `validate_external_url_ssrf` Whitelist | إغراق لوحة التقارير أو Webhook SSRF -> **التخفيف**: Rate Limit + تقييد الاستعلامات | استغلال نقطة فحص SSRF لضرب خدمات داخلية -> **التخفيف**: حظر النطاقات الخاصة و `169.254.169.254` |

---

## 3. استخدام أداة Microsoft Threat Modeling Tool (TMT)
لتسليم تقرير PDF المصدّر من أداة Microsoft Threat Modeling Tool وفق متطلب المقرر:
1. افتح أداة **Microsoft Threat Modeling Tool** على Windows واختر **Create A Model** باستخدام قالب **SDL TM Knowledge Base (Core)**.
2. ارسم نفس العناصر المذكورة في مخطط **DFD** أعلاه (External Interactors: Guest, Staff, Payment Gateway؛ Processes: Nginx DMZ, Django Web App, CryptoEngine, Smart Lock Service؛ Data Stores: SQLite/PostgreSQL, Redis, AuditLog؛ وضع **Trust Boundaries** حول DMZ و App و Data).
3. اضغط **View -> Analysis View** لمراجعة التهديدات المولدة تلقائياً (STRIDE) ومطابقة حالة كل تهديد إلى **Mitigated** مع نسخ استراتيجيات التخفيف من الجدول أعلاه.
4. اختر **Reports -> Create Full Report** واحفظ الملف بصيغة **PDF** لإرفاقه مع التسليمات النهائية.

---

## 4. توثيق أنماط التصميم الآمن (Secure Design Patterns)
| النمط | الملف الفعلي في المشروع | الغرض الأمني |
|---|---|---|
| **Proxy Pattern** | `security_suite/patterns/proxy.py` (`SensitiveResourceProxy`) | التحكم في الوصول للموارد الحساسة، منع IDOR، إخفاء PII (Masking)، وتسجيل محاولات الاختراق |
| **Factory Pattern** | `security_suite/patterns/factory.py` (`SecureEntityFactory`) | توحيد إنشاء مفاتيح القفل الذكي الموقعة بـ HMAC-SHA256 وإنشاء التنبيهات الأمنية وفق معايير موحدة |
| **Singleton Pattern** | `security_suite/patterns/singleton.py` (`DatabaseConnectionManager`, `SecurityConfigVault`) | ضمان نسخة وحيدة وآمنة لإدارة فحص صحة قاعدة البيانات وسياسات الأمان الإلزامية (`Thread-safe Lock`) |
| **Adapter Pattern** | `security_suite/patterns/adapter.py` (`PaymentGatewayRegistry`, `SmartLockHardwareAdapter`) | عزل التكامل مع بوابات الدفع الخارجية (Stripe / PayPal) وأجهزة الأقفال الذكية دون تسريب أو تخزين CVV |
