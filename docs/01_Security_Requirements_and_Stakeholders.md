# المرحلة الأولى: التخطيط والمتطلبات الأمنية (Security Requirements Phase)

## 1. وثيقة المتطلبات الأمنية (Security Requirements Document)

### 1.1 تحديد الأصول الحرجة (Critical Assets Identification)
| المعرف | الأصل الحرج | التصنيف | موقع التخزين في النظام |
|---|---|---|---|
| **A-01** | بيانات النزلاء الشخصية والمالية (الاسم، البريد، الهاتف، الهوية الوطنية) | سري للغاية (Restricted PII) | جدول `security_suite_user` (`encrypted_phone`, `encrypted_national_id`) |
| **A-02** | بيانات بطاقات الدفع والفواتير (Payment Tokens, Last4, Transaction Ref) | خاضع لـ PCI-DSS | جدول `hotel_ops_invoice` (لا يُخزن CVV أو PAN نهائياً) |
| **A-03** | معلومات الحجوزات ومفاتيح الأقفال الذكية (`QR`, `NFC UID`) | حرج تشغيلياً وأمنياً | جدول `hotel_ops_booking` و `hotel_ops_smartlocktoken` |
| **A-04** | بيانات الموظفين، كلمات المرور، ومفاتيح MFA وصلاحيات RBAC | حرج للهوية (IAM) | جدول `security_suite_user` و `security_suite_workshift` |
| **A-05** | سجلات التدقيق والوصول والتنبيهات الأمنية | حرج لعدم الإنكار | جدول `security_suite_auditlog` و `logs/security_audit.log` |

---

### 1.2 تطبيق مبدأ ثالوث CIA (CIA Triad) على جميع الأصول

1. **السرية (Confidentiality)**:
   - تشفير الهاتف والهوية الوطنية وسر MFA في قاعدة البيانات بخوارزمية **AES-256-GCM** مع اشتقاق مفتاح عبر **HKDF-SHA256** (`security_suite/crypto.py`).
   - تجزئة كلمات المرور بخوارزمية **Argon2id** القوية ضد هجمات كسر التجزئة بالعتاد (`PASSWORD_HASHERS` في `hotel_core/settings.py`).
   - إخفاء البيانات الحساسة (**Data Masking**) في الواجهات والفواتير والـ API عبر `SensitiveResourceProxy`.
   - منع تسرب الأسرار في السجلات عبر `sanitize_dict_for_logs` وحفظ الأسرار خارج الكود في `.env` / HashiCorp Vault / AWS Secrets Manager.
   - فرض **HTTPS / TLS 1.3** في بيئة الإنتاج مع `HttpOnly` و `Secure` و `SameSite=Lax` للكوكيز.

2. **السلامة (Integrity)**:
   - توقيع كل فاتورة إلكترونية برمز **HMAC-SHA256** (`Invoice.digital_signature`) لاكتشاف أي تلاعب مباشر بقاعدة البيانات.
   - ربط سجلات التدقيق (`AuditLog`) تسلسلياً عبر `prev_hash` و `record_hash` موقع بـ HMAC-SHA256 لمنع التعديل أو الحذف الصامت.
   - احتساب جميع الأسعار والخصومات والضرائب (15%) على الخادم فقط، ورفض أي سعر مُرسل من العميل لا يطابق حساب الخادم.
   - فرض قواعد العمل في طبقة قاعدة البيانات باستخدام **CheckConstraints** و **Triggers** (`trg_prevent_unpaid_checkout`, `trg_prevent_negative_stock`).
   - التحقق من سلامة ملفات النظام عبر `python manage.py verify_integrity`.

3. **التوافرية (Availability)**:
   - تقييد معدل الطلبات (**Rate Limiting**: 100 طلب/دقيقة في `/api/` و 10 طلبات/دقيقة على `/auth/login/` في Nginx) لمنع هجمات حجب الخدمة (DoS).
   - دعم النشر عبر حاويات Docker متعددة النسخ و Kubernetes مع `HEALTHCHECK` و Redis للتخزين المؤقت.
   - نسخ احتياطية مشفرة بـ AES-256-GCM (`python manage.py backup_db`) قابلة للاسترداد والتحقق السريع (`restore_db`).

---

### 1.3 المتطلبات الأمنية الوظيفية وغير الوظيفية

| الفئة | المتطلب | التطبيق الفعلي في النظام |
|---|---|---|
| **المصادقة والتفويض** | فرض كلمات مرور قوية (10+ أحرف)، MFA TOTP، قفل الحساب بعد 5 محاولات، وRBAC صارم لـ 7 أدوار | `AUTH_PASSWORD_VALIDATORS`, `User.verify_totp`, `User.register_failed_login`, `@require_roles` |
| **التشفير والحماية** | AES-256-GCM، Argon2id، HMAC-SHA256، CSP صارم، ومقاومة XSS/CSRF/SQLi | `CryptoEngine`, `django-csp`, `CsrfViewMiddleware`, Django ORM |
| **التدقيق والمراقبة** | تسجيل محاولات الدخول الناجحة والفاشلة، العمليات المالية، تغييرات الصلاحيات، وأقفال الأبواب | `AuditLog.record`, `SmartLockLog`, `SecurityAlert`, `logs/security_audit.log` |
| **الامتثال لـ PCI-DSS** | عدم تخزين CVV أو رقم البطاقة الكامل، واستخدام رموز Tokenized عبر بوابة موثوقة | `PaymentGatewayAdapter` (`StripePaymentAdapter`, `PayPalPaymentAdapter`) |
| **الامتثال لـ GDPR** | موافقة صريحة عند التسجيل (`gdpr_consent`, `gdpr_consent_at`)، تقليل البيانات، وتشفير PII وحق الوصول عبر Proxy | `SecureRegisterForm`, `User.gdpr_consent`, `SensitiveResourceProxy` |

---

## 2. تحليل أصحاب المصلحة ونموذج التهديدات (Stakeholder Analysis & Threat Actors)

### 2.1 أصحاب المصلحة (Stakeholders)
1. **النزلاء (Guests)**: يحجزون الغرف، يدفعون إلكترونياً، يطلبون خدمات المطعم والرفاهية، ويستخدمون مفاتيح QR/NFC؛ يتوقعون سرية بياناتهم الشخصية والمالية.
2. **الموظفون (Staff: Reception, POS, Housekeeping)**: ينفذون عمليات التسكين، نقاط البيع، وإدارة الغرف ضمن حدود دورهم الوظيفي فقط (Least Privilege).
3. **الإدارة وضباط الأمن (Managers, Admin, Security Officer)**: يشرفون على الإيرادات، الورديات، التقارير التنفيذية، ومراقبة التنبيهات في مركز SOC.
4. **الأطراف الثالثة (Third-Party Vendors)**: بوابات الدفع (Stripe / PayPal)، أنظمة الأقفال الذكية (Smart Lock IoT)، وخدمات الاستضافة/السحابة.

### 2.2 مصادر التهديدات المحتملة (Threat Actors)
| مصدر التهديد | الدافع والأسلوب المحتمل | الضوابط المضادة في النظام |
|---|---|---|
| **المهاجمون الخارجيون (Hackers / Cybercriminals)** | حقن SQL/XSS، تخمين كلمات المرور (Brute Force)، استغلال IDOR، تلاعب بالأسعار، DoS، أو SSRF | Parameterized ORM, CSP, Lockout+CAPTCHA, Proxy IDOR Guard, Server Pricing, Rate Limit, SSRF Whitelist |
| **التهديدات الداخلية (Malicious Insiders)** | موظف استقبال يحاول الوصول للوحة الإدارة/المالية أو تغيير صلاحياته أو تمرير مغادرة دون سداد أو التلاعب بالفواتير | Strict RBAC + Alerting, DB Triggers (`trg_prevent_unpaid_checkout`), Chained AuditLog, Invoice HMAC |
| **الأخطاء البشرية (Human Error)** | إدخال أسعار سالبة، ترك حساب مفتوح، نسيان إلغاء مفتاح غرفة بعد المغادرة، أخطاء تكوين | DB CheckConstraints, Session Timeout (1h), Auto-revocation on Check-out, Security by Default |
| **هجمات سلسلة التوريد (Supply Chain)** | ثغرات في مكتبات Python أو صور Docker أو تلاعب بملفات الكود | `bandit`, `OWASP Dependency-Check`, `Trivy`, `verify_integrity` HMAC manifest |
