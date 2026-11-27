# التقرير الفني الشامل (Comprehensive Technical Report)
## مشروع: نظام إدارة فندقي متكامل آمن — Aegis Palace Secure Hotel Management System

---

## القسم الأول: الملخص التنفيذي (Executive Summary)
يمثل مشروع **Aegis Palace** تطبيقاً عملياً شاملاً لمنهجية دورة حياة التطوير الآمن (**Secure SDLC**) في بيئة عمل فندقية متكاملة تحاكي الواقع عبر ستة أنظمة فرعية مترابطة: الحجز والمدفوعات، التسكين والأقفال الذكية، المطاعم والبوفيه ونقاط البيع، الخدمات الإضافية، إدارة الموظفين والورديات، والتقارير التنفيذية ومركز العمليات الأمنية (**SOC**).

### أهم الإنجازات
- بناء نظام متكامل بـ **Django 6 + DRF** مع قاعدة بيانات محلية (**SQLite3**) جاهزة للتشغيل الفوري، وقابلية كاملة للنشر الإنتاجي عبر **PostgreSQL 16 + Redis + Nginx + Docker + Kubernetes**.
- تطبيق ضوابط الحماية من **OWASP Top 10** كافةً، والامتثال لمعايير **PCI-DSS** (عدم تخزين CVV/PAN) و **GDPR** (تشفير PII وموافقة المستخدم).
- فرض قواعد العمل الإلزامية على مستوى الخادم وقاعدة البيانات (`Triggers` و `CheckConstraints`) لمنع المغادرة غير المسددة والتلاعب بالأسعار والمخزون.
- تصميم واجهة عربية حديثة (Obsidian & Gold) مع لوحة تقارير برسوم بيانية SVG ومفاتيح QR/NFC مصورة.
- تحقيق نسبة نجاح **100%** في جميع الاختبارات الآلية للوظائف والأمن واختبارات الاختراق، مع **0 ثغرات High/Medium** في فحص `Bandit SAST`.

### أبرز التحديات وكيفية التغلب عليها
- **التوفيق بين مرونة قاعدة البيانات المحلية وقوة قيود الإنتاج**: تم الحل عبر كتابة مشغلات قاعدة بيانات (`post_migrate` signals في `hotel_ops/apps.py`) تدعم كلاً من SQLite و PostgreSQL معاً.
- **منع تجاوز الواجهة (Forced Business Logic)**: تم إغلاق الثغرة في طبقة الخدمات وطبقة قاعدة البيانات معاً عبر `trg_prevent_unpaid_checkout`.

---

## القسم الثاني: المقدمة والخلفية النظرية
تُعد الفنادق هدفاً رئيسياً للهجمات السيبرانية لكونها تجمع بين البيانات الشخصية الحساسة (جوازات السفر والهويات)، والبيانات المالية (بطاقات الائتمان)، وأنظمة إنترنت الأشياء (أقفال الغرف الذكية)، ونقاط البيع (POS). إن الاعتماد على سلوك الموظفين وحده لا يكفي؛ لذلك يفرض هذا المشروع الامتثال الإلزامي عبر النظام (**Security by Default** و **Defense in Depth**).

### الخلفية النظرية للمفاهيم المستخدمة
- **Secure SDLC**: دمج الأمن في التخطيط، التصميم (STRIDE)، البرمجة الآمنة، الاختبار (SAST/DAST/PenTest)، النشر (DevSecOps)، والمراقبة والاستجابة للحوادث.
- **ثالوث CIA**: السرية (AES-256-GCM, Argon2id)، السلامة (HMAC-SHA256, Triggers)، والتوافرية (Rate Limiting, Encrypted Backups).
- **OWASP Top 10 (2021)** و **PCI-DSS** و **GDPR** و **Zero-Trust Architecture**.

---

## القسم الثالث: التحليل والتصميم
تم توثيق هذه المرحلة بالكامل في:
- [وثيقة المتطلبات الأمنية وأصحاب المصلحة](01_Security_Requirements_and_Stakeholders.md)
- [وثيقة المخططات المعمارية ونمذجة التهديدات STRIDE](02_Secure_Architecture_and_STRIDE.md)

ويشمل ذلك تحديد الأصول الحرجة الخمسة، تطبيق CIA، مخططات **High-Level Architecture** و **DFD** و **Network Security Architecture (DMZ/App/Data)**، جدول **STRIDE** التفصيلي للأنظمة الستة، دليل **Microsoft Threat Modeling Tool**، وتطبيق الأنماط الأربعة (**Proxy, Factory, Singleton, Adapter**).

---

## القسم الرابع: التطوير والتنفيذ

### 4.1 التقنيات المستخدمة وأسباب اختيارها
| المكون | التقنية المختارة | سبب الاختيار الأمني |
|---|---|---|
| **Backend** | Python 3.14 + Django 6 + DRF + SimpleJWT | حماية مدمجة من CSRF/SQLi/XSS، وتكامل سلس مع Argon2id و JWT |
| **Frontend** | Django Templates + Tailwind CSS + Vanilla JS + SVG | Auto-escaping تلقائي للمخرجات مع `django-csp 4.0` وتقليل سطح الهجوم |
| **Database** | SQLite3 محلياً / PostgreSQL 16 إنتاجياً | دعم `CheckConstraints` و `Triggers` لفرض قواعد العمل في محرك البيانات |
| **Crypto & Auth** | `cryptography` (AES-256-GCM, HKDF), `argon2-cffi`, `pyotp`, `qrcode` | معايير تشفير ومصادقة حديثة ومعتمدة دولياً |
| **Containers & CI/CD** | Docker Multi-stage (Non-root) + Nginx + Redis + K8s + GitLab CI | عزل الشبكات وتقليل الامتيازات وأتمتة الفحص الأمني |

### 4.2 أمثلة من الكود للممارسات الآمنة
1. **منع التلاعب بالأسعار (`hotel_ops/services.py`)**:
   ```python
   if submitted_client_price is not None and Decimal(submitted_client_price) != room_subtotal:
       AuditLog.record(..., action="PAYMENT_TAMPERING_DETECTED", status="BLOCKED")
       SecureEntityFactory.create_security_alert(..., severity="CRITICAL")
       raise ValueError("Security Violation: Client-side price tampering detected and blocked.")
   ```
2. **منع المغادرة غير المسددة في قاعدة البيانات (`hotel_ops/apps.py`)**:
   ```sql
   CREATE TRIGGER IF NOT EXISTS trg_prevent_unpaid_checkout
   BEFORE UPDATE OF status ON hotel_ops_booking
   WHEN NEW.status = 'CHECKED_OUT' AND NEW.paid_amount < NEW.total_amount
   BEGIN
       SELECT RAISE(ABORT, 'FORCED_BUSINESS_LOGIC: Cannot check-out with unpaid balance');
   END;
   ```
3. **تشفير البيانات الحساسة في الراحة (`security_suite/crypto.py`)**: استخدام `AESGCM` بمفتاح 256-بت مشتق عبر `HKDF-SHA256` و Nonce عشوائي 96-بت لكل سجل.

### 4.3 ملخص استراتيجيات الحماية من OWASP Top 10
1. **Broken Access Control**: `@require_roles` + `RoleBasedPermission` + `SensitiveResourceProxy` (منع IDOR).
2. **Cryptographic Failures**: AES-256-GCM + Argon2id + HMAC-SHA256 + نسخ احتياطية مشفرة (`backup_db`) + TLS 1.3.
3. **Injection Attacks**: Django ORM Parameterized Queries + `_safe_int` + Output Encoding + CSV Injection defense.
4. **Insecure Design**: Security by Default + Fail Securely + Least Privilege + Server-side Pricing.
5. **Security Misconfiguration**: `DEBUG=False` في الإنتاج، ترويسات `X-Frame-Options: DENY`, `nosniff`, `CSP`.
6. **Vulnerable Components**: `requirements.txt` محدثة + فحص Dependency-Check و Trivy في CI/CD.
7. **Authentication Failures**: Lockout (5 محاولات) + CAPTCHA (محاولتين) + TOTP MFA + JWT 15 دقيقة.
8. **Software & Data Integrity**: `verify_integrity` (HMAC-SHA256 Manifest) + عدم استخدام `pickle` + توقيع الفواتير.
9. **Logging & Monitoring Failures**: سلسلة `AuditLog` موقعة + مركز SOC فوري + سجل JSON لـ ELK/Splunk.
10. **SSRF**: `validate_external_url_ssrf` مع Whitelist وحظر العناوين الخاصة و `169.254.169.254`.

---

## القسم الخامس: الاختبار والتحقق
تم التوثيق التفصيلي في [تقرير الاختبار والتحقق الأمني](03_Security_Testing_SAST_DAST_PenTest.md):
- **SAST (Bandit)**: اجتياز فحص الكود دون أي ثغرات High أو Medium.
- **DAST & PenTest (`pytest`)**: اجتياز جميع اختبارات حقن SQL و XSS و CSRF و IDOR و JWT Tampering و Brute Force و DoS Rate Limiting و Payment Manipulation و Forced Checkout Trigger و SSRF و Audit Chain Tamper Detection.

---

## القسم السادس: النشر والمراقبة
- **Docker & Nginx**: ملف `Dockerfile` مبني بـ Multi-stage على `python:3.13-slim` ويعمل بمستخدم غير جذري (`aegisuser`)، مع `docker-compose.yml` لعزل شبكات `dmz_net` و `app_net` و `data_net`.
- **Kubernetes**: ملفات `k8s/` تشمل `deployment.yaml` و `network-policy.yaml` و `secrets.example.yaml`.
- **DevSecOps Pipeline**: خط `.gitlab-ci.yml` و `.github/workflows/devsecops.yml` يغطي مراحل SAST و Dependency Scan و Pytest و Docker Build و Trivy و ZAP و Deploy.
- **المراقبة والتنبيهات**: لوحة `/soc/` + `infra/logging/` (Filebeat & Logstash).

---

## القسم السابع: إدارة الحوادث والصيانة
تم التوثيق الكامل في [خطة الاستجابة للحوادث وإدارة الترقيعات](04_Incident_Response_and_Patch_Management.md) شاملةً المراحل الخمس، سيناريو تسريب 500 بطاقة ائتمان، وجدول أولويات الترقيع (Critical خلال 24 ساعة).

---

## القسم الثامن: الخلاصة والتوصيات
نجح المشروع في تحقيق نموذج عملي متكامل لنظام إدارة فندقي يدمج الوظائف التشغيلية الستة مع ضوابط أمن سيبراني عميقة متعددة الطبقات.

### توصيات مستقبلية
1. ربط وحدات الأقفال الذكية ببروتوكول MQTT/BLE مشفر فعلي مع عتاد الغرف.
2. إضافة بوابة WebAuthn / Passkeys كخيار إضافي بجانب TOTP MFA.
3. تفعيل تصدير السجلات التلقائي إلى خادم SIEM مركزي (ELK/Splunk) في بيئة الإنتاج.

---

## المراجع (References — IEEE Style)
1. OWASP Foundation, "OWASP Top 10:2021 – The Ten Most Critical Web Application Security Risks," 2021. [Online]. Available: https://owasp.org/Top10/
2. PCI Security Standards Council, "Payment Card Industry Data Security Standard (PCI DSS) v4.0," 2022.
3. P. Cichonski, T. Millar, T. Grance, and K. Scarfone, "Computer Security Incident Handling Guide," NIST Special Publication 800-61 Rev. 2, 2012.
4. European Union, "General Data Protection Regulation (GDPR)," Regulation (EU) 2016/679, 2016.
5. Django Software Foundation, "Security in Django — Official Documentation," 2026. [Online]. Available: https://docs.djangoproject.com/en/stable/topics/security/
6. A. Shostack, *Threat Modeling: Designing for Security*. Indianapolis, IN: Wiley, 2014.
