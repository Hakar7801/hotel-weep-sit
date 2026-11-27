"""Generate a 22-slide Obsidian & Gold PowerPoint presentation for Aegis Palace."""
from __future__ import annotations

from pathlib import Path
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt


BG_DARK = RGBColor(8, 12, 20)
CARD_BG = RGBColor(15, 23, 42)
GOLD = RGBColor(212, 175, 55)
GOLD_LIGHT = RGBColor(243, 229, 171)
TEXT_LIGHT = RGBColor(226, 232, 240)
MUTED = RGBColor(148, 163, 184)
EMERALD = RGBColor(16, 185, 129)


def _style_slide(slide):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = BG_DARK


def _add_header(slide, tag: str, title: str):
    tb = slide.shapes.add_textbox(Inches(0.7), Inches(0.4), Inches(11.9), Inches(1.1))
    tf = tb.text_frame
    tf.word_wrap = True
    p1 = tf.paragraphs[0]
    p1.text = tag
    p1.font.size = Pt(11)
    p1.font.bold = True
    p1.font.color.rgb = GOLD

    p2 = tf.add_paragraph()
    p2.text = title
    p2.font.size = Pt(28)
    p2.font.bold = True
    p2.font.color.rgb = TEXT_LIGHT


def _add_bullets(slide, items: list[str], top: float = 1.65):
    box = slide.shapes.add_shape(1, Inches(0.7), Inches(top), Inches(11.9), Inches(5.1))
    box.fill.solid()
    box.fill.fore_color.rgb = CARD_BG
    box.line.color.rgb = RGBColor(51, 65, 85)

    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.35)
    tf.margin_right = Inches(0.35)
    tf.margin_top = Inches(0.28)
    for idx, line in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.text = f"•  {line}"
        p.font.size = Pt(17)
        p.font.color.rgb = TEXT_LIGHT
        p.space_after = Pt(11)


def main():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # Slide 1: Cover
    s1 = prs.slides.add_slide(blank)
    _style_slide(s1)
    tb = s1.shapes.add_textbox(Inches(1.0), Inches(2.0), Inches(11.3), Inches(3.5))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    p.text = "AEGIS PALACE | SECURE HOTEL MANAGEMENT SYSTEM"
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = GOLD

    p2 = tf.add_paragraph()
    p2.alignment = PP_ALIGN.CENTER
    p2.text = "نظام إدارة فندقي متكامل آمن"
    p2.font.size = Pt(42)
    p2.font.bold = True
    p2.font.color.rgb = GOLD_LIGHT
    p2.space_before = Pt(14)

    p3 = tf.add_paragraph()
    p3.alignment = PP_ALIGN.CENTER
    p3.text = "Secure SDLC • OWASP Top 10 • PCI-DSS • GDPR • Django 6 + Real-Time SOC"
    p3.font.size = Pt(18)
    p3.font.color.rgb = MUTED
    p3.space_before = Pt(16)

    slides_spec = [
        ("01 • EXECUTIVE OVERVIEW", "نظرة عامة على المشروع وأهدافه", [
            "تطبيق شامل لمنهجية Secure SDLC في بيئة ضيافة فاخرة تحاكي الواقع.",
            "فرض الامتثال الإلزامي عبر النظام (Security by Default) وليس اعتماداً على المستخدم.",
            "حماية متعددة الطبقات (Defense in Depth) ضد الهجمات الداخلية والخارجية.",
            "باك إند Django 6 + DRF مع قاعدة بيانات محلية SQLite وقابلية نشر كاملة على PostgreSQL/Docker/K8s.",
        ]),
        ("02 • INTEGRATED SUBSYSTEMS", "الأنظمة الفرعية الستة المتكاملة (1-3)", [
            "1. نظام الحجز والمدفوعات: حجز إلكتروني/هاتفي، تسعير الخادم، أكواد خصم، فواتير موقعة، PCI-DSS.",
            "2. التسكين والأقفال الذكية: QR/NFC مؤقتة، تتبع حالة الغرف، منع المغادرة بوجود مستحقات.",
            "3. المطاعم والبوفيه (POS): طلبات الغرف ونقاط البيع، مخزون بقيود غير سالبة، ربط تلقائي بالفاتورة.",
        ]),
        ("03 • INTEGRATED SUBSYSTEMS", "الأنظمة الفرعية الستة المتكاملة (4-6)", [
            "4. الخدمات الإضافية: المغاسل، الجاكوزي، النقل الفاخر، والترفيه مع ترحيل تلقائي لحساب النزيل.",
            "5. الموظفون والصلاحيات: 7 أدوار RBAC، جدولة الورديات، وسجل تدقيق غير قابل للإنكار.",
            "6. التقارير ومركز SOC: لوحة مالية برسوم SVG، تصدير CSV آمن، ومراقبة تنبيهات الاختراق فورياً.",
        ]),
        ("04 • SECURITY REQUIREMENTS", "الأصول الحرجة ومبدأ ثالوث CIA", [
            "الأصول الحرجة: بيانات النزلاء PII، بيانات الفواتير، مفاتيح الأقفال، حسابات الموظفين، وسجلات التدقيق.",
            "السرية (Confidentiality): AES-256-GCM لبيانات PII، Argon2id لكلمات المرور، و Masking.",
            "السلامة (Integrity): توقيع HMAC-SHA256 للفواتير وسجلات AuditLog، ومشغلات قاعدة البيانات.",
            "التوافرية (Availability): Rate Limiting، حاويات معزولة، ونسخ احتياطية مشفرة AES-256-GCM.",
        ]),
        ("05 • STAKEHOLDERS & THREATS", "أصحاب المصلحة ومصادر التهديدات", [
            "أصحاب المصلحة: النزلاء، موظفو الاستقبال والمطعم والصيانة، الإدارة وضابط الأمن، وبوابات الدفع.",
            "المهاجمون الخارجيون: SQLi, XSS, Brute Force, IDOR, Payment Tampering, DoS, SSRF.",
            "التهديدات الداخلية: محاولة موظف رفع صلاحياته أو تمرير مغادرة دون دفع.",
            "الأخطاء البشرية وسلسلة التوريد: تُضبط عبر CheckConstraints, Triggers, Bandit, Dependency-Check.",
        ]),
        ("06 • SECURE ARCHITECTURE", "البنية المعمارية متعددة الطبقات (Defense in Depth)", [
            "طبقة الحافة (DMZ): Nginx Reverse Proxy مع تحديد معدل الطلبات وترويسات الأمان.",
            "طبقة العرض والسياسات: Django Security Middleware + CSP 4.0 + CSRF + RateLimit Middleware.",
            "طبقة منطق الأعمال: Proxy, Factory, Singleton, Adapter + خدمات احتساب الأسعار من الخادم.",
            "طبقة البيانات: SQLite محلياً / PostgreSQL في الإنتاج مع CheckConstraints و DB Triggers.",
        ]),
        ("07 • DATA FLOW & NETWORK", "تدفق البيانات وعزل الشبكات (Segmentation)", [
            "نقاط المصادقة: التحقق عبر Argon2id + CAPTCHA + Lockout + TOTP MFA وإصدار JWT 15 دقيقة.",
            "نقاط التشفير: تشفير الهاتف والهوية وسر MFA قبل التخزين عبر CryptoEngine (HKDF + AES-GCM).",
            "عزل الشبكات في Docker/K8s: dmz_net -> app_net (internal) -> data_net (internal).",
            "قاعدة البيانات والـ Redis معزولتان تماماً عن الإنترنت وعن شبكة DMZ.",
        ]),
        ("08 • STRIDE THREAT MODELING", "نمذجة التهديدات باستخدام STRIDE (1/2)", [
            "Spoofing (الانتحال): التخفيف عبر Argon2id + TOTP MFA + JWT قصير الأمد + Session cycle_key.",
            "Tampering (التلاعب): التخفيف عبر Server-side Pricing + Invoice HMAC-SHA256 + DB Triggers.",
            "Repudiation (الإنكار): التخفيف عبر AuditLog المتسلسل بتوقيع HMAC-SHA256 + SmartLockLog.",
        ]),
        ("09 • STRIDE THREAT MODELING", "نمذجة التهديدات باستخدام STRIDE (2/2)", [
            "Information Disclosure: تشفير AES-256-GCM + Data Masking + عدم تخزين CVV/PAN.",
            "Denial of Service: Rate Limiting (100 req/min API, 10 req/min Login) + Nginx + Redis.",
            "Elevation of Privilege: Strict RBAC لـ 7 أدوار + Proxy IDOR Guard + حصر تغيير الأدوار بالمسؤول.",
        ]),
        ("10 • SECURE DESIGN PATTERNS", "تطبيق أنماط التصميم الآمن الأربعة", [
            "Proxy Pattern (proxy.py): حماية الموارد الحساسة من IDOR وإخفاء PII وتسجيل محاولات التطفل.",
            "Factory Pattern (factory.py): إنشاء موحد وآمن لمفاتيح QR/NFC الموقعة والتنبيهات الأمنية.",
            "Singleton Pattern (singleton.py): إدارة مركزية لسياسات الأمان وفحص صحة قاعدة البيانات.",
            "Adapter Pattern (adapter.py): عزل التكامل مع Stripe / PayPal وأجهزة الأقفال الذكية دون حفظ CVV.",
        ]),
        ("11 • OWASP TOP 10 DEFENSE", "الحماية من OWASP Top 10 (1-5)", [
            "1. Broken Access Control: RBAC صارم + Proxy Anti-IDOR.",
            "2. Cryptographic Failures: AES-256-GCM + Argon2id + نسخ احتياطية مشفرة (backup_db).",
            "3. Injection: Django ORM Parameterized Queries + _safe_int + Output Encoding + CSV Defense.",
            "4. Insecure Design: Security by Default + Fail Securely + Least Privilege.",
            "5. Security Misconfiguration: تعطيل DEBUG بالإنتاج + ترويسات CSP و X-Frame-Options: DENY.",
        ]),
        ("12 • OWASP TOP 10 DEFENSE", "الحماية من OWASP Top 10 (6-10)", [
            "6. Vulnerable Components: فحص عبر Bandit و OWASP Dependency-Check و Trivy.",
            "7. Authentication Failures: Account Lockout (5 محاولات) + CAPTCHA + TOTP MFA.",
            "8. Software & Data Integrity: verify_integrity HMAC Manifest + منع Insecure Deserialization.",
            "9. Logging & Monitoring Failures: سجل JSON لـ ELK/Splunk + سلسلة AuditLog + تنبيهات SOC.",
            "10. SSRF: حارس validate_external_url_ssrf بـ Whitelist وحظر الشبكات الخاصة و 169.254.169.254.",
        ]),
        ("13 • HOTEL DOMAIN SECURITY", "الحماية من الثغرات الخاصة بالنظام الفندقي", [
            "منع التلاعب بالمدفوعات: احتساب السعر والضريبة من الخادم فقط وإطلاق تنبيه CRITICAL عند الاختلاف.",
            "منع التملص من الدفع (Forced Business Logic): ربط المطعم والخدمات بالفاتورة + منع المغادرة.",
            "حماية الأقفال الذكية: مفاتيح QR/NFC موقعة ومؤقتة مع إلغاء فوري لحظة Check-Out.",
            "فرض الامتثال في قاعدة البيانات: CheckConstraints + Triggers لا يمكن تجاوزها من خارج الواجهة.",
        ]),
        ("14 • SECRETS & API SECURITY", "إدارة الأسرار وأمن واجهات البرمجة API", [
            "إدارة الأسرار (secrets_manager.py): دعم بيئة متغيرة مشفرة، HashiCorp Vault، و AWS Secrets Manager.",
            "عدم تخزين أي كلمة مرور أو مفتاح حقيقي داخل الكود المصدري أو مستودع Git (.gitignore).",
            "تأمين API v1: مصادقة JWT (15m Access + Rotating Refresh)، تحقق من المدخلات، وتقييد 100 req/min.",
        ]),
        ("15 • LIVE DEMO: LUXURY UI", "جولة العرض الحي: الواجهة والتجربة الفندقية", [
            "تصميم Obsidian & Champagne Gold عربي متجاوب بالكامل للكمبيوتر والجوال.",
            "حجز الغرف مع حاسبة فورية وتطبيق أكواد الخصم (AEGIS20 / VIP15).",
            "عرض الفواتير الموقعة بـ HMAC-SHA256 مع زر الطباعة، وبطاقات QR/NFC المرئية للنزيل.",
            "لوحة تقارير إدارية تتضمن رسوماً بيانية SVG (نسبة الإشغال ومصادر الإيراد) وتصدير CSV.",
        ]),
        ("16 • LIVE DEMO: ATTACKS BLOCKED", "جولة العرض الحي: إحباط الهجمات عملياً", [
            "تجربة التلاعب بسعر الغرفة (1.00 SAR) -> إحباط فوري وتنبيه CRITICAL في مركز SOC.",
            "تجربة مغادرة نزيل عليه فاتورة مطعم/جاكوزي -> رفض Forced Business Logic.",
            "تجربة Brute Force -> ظهور CAPTCHA ثم قفل الحساب + اختبار SSRF لـ 169.254.169.254.",
        ]),
        ("17 • SAST & DAST RESULTS", "نتائج الاختبار والتحقق الأمني (SAST & DAST)", [
            "تحليل Bandit SAST: 0 ثغرات High و 0 ثغرات Medium عبر الكود بالكامل.",
            "إعدادات SonarQube و OWASP Dependency-Check و OWASP ZAP مدمجة في خط DevSecOps.",
            "اجتياز اختبارات DAST الخمسة: SQLi, XSS+CSP, CSRF, Broken Access Control/IDOR, Auth/JWT.",
        ]),
        ("18 • PENETRATION TESTING", "نتائج اختبارات الاختراق الآلية (Pytest Suite)", [
            "اختبار هجوم Brute Force: التحقق من تفعيل CAPTCHA والقفل التلقائي.",
            "اختبار رفع الصلاحيات: منع موظف الاستقبال من الوصول للـ SOC (403 Forbidden).",
            "اختبار التلاعب بالدفع والمغادرة: فشل تعديل الأسعار، وفشل SQL UPDATE المباشر بفضل DB Trigger.",
            "اختبار سلامة السجلات والنسخ الاحتياطية: كشف التلاعب في AuditLog وملفات .sqlite3.enc.",
        ]),
        ("19 • DEVSECOPS & CLOUD", "النشر الآمن وخط DevSecOps والخدمات السحابية", [
            "Dockerfile Multi-stage باستخدام python:3.13-slim والتشغيل بمستخدم غير جذري aegisuser.",
            "خط GitLab CI / GitHub Actions: SAST -> Dependency Scan -> Pytest -> Docker -> Trivy -> ZAP -> Deploy.",
            "ملفات Kubernetes جاهزة (Deployment, NetworkPolicy, ConfigMap, Secrets) وسياسات AWS IAM/WAF.",
        ]),
        ("20 • SOC & MONITORING", "المراقبة الفورية ومركز العمليات الأمنية (SOC)", [
            "لوحة /soc/ تعرض التنبيهات الحية، الهجمات المحبطة، وحالة التحقق التسلسلي لـ AuditLog.",
            "سجلات JSON منظمة مهيأة للنقل عبر Filebeat و Logstash إلى ELK Stack أو Splunk.",
            "تسجيل دقيق لمحاولات فتح الأقفال الذكية وتغييرات صلاحيات الموظفين.",
        ]),
        ("21 • INCIDENT RESPONSE", "خطة الاستجابة للحوادث وسيناريو 500 بطاقة ائتمان", [
            "خطة NIST الخمسية: التحديد -> الاحتواء -> الاستئصال -> الاسترداد -> الدروس المستفادة.",
            "سيناريو تسريب 500 بطاقة: تفعيل الحرج خلال 15 دقيقة، فحص verify_integrity، وتدوير المفاتيح.",
            "إبلاغ شبكات البطاقات والجهات الرقابية (GDPR 72 ساعة) والعملاء، وخطة ترقيع Critical خلال 24 ساعة.",
        ]),
        ("22 • CONCLUSION & LESSONS", "الخلاصة والدروس المستفادة", [
            "الأمن يجب أن يُبنى داخل المعمارية وقاعدة البيانات لا أن يُضاف لاحقاً كطبقة تجميلية.",
            "دمج اختبارات الاختراق في pytest يضمن عدم عودة أي ثغرة عند تعديل الكود مستقبلاً.",
            "النظام جاهز للتشغيل المحلي الفوري، التعديل الكامل، والرفع المنظم على GitHub.",
        ]),
    ]

    for tag, title, bullets in slides_spec:
        sl = prs.slides.add_slide(blank)
        _style_slide(sl)
        _add_header(sl, tag, title)
        _add_bullets(sl, bullets)

    out_path = Path(__file__).resolve().parent / "Aegis_Palace_Presentation.pptx"
    prs.save(out_path)
    print(f"Presentation generated: {out_path} ({len(prs.slides)} slides)")


if __name__ == "__main__":
    main()
