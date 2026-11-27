"""Generate a sleek 24-slide PowerPoint presentation (docs/Secure_Hotel_Presentation.pptx) matching all PDF sections."""
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.util import Inches, Pt

OUT_PATH = Path(__file__).resolve().parent / "Secure_Hotel_Presentation.pptx"

OBSIDIAN = RGBColor(8, 12, 24)
NAVY_CARD = RGBColor(16, 24, 44)
GOLD = RGBColor(212, 175, 55)
GOLD_LIGHT = RGBColor(245, 224, 150)
WHITE = RGBColor(241, 245, 249)
MUTED = RGBColor(148, 163, 184)
EMERALD = RGBColor(16, 185, 129)

SLIDES = [
    ("Aegis Palace: Secure Hotel Management System", ["نظام إدارة فندقي متكامل آمن — تطبيق شامل لـ Secure SDLC", "Backend: Python / Django 6 + DRF + PostgreSQL + Docker/K8s", "Compliance: OWASP Top 10 • PCI-DSS v4.0 • GDPR"]),
    ("جدول المحتويات (Presentation Agenda)", ["1. نظرة عامة على المشروع وأهدافه", "2. الأنظمة الفرعية الستة المتكاملة", "3. التحديات الأمنية وتحليل المخاطر (STRIDE)", "4. الحلول المطبقة والأنماط المعمارية الآمنة", "5. العرض الحي ونتائج الاختبارات الأمنية (SAST/DAST/PenTest)", "6. النشر السحابي، خطة الحوادث، والدروس المستفادة"]),
    ("الهدف من المشروع ومبادئ Secure SDLC", ["تطبيق دورة حياة التطوير الآمن في جميع المراحل الست", "التحليل الاستباقي للثغرات وتطبيق Defense in Depth", "فرض الامتثال على مستوى النظام وقاعدة البيانات لا سلوك المستخدم", "حماية شاملة ضد التهديدات الخارجية والداخلية"]),
    ("الأنظمة الفرعية (1–3)", ["1. نظام الحجز والمدفوعات: حجز إلكتروني/هاتفي، خصومات، فواتير موقعة، PCI-DSS", "2. نظام التسكين والأقفال الذكية: تسكين/مغادرة، QR/NFC، تتبع حالة الغرف", "3. نظام المطاعم والبوفيه: خدمة الغرف، نقاط البيع POS، المخزون، ترحيل آلي للفاتورة"]),
    ("الأنظمة الفرعية (4–6)", ["4. الخدمات الإضافية: المغاسل، الجاكوزي، النقل والرحلات، الترفيه", "5. الموظفون والصلاحيات: 7 أدوار RBAC، ورديات العمل، سجل تدقيق غير قابل للتعديل", "6. التقارير ومركز SOC: لوحة مالية، CMS للأدمن، ومراقبة فورية للهجمات"]),
    ("المرحلة 1: الأصول الحرجة ومبدأ CIA Triad", ["بيانات النزلاء والهوية: سرية بـ AES-256-GCM وحماية IDOR", "بطاقات الائتمان: Tokenization وعدم تخزين CVV نهائياً", "الفواتير والسجلات: سلامة عبر تواقيع HMAC-SHA256 المتسلسلة", "الخدمات والحجز: توافرية 24/7 عبر Docker وKubernetes"]),
    ("تحليل أصحاب المصلحة ومصادر التهديدات", ["أصحاب المصلحة: النزلاء، الموظفون، الإدارة، ضباط الأمن، بوابات الدفع", "التهديدات الخارجية: SQLi, XSS, Brute Force, DoS, SSRF", "التهديدات الداخلية: رفع الصلاحيات، التلاعب بالفواتير، تسريب البيانات", "سلسلة التوريد: فحص المكتبات والحاويات وتجريدها عبر Adapter Pattern"]),
    ("المرحلة 2: المعمارية متعددة الطبقات (Defense in Depth)", ["طبقة DMZ: Nginx Reverse Proxy + Rate Limiter + WAF Headers", "طبقة التطبيق: Django Security + CSP + RBAC + Proxy/Factory/Adapter", "طبقة البيانات المعزولة (data_net): PostgreSQL + Redis + Triggers"]),
    ("تدفق البيانات ونقاط التشفير (DFD)", ["تشفير الاتصال عبر TLS 1.3 والتحقق في بوابة Auth + MFA", "تشفير الحقول الحساسة (الهوية/الهاتف/MFA) بـ AES-256-GCM", "مرور قراءة PII عبر SensitiveResourceProxy لتطبيق Masking والتدقيق"]),
    ("نمذجة التهديدات باستخدام STRIDE", ["Spoofing -> Argon2id + TOTP MFA + JWT + Lockout", "Tampering -> Server-side Pricing + HMAC + DB Triggers", "Repudiation -> Chained AuditLog (prev_hash + HMAC-SHA256)", "Info Disclosure -> AES-256 + Proxy Masking + Zero CVV", "DoS -> 100 req/min Rate Limit | EoP -> Strict RBAC + SSRF Whitelist"]),
    ("أنماط التصميم الآمن (Secure Design Patterns)", ["Proxy Pattern: التحكم في الوصول للموارد الحساسة ومنع IDOR", "Factory Pattern: توليد مفاتيح QR/NFC وتواقيع الفواتير وتنبيهات SOC", "Singleton Pattern: إدارة إعدادات الأمان وفحص قاعدة البيانات", "Adapter Pattern: عزل التكامل الآمن مع Stripe وPayPal والأقفال الذكية"]),
    ("المرحلة 3: تقنيات التطوير والحماية من OWASP #1–5", ["Broken Access Control: RBAC + IDOR Check | Crypto: AES-256 + Argon2id", "Injection: ORM Parameterized Queries + DB CheckConstraints & Triggers", "Insecure Design: Security by Default & Fail Securely", "Misconfiguration: DEBUG=False في الإنتاج وعزل الأسرار في Vault/Env"]),
    ("الحماية من OWASP #6–10", ["Vulnerable Components: فحص مستمر عبر Bandit وDependency-Check", "Auth Failures: MFA + JWT 15m + Lockout (5) + CAPTCHA (2)", "Data Integrity: توقيعات HMAC للفواتير وسلاسل التدقيق والملفات", "Logging & SSRF: مركز SOC فوري + Whitelist يمنع 169.254.169.254"]),
    ("معالجة ثغرات النظام الفندقي الخاصة", ["منع التلاعب بالمدفوعات: التسعير من الخادم فقط ورفض أي سعر مرسل من العميل", "منع التملص من الدفع: Forced Business Logic يمنع Check-Out قبل التسوية", "حماية الأقفال الذكية: مفاتيح QR/NFC مؤقتة تُلغى تلقائياً عند المغادرة", "الامتثال على مستوى DB: SQL Triggers تمنع تجاوز القواعد من خارج الواجهة"]),
    ("التصميم العصري ولوحة تحكم الأدمن الكاملة", ["واجهة Obsidian & Champagne Gold متجاوبة بالكامل", "تحكم كامل للأدمن: تعديل اسم الموقع، الغرف، المطعم، الخدمات، وكافة المستخدمين", "عزل تعديل الحساب الشخصي: كل مستخدم يعدل بياناته فقط (/account/profile/)"]),
    ("المرحلة 4: التحليل الثابت SAST (Bandit & SonarQube)", ["فحص 4,423 سطر برمجي عبر أداة Bandit", "النتيجة: 0 ثغرات Critical/High و 0 ثغرات Medium", "إعداد SonarQube وOWASP Dependency-Check مدمج في خط CI/CD"]),
    ("الاختبار الديناميكي واختبار الاختراق (22 اختباراً)", ["SQLi & XSS & CSRF: صد كامل + ترويسة Content-Security-Policy", "IDOR & Privilege Escalation: حظر 403 وتسجيل تنبيه فوري", "Brute Force & DoS: قفل الحساب + حظر 429 عند تجاوز الحد", "Payment Tampering & Forced Checkout: إحباط في الكود وفي DB Trigger"]),
    ("المرحلة 5: النشر الآمن بـ Docker وKubernetes", ["Dockerfile متعدد المراحل (Multi-stage) ويعمل بمستخدم غير جذري aegisuser", "عزل الشبكات في docker-compose: dmz_net / app_net / data_net", "ملفات Kubernetes: Deployment, Secrets, وNetworkPolicy بعزل Default-Deny"]),
    ("خط DevSecOps CI/CD والأمن السحابي", ["مراحل GitLab CI / GitHub Actions: SAST -> DepCheck -> Pytest -> Build -> Trivy -> ZAP -> Deploy", "الأمن السحابي: سياسات AWS IAM بأقل صلاحية (Least Privilege) وقواعد WAF"]),
    ("المرحلة 6: المراقبة الفورية (SOC & ELK Stack)", ["تجميع سجلات JSON المهيكلة لـ Logstash / Elasticsearch / Kibana", "لوحة SOC مدمجة تعرض التنبيهات الحية وسلامة سلسلة التدقيق المتسلسلة", "مراقبة محاولات الدخول، العمليات المالية، تغييرات الصلاحيات، ومحاولات SSRF"]),
    ("خطة الاستجابة للحوادث وسيناريو 500 بطاقة", ["المراحل الخمس: التحديد -> الاحتواء -> الاستئصال -> الاسترداد -> الدروس المستفادة", "سيناريو 500 بطاقة: عزل فوري، تدوير المفاتيح، تحقيق جنائي عبر AuditLog", "إبلاغ البنوك خلال ساعات وهيئة البيانات (GDPR) خلال 72 ساعة، بفضل عدم تخزين CVV"]),
    ("خطة إدارة الترقيعات (Patch Management)", ["الترقيع الحرج (Critical CVSS 9+): خلال 24 ساعة كحد أقصى", "اختبار إلزامي في بيئة Staging وتشغيل حزمة pytest وTrivy قبل النشر", "نشر متدرج في Kubernetes مع خطة تراجع فوري (Rollback)"]),
    ("العرض الحي للنظام (Live System Demo)", ["استعراض الحجز والمدفوعات والفاتورة الموقعة", "استعراض الأقفال الذكية، المطعم POS، والخدمات الإضافية", "محاكاة الهجمات ورؤية إحباطها مباشرة في مركز العمليات الأمنية SOC"]),
    ("الخلاصة والدروس المستفادة", ["الأمان الحقيقي يُبنى في التصميم وقاعدة البيانات وليس كإضافة لاحقة", "أتمتة الاختبارات الأمنية (22/22) تمنع عودة الثغرات مع كل تعديل", "التوصيات المستقبلية: HSM/KMS وربط IoT mTLS", "شكراً لاستماعكم — نرحب بأسئلتكم"]),
]


def build_presentation() -> None:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    for idx, (title, bullets) in enumerate(SLIDES, start=1):
        slide = prs.slides.add_slide(blank_layout)
        bg = slide.background.fill
        bg.solid()
        bg.fore_color.rgb = OBSIDIAN

        # Top gold accent bar
        bar = slide.shapes.add_shape(1, Inches(0), Inches(0), Inches(13.333), Inches(0.12))
        bar.fill.solid()
        bar.fill.fore_color.rgb = GOLD
        bar.line.fill.background()

        # Header badge
        badge = slide.shapes.add_textbox(Inches(0.8), Inches(0.45), Inches(11.7), Inches(0.4))
        bp = badge.text_frame.paragraphs[0]
        bp.text = f"AEGIS PALACE • SECURE HOTEL MANAGEMENT SYSTEM   |   SLIDE {idx} / {len(SLIDES)}"
        bp.font.size = Pt(11)
        bp.font.bold = True
        bp.font.color.rgb = GOLD

        # Title
        tbox = slide.shapes.add_textbox(Inches(0.8), Inches(0.95), Inches(11.7), Inches(1.1))
        tf = tbox.text_frame
        tf.word_wrap = True
        tp = tf.paragraphs[0]
        tp.text = title
        tp.font.size = Pt(30 if idx == 1 else 26)
        tp.font.bold = True
        tp.font.color.rgb = GOLD_LIGHT if idx == 1 else WHITE

        # Content glass card
        card = slide.shapes.add_shape(5, Inches(0.8), Inches(2.2), Inches(11.7), Inches(4.5))
        card.fill.solid()
        card.fill.fore_color.rgb = NAVY_CARD
        card.line.color.rgb = GOLD
        card.line.width = Pt(1)

        cbox = slide.shapes.add_textbox(Inches(1.2), Inches(2.5), Inches(10.9), Inches(3.9))
        ctf = cbox.text_frame
        ctf.word_wrap = True
        for b_idx, line in enumerate(bullets):
            p = ctf.paragraphs[0] if b_idx == 0 else ctf.add_paragraph()
            p.text = f"◆  {line}"
            p.font.size = Pt(18)
            p.font.color.rgb = EMERALD if "PASSED" in line or "0 ثغرات" in line else WHITE
            p.space_after = Pt(14)

        # Footer
        fbox = slide.shapes.add_textbox(Inches(0.8), Inches(6.95), Inches(11.7), Inches(0.35))
        fp = fbox.text_frame.paragraphs[0]
        fp.text = "Secure SDLC • OWASP Top 10 • PCI-DSS v4.0 • GDPR • Django 6"
        fp.font.size = Pt(10)
        fp.font.color.rgb = MUTED

    prs.save(str(OUT_PATH))
    print(f"Generated presentation: {OUT_PATH} ({len(SLIDES)} slides)")


if __name__ == "__main__":
    build_presentation()
