"""Metadata only: a selected profile does not install an unimplemented module."""
CATALOGUE = [
    dict(id="core", name="هسته مشترک", description="سلامت، ثبت اولیه ماژول‌ها و داده نمونه", version="0.1.0", implemented=True, depends_on=[]),
    dict(id="soc", name="تحلیل و پاسخ امنیتی", description="دریافت هشدار از ابزارهای موجود، غنی‌سازی و بررسی رخداد", version=None, implemented=False, depends_on=["core"]),
    dict(id="hardening", name="سخت‌سازی و اصلاح", description="خط مبنا، شکاف، بسته اصلاح، آزمایش و اعتبارسنجی", version=None, implemented=False, depends_on=["core"]),
    dict(id="pentest", name="ارزیابی و آزمون نفوذ", description="دامنه مجاز، یافته، شواهد و بازآزمون", version=None, implemented=False, depends_on=["core"]),
    dict(id="grc", name="حاکمیت، ریسک و انطباق", description="استاندارد، کنترل، شاهد، ارزیابی و درمان ریسک", version=None, implemented=False, depends_on=["core"])
]

def catalogue(profile):
    return [dict(m, selected=m["id"] == "core" or profile in (m["id"], "integrated"),
                 installed=m["implemented"], enabled=m["implemented"]) for m in CATALOGUE]
