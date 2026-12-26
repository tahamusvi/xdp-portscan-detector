- eBPF امکان اجرای برنامه در نقاط مشخص کرنل رو فراهم می‌کنه.
- XDP محل پردازش اولیه پکت‌های شبکه است.
- BPF Verifier ایمنی برنامه رو قبل از اجرا بررسی می‌کنه.
- BPF Map واسطه تبادل اطلاعات بین Kernel Space و User Space است.
- پروژه ما یک سیستم مانیتورینگ است، نه یک Firewall.


دستورات نیم اسپیس


عملیات	دستور
ساخت Namespace	ip netns add
مشاهده Namespaceها	ip netns list
اجرای دستور داخل Namespace	ip netns exec
ساخت اینترفیس	ip link add
تغییر تنظیمات اینترفیس	ip link set
اختصاص IP	ip addr add
مشاهده خلاصه آدرس‌ها	ip -br addr
تست ارتباط	ping



لود xdp
sudo ip link set dev <interface> xdp obj <file> sec <section>



bpftool برای اطلاعات برنامه xdp

bpftool prog show id 1997




ethtool برای دیتاهای اینترفیس

sudo ethtool -S xspr-host | grep -i xdp





جمع‌بندی بخش نصب و تست XDP
- make: کامپایل برنامه
- file: بررسی نوع فایل کامپایل‌شده
- ip link set: اتصال برنامه به اینترفیس
- ip -details link show: مشاهده وضعیت اتصال
- bpftool prog show: بررسی اطلاعات برنامه eBPF
- ethtool -S: مشاهده شمارنده‌های اینترفیس



struct student s;

s.id = 100;
s.age = 23;

struct student *p = &s;

&s ادرس ساختار
s خوده دیتا
(*p).age

این سه تا معادل هستن
s.age
(*p).age
p->age